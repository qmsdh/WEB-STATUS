/**
 * NetProbe — Cloudflare Worker / Pages 单文件节点连通性与落地 IP 检测面板
 *
 * 部署方式（零环境变量，仅需绑定一个 KV 命名空间）：
 * 1. 创建 Worker 或 Pages 项目，上传/粘贴本文件全部内容
 * 2. Settings -> Bindings -> 绑定 KV 命名空间，变量名：PROBE_KV
 * 3. 访问站点，点击右上角「管理员登录」（默认 admin / admin123）
 * 4. 在后台「设置」中可直接配置所有选项并持久化保存到 PROBE_KV：
 *    - 边缘出站路由（支持 DNS TXT 域名自动补 :443、IP:端口、逗号池、SOCKS5 / HTTP 代理）
 *    - DoH 上游、自定义落地 IP 检测接口、IP 深度体检 API 模板、并发数、主题、页脚等
 *    - 修改管理员账号与密码、一键导出/导入全量备份 JSON
 */

import { connect } from 'cloudflare:sockets';

const KV_STATE_KEY = 'netprobe_state_v1';
const COOKIE_NAME = 'netprobe_auth';
const TOKEN_TTL_SEC = 86400 * 7;

const encoder = new TextEncoder();
const decoder = new TextDecoder('utf-8', { fatal: false });

// ----------------------------------------------------------------------------
// 密码哈希与 HMAC-SHA256 Token 签名（纯 Web Crypto API）
// ----------------------------------------------------------------------------
function bytesToHex(bytes) {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

function hexToBytes(hex) {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function randomHex(byteLen = 16) {
  const b = new Uint8Array(byteLen);
  crypto.getRandomValues(b);
  return bytesToHex(b);
}

function timingSafeEqual(a, b) {
  const sa = String(a || '');
  const sb = String(b || '');
  if (sa.length !== sb.length) return false;
  let diff = 0;
  for (let i = 0; i < sa.length; i++) {
    diff |= sa.charCodeAt(i) ^ sb.charCodeAt(i);
  }
  return diff === 0;
}

async function hashPassword(password, salt = randomHex(16)) {
  const keyMaterial = await crypto.subtle.importKey(
    'raw',
    encoder.encode(password),
    { name: 'PBKDF2' },
    false,
    ['deriveBits']
  );
  const bits = await crypto.subtle.deriveBits(
    { name: 'PBKDF2', salt: encoder.encode(salt), iterations: 60000, hash: 'SHA-256' },
    keyMaterial,
    256
  );
  return `pbkdf2$${salt}$${bytesToHex(new Uint8Array(bits))}`;
}

async function verifyPassword(password, storedHash) {
  if (!storedHash || !storedHash.startsWith('pbkdf2$')) return false;
  const parts = storedHash.split('$');
  if (parts.length !== 3) return false;
  const computed = await hashPassword(password, parts[1]);
  return timingSafeEqual(computed, storedHash);
}

async function hmacSign(payload, secret) {
  const key = await crypto.subtle.importKey(
    'raw',
    encoder.encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign']
  );
  const sig = await crypto.subtle.sign('HMAC', key, encoder.encode(payload));
  return bytesToHex(new Uint8Array(sig));
}

function base64EncodeUtf8(str) {
  const bytes = encoder.encode(str);
  let bin = '';
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin);
}

function base64DecodeUtf8(b64) {
  const bin = atob(b64);
  const bytes = Uint8Array.from(bin, (c) => c.charCodeAt(0));
  return decoder.decode(bytes);
}

async function makeAuthToken(username, secret) {
  const exp = Math.floor(Date.now() / 1000) + TOKEN_TTL_SEC;
  const payload = base64EncodeUtf8(JSON.stringify({ u: username, exp }));
  const sig = await hmacSign(payload, secret);
  return `${payload}.${sig}`;
}

async function verifyAuthToken(token, data, env) {
  if (!token || !token.includes('.')) return false;
  const idx = token.indexOf('.');
  const payload = token.slice(0, idx);
  const sig = token.slice(idx + 1);
  const secret = env?.AUTH_SECRET || data.secret;
  const expected = await hmacSign(payload, secret);
  if (!timingSafeEqual(expected, sig)) return false;
  try {
    const decoded = JSON.parse(base64DecodeUtf8(payload));
    if (!decoded || !decoded.exp || decoded.exp < Math.floor(Date.now() / 1000)) return false;
    return decoded.u === data.admin.username;
  } catch {
    return false;
  }
}

function parseCookies(cookieHeader) {
  const out = {};
  if (!cookieHeader) return out;
  for (const part of cookieHeader.split(';')) {
    const eq = part.indexOf('=');
    if (eq > 0) {
      out[part.slice(0, eq).trim()] = decodeURIComponent(part.slice(eq + 1).trim());
    }
  }
  return out;
}

// ----------------------------------------------------------------------------
// KV 存储层（内置同 Isolate 写入修订缓存，彻底解决 CF KV 60 秒最终一致性导致的删除回滚）
// ----------------------------------------------------------------------------
const isolateStateCaches = new Map();

function getStateCacheKey(env) {
  return String(env?.PROBE_KV?.__cacheNamespace || 'default');
}

async function defaultState(env) {
  const defaultUser = String(env?.ADMIN_USER || 'admin').trim() || 'admin';
  const defaultPass = String(env?.ADMIN_PASS || 'admin123');
  return {
    _rev: 0,
    secret: env?.AUTH_SECRET || randomHex(32),
    admin: {
      username: defaultUser,
      passwordHash: await hashPassword(defaultPass),
      isDefaultPass: !env?.ADMIN_PASS && defaultPass === 'admin123',
    },
    settings: {
      siteTitle: 'NetProbe 节点检测',
      siteSubtitle: '服务器与 VLESS 节点连通性及落地 IP 一键测试',
      footerText: '',
      defaultTheme: 'system',
      hideEngineBadge: false,
      publicView: true,
      allowGuestTest: true,
      maskEntranceForGuest: false,
      maskExitIpForGuest: false,
      autoIpokOnTest: false,
      ipokApiTemplate: 'https://ipok.io/api/ip?ip={ip}',
      exitCheckProvider: 'auto',
      customExitUrl: '',
      timeoutSec: 8,
      concurrency: 4,
      outboundRoute: '',
      dohProvider: 'auto',
      customDohUrl: '',
      forceProxy: false,
      relayUrl: '',
      relayToken: '',
    },
    subscriptions: [],
    items: [],
  };
}

function normalizeStateData(parsed, def) {
  const out = parsed && typeof parsed === 'object' ? parsed : {};
  out._rev = Number(out._rev || 0);
  out.settings = { ...def.settings, ...(out.settings || {}) };
  if (!out.secret) out.secret = def.secret;
  if (!out.admin?.username) out.admin = def.admin;
  if (!Array.isArray(out.subscriptions)) out.subscriptions = [];
  if (!Array.isArray(out.items)) out.items = [];
  return out;
}

async function loadState(env) {
  const kv = env?.PROBE_KV;
  if (!kv) {
    return { data: await defaultState(env), kvBound: false };
  }
  const cacheKey = getStateCacheKey(env);
  const cached = isolateStateCaches.get(cacheKey);
  try {
    const raw = await kv.get(KV_STATE_KEY);
    if (!raw) {
      if (cached && Date.now() - cached.savedAt < 90000) {
        return { data: JSON.parse(cached.raw), kvBound: true };
      }
      const init = await defaultState(env);
      const initRaw = JSON.stringify(init);
      await kv.put(KV_STATE_KEY, initRaw);
      isolateStateCaches.set(cacheKey, { rev: init._rev, raw: initRaw, savedAt: Date.now() });
      return { data: init, kvBound: true };
    }
    const parsed = JSON.parse(raw);
    const kvRev = Number(parsed?._rev || 0);
    // 若 CF KV 边缘缓存返回了低于本实例最新写入版本的旧快照，优先使用最新写入版本
    if (cached && kvRev < cached.rev && Date.now() - cached.savedAt < 120000) {
      return { data: JSON.parse(cached.raw), kvBound: true };
    }
    const def = await defaultState(env);
    const normalized = normalizeStateData(parsed, def);
    isolateStateCaches.set(cacheKey, { rev: normalized._rev, raw: JSON.stringify(normalized), savedAt: Date.now() });
    return { data: normalized, kvBound: true };
  } catch {
    if (cached) {
      return { data: JSON.parse(cached.raw), kvBound: true };
    }
    return { data: await defaultState(env), kvBound: true };
  }
}

async function saveState(env, data) {
  if (!env?.PROBE_KV) return false;
  const cacheKey = getStateCacheKey(env);
  const cached = isolateStateCaches.get(cacheKey);
  const prevRev = Math.max(Number(data._rev || 0), Number(cached?.rev || 0));
  data._rev = prevRev + 1;
  const raw = JSON.stringify(data);
  await env.PROBE_KV.put(KV_STATE_KEY, raw);
  isolateStateCaches.set(cacheKey, { rev: data._rev, raw, savedAt: Date.now() });
  return true;
}

// ----------------------------------------------------------------------------
// IP 工具与 Cloudflare 官方网段识别（仅 CF 目标走边缘出站路由）
// ----------------------------------------------------------------------------
function isIPv4(s) {
  return /^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}$/.test(String(s || '').trim());
}

function isIPv6(s) {
  const c = String(s || '').trim().replace(/^\[|\]$/g, '');
  return c.includes(':') && /^[0-9a-fA-F:]+$/.test(c);
}

function isIp(s) {
  return isIPv4(s) || isIPv6(s);
}

function isPrivateIp(ip) {
  if (isIPv4(ip)) {
    const p = ip.split('.').map(Number);
    return p[0] === 10 || p[0] === 127 || (p[0] === 172 && p[1] >= 16 && p[1] <= 31) || (p[0] === 192 && p[1] === 168);
  }
  return ip === '::1' || ip.toLowerCase().startsWith('fc') || ip.toLowerCase().startsWith('fd') || ip.toLowerCase().startsWith('fe80:');
}

function ipv4ToInt(ip) {
  const p = ip.split('.').map(Number);
  return (((p[0] << 24) >>> 0) + ((p[1] << 16) >>> 0) + ((p[2] << 8) >>> 0) + (p[3] >>> 0)) >>> 0;
}

function ipv4ToBytes(ip) {
  return Uint8Array.from(ip.split('.').map((n) => Number(n) & 0xff));
}

function ipv6ToBytes(ip) {
  const clean = String(ip || '').trim().replace(/^\[|\]$/g, '');
  const parts = clean.split('::');
  const left = parts[0] ? parts[0].split(':').filter(Boolean) : [];
  const right = parts[1] ? parts[1].split(':').filter(Boolean) : [];
  const missing = Math.max(0, 8 - left.length - right.length);
  const full = [...left, ...Array(missing).fill('0'), ...right];
  const out = new Uint8Array(16);
  for (let i = 0; i < 8; i++) {
    const val = parseInt(full[i] || '0', 16) || 0;
    out[i * 2] = (val >> 8) & 0xff;
    out[i * 2 + 1] = val & 0xff;
  }
  return out;
}

const CF_IPV4_CIDRS = [
  ['173.245.48.0', 20], ['103.21.244.0', 22], ['103.22.200.0', 22], ['103.31.4.0', 22],
  ['141.101.64.0', 18], ['108.162.192.0', 18], ['190.93.240.0', 20], ['188.114.96.0', 20],
  ['197.234.240.0', 22], ['198.41.128.0', 17], ['162.158.0.0', 15], ['104.16.0.0', 13],
  ['104.24.0.0', 14], ['172.64.0.0', 13], ['131.0.72.0', 22], ['1.1.1.0', 24], ['1.0.0.0', 24],
].map(([net, bits]) => ({
  net: ipv4ToInt(net),
  mask: bits === 0 ? 0 : ((0xffffffff << (32 - bits)) >>> 0),
}));

const CF_IPV6_CIDRS = [
  ['2400:cb00::', 32], ['2606:4700::', 32], ['2803:f800::', 32],
  ['2405:b500::', 32], ['2405:8100::', 32], ['2a06:98c0::', 29], ['2c0f:f248::', 32],
].map(([net, bits]) => ({ bytes: ipv6ToBytes(net), bits }));

function isCloudflareIp(ip) {
  const clean = String(ip || '').trim().replace(/^\[|\]$/g, '');
  if (!clean) return false;
  if (isIPv4(clean)) {
    const val = ipv4ToInt(clean);
    return CF_IPV4_CIDRS.some((c) => ((val & c.mask) >>> 0) === ((c.net & c.mask) >>> 0));
  }
  if (isIPv6(clean)) {
    const b = ipv6ToBytes(clean);
    return CF_IPV6_CIDRS.some((c) => {
      const fullBytes = Math.floor(c.bits / 8);
      for (let i = 0; i < fullBytes; i++) {
        if (b[i] !== c.bytes[i]) return false;
      }
      const rem = c.bits % 8;
      if (rem > 0) {
        const mask = (0xff << (8 - rem)) & 0xff;
        if ((b[fullBytes] & mask) !== (c.bytes[fullBytes] & mask)) return false;
      }
      return true;
    });
  }
  return false;
}

function isCloudflareTarget(host, resolvedIp) {
  const h = String(host || '').trim().toLowerCase().replace(/^\[|\]$/g, '');
  if (isCloudflareIp(h) || isCloudflareIp(resolvedIp)) return true;
  return h.endsWith('.workers.dev')
    || h.endsWith('.pages.dev')
    || h.endsWith('.cloudflare.com')
    || h.endsWith('.cloudflare.net')
    || h === 'cloudflare.com';
}

function isCfBlockedError(err) {
  const msg = String(err?.message || err || '').toLowerCase();
  return msg.includes('cloudflare')
    || msg.includes('cannot connect to the specified address')
    || msg.includes('proxy request failed')
    || msg.includes('tcp loop')
    || msg.includes('1003')
    || msg.includes('disallowed');
}

function maskIpOrHost(val) {
  const s = String(val || '').trim();
  if (!s) return '';
  if (isIPv4(s)) {
    const p = s.split('.');
    return `${p[0]}.${p[1]}.*.*`;
  }
  if (isIPv6(s)) {
    const p = s.split(':');
    return `${p[0] || ''}:${p[1] || ''}::****`;
  }
  const p = s.split('.');
  if (p.length >= 2) {
    p[0] = p[0].slice(0, Math.min(2, p[0].length)) + '***';
    return p.join('.');
  }
  return s.slice(0, 2) + '***';
}

function sanitizeItem(item, isAdmin, settings) {
  if (isAdmin) return item;
  const safe = {
    id: item.id || '',
    kind: item.kind || 'server',
    name: item.name || 'Unnamed',
    tag: item.tag || '',
    subId: item.subId || '',
    subName: item.subName || '',
    remark: item.remark || '',
    host: settings.maskEntranceForGuest ? maskIpOrHost(item.host) : (item.host || ''),
    port: Number(item.port || 0),
    createdAt: item.createdAt || 0,
    lastResult: item.lastResult ? structuredClone(item.lastResult) : null,
    history: Array.isArray(item.history) ? item.history.slice(-8) : [],
  };
  if (safe.kind === 'server') {
    safe.checkType = item.checkType || 'tcp';
  } else {
    safe.network = item.network || 'tcp';
    safe.security = item.security || 'none';
    safe.flow = item.flow ? 'vision' : '';
  }
  if (settings.maskExitIpForGuest && safe.lastResult) {
    if (safe.lastResult.exitIp) safe.lastResult.exitIp = maskIpOrHost(safe.lastResult.exitIp);
    if (safe.lastResult.entranceIp) safe.lastResult.entranceIp = maskIpOrHost(safe.lastResult.entranceIp);
  }
  return safe;
}

function sanitizeSub(sub, isAdmin) {
  if (isAdmin) return sub;
  return {
    id: sub.id || '',
    name: sub.name || '未命名订阅',
    nodeCount: Number(sub.nodeCount || 0),
    lastUpdatedAt: Number(sub.lastUpdatedAt || 0),
  };
}

// ----------------------------------------------------------------------------
// IP 深度情报接口（内置 30 分钟内存缓存 + 边缘出站路由兜底）
// ----------------------------------------------------------------------------
const ipokCache = new Map();
const IPOK_CACHE_TTL_MS = 30 * 60 * 1000;
const IPOK_CACHE_MAX = 60;

function buildIpokSummary(d) {
  const services = Array.isArray(d?.services) ? d.services : [];
  const media = Array.isArray(d?.media) ? d.media : [];
  const okStatuses = new Set(['available', 'ok', 'unlocked', 'yes']);
  const aiOk = services.filter((sv) => okStatuses.has(String(sv?.status || '').toLowerCase())).length;
  const mediaOk = media.filter((md) => okStatuses.has(String(md?.status || '').toLowerCase())).length;
  return {
    risk: d?.risk !== undefined && d?.risk !== null ? Number(d.risk) : null,
    ipType: String(d?.ipType || ''),
    usageType: String(d?.usageType || ''),
    nativeType: String(d?.nativeType || ''),
    purityLabel: String(d?.purityBand?.label || ''),
    purityTone: String(d?.purityBand?.tone || ''),
    sharedRange: String(d?.sharedUsers?.range || ''),
    aiOk,
    aiTotal: services.length,
    mediaOk,
    mediaTotal: media.length,
    fetchedAt: Math.floor(Date.now() / 1000),
  };
}

async function fetchIpok(ip, routeConfig, force = false, apiTemplate = '') {
  const cleanIp = String(ip || '').trim().replace(/^\[|\]$/g, '');
  if (!cleanIp || !isIp(cleanIp)) {
    return { ok: false, error: '无效的 IP 地址' };
  }
  if (isPrivateIp(cleanIp)) {
    return { ok: false, error: '内网/保留 IP 无法查询公网画像' };
  }
  const tpl = String(apiTemplate || '').trim() || 'https://ipok.io/api/ip?ip={ip}';
  const targetUrl = tpl.includes('{ip}')
    ? tpl.replaceAll('{ip}', encodeURIComponent(cleanIp))
    : `${tpl}${encodeURIComponent(cleanIp)}`;

  const now = Date.now();
  const cached = ipokCache.get(targetUrl);
  if (!force && cached && now < cached.expiresAt) {
    return {
      ok: true,
      data: structuredClone(cached.data),
      summary: { ...cached.summary },
      cached: true,
    };
  }

  let rawText = '';
  let errMsg = '';
  let status = 0;

  try {
    const resp = await fetchWithTimeout(
      targetUrl,
      { headers: { Accept: 'application/json', 'User-Agent': 'NetProbe/1.0' } },
      12000
    );
    status = resp.status;
    if (resp.ok) {
      rawText = await resp.text();
    } else {
      errMsg = `HTTP ${resp.status}`;
    }
  } catch (e) {
    errMsg = String(e?.message || e);
  }

  // 若接口触发 CF 边缘回环限制，自动经由已配置的出站路由兜底请求
  if (!rawText && routeConfig?.configured) {
    const fallbackEntries = getEligibleRoutes(
      routeConfig,
      true,
      status === 522 || status === 530 || status === 403 || isCfBlockedError(errMsg)
    );
    if (fallbackEntries.length > 0) {
      const pRes = await httpGetViaProxy(targetUrl, fallbackEntries, 12000);
      if (pRes.ok && pRes.status >= 200 && pRes.status < 400) {
        rawText = pRes.body;
        errMsg = '';
      } else if (pRes.error) {
        errMsg = `${errMsg} / Relay: ${pRes.error}`;
      }
    }
  }

  if (!rawText) {
    return { ok: false, error: `IP 情报接口请求失败: ${errMsg || '未知错误'}` };
  }

  let json = null;
  try {
    json = JSON.parse(rawText);
  } catch {
    return { ok: false, error: 'IP 情报接口返回非 JSON 数据' };
  }
  if (!json || typeof json !== 'object' || !json.geo) {
    return { ok: false, error: 'IP 情报接口返回数据格式异常' };
  }

  const summary = buildIpokSummary(json);
  if (ipokCache.size >= IPOK_CACHE_MAX) {
    const oldestKey = ipokCache.keys().next().value;
    if (oldestKey !== undefined) ipokCache.delete(oldestKey);
  }
  ipokCache.set(targetUrl, { data: json, summary, expiresAt: now + IPOK_CACHE_TTL_MS });
  return { ok: true, data: structuredClone(json), summary, cached: false };
}

async function fetchWithTimeout(url, opts = {}, timeoutMs = 8000) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort('timeout'), timeoutMs);
  try {
    return await fetch(url, { ...opts, signal: controller.signal });
  } finally {
    clearTimeout(timer);
  }
}

function getDohBases(settings = {}) {
  const provider = String(settings?.dohProvider || 'auto').toLowerCase();
  const custom = String(settings?.customDohUrl || '').trim();
  const cf = ['https://1.1.1.1/dns-query', 'https://cloudflare-dns.com/dns-query'];
  const google = ['https://dns.google/resolve'];
  if (provider === 'custom' && /^https?:\/\//i.test(custom)) {
    return [custom, ...cf, ...google];
  }
  if (provider === 'google') {
    return [...google, ...cf];
  }
  if (provider === 'cloudflare') {
    return [...cf, ...google];
  }
  return [...cf, ...google];
}

async function resolveHostDoH(host, settings = {}) {
  const clean = String(host || '').trim().replace(/^\[|\]$/g, '');
  if (!clean) return '';
  if (isIp(clean)) return clean;
  const bases = getDohBases(settings);
  for (const type of ['A', 'AAAA']) {
    for (const base of bases) {
      try {
        const sep = base.includes('?') ? '&' : '?';
        const resp = await fetchWithTimeout(
          `${base}${sep}name=${encodeURIComponent(clean)}&type=${type}`,
          { headers: { Accept: 'application/dns-json' } },
          3500
        );
        if (resp.ok) {
          const json = await resp.json();
          const ans = (json.Answer || []).find((a) => (type === 'A' ? a.type === 1 : a.type === 28));
          if (ans?.data && isIp(ans.data)) return ans.data;
        }
      } catch {
        // try next DoH
      }
    }
  }
  return '';
}

async function lookupGeo(ip, timeoutMs = 5000) {
  const empty = { country: '', countryCode: '', region: '', city: '', isp: '', org: '', asn: '' };
  if (!ip || !isIp(ip)) return empty;
  if (isPrivateIp(ip)) {
    return { ...empty, country: '内网/保留地址', countryCode: 'LAN', isp: 'Private Network' };
  }

  try {
    const r1 = await fetchWithTimeout(
      `http://ip-api.com/json/${encodeURIComponent(ip)}?fields=status,country,countryCode,regionName,city,isp,org,as,query&lang=zh-CN`,
      { headers: { 'User-Agent': 'NetProbe/1.0' } },
      timeoutMs
    );
    if (r1.ok) {
      const j = await r1.json();
      if (j && j.status === 'success') {
        const asnMatch = String(j.as || '').match(/^(AS\d+)/i);
        return {
          country: String(j.country || ''),
          countryCode: String(j.countryCode || '').toUpperCase(),
          region: String(j.regionName || ''),
          city: String(j.city || ''),
          isp: String(j.isp || j.org || ''),
          org: String(j.org || ''),
          asn: asnMatch ? asnMatch[1].toUpperCase() : '',
        };
      }
    }
  } catch {
    // fallback
  }

  try {
    const r2 = await fetchWithTimeout(`https://ipwho.is/${encodeURIComponent(ip)}`, {}, timeoutMs);
    if (r2.ok) {
      const j = await r2.json();
      if (j && j.success) {
        return {
          country: String(j.country || ''),
          countryCode: String(j.country_code || '').toUpperCase(),
          region: String(j.region || ''),
          city: String(j.city || ''),
          isp: String(j.connection?.isp || j.connection?.org || ''),
          org: String(j.connection?.org || ''),
          asn: j.connection?.asn ? `AS${j.connection.asn}` : '',
        };
      }
    }
  } catch {
    // ignore
  }
  return empty;
}

function concatBytes(...chunks) {
  const total = chunks.reduce((acc, c) => acc + c.length, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const c of chunks) {
    out.set(c, offset);
    offset += c.length;
  }
  return out;
}

function findSequence(buf, seq) {
  outer: for (let i = 0; i <= buf.length - seq.length; i++) {
    for (let j = 0; j < seq.length; j++) {
      if (buf[i + j] !== seq[j]) continue outer;
    }
    return i;
  }
  return -1;
}

function decodeChunkedBytes(bytes) {
  const chunks = [];
  let offset = 0;
  const crlf = new Uint8Array([13, 10]);
  while (offset < bytes.length) {
    const pos = findSequence(bytes.subarray(offset), crlf);
    if (pos === -1) break;
    const line = decoder.decode(bytes.subarray(offset, offset + pos));
    const hex = line.split(';')[0].trim();
    if (!hex || !/^[0-9a-fA-F]+$/.test(hex)) break;
    const len = parseInt(hex, 16);
    offset += pos + 2;
    if (len === 0) break;
    chunks.push(bytes.subarray(offset, offset + len));
    offset += len + 2;
  }
  return concatBytes(...chunks);
}

function decodeHttpResponseBytes(rawBytes) {
  const crlfcrlf = new Uint8Array([13, 10, 13, 10]);
  const sep = findSequence(rawBytes, crlfcrlf);
  if (sep === -1) return { status: 0, headers: {}, body: decoder.decode(rawBytes) };
  const hdrRaw = decoder.decode(rawBytes.subarray(0, sep));
  let bodyBytes = rawBytes.subarray(sep + 4);
  const lines = hdrRaw.split('\r\n');
  let status = 0;
  const sm = (lines[0] || '').match(/HTTP\/\S+\s+(\d{3})/);
  if (sm) status = Number(sm[1]);
  const headers = {};
  for (let i = 1; i < lines.length; i++) {
    const p = lines[i].indexOf(':');
    if (p > 0) {
      headers[lines[i].slice(0, p).trim().toLowerCase()] = lines[i].slice(p + 1).trim();
    }
  }
  if ((headers['transfer-encoding'] || '').toLowerCase().includes('chunked')) {
    bodyBytes = decodeChunkedBytes(bodyBytes);
  }
  return { status, headers, body: decoder.decode(bodyBytes) };
}

function parseExitBody(body, provider) {
  const trim = String(body || '').trim();
  if (!trim) return { ok: false, ip: '', geo: null };
  if (provider === 'cf-trace' || trim.includes('ip=')) {
    const m = trim.match(/^ip=([^\r\n]+)/m);
    if (m && isIp(m[1].trim())) {
      return { ok: true, ip: m[1].trim(), geo: null };
    }
  }
  try {
    const j = JSON.parse(trim);
    if (j && j.query && isIp(j.query)) {
      const asnMatch = String(j.as || '').match(/^(AS\d+)/i);
      return {
        ok: true,
        ip: j.query,
        geo: {
          country: String(j.country || ''),
          countryCode: String(j.countryCode || '').toUpperCase(),
          region: String(j.regionName || ''),
          city: String(j.city || ''),
          isp: String(j.isp || j.org || ''),
          org: String(j.org || ''),
          asn: asnMatch ? asnMatch[1].toUpperCase() : '',
        },
      };
    }
    if (j && j.ip && isIp(j.ip)) {
      return { ok: true, ip: j.ip, geo: null };
    }
  } catch {
    // not json
  }
  if (isIp(trim)) {
    return { ok: true, ip: trim, geo: null };
  }
  return { ok: false, ip: '', geo: null };
}

function getExitTargets(preferred, customUrl = '') {
  const map = {
    'ip-api': {
      name: 'ip-api',
      host: 'ip-api.com',
      port: 80,
      httpReq: 'GET /json/?fields=status,country,countryCode,regionName,city,isp,org,as,query&lang=zh-CN HTTP/1.1\r\nHost: ip-api.com\r\nUser-Agent: curl/8.4.0\r\nAccept: application/json\r\nConnection: close\r\n\r\n',
    },
    ipify: {
      name: 'ipify',
      host: 'api.ipify.org',
      port: 80,
      httpReq: 'GET /?format=json HTTP/1.1\r\nHost: api.ipify.org\r\nUser-Agent: curl/8.4.0\r\nConnection: close\r\n\r\n',
    },
    'cf-trace': {
      name: 'cf-trace',
      host: '1.1.1.1',
      port: 80,
      httpReq: 'GET /cdn-cgi/trace HTTP/1.1\r\nHost: 1.1.1.1\r\nUser-Agent: curl/8.4.0\r\nConnection: close\r\n\r\n',
    },
  };
  let customTarget = null;
  const trimmed = String(customUrl || '').trim();
  const cm = trimmed.match(/^http:\/\/([^/:]+)(?::(\d+))?(\/.*)?$/i);
  if (cm) {
    const cHost = cm[1];
    const cPort = cm[2] ? Number(cm[2]) : 80;
    const cPath = cm[3] || '/';
    const hostHdr = cPort !== 80 ? `${cHost}:${cPort}` : cHost;
    customTarget = {
      name: 'custom',
      host: cHost,
      port: cPort,
      httpReq: `GET ${cPath} HTTP/1.1\r\nHost: ${hostHdr}\r\nUser-Agent: curl/8.4.0\r\nAccept: application/json,text/plain\r\nConnection: close\r\n\r\n`,
    };
  }
  if (preferred === 'custom' && customTarget) {
    return [customTarget, ...Object.values(map)];
  }
  if (preferred && preferred !== 'auto' && map[preferred]) {
    const ordered = [map[preferred], ...Object.values(map).filter((v) => v.name !== preferred)];
    if (customTarget) ordered.push(customTarget);
    return ordered;
  }
  const list = Object.values(map);
  if (customTarget) list.push(customTarget);
  return list;
}

// ----------------------------------------------------------------------------
// 纯 WebCrypto RFC 8446 TLS 1.3 客户端（支持任意 SNI，用于边缘中继直连握手）
// Cipher: TLS_AES_128_GCM_SHA256 (0x1301) · Group: secp256r1 (P-256)
// ----------------------------------------------------------------------------
async function tlsSha256(data) {
  return new Uint8Array(await crypto.subtle.digest('SHA-256', data));
}

async function tlsHmacSha256(keyBytes, data) {
  const k = await crypto.subtle.importKey('raw', keyBytes, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return new Uint8Array(await crypto.subtle.sign('HMAC', k, data));
}

async function tlsHkdfExtract(salt, ikm) {
  return tlsHmacSha256(salt.length ? salt : new Uint8Array(32), ikm);
}

async function tlsHkdfExpandLabel(secret, label, context, length) {
  const lbl = encoder.encode('tls13 ' + label);
  const hkdfLabel = concatBytes(
    new Uint8Array([(length >> 8) & 0xff, length & 0xff, lbl.length]),
    lbl,
    new Uint8Array([context.length]),
    context
  );
  let out = new Uint8Array(0);
  let prev = new Uint8Array(0);
  let counter = 1;
  while (out.length < length) {
    prev = await tlsHmacSha256(secret, concatBytes(prev, hkdfLabel, new Uint8Array([counter++])));
    out = concatBytes(out, prev);
  }
  return out.slice(0, length);
}

async function tlsDeriveSecret(secret, label, transcriptBytes) {
  const hash = await tlsSha256(transcriptBytes);
  return tlsHkdfExpandLabel(secret, label, hash, 32);
}

function tlsBuildNonce(iv, seq) {
  const nonce = new Uint8Array(iv);
  let s = BigInt(seq);
  for (let i = 11; i >= 4; i--) {
    nonce[i] ^= Number(s & 0xffn);
    s >>= 8n;
  }
  return nonce;
}

async function tlsImportAesKey(rawKey) {
  return crypto.subtle.importKey('raw', rawKey, { name: 'AES-GCM' }, false, ['encrypt', 'decrypt']);
}

async function tlsEncryptRecord(aesKey, iv, seq, innerType, plaintext) {
  const inner = concatBytes(plaintext, new Uint8Array([innerType]));
  const ctLen = inner.length + 16;
  const header = new Uint8Array([0x17, 0x03, 0x03, (ctLen >> 8) & 0xff, ctLen & 0xff]);
  const nonce = tlsBuildNonce(iv, seq);
  const ct = new Uint8Array(await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv: nonce, additionalData: header, tagLength: 128 },
    aesKey,
    inner
  ));
  return concatBytes(header, ct);
}

async function tlsDecryptRecord(aesKey, iv, seq, recordHeader, ciphertext) {
  const nonce = tlsBuildNonce(iv, seq);
  const plain = new Uint8Array(await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: nonce, additionalData: recordHeader, tagLength: 128 },
    aesKey,
    ciphertext
  ));
  let end = plain.length - 1;
  while (end >= 0 && plain[end] === 0) end--;
  if (end < 0) throw new Error('TLS 1.3 记录缺少内容类型字节');
  return { innerType: plain[end], content: plain.subarray(0, end) };
}

function u16be(n) {
  return new Uint8Array([(n >> 8) & 0xff, n & 0xff]);
}

function u24be(n) {
  return new Uint8Array([(n >> 16) & 0xff, (n >> 8) & 0xff, n & 0xff]);
}

function tlsExt(type, body) {
  return concatBytes(u16be(type), u16be(body.length), body);
}

function tlsBuildClientHello(sni, clientPubRaw) {
  const random = new Uint8Array(32);
  const sessionId = new Uint8Array(32);
  crypto.getRandomValues(random);
  crypto.getRandomValues(sessionId);

  const exts = [];
  const cleanSni = String(sni || '').trim().replace(/^\[|\]$/g, '');
  if (cleanSni && !isIp(cleanSni)) {
    const sniBytes = encoder.encode(cleanSni);
    const entry = concatBytes(new Uint8Array([0x00]), u16be(sniBytes.length), sniBytes);
    exts.push(tlsExt(0x0000, concatBytes(u16be(entry.length), entry)));
  }
  // supported_groups: secp256r1 (0x0017)
  exts.push(tlsExt(0x000a, new Uint8Array([0x00, 0x02, 0x00, 0x17])));
  // signature_algorithms
  exts.push(tlsExt(0x000d, new Uint8Array([
    0x00, 0x10,
    0x04, 0x03, // ecdsa_secp256r1_sha256
    0x08, 0x04, // rsa_pss_rsae_sha256
    0x04, 0x01, // rsa_pkcs1_sha256
    0x05, 0x03, // ecdsa_secp384r1_sha384
    0x08, 0x05, // rsa_pss_rsae_sha384
    0x05, 0x01, // rsa_pkcs1_sha384
    0x08, 0x06, // rsa_pss_rsae_sha512
    0x06, 0x01, // rsa_pkcs1_sha512
  ])));
  // ALPN: http/1.1（确保中继/CF 边缘协商 HTTP/1.1 用于 WebSocket / HTTP 探针）
  const alpnProto = encoder.encode('http/1.1');
  const alpnEntry = concatBytes(new Uint8Array([alpnProto.length]), alpnProto);
  exts.push(tlsExt(0x0010, concatBytes(u16be(alpnEntry.length), alpnEntry)));
  // psk_key_exchange_modes: psk_dhe_ke
  exts.push(tlsExt(0x002d, new Uint8Array([0x01, 0x01])));
  // supported_versions: TLS 1.3 (0x0304)
  exts.push(tlsExt(0x002b, new Uint8Array([0x02, 0x03, 0x04])));
  // key_share: secp256r1 (65-byte raw uncompressed P-256 public key)
  const ksEntry = concatBytes(u16be(0x0017), u16be(clientPubRaw.length), clientPubRaw);
  exts.push(tlsExt(0x0033, concatBytes(u16be(ksEntry.length), ksEntry)));

  const extBytes = concatBytes(...exts);
  const body = concatBytes(
    new Uint8Array([0x03, 0x03]),       // legacy_version TLS 1.2
    random,                              // 32B random
    new Uint8Array([sessionId.length]),  // legacy_session_id (middlebox compat)
    sessionId,
    new Uint8Array([0x00, 0x02, 0x13, 0x01]), // TLS_AES_128_GCM_SHA256
    new Uint8Array([0x01, 0x00]),        // compression_methods: null
    u16be(extBytes.length),
    extBytes
  );
  const hsMsg = concatBytes(new Uint8Array([0x01]), u24be(body.length), body);
  const record = concatBytes(new Uint8Array([0x16, 0x03, 0x01]), u16be(hsMsg.length), hsMsg);
  return { hsMsg, record };
}

function tlsParseServerHello(hsMsg) {
  if (hsMsg.length < 42 || hsMsg[0] !== 0x02) throw new Error('TLS 1.3 ServerHello 格式无效');
  let p = 4; // skip type(1) + len(3)
  p += 2;    // legacy_version
  const srvRandom = hsMsg.subarray(p, p + 32);
  p += 32;
  // 检测 HelloRetryRequest 魔数
  const hrrMagic = [0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91];
  if (hrrMagic.every((v, i) => srvRandom[i] === v)) {
    throw new Error('服务端要求 HelloRetryRequest（不支持 P-256 密钥交换）');
  }
  const sidLen = hsMsg[p++];
  p += sidLen;
  const cipher = (hsMsg[p] << 8) | hsMsg[p + 1];
  p += 2;
  if (cipher !== 0x1301) throw new Error(`服务端返回了非预期的密码套件 0x${cipher.toString(16)}`);
  p += 1; // compression_method
  const extTotalLen = (hsMsg[p] << 8) | hsMsg[p + 1];
  p += 2;
  const extEnd = p + extTotalLen;

  let serverPubRaw = null;
  let versionOk = false;
  while (p + 4 <= extEnd && p + 4 <= hsMsg.length) {
    const extType = (hsMsg[p] << 8) | hsMsg[p + 1];
    const extLen = (hsMsg[p + 2] << 8) | hsMsg[p + 3];
    p += 4;
    const extData = hsMsg.subarray(p, p + extLen);
    p += extLen;
    if (extType === 0x002b && extData.length >= 2) {
      versionOk = extData[0] === 0x03 && extData[1] === 0x04;
    } else if (extType === 0x0033 && extData.length >= 4) {
      const grp = (extData[0] << 8) | extData[1];
      const klen = (extData[2] << 8) | extData[3];
      if (grp === 0x0017 && extData.length >= 4 + klen) {
        serverPubRaw = extData.slice(4, 4 + klen);
      }
    }
  }
  if (!versionOk || !serverPubRaw) {
    throw new Error('服务端未协商 TLS 1.3 或未返回 P-256 key_share');
  }
  return { serverPubRaw };
}

async function connectTls13OverSocket(rawSocket, sni, initialBuf = new Uint8Array(0), deadlineMs = Date.now() + 8000) {
  const kp = await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
  const clientPubRaw = new Uint8Array(await crypto.subtle.exportKey('raw', kp.publicKey));
  const { hsMsg: chMsg, record: chRecord } = tlsBuildClientHello(sni, clientPubRaw);

  const rawWriter = rawSocket.writable.getWriter();
  const rawReader = rawSocket.readable.getReader();
  const bufRef = { buf: initialBuf };

  const readTlsRecord = async () => {
    const hdr = await readExactFromReader(rawReader, bufRef, 5, deadlineMs);
    const type = hdr[0];
    const len = (hdr[3] << 8) | hdr[4];
    if (len > 18432) throw new Error(`TLS 记录长度异常: ${len}`);
    const payload = len > 0 ? await readExactFromReader(rawReader, bufRef, len, deadlineMs) : new Uint8Array(0);
    return { type, header: hdr, payload };
  };

  try {
    await rawWriter.write(chRecord);

    // 1. 读取 ServerHello（跳过可能的 ChangeCipherSpec）
    let shMsg = null;
    let plainHsBuf = new Uint8Array(0);
    while (!shMsg) {
      const rec = await readTlsRecord();
      if (rec.type === 0x15) {
        const desc = rec.payload[1] ?? 0;
        throw new Error(`TLS 握手被服务端拒绝 (alert=${desc}, SNI=${sni || 'none'})`);
      }
      if (rec.type === 0x14) continue;
      if (rec.type !== 0x16) throw new Error(`预期 Handshake 记录，收到 type=${rec.type}`);
      plainHsBuf = concatBytes(plainHsBuf, rec.payload);
      if (plainHsBuf.length >= 4) {
        const mLen = (plainHsBuf[1] << 16) | (plainHsBuf[2] << 8) | plainHsBuf[3];
        if (plainHsBuf.length >= 4 + mLen) {
          shMsg = plainHsBuf.slice(0, 4 + mLen);
          plainHsBuf = plainHsBuf.slice(4 + mLen);
        }
      }
    }

    const { serverPubRaw } = tlsParseServerHello(shMsg);
    const srvPubKey = await crypto.subtle.importKey('raw', serverPubRaw, { name: 'ECDH', namedCurve: 'P-256' }, false, []);
    const sharedSecret = new Uint8Array(await crypto.subtle.deriveBits({ name: 'ECDH', public: srvPubKey }, kp.privateKey, 256));

    // 2. 派生握手阶段密钥（RFC 8446 §7.1）
    const empty = new Uint8Array(0);
    const zeros = new Uint8Array(32);
    const earlySecret = await tlsHkdfExtract(zeros, zeros);
    const derived1 = await tlsDeriveSecret(earlySecret, 'derived', empty);
    const hsSecret = await tlsHkdfExtract(derived1, sharedSecret);

    let transcript = concatBytes(chMsg, shMsg);
    const cHsSecret = await tlsDeriveSecret(hsSecret, 'c hs traffic', transcript);
    const sHsSecret = await tlsDeriveSecret(hsSecret, 's hs traffic', transcript);

    const cHsKey = await tlsImportAesKey(await tlsHkdfExpandLabel(cHsSecret, 'key', empty, 16));
    const cHsIv = await tlsHkdfExpandLabel(cHsSecret, 'iv', empty, 12);
    const sHsKey = await tlsImportAesKey(await tlsHkdfExpandLabel(sHsSecret, 'key', empty, 16));
    const sHsIv = await tlsHkdfExpandLabel(sHsSecret, 'iv', empty, 12);

    // 3. 解密服务端加密握手消息（EncryptedExtensions / Certificate / CertificateVerify / Finished）
    let sHsSeq = 0;
    let encHsBuf = new Uint8Array(0);
    let serverFinishedSeen = false;

    while (!serverFinishedSeen) {
      const rec = await readTlsRecord();
      if (rec.type === 0x14) continue; // ChangeCipherSpec
      if (rec.type === 0x15) {
        throw new Error(`TLS 加密握手告警 (alert=${rec.payload[1] ?? 0})`);
      }
      if (rec.type !== 0x17) throw new Error(`预期加密握手记录，收到 type=${rec.type}`);
      const dec = await tlsDecryptRecord(sHsKey, sHsIv, sHsSeq++, rec.header, rec.payload);
      if (dec.innerType === 0x15) {
        throw new Error(`TLS 内部告警 (alert=${dec.content[1] ?? 0})`);
      }
      if (dec.innerType !== 0x16) continue;
      encHsBuf = concatBytes(encHsBuf, dec.content);

      while (encHsBuf.length >= 4) {
        const msgType = encHsBuf[0];
        const msgLen = (encHsBuf[1] << 16) | (encHsBuf[2] << 8) | encHsBuf[3];
        if (encHsBuf.length < 4 + msgLen) break;
        const fullMsg = encHsBuf.slice(0, 4 + msgLen);
        encHsBuf = encHsBuf.slice(4 + msgLen);
        transcript = concatBytes(transcript, fullMsg);
        if (msgType === 0x14) { // Server Finished
          serverFinishedSeen = true;
          break;
        }
      }
    }

    // 4. 派生应用数据密钥并发送 Client Finished
    const derived2 = await tlsDeriveSecret(hsSecret, 'derived', empty);
    const masterSecret = await tlsHkdfExtract(derived2, zeros);
    const cAppSecret = await tlsDeriveSecret(masterSecret, 'c ap traffic', transcript);
    const sAppSecret = await tlsDeriveSecret(masterSecret, 's ap traffic', transcript);

    const cAppKey = await tlsImportAesKey(await tlsHkdfExpandLabel(cAppSecret, 'key', empty, 16));
    const cAppIv = await tlsHkdfExpandLabel(cAppSecret, 'iv', empty, 12);
    const sAppKey = await tlsImportAesKey(await tlsHkdfExpandLabel(sAppSecret, 'key', empty, 16));
    const sAppIv = await tlsHkdfExpandLabel(sAppSecret, 'iv', empty, 12);

    const cFinKey = await tlsHkdfExpandLabel(cHsSecret, 'finished', empty, 32);
    const cVerifyData = await tlsHmacSha256(cFinKey, await tlsSha256(transcript));
    const cFinMsg = concatBytes(new Uint8Array([0x14]), u24be(cVerifyData.length), cVerifyData);
    const ccsRecord = new Uint8Array([0x14, 0x03, 0x03, 0x00, 0x01, 0x01]);
    const cFinRecord = await tlsEncryptRecord(cHsKey, cHsIv, 0, 0x16, cFinMsg);
    await rawWriter.write(concatBytes(ccsRecord, cFinRecord));

    // 5. 封装为标准 Socket 接口（支持直接透传给 VLESS / WebSocket / HTTP 逻辑）
    let cAppSeq = 0;
    let sAppSeq = 0;
    let closed = false;

    const closeAll = async () => {
      if (closed) return;
      closed = true;
      try { rawWriter.releaseLock(); } catch {}
      try { rawReader.releaseLock(); } catch {}
      try { await rawSocket.close(); } catch {}
    };

    const readable = new ReadableStream({
      async pull(controller) {
        try {
          while (true) {
            // 读取下一条应用层 TLS 记录（不设单次短超时，由外层调用方控制 deadline）
            while (bufRef.buf.length < 5) {
              const { value, done } = await rawReader.read();
              if (done) { controller.close(); return; }
              bufRef.buf = concatBytes(bufRef.buf, value);
            }
            const hdr = bufRef.buf.slice(0, 5);
            const recType = hdr[0];
            const recLen = (hdr[3] << 8) | hdr[4];
            bufRef.buf = bufRef.buf.slice(5);
            while (bufRef.buf.length < recLen) {
              const { value, done } = await rawReader.read();
              if (done) { controller.close(); return; }
              bufRef.buf = concatBytes(bufRef.buf, value);
            }
            const payload = bufRef.buf.slice(0, recLen);
            bufRef.buf = bufRef.buf.slice(recLen);

            if (recType === 0x14) continue;
            if (recType === 0x15) { controller.close(); return; }
            if (recType !== 0x17) continue;

            const dec = await tlsDecryptRecord(sAppKey, sAppIv, sAppSeq++, hdr, payload);
            if (dec.innerType === 0x17) {
              if (dec.content.length > 0) {
                controller.enqueue(dec.content);
                return;
              }
            } else if (dec.innerType === 0x16) {
              // 忽略 Post-Handshake 消息（如 Cloudflare 发送的 NewSessionTicket）
              continue;
            } else if (dec.innerType === 0x15) {
              // close_notify (0) 正常结束
              controller.close();
              return;
            }
          }
        } catch (err) {
          controller.error(err);
        }
      },
      async cancel() {
        await closeAll();
      },
    });

    const writable = new WritableStream({
      async write(chunk) {
        const bytes = chunk instanceof Uint8Array ? chunk : new Uint8Array(chunk);
        const MAX_REC = 16000;
        for (let off = 0; off < bytes.length; off += MAX_REC) {
          const slice = bytes.subarray(off, Math.min(bytes.length, off + MAX_REC));
          const rec = await tlsEncryptRecord(cAppKey, cAppIv, cAppSeq++, 0x17, slice);
          await rawWriter.write(rec);
        }
      },
      async close() {
        await closeAll();
      },
      async abort() {
        await closeAll();
      },
    });

    return {
      opened: Promise.resolve({}),
      readable,
      writable,
      close: closeAll,
    };
  } catch (err) {
    try { rawWriter.releaseLock(); } catch {}
    try { rawReader.releaseLock(); } catch {}
    try { await rawSocket.close(); } catch {}
    throw err;
  }
}

// ----------------------------------------------------------------------------
// 边缘出站路由（通用 DNS TXT 自动补 :443 / IP:端口 / SOCKS5 / HTTP CONNECT）
// ----------------------------------------------------------------------------
function parseRouteAuthHostPort(address, defaultPort) {
  const clean = String(address || '').split('#')[0].trim();
  const lastAt = clean.lastIndexOf('@');
  let hostPart = lastAt === -1 ? clean : clean.slice(lastAt + 1);
  let authPart = lastAt === -1 ? '' : clean.slice(0, lastAt);
  let username = '';
  let password = '';

  if (authPart) {
    authPart = authPart.replaceAll('%3D', '=').replaceAll('%3d', '=');
    if (!authPart.includes(':') && /^[A-Za-z0-9+/=_-]+$/.test(authPart)) {
      try {
        const decoded = atob(authPart.replace(/-/g, '+').replace(/_/g, '/'));
        if (decoded.includes(':')) authPart = decoded;
      } catch {
        // ignore
      }
    }
    const colon = authPart.indexOf(':');
    if (colon !== -1) {
      username = decodeURIComponent(authPart.slice(0, colon));
      password = decodeURIComponent(authPart.slice(colon + 1));
    }
  }

  let hostname = hostPart;
  let port = defaultPort;
  let explicitPort = false;

  if (hostPart.includes(']:')) {
    const idx = hostPart.lastIndexOf(']:');
    hostname = hostPart.slice(0, idx + 1);
    const p = parseInt(hostPart.slice(idx + 2).replace(/[^\d]/g, ''), 10);
    if (p > 0 && p <= 65535) { port = p; explicitPort = true; }
  } else if (hostPart.includes(':') && !hostPart.startsWith('[')) {
    const idx = hostPart.lastIndexOf(':');
    const p = parseInt(hostPart.slice(idx + 1).replace(/[^\d]/g, ''), 10);
    if (p > 0 && p <= 65535) {
      hostname = hostPart.slice(0, idx);
      port = p;
      explicitPort = true;
    }
  }

  return { username, password, hostname: hostname.trim(), port, explicitPort };
}

const TXT_ROUTE_CACHE_TTL_MS = 300_000; // TXT 记录缓存 5 分钟
const txtRouteCache = new Map();

function unquoteTxtData(data) {
  const s = String(data || '').trim();
  if (!s) return '';
  if (s.startsWith('"') && s.endsWith('"')) {
    return s.slice(1, -1).replace(/"\s+"/g, '').replace(/\\"/g, '"');
  }
  return s;
}

function parseTxtRouteRecords(txtStrings, label = 'DNS-TXT') {
  const out = [];
  const seen = new Set();
  for (const rawStr of txtStrings) {
    const text = unquoteTxtData(rawStr);
    if (!text) continue;
    if (/^(v=spf|v=dmarc|v=dkim|google-site-verification|cloudflare-verify|apple-domain-verification|ms=|facebook-domain-verification|docusign|atlassian)/i.test(text)) {
      continue;
    }
    const tokens = text.split(/[\s,;]+/).map((t) => t.trim()).filter(Boolean);
    for (const tok of tokens) {
      const clean = tok.split('#')[0].trim();
      if (!clean) continue;
      let entry = null;
      const lower = clean.toLowerCase();
      if (lower.includes('.tp') && /\.tp\d+/.test(lower)) {
        const tpMatch = lower.match(/\.tp(\d+)/);
        const port = tpMatch ? parseInt(tpMatch[1], 10) : 443;
        entry = {
          type: 'relay',
          hostname: clean,
          port: (port > 0 && port <= 65535) ? port : 443,
          explicitPort: true,
          label,
        };
      } else {
        const parsed = parseRouteAuthHostPort(clean, 443);
        const bareHost = parsed.hostname.replace(/^\[|\]$/g, '');
        const validHost = isIp(bareHost) || (parsed.explicitPort && /^[a-z0-9.-]+\.[a-z]{2,}$/i.test(bareHost));
        if (validHost) {
          // TXT 记录中的裸 IP 自动补全 443 端口
          entry = {
            type: 'relay',
            hostname: parsed.hostname,
            port: parsed.explicitPort ? parsed.port : 443,
            explicitPort: true,
            label,
          };
        }
      }
      if (entry) {
        const key = `${entry.hostname.toLowerCase()}:${entry.port}`;
        if (!seen.has(key)) {
          seen.add(key);
          out.push(entry);
        }
      }
    }
  }
  return out;
}

async function resolveTxtRouteEntries(domain, settings = {}, forceRefresh = false) {
  const cleanDomain = String(domain || '').trim().toLowerCase().replace(/\.$/, '');
  if (!cleanDomain || isIp(cleanDomain)) return [];

  const now = Date.now();
  const cached = txtRouteCache.get(cleanDomain);
  if (!forceRefresh && cached && cached.expiresAt > now) {
    return cached.entries.map((e) => ({ ...e }));
  }

  const dohBases = getDohBases(settings);
  let txtStrings = [];
  for (const base of dohBases) {
    try {
      const sep = base.includes('?') ? '&' : '?';
      const url = `${base}${sep}name=${encodeURIComponent(cleanDomain)}&type=TXT`;
      const resp = await fetchWithTimeout(url, { headers: { Accept: 'application/dns-json' } }, 4000);
      if (!resp.ok) continue;
      const json = await resp.json();
      const answers = Array.isArray(json?.Answer) ? json.Answer : [];
      const found = answers
        .filter((a) => a && (a.type === 16 || String(a.type).toUpperCase() === 'TXT') && a.data)
        .map((a) => String(a.data));
      if (found.length > 0) {
        txtStrings = found;
        break;
      }
    } catch {
      // fallback to next DoH
    }
  }

  const entries = parseTxtRouteRecords(txtStrings, 'DNS-TXT');
  txtRouteCache.set(cleanDomain, {
    expiresAt: now + TXT_ROUTE_CACHE_TTL_MS,
    entries,
  });
  return entries.map((e) => ({ ...e }));
}

function parseSingleRouteEntry(rawToken) {
  const token = String(rawToken || '').trim();
  if (!token) return null;

  const txtPrefix = token.match(/^txt:(?:\/\/)?(.+)$/i);
  if (txtPrefix) {
    const dom = txtPrefix[1].split('#')[0].trim().replace(/\/.*$/, '');
    if (!dom) return null;
    return {
      type: 'relay',
      hostname: dom,
      port: 443,
      explicitPort: true,
      forceTxt: true,
      label: 'DNS-TXT',
    };
  }

  const s5Match = token.match(/^socks5?:\/\/(.+)$/i);
  if (s5Match) {
    const parsed = parseRouteAuthHostPort(s5Match[1], 1080);
    if (!parsed.hostname) return null;
    return { type: 'socks5', ...parsed, label: 'SOCKS5' };
  }

  const httpMatch = token.match(/^https?:\/\/(.+)$/i);
  if (httpMatch) {
    const parsed = parseRouteAuthHostPort(httpMatch[1], 8080);
    if (!parsed.hostname) return null;
    return { type: 'http', ...parsed, label: 'HTTP Proxy' };
  }

  const lower = token.toLowerCase();
  if (lower.includes('.tp')) {
    const tpMatch = lower.match(/\.tp(\d+)/);
    const port = tpMatch ? parseInt(tpMatch[1], 10) : 443;
    return {
      type: 'relay',
      hostname: token,
      port: (port > 0 && port <= 65535) ? port : 443,
      explicitPort: true,
      label: 'Edge-Relay',
    };
  }

  const parsed = parseRouteAuthHostPort(token, 443);
  if (!parsed.hostname) return null;
  return {
    type: 'relay',
    hostname: parsed.hostname,
    port: parsed.explicitPort ? parsed.port : 443,
    explicitPort: parsed.explicitPort,
    forceTxt: false,
    label: 'Edge-Relay',
  };
}

async function resolveOutboundConfig(env, settings, { forceRefresh = false } = {}) {
  const kvSpec = String(settings?.outboundRoute || '').trim();
  const envSpec = String(env?.OUTBOUND_ROUTE || '').trim();

  let rawSpec = '';
  let source = '';
  if (kvSpec) {
    rawSpec = kvSpec;
    source = 'kv';
  } else if (envSpec) {
    rawSpec = envSpec;
    source = 'env';
  }

  if (!rawSpec) {
    return { configured: false, source: '', mode: '', entries: [], txtResolvedCount: 0, forceProxy: !!settings?.forceProxy };
  }

  const rawEntries = rawSpec
    .split(/[\r\n,]+/)
    .map((s) => parseSingleRouteEntry(s))
    .filter(Boolean);

  if (rawEntries.length === 0) {
    return { configured: false, source: '', mode: '', entries: [], txtResolvedCount: 0, forceProxy: !!settings?.forceProxy };
  }

  // 自动解析任意不带显式端口的域名或 txt:// 域名的 DNS TXT 记录，裸 IP 自动补 :443
  const entries = [];
  let txtResolvedCount = 0;

  for (const entry of rawEntries) {
    const bare = String(entry.hostname || '').replace(/^\[|\]$/g, '');
    const isDomainRoute = entry.type === 'relay' && !isIp(bare) && bare.includes('.');
    const shouldQueryTxt = isDomainRoute && (entry.forceTxt || !entry.explicitPort);

    if (shouldQueryTxt) {
      const txtEntries = await resolveTxtRouteEntries(bare, settings, forceRefresh);
      if (txtEntries.length > 0) {
        txtResolvedCount += txtEntries.length;
        entries.push(...txtEntries);
        continue;
      }
    }
    entries.push(entry);
  }

  if (entries.length > 1) {
    for (let i = entries.length - 1; i > 0; i--) {
      const j = Math.floor(Math.random() * (i + 1));
      [entries[i], entries[j]] = [entries[j], entries[i]];
    }
  }

  const mode = txtResolvedCount > 0 ? 'dns-txt' : entries[0].type;

  return {
    configured: true,
    source,
    mode,
    entries,
    txtResolvedCount,
    forceProxy: !!settings?.forceProxy,
  };
}

async function readWithDeadline(reader, deadlineMs) {
  const rem = deadlineMs - Date.now();
  if (rem <= 0) throw new Error('读取超时');
  let timer;
  try {
    return await Promise.race([
      reader.read(),
      new Promise((_, reject) => {
        timer = setTimeout(() => reject(new Error('读取超时')), rem);
      }),
    ]);
  } finally {
    clearTimeout(timer);
  }
}

async function readExactFromReader(reader, bufRef, need, deadlineMs) {
  while (bufRef.buf.length < need) {
    const { value, done } = await readWithDeadline(reader, deadlineMs);
    if (done) throw new Error('连接提前关闭');
    bufRef.buf = concatBytes(bufRef.buf, value);
  }
  const out = bufRef.buf.slice(0, need);
  bufRef.buf = bufRef.buf.slice(need);
  return out;
}

async function socks5Connect(targetHost, targetPort, proxyEntry, { useTls = false, sni = '', deadlineMs }) {
  const cleanTarget = String(targetHost || '').trim().replace(/^\[|\]$/g, '');
  let socket = connect(
    { hostname: proxyEntry.hostname, port: proxyEntry.port },
    { secureTransport: 'off', allowHalfOpen: false }
  );

  const writer = socket.writable.getWriter();
  const reader = socket.readable.getReader();
  const bufRef = { buf: new Uint8Array(0) };

  try {
    const methods = proxyEntry.username ? new Uint8Array([5, 2, 0, 2]) : new Uint8Array([5, 1, 0]);
    await writer.write(methods);
    const greet = await readExactFromReader(reader, bufRef, 2, deadlineMs);
    if (greet[0] !== 0x05) throw new Error(`SOCKS5 版本异常: ${greet[0]}`);
    if (greet[1] === 0xff) throw new Error('SOCKS5 服务器拒绝认证方式');

    if (greet[1] === 0x02) {
      if (!proxyEntry.username) throw new Error('SOCKS5 代理需要用户名和密码');
      const uBytes = encoder.encode(proxyEntry.username);
      const pBytes = encoder.encode(proxyEntry.password || '');
      await writer.write(concatBytes(new Uint8Array([0x01, uBytes.length]), uBytes, new Uint8Array([pBytes.length]), pBytes));
      const authRes = await readExactFromReader(reader, bufRef, 2, deadlineMs);
      if (authRes[0] !== 0x01 || authRes[1] !== 0x00) throw new Error('SOCKS5 用户名或密码认证失败');
    }

    let dstAddr;
    if (isIPv4(cleanTarget)) {
      dstAddr = concatBytes(new Uint8Array([0x01]), ipv4ToBytes(cleanTarget));
    } else if (isIPv6(cleanTarget)) {
      dstAddr = concatBytes(new Uint8Array([0x04]), ipv6ToBytes(cleanTarget));
    } else {
      const dom = encoder.encode(cleanTarget);
      dstAddr = concatBytes(new Uint8Array([0x03, dom.length]), dom);
    }
    await writer.write(concatBytes(new Uint8Array([0x05, 0x01, 0x00]), dstAddr, u16be(targetPort)));

    const repHead = await readExactFromReader(reader, bufRef, 4, deadlineMs);
    if (repHead[0] !== 0x05 || repHead[1] !== 0x00) throw new Error(`SOCKS5 CONNECT 被拒绝 (code=${repHead[1]})`);
    const atyp = repHead[3];
    if (atyp === 0x01) await readExactFromReader(reader, bufRef, 6, deadlineMs);
    else if (atyp === 0x03) {
      const dlen = (await readExactFromReader(reader, bufRef, 1, deadlineMs))[0];
      await readExactFromReader(reader, bufRef, dlen + 2, deadlineMs);
    } else if (atyp === 0x04) await readExactFromReader(reader, bufRef, 18, deadlineMs);
    else throw new Error(`SOCKS5 响应地址类型不支持: ${atyp}`);

    writer.releaseLock();
    reader.releaseLock();

    if (useTls) {
      socket = await connectTls13OverSocket(socket, sni || cleanTarget, bufRef.buf, deadlineMs);
      return { socket, initialBuf: new Uint8Array(0), via: 'SOCKS5' };
    }
    return { socket, initialBuf: bufRef.buf, via: 'SOCKS5' };
  } catch (err) {
    try { writer.releaseLock(); } catch {}
    try { reader.releaseLock(); } catch {}
    try { await socket.close(); } catch {}
    throw err;
  }
}

async function httpConnect(targetHost, targetPort, proxyEntry, { useTls = false, sni = '', deadlineMs }) {
  const cleanTarget = String(targetHost || '').trim().replace(/^\[|\]$/g, '');
  const formattedTarget = isIPv6(cleanTarget) ? `[${cleanTarget}]` : cleanTarget;
  let socket = connect(
    { hostname: proxyEntry.hostname, port: proxyEntry.port },
    { secureTransport: 'off', allowHalfOpen: false }
  );

  const writer = socket.writable.getWriter();
  const reader = socket.readable.getReader();

  try {
    let req = `CONNECT ${formattedTarget}:${targetPort} HTTP/1.1\r\nHost: ${formattedTarget}:${targetPort}\r\n`;
    if (proxyEntry.username) {
      req += `Proxy-Authorization: Basic ${base64EncodeUtf8(`${proxyEntry.username}:${proxyEntry.password || ''}`)}\r\n`;
    }
    req += `User-Agent: Mozilla/5.0\r\nProxy-Connection: Keep-Alive\r\nConnection: Keep-Alive\r\n\r\n`;
    await writer.write(encoder.encode(req));

    let buf = new Uint8Array(0);
    const crlfcrlf = new Uint8Array([13, 10, 13, 10]);
    while (true) {
      const idx = findSequence(buf, crlfcrlf);
      if (idx !== -1) {
        const hdr = decoder.decode(buf.subarray(0, idx));
        const leftover = buf.slice(idx + 4);
        const firstLine = hdr.split('\r\n')[0] || '';
        if (!/^HTTP\/1\.[01]\s+200\b/i.test(firstLine)) {
          throw new Error(`HTTP 代理 CONNECT 失败: ${firstLine}`);
        }
        writer.releaseLock();
        reader.releaseLock();
        if (useTls) {
          socket = await connectTls13OverSocket(socket, sni || cleanTarget, leftover, deadlineMs);
          return { socket, initialBuf: new Uint8Array(0), via: 'HTTP Proxy' };
        }
        return { socket, initialBuf: leftover, via: 'HTTP Proxy' };
      }
      const { value, done } = await readWithDeadline(reader, deadlineMs);
      if (done) throw new Error('HTTP 代理连接中断');
      buf = concatBytes(buf, value);
      if (buf.length > 16384) throw new Error('HTTP 代理响应头过长');
    }
  } catch (err) {
    try { writer.releaseLock(); } catch {}
    try { reader.releaseLock(); } catch {}
    try { await socket.close(); } catch {}
    throw err;
  }
}

async function openOutboundSocket(targetHost, targetPort, { useTls = false, sni = '', proxyEntry = null, usePureJsTls = false, deadlineMs }) {
  const cleanHost = String(targetHost || '').trim().replace(/^\[|\]$/g, '');
  const targetSni = String(sni || cleanHost).trim().replace(/^\[|\]$/g, '');

  if (!proxyEntry) {
    if (useTls && usePureJsTls) {
      const rawSock = connect({ hostname: cleanHost, port: targetPort }, { secureTransport: 'off', allowHalfOpen: false });
      await Promise.race([
        rawSock.opened,
        new Promise((_, rej) => setTimeout(() => rej(new Error('TCP 连接超时')), Math.max(500, deadlineMs - Date.now()))),
      ]);
      const tlsSock = await connectTls13OverSocket(rawSock, targetSni, new Uint8Array(0), deadlineMs);
      return { socket: tlsSock, initialBuf: new Uint8Array(0), via: '' };
    }
    const socket = connect(
      { hostname: cleanHost, port: targetPort },
      { secureTransport: useTls ? 'on' : 'off', allowHalfOpen: false }
    );
    await Promise.race([
      socket.opened,
      new Promise((_, rej) => setTimeout(() => rej(new Error('连接超时')), Math.max(500, deadlineMs - Date.now()))),
    ]);
    return { socket, initialBuf: new Uint8Array(0), via: '' };
  }

  if (proxyEntry.type === 'socks5') {
    return await socks5Connect(cleanHost, targetPort, proxyEntry, { useTls, sni: targetSni, deadlineMs });
  }
  if (proxyEntry.type === 'http') {
    return await httpConnect(cleanHost, targetPort, proxyEntry, { useTls, sni: targetSni, deadlineMs });
  }

  // 边缘中继连接（始终连接中继端口，默认 443；TLS 使用纯 JS TLS 1.3 携带真实目标 SNI）
  const relayVia = proxyEntry.label || 'Edge-Relay';
  const relayPort = proxyEntry.port || 443;
  const rawSock = connect(
    { hostname: proxyEntry.hostname, port: relayPort },
    { secureTransport: 'off', allowHalfOpen: false }
  );
  await Promise.race([
    rawSock.opened,
    new Promise((_, rej) => setTimeout(() => rej(new Error(`边缘中继 (${proxyEntry.hostname}:${relayPort}) 连接超时`)), Math.max(500, deadlineMs - Date.now()))),
  ]);

  if (!useTls) {
    return { socket: rawSock, initialBuf: new Uint8Array(0), via: relayVia };
  }

  // 在裸 TCP 上完成携带真实 targetSni 的 TLS 1.3 握手
  const tlsSock = await connectTls13OverSocket(rawSock, targetSni, new Uint8Array(0), deadlineMs);
  return { socket: tlsSock, initialBuf: new Uint8Array(0), via: relayVia };
}

// 筛选当前目标允许使用的出站路由：relay 仅用于 CF 目标，SOCKS5/HTTP 正向代理可通用
function getEligibleRoutes(routeConfig, targetIsCf, directFailedWithCfBlock = false) {
  if (!routeConfig?.configured) return [];
  const allowRelay = targetIsCf || directFailedWithCfBlock;
  return routeConfig.entries.filter((e) => {
    if (e.type === 'relay') return allowRelay;
    return true;
  });
}

// 通过代理 Socket 发起单次 HTTP/1.1 GET（用于 CF 站点 HTTP/HTTPS 测试与 CF 订阅链接拉取）
async function httpGetViaProxy(urlStr, proxyEntries, timeoutMs = 8000) {
  const u = new URL(urlStr);
  const useTls = u.protocol === 'https:';
  const port = Number(u.port || (useTls ? 443 : 80));
  const path = `${u.pathname || '/'}${u.search || ''}`;
  const hostHeader = u.port ? `${u.hostname}:${u.port}` : u.hostname;
  const reqStr = `GET ${path} HTTP/1.1\r\nHost: ${hostHeader}\r\nUser-Agent: NetProbe/1.0 (ClashMeta; v2rayN)\r\nAccept: */*\r\nConnection: close\r\n\r\n`;

  let lastErr = '';
  for (const entry of proxyEntries.slice(0, 3)) {
    const deadlineMs = Date.now() + timeoutMs;
    let socket = null;
    try {
      const opened = await openOutboundSocket(u.hostname, port, {
        useTls,
        sni: u.hostname,
        proxyEntry: entry,
        deadlineMs,
      });
      socket = opened.socket;
      const writer = socket.writable.getWriter();
      const reader = socket.readable.getReader();
      let raw = opened.initialBuf;
      try {
        await writer.write(encoder.encode(reqStr));
        while (Date.now() < deadlineMs) {
          const { value, done } = await readWithDeadline(reader, deadlineMs);
          if (done) break;
          raw = concatBytes(raw, value);
          if (raw.length > 2 * 1024 * 1024) break;
        }
      } finally {
        try { writer.releaseLock(); } catch {}
        try { reader.releaseLock(); } catch {}
      }
      const parsed = decodeHttpResponseBytes(raw);
      if (parsed.status > 0) {
        return { ok: true, status: parsed.status, body: parsed.body, via: opened.via };
      }
      lastErr = '代理 HTTP 响应为空';
    } catch (e) {
      lastErr = String(e?.message || e);
    } finally {
      if (socket) { try { await socket.close(); } catch {} }
    }
  }
  return { ok: false, status: 0, body: '', error: lastErr || '代理 HTTP 请求失败' };
}

// ----------------------------------------------------------------------------
// 原生 VLESS 协议打包 + RFC 6455 WebSocket 编解码
// ----------------------------------------------------------------------------
function buildVlessPacket(uuid, destHost, destPort, payloadStr) {
  const hex = String(uuid || '').replace(/-/g, '').trim().toLowerCase();
  if (!/^[0-9a-f]{32}$/.test(hex)) return null;
  const uuidBytes = hexToBytes(hex);
  const portBytes = u16be(destPort);

  let addrPart;
  if (isIPv4(destHost)) {
    addrPart = concatBytes(new Uint8Array([0x01]), ipv4ToBytes(destHost));
  } else if (isIPv6(destHost)) {
    addrPart = concatBytes(new Uint8Array([0x03]), ipv6ToBytes(destHost));
  } else {
    const domBytes = encoder.encode(destHost);
    addrPart = concatBytes(new Uint8Array([0x02, domBytes.length]), domBytes);
  }

  return concatBytes(
    new Uint8Array([0x00]),
    uuidBytes,
    new Uint8Array([0x00, 0x01]),
    portBytes,
    addrPart,
    encoder.encode(payloadStr)
  );
}

function encodeWsFrame(payloadBytes, opcode = 0x02) {
  const len = payloadBytes.length;
  let header;
  if (len <= 125) {
    header = new Uint8Array([0x80 | (opcode & 0x0f), 0x80 | len]);
  } else if (len <= 65535) {
    header = new Uint8Array([0x80 | (opcode & 0x0f), 0x80 | 126, (len >> 8) & 0xff, len & 0xff]);
  } else {
    header = new Uint8Array(10);
    header[0] = 0x80 | (opcode & 0x0f);
    header[1] = 0x80 | 127;
    new DataView(header.buffer).setBigUint64(2, BigInt(len), false);
  }
  const mask = new Uint8Array(4);
  crypto.getRandomValues(mask);
  const masked = new Uint8Array(len);
  for (let i = 0; i < len; i++) {
    masked[i] = payloadBytes[i] ^ mask[i & 3];
  }
  return concatBytes(header, mask, masked);
}

function tryExtractVlessExit(vlessStreamBytes, providerName) {
  if (vlessStreamBytes.length < 4 || vlessStreamBytes[0] !== 0x00) return null;
  const addonsLen = vlessStreamBytes[1];
  if (vlessStreamBytes.length <= 2 + addonsLen) return null;
  const parsedHttp = decodeHttpResponseBytes(vlessStreamBytes.subarray(2 + addonsLen));
  const exitParsed = parseExitBody(parsedHttp.body, providerName);
  return exitParsed.ok ? exitParsed : null;
}

// ----------------------------------------------------------------------------
// VLESS 隧道检测（直连 / 纯 JS TLS 1.3 + 边缘中继 / SOCKS5 / HTTP / WS Fetch）
// ----------------------------------------------------------------------------
async function testVlessViaSocket(node, target, timeoutMs, proxyEntry = null, usePureJsTls = false) {
  const host = String(node.host || '').trim().replace(/^\[|\]$/g, '');
  const port = Number(node.port || 443);
  const network = String(node.network || 'tcp').toLowerCase();
  const security = String(node.security || 'none').toLowerCase();
  const sni = String(node.sni || '').trim();
  const wsHost = String(node.wsHost || '').trim();
  let wsPath = String(node.wsPath || '/').trim() || '/';
  if (!wsPath.startsWith('/')) wsPath = '/' + wsPath;

  const vlessPkt = buildVlessPacket(node.uuid, target.host, target.port, target.httpReq);
  if (!vlessPkt) throw new Error('无效的 VLESS UUID 格式');

  const t0 = Date.now();
  const deadline = t0 + timeoutMs;
  const useTls = security === 'tls';

  const { socket, initialBuf, via } = await openOutboundSocket(host, port, {
    useTls,
    sni: sni || wsHost || host,
    proxyEntry,
    usePureJsTls,
    deadlineMs: deadline,
  });

  const writer = socket.writable.getWriter();
  const reader = socket.readable.getReader();

  try {
    let buf = initialBuf;
    const crlfcrlf = new Uint8Array([13, 10, 13, 10]);

    if (network === 'ws' || network === 'httpupgrade') {
      const httpHost = wsHost || sni || host;
      let req = `GET ${wsPath} HTTP/1.1\r\nHost: ${httpHost}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nUser-Agent: Mozilla/5.0\r\n`;
      if (network === 'ws') {
        const keyBytes = new Uint8Array(16);
        crypto.getRandomValues(keyBytes);
        let bin = '';
        for (const b of keyBytes) bin += String.fromCharCode(b);
        req += `Sec-WebSocket-Key: ${btoa(bin)}\r\nSec-WebSocket-Version: 13\r\n`;
      }
      req += '\r\n';
      await writer.write(encoder.encode(req));

      while (true) {
        const idx = findSequence(buf, crlfcrlf);
        if (idx !== -1) {
          const hdrStr = decoder.decode(buf.subarray(0, idx));
          buf = buf.slice(idx + 4);
          if (!hdrStr.includes(' 101 ')) {
            throw new Error(`WebSocket 升级被拒绝: ${hdrStr.split('\r\n')[0]}`);
          }
          break;
        }
        const { value, done } = await readWithDeadline(reader, deadline);
        if (done) throw new Error('WebSocket 握手中断');
        buf = concatBytes(buf, value);
        if (buf.length > 16384) throw new Error('WebSocket 响应头过长');
      }
    }

    const connectMs = Date.now() - t0;

    if (network === 'ws') {
      await writer.write(encodeWsFrame(vlessPkt, 0x02));
      let vlessStream = new Uint8Array(0);

      const ensureBytes = async (n) => {
        while (buf.length < n) {
          const { value, done } = await readWithDeadline(reader, deadline);
          if (done) return false;
          buf = concatBytes(buf, value);
        }
        return true;
      };

      while (Date.now() < deadline) {
        if (!(await ensureBytes(2))) break;
        const b0 = buf[0];
        const b1 = buf[1];
        buf = buf.slice(2);
        const opcode = b0 & 0x0f;
        const masked = (b1 & 0x80) !== 0;
        let plen = b1 & 0x7f;
        if (plen === 126) {
          if (!(await ensureBytes(2))) break;
          plen = (buf[0] << 8) | buf[1];
          buf = buf.slice(2);
        } else if (plen === 127) {
          if (!(await ensureBytes(8))) break;
          const dv = new DataView(buf.buffer, buf.byteOffset, 8);
          plen = Number(dv.getBigUint64(0, false));
          buf = buf.slice(8);
        }
        let maskKey = null;
        if (masked) {
          if (!(await ensureBytes(4))) break;
          maskKey = buf.slice(0, 4);
          buf = buf.slice(4);
        }
        let payload = new Uint8Array(0);
        if (plen > 0) {
          if (!(await ensureBytes(plen))) break;
          payload = buf.slice(0, plen);
          buf = buf.slice(plen);
          if (maskKey) {
            const unmasked = new Uint8Array(plen);
            for (let i = 0; i < plen; i++) unmasked[i] = payload[i] ^ maskKey[i & 3];
            payload = unmasked;
          }
        }
        if (opcode === 0x08) break;
        if (opcode === 0x09) {
          await writer.write(encodeWsFrame(payload, 0x0a));
          continue;
        }
        if (opcode === 0x0a) continue;

        vlessStream = concatBytes(vlessStream, payload);
        const extracted = tryExtractVlessExit(vlessStream, target.name);
        if (extracted) {
          return {
            ok: true,
            exitIp: extracted.ip,
            geo: extracted.geo,
            connectMs,
            latencyMs: Date.now() - t0,
            provider: target.name,
            via,
            method: `vless-${network}-${security}`,
          };
        }
      }
      const finalCheck = tryExtractVlessExit(vlessStream, target.name);
      if (finalCheck) {
        return {
          ok: true,
          exitIp: finalCheck.ip,
          geo: finalCheck.geo,
          connectMs,
          latencyMs: Date.now() - t0,
          provider: target.name,
          via,
          method: `vless-${network}-${security}`,
        };
      }
      throw new Error('WS 隧道未返回有效落地 IP（请检查 UUID 或路径）');
    } else {
      await writer.write(vlessPkt);
      let vlessStream = buf;
      while (Date.now() < deadline) {
        const extracted = tryExtractVlessExit(vlessStream, target.name);
        if (extracted) {
          return {
            ok: true,
            exitIp: extracted.ip,
            geo: extracted.geo,
            connectMs,
            latencyMs: Date.now() - t0,
            provider: target.name,
            via,
            method: `vless-${network}-${security}`,
          };
        }
        const { value, done } = await readWithDeadline(reader, deadline);
        if (done) break;
        vlessStream = concatBytes(vlessStream, value);
      }
      const finalCheck = tryExtractVlessExit(vlessStream, target.name);
      if (finalCheck) {
        return {
          ok: true,
          exitIp: finalCheck.ip,
          geo: finalCheck.geo,
          connectMs,
          latencyMs: Date.now() - t0,
          provider: target.name,
          via,
          method: `vless-${network}-${security}`,
        };
      }
      throw new Error('未收到有效 VLESS 响应头（请检查 UUID、端口或协议配置）');
    }
  } finally {
    try { writer.releaseLock(); } catch {}
    try { reader.releaseLock(); } catch {}
    try { await socket.close(); } catch {}
  }
}

async function testVlessViaFetchWs(node, target, timeoutMs) {
  const security = String(node.security || 'none').toLowerCase();
  const domain = String(node.wsHost || node.sni || node.host || '').trim();
  const port = Number(node.port || (security === 'tls' ? 443 : 80));
  let wsPath = String(node.wsPath || '/').trim() || '/';
  if (!wsPath.startsWith('/')) wsPath = '/' + wsPath;

  const scheme = security === 'tls' ? 'https' : 'http';
  const defaultPort = security === 'tls' ? 443 : 80;
  const portPart = port !== defaultPort ? `:${port}` : '';
  const url = `${scheme}://${domain}${portPart}${wsPath}`;

  const vlessPkt = buildVlessPacket(node.uuid, target.host, target.port, target.httpReq);
  if (!vlessPkt) throw new Error('无效的 VLESS UUID 格式');

  const t0 = Date.now();
  const resp = await fetchWithTimeout(
    url,
    { headers: { Upgrade: 'websocket', 'User-Agent': 'Mozilla/5.0' } },
    timeoutMs
  );
  const ws = resp.webSocket;
  if (!ws) throw new Error(`CF WebSocket 握手失败 (HTTP ${resp.status})`);
  ws.accept();
  const connectMs = Date.now() - t0;

  return await new Promise((resolve, reject) => {
    let vlessStream = new Uint8Array(0);
    let settled = false;
    const finish = (err, val) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      try { ws.close(); } catch {}
      if (err) reject(err);
      else resolve(val);
    };

    const timer = setTimeout(() => {
      const check = tryExtractVlessExit(vlessStream, target.name);
      if (check) {
        finish(null, {
          ok: true,
          exitIp: check.ip,
          geo: check.geo,
          connectMs,
          latencyMs: Date.now() - t0,
          provider: target.name,
          via: 'WS Fetch',
          method: `vless-ws-${security}`,
        });
      } else {
        finish(new Error('WebSocket 读取落地 IP 超时'));
      }
    }, Math.max(1500, timeoutMs - connectMs));

    ws.addEventListener('message', (evt) => {
      const chunk = evt.data instanceof ArrayBuffer
        ? new Uint8Array(evt.data)
        : encoder.encode(String(evt.data || ''));
      vlessStream = concatBytes(vlessStream, chunk);
      const check = tryExtractVlessExit(vlessStream, target.name);
      if (check) {
        finish(null, {
          ok: true,
          exitIp: check.ip,
          geo: check.geo,
          connectMs,
          latencyMs: Date.now() - t0,
          provider: target.name,
          via: 'WS Fetch',
          method: `vless-ws-${security}`,
        });
      }
    });

    ws.addEventListener('close', () => {
      const check = tryExtractVlessExit(vlessStream, target.name);
      if (check) {
        finish(null, {
          ok: true,
          exitIp: check.ip,
          geo: check.geo,
          connectMs,
          latencyMs: Date.now() - t0,
          provider: target.name,
          via: 'WS Fetch',
          method: `vless-ws-${security}`,
        });
      } else {
        finish(new Error('WebSocket 连接提前关闭（可能 UUID 不匹配）'));
      }
    });

    ws.addEventListener('error', () => finish(new Error('WebSocket 传输错误')));

    try {
      ws.send(vlessPkt);
    } catch (e) {
      finish(new Error(`发送 VLESS 帧失败: ${e?.message || e}`));
    }
  });
}

// ----------------------------------------------------------------------------
// 统一服务器 / VLESS 测试逻辑（智能分流：仅 CF 目标走边缘出站路由）
// ----------------------------------------------------------------------------
async function testServer(item, settings, routeConfig) {
  const host = String(item.host || '').trim();
  const port = Number(item.port || 80);
  const checkType = String(item.checkType || 'tcp').toLowerCase();
  const httpPath = String(item.httpPath || '/').trim() || '/';
  const timeoutMs = Math.max(3, Math.min(20, Number(settings.timeoutSec || 8))) * 1000;

  let targetHostForCfCheck = host;
  let resolvedIp = await resolveHostDoH(host, settings);
  const t0 = Date.now();

  if (checkType === 'http' || checkType === 'https' || checkType === 'ip_url') {
    let url;
    if (checkType === 'ip_url' && /^https?:\/\//i.test(host)) {
      url = host;
      try {
        targetHostForCfCheck = new URL(url).hostname;
        resolvedIp = await resolveHostDoH(targetHostForCfCheck, settings);
      } catch {}
    } else {
      const scheme = checkType === 'https' ? 'https' : 'http';
      const defaultPort = scheme === 'https' ? 443 : 80;
      const hostFmt = isIPv6(host) ? `[${host.replace(/^\[|\]$/g, '')}]` : host;
      url = `${scheme}://${hostFmt}${port !== defaultPort ? `:${port}` : ''}${httpPath}`;
    }

    const targetIsCf = isCloudflareTarget(targetHostForCfCheck, resolvedIp);
    const forwardProxies = routeConfig.configured ? routeConfig.entries.filter((e) => e.type !== 'relay') : [];
    const cfRoutes = getEligibleRoutes(routeConfig, targetIsCf, false);

    let status = 0;
    let body = '';
    let via = '';
    let errMsg = '';

    // 1. 若命中 CF 托管目标且已配置出站路由，优先走边缘中继 + 纯JS TLS 1.3
    if (targetIsCf && cfRoutes.length > 0) {
      const pRes = await httpGetViaProxy(url, cfRoutes, timeoutMs);
      if (pRes.ok) {
        status = pRes.status;
        body = pRes.body;
        via = pRes.via;
      } else {
        errMsg = pRes.error;
      }
    } else if (routeConfig.forceProxy && forwardProxies.length > 0) {
      const pRes = await httpGetViaProxy(url, forwardProxies, timeoutMs);
      if (pRes.ok) {
        status = pRes.status;
        body = pRes.body;
        via = pRes.via;
      } else {
        errMsg = pRes.error;
      }
    }

    // 2. 非 CF 目标直连（或 CF 目标未配置路由/失败时的兜底 fetch）
    if (status === 0) {
      try {
        const resp = await fetchWithTimeout(url, { headers: { 'User-Agent': 'NetProbe/1.0' } }, timeoutMs);
        status = resp.status;
        body = await resp.text();
        errMsg = '';
      } catch (e) {
        const fetchErr = String(e?.message || e);
        errMsg = errMsg ? `${errMsg} / 直连: ${fetchErr}` : fetchErr;
      }
    }

    // 3. 若直连返回 CF 典型错误 (522/530/403-1003) 且尚未试过出站路由，再兜底重试
    if ((status === 0 || status === 522 || status === 530) && !targetIsCf && routeConfig.configured) {
      const fallbackEntries = getEligibleRoutes(routeConfig, false, status === 522 || status === 530 || isCfBlockedError(errMsg));
      if (fallbackEntries.length > 0) {
        const pRes = await httpGetViaProxy(url, fallbackEntries, timeoutMs);
        if (pRes.ok) {
          status = pRes.status;
          body = pRes.body;
          via = pRes.via;
          errMsg = '';
        }
      }
    }

    const ms = Date.now() - t0;
    if (status === 0) {
      return {
        id: item.id || '',
        testedAt: Math.floor(Date.now() / 1000),
        status: 'offline',
        latencyMs: ms,
        connectMs: ms,
        method: `${checkType}-check`,
        exitIp: '',
        exitType: 'direct',
        entranceIp: resolvedIp,
        geo: resolvedIp ? await lookupGeo(resolvedIp, 4000) : null,
        httpCode: 0,
        detail: '',
        error: `HTTP 请求失败: ${errMsg}`,
      };
    }

    let exitIp = resolvedIp;
    let exitGeo = null;
    if (checkType === 'ip_url') {
      const parsed = parseExitBody(body, 'auto');
      if (parsed.ok) {
        exitIp = parsed.ip;
        exitGeo = parsed.geo;
      }
    }
    const geo = exitGeo || (exitIp ? await lookupGeo(exitIp, 4500) : null);
    const online = status >= 200 && status < 500;
    return {
      id: item.id || '',
      testedAt: Math.floor(Date.now() / 1000),
      status: online ? 'online' : 'partial',
      latencyMs: ms,
      connectMs: ms,
      method: via ? `${checkType}-check (${via})` : `${checkType}-check`,
      exitIp,
      exitType: 'direct',
      entranceIp: resolvedIp,
      geo,
      httpCode: status,
      detail: `HTTP ${status} 响应正常${via ? ` (经由 ${via})` : ''}`,
      error: online ? '' : `HTTP 状态码 ${status}`,
    };
  }

  // TCP 连通性检测：仅 CF 目标或直连触发 CF 拦截时才走边缘中继；非 CF 目标直连
  const cleanHost = host.replace(/^\[|\]$/g, '');
  const targetIsCf = isCloudflareTarget(cleanHost, resolvedIp);
  const attempts = [];
  if (targetIsCf && routeConfig.configured) {
    attempts.push(...getEligibleRoutes(routeConfig, true, false).slice(0, 3));
  } else {
    const forwardProxies = routeConfig.configured ? routeConfig.entries.filter((e) => e.type !== 'relay') : [];
    if (!(routeConfig.forceProxy && forwardProxies.length > 0)) {
      attempts.push(null);
    }
    attempts.push(...forwardProxies.slice(0, 2));
  }

  let lastErr = '';
  let triedCfFallback = false;
  for (let i = 0; i < attempts.length; i++) {
    const proxyEntry = attempts[i];
    const attemptT0 = Date.now();
    const deadlineMs = attemptT0 + Math.min(5000, timeoutMs);
    let sock = null;
    try {
      const opened = await openOutboundSocket(cleanHost, port, { useTls: false, proxyEntry, deadlineMs });
      sock = opened.socket;
      const ms = Date.now() - attemptT0;
      const geo = resolvedIp ? await lookupGeo(resolvedIp, 4500) : null;
      return {
        id: item.id || '',
        testedAt: Math.floor(Date.now() / 1000),
        status: 'online',
        latencyMs: ms,
        connectMs: ms,
        method: opened.via ? `tcp-ping (${opened.via})` : 'tcp-ping',
        exitIp: resolvedIp,
        exitType: 'direct',
        entranceIp: resolvedIp,
        geo,
        httpCode: 0,
        detail: `TCP :${port} 连通正常${opened.via ? ` (经由 ${opened.via})` : ''}`,
        error: '',
      };
    } catch (e) {
      lastErr = String(e?.message || e);
      // 直连若触发 CF 拦截错误，动态追加边缘中继候选重试
      if (!proxyEntry && !triedCfFallback && isCfBlockedError(e) && routeConfig.configured) {
        triedCfFallback = true;
        attempts.push(...getEligibleRoutes(routeConfig, false, true).slice(0, 3));
      }
    } finally {
      if (sock) { try { await sock.close(); } catch {} }
    }
  }

  const ms = Date.now() - t0;
  return {
    id: item.id || '',
    testedAt: Math.floor(Date.now() / 1000),
    status: 'offline',
    latencyMs: ms,
    connectMs: ms,
    method: 'tcp-ping',
    exitIp: '',
    exitType: 'direct',
    entranceIp: resolvedIp,
    geo: resolvedIp ? await lookupGeo(resolvedIp, 4000) : null,
    httpCode: 0,
    detail: '',
    error: `TCP 连接失败: ${lastErr}`,
  };
}

async function testVless(item, settings, routeConfig) {
  const host = String(item.host || '').trim();
  const port = Number(item.port || 443);
  const network = String(item.network || 'tcp').toLowerCase();
  const security = String(item.security || 'none').toLowerCase();
  const flow = String(item.flow || '').trim();
  const timeoutMs = Math.max(3, Math.min(20, Number(settings.timeoutSec || 8))) * 1000;
  const entranceIp = await resolveHostDoH(host, settings);
  const targetIsCf = isCloudflareTarget(host, entranceIp);

  const nativeSupported = ['tcp', 'ws', 'httpupgrade'].includes(network)
    && ['none', '', 'tls'].includes(security)
    && !flow;

  // 1. Reality / gRPC / Vision / XHTTP 且配置了外部中继
  const relayUrl = String(settings.relayUrl || '').trim();
  if (!nativeSupported && relayUrl) {
    try {
      const headers = { 'Content-Type': 'application/json' };
      if (settings.relayToken) headers['X-Probe-Token'] = settings.relayToken;
      const resp = await fetchWithTimeout(
        relayUrl,
        { method: 'POST', headers, body: JSON.stringify({ item }) },
        timeoutMs + 4000
      );
      const data = await resp.json();
      if (data?.ok && data.result) {
        return { ...data.result, id: item.id || '' };
      }
    } catch {
      // 中继失败继续降级
    }
  }

  // 2. 原生 VLESS 隧道实测落地 IP
  //    智能路由：命中 CF 目标走边缘中继 (+ 纯JS TLS 1.3 真实 SNI)；非 CF 目标直连
  if (nativeSupported) {
    const targets = getExitTargets(settings.exitCheckProvider || 'auto', settings.customExitUrl || '');
    let lastError = '';

    for (const target of targets) {
      const attempts = [];
      const forwardProxies = routeConfig.configured ? routeConfig.entries.filter((e) => e.type !== 'relay') : [];

      if (targetIsCf && routeConfig.configured) {
        for (const entry of getEligibleRoutes(routeConfig, true, false).slice(0, 3)) {
          attempts.push({ proxyEntry: entry, usePureJsTls: true });
        }
      } else {
        if (!(routeConfig.forceProxy && forwardProxies.length > 0)) {
          const customSni = security === 'tls' && (isIp(host) || (item.sni && item.sni !== host));
          attempts.push({ proxyEntry: null, usePureJsTls: customSni });
          if (security === 'tls') {
            attempts.push({ proxyEntry: null, usePureJsTls: !customSni });
          }
        }
        for (const entry of forwardProxies.slice(0, 2)) {
          attempts.push({ proxyEntry: entry, usePureJsTls: true });
        }
      }

      let triedCfFallback = false;
      for (let i = 0; i < attempts.length; i++) {
        const att = attempts[i];
        try {
          const res = await testVlessViaSocket(item, target, timeoutMs, att.proxyEntry, att.usePureJsTls);
          const geo = res.geo || (await lookupGeo(res.exitIp, 4500));
          const viaTag = res.via ? `经由 ${res.via} ` : '';
          return {
            id: item.id || '',
            testedAt: Math.floor(Date.now() / 1000),
            status: 'online',
            latencyMs: res.latencyMs,
            connectMs: res.connectMs,
            method: res.via ? `${res.method} (${res.via})` : res.method,
            exitIp: res.exitIp,
            exitType: 'tunnel',
            entranceIp,
            geo,
            httpCode: 200,
            detail: `CF Edge ${viaTag}原生 VLESS 隧道实测落地 (${res.provider})`,
            error: '',
          };
        } catch (err) {
          lastError = String(err?.message || err);
          if (!att.proxyEntry && !triedCfFallback && isCfBlockedError(err) && routeConfig.configured) {
            triedCfFallback = true;
            for (const entry of getEligibleRoutes(routeConfig, false, true).slice(0, 3)) {
              attempts.push({ proxyEntry: entry, usePureJsTls: true });
            }
          }
        }
      }

      // WS 额外兜底：Workers 原生 fetch(Upgrade: websocket)
      if (network === 'ws') {
        try {
          const wsRes = await testVlessViaFetchWs(item, target, timeoutMs);
          const geo = wsRes.geo || (await lookupGeo(wsRes.exitIp, 4500));
          return {
            id: item.id || '',
            testedAt: Math.floor(Date.now() / 1000),
            status: 'online',
            latencyMs: wsRes.latencyMs,
            connectMs: wsRes.connectMs,
            method: wsRes.method,
            exitIp: wsRes.exitIp,
            exitType: 'tunnel',
            entranceIp,
            geo,
            httpCode: 200,
            detail: `CF Edge WebSocket 隧道实测落地 (${wsRes.provider})`,
            error: '',
          };
        } catch (wsErr) {
          lastError = `${lastError} / WS回退: ${wsErr?.message || wsErr}`;
        }
      }
    }

    return {
      id: item.id || '',
      testedAt: Math.floor(Date.now() / 1000),
      status: 'offline',
      latencyMs: 0,
      connectMs: 0,
      method: `vless-${network}-${security}`,
      exitIp: '',
      exitType: 'tunnel',
      entranceIp,
      geo: entranceIp ? await lookupGeo(entranceIp, 4000) : null,
      httpCode: 0,
      detail: '',
      error: lastError || 'VLESS 隧道连接失败',
    };
  }

  // 3. Reality / gRPC / Vision 握手连通性检测（仅 CF 目标走边缘中继）
  const cleanHost = host.replace(/^\[|\]$/g, '');
  const attempts = [];
  if (targetIsCf && routeConfig.configured) {
    attempts.push(...getEligibleRoutes(routeConfig, true, false).slice(0, 3));
  } else {
    attempts.push(null);
  }

  const t0 = Date.now();
  let lastErr = '';
  let triedCfFallback = false;
  for (let i = 0; i < attempts.length; i++) {
    const proxyEntry = attempts[i];
    const attemptT0 = Date.now();
    const deadlineMs = attemptT0 + Math.min(5000, timeoutMs);
    let sock = null;
    try {
      const opened = await openOutboundSocket(cleanHost, port, {
        useTls: security === 'tls',
        sni: item.sni || cleanHost,
        proxyEntry,
        deadlineMs,
      });
      sock = opened.socket;
      const ms = Date.now() - attemptT0;
      const geo = entranceIp ? await lookupGeo(entranceIp, 4500) : null;
      const reason = security === 'reality' ? 'Reality' : (flow ? 'Vision' : network.toUpperCase());
      return {
        id: item.id || '',
        testedAt: Math.floor(Date.now() / 1000),
        status: 'partial',
        latencyMs: ms,
        connectMs: ms,
        method: opened.via ? `${security === 'tls' ? 'tls' : 'tcp'}-handshake (${opened.via})` : `${security === 'tls' ? 'tls' : 'tcp'}-handshake`,
        exitIp: entranceIp,
        exitType: 'entrance_only',
        entranceIp,
        geo,
        httpCode: 0,
        detail: `端口握手连通${opened.via ? ` (经由 ${opened.via})` : ''}；CF Workers 原生不支持 ${reason} uTLS，可在设置中填写外部中继实测落地 IP`,
        error: '',
      };
    } catch (e) {
      lastErr = String(e?.message || e);
      if (!proxyEntry && !triedCfFallback && isCfBlockedError(e) && routeConfig.configured) {
        triedCfFallback = true;
        attempts.push(...getEligibleRoutes(routeConfig, false, true).slice(0, 3));
      }
    } finally {
      if (sock) { try { await sock.close(); } catch {} }
    }
  }

  const ms = Date.now() - t0;
  return {
    id: item.id || '',
    testedAt: Math.floor(Date.now() / 1000),
    status: 'offline',
    latencyMs: ms,
    connectMs: ms,
    method: 'tcp-handshake',
    exitIp: '',
    exitType: 'entrance_only',
    entranceIp,
    geo: entranceIp ? await lookupGeo(entranceIp, 4000) : null,
    httpCode: 0,
    detail: '',
    error: `端口连接失败: ${lastErr}`,
  };
}

// ----------------------------------------------------------------------------
// HTTP 响应辅助与主入口
// ----------------------------------------------------------------------------
function jsonResponse(payload, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(payload), {
    status,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-store',
      ...extraHeaders,
    },
  });
}

function buildCookieHeader(value, maxAge, isHttps) {
  const parts = [
    `${COOKIE_NAME}=${encodeURIComponent(value)}`,
    'Path=/',
    `Max-Age=${maxAge}`,
    'HttpOnly',
    'SameSite=Lax',
  ];
  if (isHttps) parts.push('Secure');
  return parts.join('; ');
}

const HTML_PAGE = "<!DOCTYPE html>\n<html lang=\"zh-CN\">\n<head>\n  <meta charset=\"UTF-8\" />\n  <meta name=\"viewport\" content=\"width=device-width, initial-scale=1.0\" />\n  <title>NetProbe — 节点连通性与落地 IP 检测</title>\n  <meta name=\"description\" content=\"服务器与 VLESS 节点连通性及真实落地 IP 一键检测工具，支持 Clash、v2rayN、Shadowrocket 链接导入。\" />\n  <style>\n    :root {\n      --bg: #f6f7f9;\n      --surface: #ffffff;\n      --surface-subtle: #f9fafb;\n      --surface-hover: #f3f5f8;\n      --border: #e4e7ec;\n      --border-strong: #d0d5dd;\n      --text: #111827;\n      --text-secondary: #4b5563;\n      --text-muted: #6b7280;\n      --accent: #1d4ed8;\n      --accent-hover: #1e40af;\n      --accent-soft: #eff6ff;\n      --ok: #047857;\n      --ok-bg: #ecfdf5;\n      --ok-border: #a7f3d0;\n      --warn: #b45309;\n      --warn-bg: #fffbeb;\n      --warn-border: #fde68a;\n      --err: #b91c1c;\n      --err-bg: #fef2f2;\n      --err-border: #fecaca;\n      --shadow-xs: 0 1px 2px rgba(16, 24, 40, 0.04);\n      --shadow-md: 0 10px 28px rgba(16, 24, 40, 0.10);\n      --radius: 10px;\n      --radius-sm: 6px;\n      --font-sans: -apple-system, BlinkMacSystemFont, \"PingFang SC\", \"Hiragino Sans GB\", \"Microsoft YaHei\", \"Segoe UI\", Roboto, sans-serif;\n      --font-mono: ui-monospace, \"SFMono-Regular\", \"JetBrains Mono\", Menlo, Monaco, Consolas, monospace;\n    }\n\n    [data-theme=\"dark\"] {\n      --bg: #0f1115;\n      --surface: #171a21;\n      --surface-subtle: #1c2029;\n      --surface-hover: #212631;\n      --border: #262c38;\n      --border-strong: #353d4d;\n      --text: #f3f4f6;\n      --text-secondary: #cbd5e1;\n      --text-muted: #94a3b8;\n      --accent: #3b82f6;\n      --accent-hover: #2563eb;\n      --accent-soft: rgba(59, 130, 246, 0.14);\n      --ok: #34d399;\n      --ok-bg: rgba(16, 185, 129, 0.12);\n      --ok-border: rgba(52, 211, 153, 0.25);\n      --warn: #fbbf24;\n      --warn-bg: rgba(245, 158, 11, 0.12);\n      --warn-border: rgba(251, 191, 36, 0.25);\n      --err: #f87171;\n      --err-bg: rgba(239, 68, 68, 0.12);\n      --err-border: rgba(248, 113, 113, 0.25);\n      --shadow-xs: 0 1px 2px rgba(0, 0, 0, 0.24);\n      --shadow-md: 0 16px 36px rgba(0, 0, 0, 0.45);\n    }\n\n    * { box-sizing: border-box; }\n    body {\n      margin: 0;\n      font-family: var(--font-sans);\n      background: var(--bg);\n      color: var(--text);\n      line-height: 1.5;\n      -webkit-font-smoothing: antialiased;\n    }\n\n    .container {\n      max-width: 1220px;\n      margin: 0 auto;\n      padding: 24px 20px 64px;\n    }\n\n    /* Header */\n    .topbar {\n      display: flex;\n      align-items: center;\n      justify-content: space-between;\n      gap: 16px;\n      flex-wrap: wrap;\n      margin-bottom: 20px;\n    }\n    .brand {\n      display: flex;\n      align-items: center;\n      gap: 12px;\n      min-width: 0;\n    }\n    .brand-mark {\n      width: 38px;\n      height: 38px;\n      border-radius: 9px;\n      background: var(--text);\n      color: var(--surface);\n      display: grid;\n      place-items: center;\n      flex-shrink: 0;\n      font-family: var(--font-mono);\n      font-weight: 700;\n      font-size: 15px;\n      letter-spacing: -0.04em;\n    }\n    .brand-title {\n      margin: 0;\n      font-size: 20px;\n      font-weight: 700;\n      letter-spacing: -0.02em;\n      display: flex;\n      align-items: center;\n      gap: 8px;\n      flex-wrap: wrap;\n    }\n    .brand-sub {\n      margin: 2px 0 0;\n      font-size: 13px;\n      color: var(--text-muted);\n    }\n    .engine-tag {\n      font-size: 11px;\n      font-family: var(--font-mono);\n      font-weight: 600;\n      padding: 2px 7px;\n      border-radius: 5px;\n      background: var(--surface);\n      border: 1px solid var(--border);\n      color: var(--text-secondary);\n    }\n\n    .actions {\n      display: flex;\n      align-items: center;\n      gap: 8px;\n      flex-wrap: wrap;\n    }\n\n    /* Buttons */\n    .btn {\n      display: inline-flex;\n      align-items: center;\n      justify-content: center;\n      gap: 6px;\n      height: 36px;\n      padding: 0 13px;\n      border-radius: var(--radius-sm);\n      border: 1px solid var(--border);\n      background: var(--surface);\n      color: var(--text);\n      font-size: 13px;\n      font-weight: 500;\n      font-family: inherit;\n      cursor: pointer;\n      transition: background 0.15s, border-color 0.15s, transform 0.1s;\n      white-space: nowrap;\n    }\n    .btn:hover:not(:disabled) {\n      background: var(--surface-hover);\n      border-color: var(--border-strong);\n    }\n    .btn:active:not(:disabled) { transform: translateY(0.5px); }\n    .btn:disabled { opacity: 0.55; cursor: not-allowed; }\n    .btn-primary {\n      background: var(--accent);\n      border-color: var(--accent);\n      color: #ffffff;\n    }\n    .btn-primary:hover:not(:disabled) {\n      background: var(--accent-hover);\n      border-color: var(--accent-hover);\n    }\n    .btn-danger {\n      color: var(--err);\n      border-color: var(--err-border);\n      background: var(--err-bg);\n    }\n    .btn-danger:hover:not(:disabled) {\n      filter: brightness(0.96);\n    }\n    .btn-sm {\n      height: 29px;\n      padding: 0 9px;\n      font-size: 12px;\n    }\n    .btn-icon {\n      width: 34px;\n      padding: 0;\n    }\n\n    /* Alert Banners */\n    .banner {\n      display: flex;\n      align-items: center;\n      justify-content: space-between;\n      gap: 12px;\n      padding: 11px 14px;\n      border-radius: var(--radius);\n      border: 1px solid var(--warn-border);\n      background: var(--warn-bg);\n      color: var(--warn);\n      font-size: 13px;\n      margin-bottom: 16px;\n    }\n    .banner-info {\n      border-color: var(--border);\n      background: var(--surface);\n      color: var(--text-secondary);\n    }\n    .hidden { display: none !important; }\n\n    /* Progress Bar */\n    .progress-wrap {\n      background: var(--surface);\n      border: 1px solid var(--border);\n      border-radius: var(--radius);\n      padding: 12px 16px;\n      margin-bottom: 16px;\n      box-shadow: var(--shadow-xs);\n    }\n    .progress-head {\n      display: flex;\n      justify-content: space-between;\n      align-items: center;\n      font-size: 13px;\n      margin-bottom: 8px;\n    }\n    .progress-track {\n      height: 6px;\n      background: var(--surface-hover);\n      border-radius: 99px;\n      overflow: hidden;\n    }\n    .progress-bar {\n      height: 100%;\n      width: 0%;\n      background: var(--accent);\n      border-radius: 99px;\n      transition: width 0.25s ease;\n    }\n\n    /* Summary Strip */\n    .stats-strip {\n      display: grid;\n      grid-template-columns: repeat(5, minmax(0, 1fr));\n      gap: 1px;\n      background: var(--border);\n      border: 1px solid var(--border);\n      border-radius: var(--radius);\n      overflow: hidden;\n      margin-bottom: 18px;\n      box-shadow: var(--shadow-xs);\n    }\n    .stat-cell {\n      background: var(--surface);\n      padding: 14px 16px;\n    }\n    .stat-label {\n      font-size: 12px;\n      color: var(--text-muted);\n      margin-bottom: 4px;\n    }\n    .stat-value {\n      font-size: 22px;\n      font-weight: 700;\n      font-family: var(--font-mono);\n      font-variant-numeric: tabular-nums;\n      letter-spacing: -0.02em;\n      line-height: 1.2;\n    }\n    .stat-sub {\n      font-size: 11px;\n      color: var(--text-muted);\n      margin-top: 3px;\n    }\n\n    /* Toolbar */\n    .toolbar {\n      display: flex;\n      align-items: center;\n      justify-content: space-between;\n      gap: 12px;\n      flex-wrap: wrap;\n      margin-bottom: 12px;\n    }\n    .seg-group {\n      display: inline-flex;\n      background: var(--surface);\n      border: 1px solid var(--border);\n      border-radius: var(--radius-sm);\n      padding: 2px;\n      gap: 2px;\n    }\n    .seg-btn {\n      border: none;\n      background: transparent;\n      color: var(--text-secondary);\n      font-size: 12.5px;\n      font-weight: 500;\n      padding: 5px 11px;\n      border-radius: 4px;\n      cursor: pointer;\n      font-family: inherit;\n    }\n    .seg-btn.active {\n      background: var(--text);\n      color: var(--surface);\n    }\n    .toolbar-right {\n      display: flex;\n      align-items: center;\n      gap: 8px;\n      flex-wrap: wrap;\n    }\n    .input, .select, .textarea {\n      font-family: inherit;\n      font-size: 13px;\n      color: var(--text);\n      background: var(--surface);\n      border: 1px solid var(--border);\n      border-radius: var(--radius-sm);\n      padding: 0 10px;\n      height: 34px;\n      outline: none;\n      transition: border-color 0.15s;\n    }\n    .input:focus, .select:focus, .textarea:focus {\n      border-color: var(--accent);\n    }\n    .textarea {\n      height: auto;\n      padding: 10px 12px;\n      width: 100%;\n      resize: vertical;\n      font-family: var(--font-mono);\n      font-size: 12px;\n      line-height: 1.5;\n    }\n\n    /* Main Table Panel */\n    .panel {\n      background: var(--surface);\n      border: 1px solid var(--border);\n      border-radius: var(--radius);\n      box-shadow: var(--shadow-xs);\n      overflow: hidden;\n    }\n    .table-wrap {\n      overflow-x: auto;\n    }\n    table {\n      width: 100%;\n      border-collapse: collapse;\n      font-size: 13px;\n    }\n    th {\n      text-align: left;\n      padding: 10px 14px;\n      font-size: 11.5px;\n      font-weight: 600;\n      text-transform: uppercase;\n      letter-spacing: 0.03em;\n      color: var(--text-muted);\n      background: var(--surface-subtle);\n      border-bottom: 1px solid var(--border);\n      white-space: nowrap;\n    }\n    td {\n      padding: 12px 14px;\n      border-bottom: 1px solid var(--border);\n      vertical-align: middle;\n    }\n    tr:last-child td { border-bottom: none; }\n    tbody tr:hover { background: var(--surface-hover); }\n\n    .node-name-wrap {\n      display: flex;\n      align-items: flex-start;\n      gap: 10px;\n      min-width: 190px;\n    }\n    .status-dot {\n      width: 9px;\n      height: 9px;\n      border-radius: 50%;\n      margin-top: 6px;\n      flex-shrink: 0;\n      background: var(--border-strong);\n    }\n    .status-dot.online { background: var(--ok); }\n    .status-dot.partial { background: var(--warn); }\n    .status-dot.offline { background: var(--err); }\n    .status-dot.testing {\n      background: var(--accent);\n      animation: pulse 0.9s infinite ease-in-out;\n    }\n    @keyframes pulse {\n      0%, 100% { opacity: 1; transform: scale(1); }\n      50% { opacity: 0.35; transform: scale(0.8); }\n    }\n\n    .node-title {\n      font-weight: 600;\n      color: var(--text);\n      word-break: break-word;\n    }\n    .node-meta {\n      display: flex;\n      align-items: center;\n      gap: 5px;\n      flex-wrap: wrap;\n      margin-top: 3px;\n    }\n    .chip {\n      display: inline-flex;\n      align-items: center;\n      padding: 1px 6px;\n      border-radius: 4px;\n      font-size: 11px;\n      font-family: var(--font-mono);\n      border: 1px solid var(--border);\n      background: var(--surface-subtle);\n      color: var(--text-secondary);\n    }\n    .chip-vless {\n      border-color: rgba(29, 78, 216, 0.25);\n      background: var(--accent-soft);\n      color: var(--accent);\n    }\n    .chip-ok {\n      border-color: var(--ok-border);\n      background: var(--ok-bg);\n      color: var(--ok);\n    }\n    .chip-warn {\n      border-color: var(--warn-border);\n      background: var(--warn-bg);\n      color: var(--warn);\n    }\n    .chip-err {\n      border-color: var(--err-border);\n      background: var(--err-bg);\n      color: var(--err);\n    }\n\n    .mono {\n      font-family: var(--font-mono);\n      font-variant-numeric: tabular-nums;\n    }\n    .muted { color: var(--text-muted); font-size: 12px; }\n    .copyable {\n      cursor: pointer;\n      border-bottom: 1px dashed transparent;\n      transition: border-color 0.15s;\n    }\n    .copyable:hover { border-bottom-color: var(--accent); color: var(--accent); }\n\n    .latency-val {\n      font-family: var(--font-mono);\n      font-weight: 600;\n      font-size: 13px;\n    }\n    .lat-fast { color: var(--ok); }\n    .lat-mid { color: var(--warn); }\n    .lat-bad { color: var(--err); }\n\n    .exit-line {\n      display: flex;\n      align-items: center;\n      gap: 6px;\n      flex-wrap: wrap;\n    }\n    .geo-line {\n      margin-top: 3px;\n      font-size: 12px;\n      color: var(--text-secondary);\n      max-width: 300px;\n    }\n    .err-line {\n      margin-top: 3px;\n      font-size: 12px;\n      color: var(--err);\n      max-width: 280px;\n    }\n\n    .row-actions {\n      display: flex;\n      align-items: center;\n      justify-content: flex-end;\n      gap: 5px;\n      white-space: nowrap;\n    }\n\n    .empty-state {\n      padding: 56px 24px;\n      text-align: center;\n      color: var(--text-muted);\n    }\n    .empty-state h3 {\n      margin: 0 0 6px;\n      color: var(--text);\n      font-size: 16px;\n    }\n\n    /* Modals */\n    .modal-backdrop {\n      position: fixed;\n      inset: 0;\n      background: rgba(15, 17, 21, 0.52);\n      display: flex;\n      align-items: center;\n      justify-content: center;\n      padding: 18px;\n      z-index: 100;\n      backdrop-filter: blur(2px);\n    }\n    .modal {\n      width: 100%;\n      max-width: 560px;\n      max-height: 90vh;\n      background: var(--surface);\n      border: 1px solid var(--border);\n      border-radius: 12px;\n      box-shadow: var(--shadow-md);\n      display: flex;\n      flex-direction: column;\n      overflow: hidden;\n    }\n    .modal-lg { max-width: 780px; }\n    .modal-head {\n      padding: 16px 20px;\n      border-bottom: 1px solid var(--border);\n      display: flex;\n      align-items: center;\n      justify-content: space-between;\n    }\n    .modal-head h2 {\n      margin: 0;\n      font-size: 16px;\n      font-weight: 600;\n    }\n    .modal-body {\n      padding: 18px 20px;\n      overflow-y: auto;\n    }\n    .modal-foot {\n      padding: 14px 20px;\n      border-top: 1px solid var(--border);\n      display: flex;\n      align-items: center;\n      justify-content: flex-end;\n      gap: 8px;\n      background: var(--surface-subtle);\n    }\n\n    .form-grid {\n      display: grid;\n      grid-template-columns: repeat(2, minmax(0, 1fr));\n      gap: 12px;\n    }\n    .form-field {\n      display: flex;\n      flex-direction: column;\n      gap: 5px;\n    }\n    .form-field.full { grid-column: 1 / -1; }\n    .form-field label {\n      font-size: 12.5px;\n      font-weight: 500;\n      color: var(--text-secondary);\n    }\n    .form-field .input, .form-field .select {\n      width: 100%;\n      height: 36px;\n    }\n    .checkbox-row {\n      display: flex;\n      align-items: center;\n      gap: 8px;\n      font-size: 13px;\n      color: var(--text);\n      cursor: pointer;\n    }\n    .tabs {\n      display: flex;\n      gap: 4px;\n      border-bottom: 1px solid var(--border);\n      margin-bottom: 14px;\n    }\n    .tab-btn {\n      border: none;\n      background: transparent;\n      padding: 8px 14px;\n      font-size: 13px;\n      font-weight: 500;\n      color: var(--text-muted);\n      cursor: pointer;\n      border-bottom: 2px solid transparent;\n      margin-bottom: -1px;\n      font-family: inherit;\n    }\n    .tab-btn.active {\n      color: var(--accent);\n      border-bottom-color: var(--accent);\n    }\n\n    .preview-list {\n      max-height: 220px;\n      overflow-y: auto;\n      border: 1px solid var(--border);\n      border-radius: var(--radius-sm);\n      margin-top: 10px;\n    }\n    .preview-row {\n      display: flex;\n      align-items: center;\n      gap: 10px;\n      padding: 7px 10px;\n      border-bottom: 1px solid var(--border);\n      font-size: 12px;\n    }\n    .preview-row:last-child { border-bottom: none; }\n\n    .toast-box {\n      position: fixed;\n      right: 20px;\n      bottom: 20px;\n      z-index: 200;\n      display: flex;\n      flex-direction: column;\n      gap: 8px;\n    }\n    .toast {\n      background: var(--text);\n      color: var(--surface);\n      padding: 10px 14px;\n      border-radius: var(--radius-sm);\n      font-size: 13px;\n      box-shadow: var(--shadow-md);\n      max-width: 340px;\n    }\n    .spin {\n      display: inline-block;\n      animation: spin 0.8s linear infinite;\n    }\n    @keyframes spin { to { transform: rotate(360deg); } }\n\n    .footer-note {\n      margin-top: 22px;\n      font-size: 12px;\n      color: var(--text-muted);\n      display: flex;\n      justify-content: space-between;\n      flex-wrap: wrap;\n      gap: 8px;\n    }\n\n    /* Batch Action Bar & Checkboxes */\n    .chk-col {\n      width: 36px;\n      padding-left: 14px;\n      padding-right: 4px;\n      text-align: center;\n    }\n    .batch-bar {\n      display: flex;\n      align-items: center;\n      justify-content: space-between;\n      gap: 10px;\n      flex-wrap: wrap;\n      padding: 9px 14px;\n      background: var(--accent-soft);\n      border-bottom: 1px solid var(--border);\n      font-size: 13px;\n    }\n    .batch-actions {\n      display: flex;\n      align-items: center;\n      gap: 8px;\n      flex-wrap: wrap;\n    }\n    .chip-sub {\n      cursor: pointer;\n      border-color: var(--border-strong);\n      background: var(--surface);\n      color: var(--text-secondary);\n    }\n    .chip-sub:hover {\n      border-color: var(--accent);\n      color: var(--accent);\n    }\n    .ipok-mini-row {\n      display: flex;\n      align-items: center;\n      gap: 5px;\n      flex-wrap: wrap;\n      margin-top: 4px;\n    }\n    .btn-ip-detail {\n      height: 22px;\n      padding: 0 7px;\n      font-size: 11px;\n      border-radius: 4px;\n    }\n\n    /* Subscription Group Manager */\n    .sub-editor {\n      background: var(--surface-subtle);\n      border: 1px solid var(--border);\n      border-radius: var(--radius-sm);\n      padding: 14px;\n      margin-bottom: 16px;\n    }\n    .sub-list-head {\n      display: flex;\n      align-items: center;\n      justify-content: space-between;\n      gap: 10px;\n      margin-bottom: 10px;\n      font-size: 13px;\n      font-weight: 600;\n    }\n    .sub-list {\n      border: 1px solid var(--border);\n      border-radius: var(--radius-sm);\n      overflow: hidden;\n    }\n    .sub-row {\n      display: flex;\n      align-items: center;\n      justify-content: space-between;\n      gap: 12px;\n      padding: 12px 14px;\n      border-bottom: 1px solid var(--border);\n      background: var(--surface);\n    }\n    .sub-row:last-child { border-bottom: none; }\n    .sub-row-main { min-width: 0; flex: 1; }\n    .sub-row-title {\n      display: flex;\n      align-items: center;\n      gap: 8px;\n      flex-wrap: wrap;\n      font-weight: 600;\n      font-size: 13.5px;\n    }\n    .sub-row-url {\n      margin-top: 3px;\n      font-size: 11.5px;\n      color: var(--text-muted);\n      font-family: var(--font-mono);\n      overflow: hidden;\n      text-overflow: ellipsis;\n      white-space: nowrap;\n    }\n    .sub-row-actions {\n      display: flex;\n      align-items: center;\n      gap: 6px;\n      flex-wrap: wrap;\n      flex-shrink: 0;\n    }\n\n    /* ipok.io IP Intelligence Modal */\n    .ipok-hero {\n      display: grid;\n      grid-template-columns: repeat(4, minmax(0, 1fr));\n      gap: 1px;\n      background: var(--border);\n      border: 1px solid var(--border);\n      border-radius: var(--radius-sm);\n      overflow: hidden;\n      margin-bottom: 16px;\n    }\n    .ipok-metric {\n      background: var(--surface-subtle);\n      padding: 12px 14px;\n    }\n    .ipok-metric-label {\n      font-size: 11.5px;\n      color: var(--text-muted);\n      margin-bottom: 4px;\n    }\n    .ipok-metric-val {\n      font-size: 17px;\n      font-weight: 700;\n      font-family: var(--font-mono);\n      line-height: 1.25;\n    }\n    .ipok-metric-sub {\n      font-size: 11px;\n      color: var(--text-muted);\n      margin-top: 3px;\n    }\n    .ipok-section {\n      margin-bottom: 16px;\n    }\n    .ipok-section:last-child { margin-bottom: 0; }\n    .ipok-section-title {\n      font-size: 12px;\n      font-weight: 600;\n      text-transform: uppercase;\n      letter-spacing: 0.03em;\n      color: var(--text-muted);\n      margin: 0 0 8px;\n      display: flex;\n      align-items: center;\n      justify-content: space-between;\n    }\n    .ipok-kv-grid {\n      display: grid;\n      grid-template-columns: repeat(2, minmax(0, 1fr));\n      gap: 8px 16px;\n      padding: 12px 14px;\n      background: var(--surface-subtle);\n      border: 1px solid var(--border);\n      border-radius: var(--radius-sm);\n      font-size: 12.5px;\n    }\n    .ipok-kv {\n      display: flex;\n      justify-content: space-between;\n      gap: 10px;\n      min-width: 0;\n    }\n    .ipok-kv-k { color: var(--text-muted); flex-shrink: 0; }\n    .ipok-kv-v {\n      text-align: right;\n      font-weight: 500;\n      word-break: break-all;\n    }\n    .ipok-pill-grid {\n      display: grid;\n      grid-template-columns: repeat(auto-fill, minmax(150px, 1fr));\n      gap: 8px;\n    }\n    .ipok-pill-card {\n      border: 1px solid var(--border);\n      border-radius: var(--radius-sm);\n      padding: 8px 10px;\n      background: var(--surface);\n      display: flex;\n      align-items: center;\n      justify-content: space-between;\n      gap: 8px;\n      font-size: 12.5px;\n    }\n    .ipok-src-table {\n      width: 100%;\n      border: 1px solid var(--border);\n      border-radius: var(--radius-sm);\n      border-collapse: collapse;\n      font-size: 12px;\n      overflow: hidden;\n    }\n    .ipok-src-table th, .ipok-src-table td {\n      padding: 7px 10px;\n      border-bottom: 1px solid var(--border);\n    }\n    .ipok-src-table tr:last-child td { border-bottom: none; }\n\n    /* History Sparkline */\n    .spark-wrap {\n      display: inline-flex;\n      align-items: flex-end;\n      gap: 2px;\n      height: 14px;\n      margin-top: 4px;\n      vertical-align: middle;\n    }\n    .spark-bar {\n      width: 4px;\n      border-radius: 1.5px;\n      background: var(--border-strong);\n      min-height: 4px;\n    }\n    .spark-bar.online { background: var(--ok); }\n    .spark-bar.partial { background: var(--warn); }\n    .spark-bar.offline { background: var(--err); height: 4px !important; }\n    .spark-rate {\n      font-size: 11px;\n      font-family: var(--font-mono);\n      color: var(--text-muted);\n      margin-left: 5px;\n    }\n\n    /* Route Test & Backup Box */\n    .info-box {\n      padding: 10px 12px;\n      border: 1px solid var(--border);\n      border-radius: var(--radius-sm);\n      background: var(--surface-subtle);\n      font-size: 12px;\n      color: var(--text-secondary);\n      line-height: 1.55;\n    }\n    .quick-ip-row {\n      display: flex;\n      align-items: center;\n      gap: 6px;\n    }\n\n    @media (max-width: 820px) {\n      .stats-strip { grid-template-columns: repeat(2, minmax(0, 1fr)); }\n      .stats-strip .stat-cell:last-child { grid-column: 1 / -1; }\n      .form-grid, .ipok-kv-grid { grid-template-columns: 1fr; }\n      .ipok-hero { grid-template-columns: repeat(2, minmax(0, 1fr)); }\n      .sub-row { flex-direction: column; align-items: stretch; }\n      .hide-sm { display: none; }\n    }\n  </style>\n</head>\n<body>\n  <div class=\"container\">\n    <header class=\"topbar\">\n      <div class=\"brand\">\n        <div class=\"brand-mark\">NP</div>\n        <div>\n          <h1 class=\"brand-title\">\n            <span id=\"siteTitle\">NetProbe 节点检测</span>\n            <span class=\"engine-tag\" id=\"engineBadge\">LOADING</span>\n          </h1>\n          <p class=\"brand-sub\" id=\"siteSubtitle\">服务器与 VLESS 节点连通性及落地 IP 一键测试</p>\n        </div>\n      </div>\n      <div class=\"actions\">\n        <button class=\"btn btn-primary\" id=\"btnTestAll\">\n          <span id=\"testAllIcon\">▶</span>\n          <span id=\"testAllLabel\">一键全部测试</span>\n        </button>\n        <button class=\"btn\" id=\"btnQuickIp\" title=\"输入任意公网 IP 查看风控与解锁详情\">查 IP</button>\n        <button class=\"btn hidden\" id=\"btnAddServer\">+ 服务器</button>\n        <button class=\"btn hidden\" id=\"btnImportVless\">+ 导入</button>\n        <button class=\"btn hidden\" id=\"btnSubs\">订阅组</button>\n        <button class=\"btn hidden\" id=\"btnExportNodes\">导出</button>\n        <button class=\"btn hidden\" id=\"btnSettings\">设置</button>\n        <button class=\"btn\" id=\"btnAuth\">管理员登录</button>\n        <button class=\"btn btn-icon\" id=\"btnTheme\" title=\"切换明暗主题\">◐</button>\n      </div>\n    </header>\n\n    <div id=\"defaultPassBanner\" class=\"banner hidden\">\n      <span>当前仍在使用默认管理员密码（admin / admin123），建议立即进入“设置 → 账号与备份”修改密码（全量存入 KV，无需环境变量）。</span>\n      <button class=\"btn btn-sm\" onclick=\"openSettingsModal('admin')\">立即修改</button>\n    </div>\n\n    <div id=\"envBanner\" class=\"banner banner-info hidden\">\n      <span id=\"envBannerText\"></span>\n    </div>\n\n    <div id=\"progressWrap\" class=\"progress-wrap hidden\">\n      <div class=\"progress-head\">\n        <span id=\"progressText\">正在测试节点...</span>\n        <button class=\"btn btn-sm\" id=\"btnCancelTest\">停止</button>\n      </div>\n      <div class=\"progress-track\">\n        <div class=\"progress-bar\" id=\"progressBar\"></div>\n      </div>\n    </div>\n\n    <section class=\"stats-strip\" aria-label=\"统计概览\">\n      <div class=\"stat-cell\">\n        <div class=\"stat-label\">监控目标</div>\n        <div class=\"stat-value\" id=\"statTotal\">0</div>\n        <div class=\"stat-sub\" id=\"statSplit\">0 服务器 · 0 VLESS</div>\n      </div>\n      <div class=\"stat-cell\">\n        <div class=\"stat-label\">连通在线</div>\n        <div class=\"stat-value\" id=\"statOnline\" style=\"color:var(--ok)\">0</div>\n        <div class=\"stat-sub\" id=\"statPartial\">0 仅握手</div>\n      </div>\n      <div class=\"stat-cell\">\n        <div class=\"stat-label\">不可达 / 超时</div>\n        <div class=\"stat-value\" id=\"statOffline\" style=\"color:var(--err)\">0</div>\n        <div class=\"stat-sub\" id=\"statUntested\">0 未检测</div>\n      </div>\n      <div class=\"stat-cell\">\n        <div class=\"stat-label\">平均延迟</div>\n        <div class=\"stat-value\" id=\"statAvgMs\">--</div>\n        <div class=\"stat-sub\">仅统计在线节点</div>\n      </div>\n      <div class=\"stat-cell\">\n        <div class=\"stat-label\">实测落地 IP</div>\n        <div class=\"stat-value\" id=\"statTunnel\">0</div>\n        <div class=\"stat-sub\" id=\"statLastRun\">0 独立 IP · 尚未运行</div>\n      </div>\n    </section>\n\n    <div class=\"toolbar\">\n      <div class=\"seg-group\" id=\"filterGroup\">\n        <button class=\"seg-btn active\" data-filter=\"all\">全部</button>\n        <button class=\"seg-btn\" data-filter=\"server\">服务器</button>\n        <button class=\"seg-btn\" data-filter=\"vless\">VLESS</button>\n        <button class=\"seg-btn\" data-filter=\"online\">在线</button>\n        <button class=\"seg-btn\" data-filter=\"offline\">异常</button>\n      </div>\n      <div class=\"toolbar-right\">\n        <select class=\"select\" id=\"subFilterSelect\" aria-label=\"按订阅组筛选\" style=\"max-width:170px\">\n          <option value=\"all\">全部订阅组</option>\n        </select>\n        <select class=\"select\" id=\"countryFilterSelect\" aria-label=\"按国家地区筛选\" style=\"max-width:140px\">\n          <option value=\"all\">全部地区</option>\n        </select>\n        <input class=\"input\" id=\"searchInput\" type=\"search\" placeholder=\"搜索名称 / IP / ISP...\" style=\"width:190px\" />\n        <select class=\"select\" id=\"sortSelect\" aria-label=\"排序方式\">\n          <option value=\"default\">默认排序</option>\n          <option value=\"latency\">延迟由低到高</option>\n          <option value=\"status\">按状态分组</option>\n          <option value=\"risk\">按风险由低到高</option>\n        </select>\n        <button class=\"btn btn-sm hidden\" id=\"btnCleanOffline\" title=\"一键删除当前所有离线节点\">清理离线</button>\n        <button class=\"btn btn-sm hidden\" id=\"btnDedupNodes\" title=\"移除重复的同地址同 UUID 节点\">去重</button>\n      </div>\n    </div>\n\n    <main class=\"panel\">\n      <div id=\"batchBar\" class=\"batch-bar hidden\">\n        <span>已选择 <strong id=\"batchCount\">0</strong> 个节点</span>\n        <div class=\"batch-actions\">\n          <button class=\"btn btn-sm\" id=\"btnBatchTest\">测试选中</button>\n          <button class=\"btn btn-sm\" id=\"btnBatchExport\">导出选中</button>\n          <button class=\"btn btn-sm btn-danger\" id=\"btnBatchDelete\">删除选中</button>\n          <button class=\"btn btn-sm\" id=\"btnBatchClear\">取消选择</button>\n        </div>\n      </div>\n      <div class=\"table-wrap\">\n        <table>\n          <thead>\n            <tr>\n              <th class=\"chk-col hidden\" id=\"thSelectAll\"><input type=\"checkbox\" id=\"chkSelectAll\" aria-label=\"全选当前列表\" /></th>\n              <th>节点 / 服务器</th>\n              <th class=\"hide-sm\">入口地址</th>\n              <th>连通与延迟</th>\n              <th>落地 IP 与归属地</th>\n              <th style=\"text-align:right\">操作</th>\n            </tr>\n          </thead>\n          <tbody id=\"nodeTableBody\">\n            <tr><td colspan=\"5\" class=\"empty-state\">加载中...</td></tr>\n          </tbody>\n        </table>\n      </div>\n    </main>\n\n    <footer class=\"footer-note\">\n      <span id=\"capabilityFooter\">检测引擎初始化中...</span>\n      <span id=\"customFooterText\">提示：点击任意 IP 可复制到剪贴板；支持 Clash / v2rayN / Shadowrocket 链接导入与导出</span>\n    </footer>\n  </div>\n\n  <!-- 登录弹窗 -->\n  <div class=\"modal-backdrop hidden\" id=\"loginModal\">\n    <div class=\"modal\" style=\"max-width:400px\">\n      <div class=\"modal-head\">\n        <h2>管理员登录</h2>\n        <button class=\"btn btn-sm\" onclick=\"closeModal('loginModal')\">✕</button>\n      </div>\n      <div class=\"modal-body\">\n        <form id=\"loginForm\" class=\"form-grid\" style=\"grid-template-columns:1fr\">\n          <div class=\"form-field\">\n            <label for=\"loginUser\">账号</label>\n            <input class=\"input\" id=\"loginUser\" value=\"admin\" required autocomplete=\"username\" />\n          </div>\n          <div class=\"form-field\">\n            <label for=\"loginPass\">密码</label>\n            <input class=\"input\" id=\"loginPass\" type=\"password\" required autocomplete=\"current-password\" placeholder=\"默认 admin123\" />\n          </div>\n          <div id=\"loginError\" class=\"err-line hidden\"></div>\n        </form>\n      </div>\n      <div class=\"modal-foot\">\n        <button class=\"btn\" onclick=\"closeModal('loginModal')\">取消</button>\n        <button class=\"btn btn-primary\" id=\"btnSubmitLogin\">登录</button>\n      </div>\n    </div>\n  </div>\n\n  <!-- 添加/编辑服务器弹窗 -->\n  <div class=\"modal-backdrop hidden\" id=\"serverModal\">\n    <div class=\"modal\">\n      <div class=\"modal-head\">\n        <h2 id=\"serverModalTitle\">添加服务器</h2>\n        <button class=\"btn btn-sm\" onclick=\"closeModal('serverModal')\">✕</button>\n      </div>\n      <div class=\"modal-body\">\n        <input type=\"hidden\" id=\"srvId\" />\n        <div class=\"form-grid\">\n          <div class=\"form-field\">\n            <label for=\"srvName\">显示名称</label>\n            <input class=\"input\" id=\"srvName\" placeholder=\"例如：东京 VPS-01\" />\n          </div>\n          <div class=\"form-field\">\n            <label for=\"srvTag\">分组 / 标签（可选）</label>\n            <input class=\"input\" id=\"srvTag\" placeholder=\"例如：JP / 生产\" />\n          </div>\n          <div class=\"form-field\">\n            <label for=\"srvHost\">IP / 域名（或 IP 检测 URL）</label>\n            <input class=\"input mono\" id=\"srvHost\" placeholder=\"1.2.3.4 或 example.com\" />\n          </div>\n          <div class=\"form-field\">\n            <label for=\"srvPort\">检测端口</label>\n            <input class=\"input mono\" id=\"srvPort\" type=\"number\" value=\"22\" min=\"1\" max=\"65535\" />\n          </div>\n          <div class=\"form-field\">\n            <label for=\"srvCheckType\">检测模式</label>\n            <select class=\"select\" id=\"srvCheckType\">\n              <option value=\"tcp\">TCP 端口连通性 (TCPing)</option>\n              <option value=\"http\">HTTP 连通性检测</option>\n              <option value=\"https\">HTTPS 连通性检测</option>\n              <option value=\"ip_url\">自定义出口 IP 接口 URL</option>\n            </select>\n          </div>\n          <div class=\"form-field\">\n            <label for=\"srvHttpPath\">HTTP 路径（HTTP/HTTPS 模式）</label>\n            <input class=\"input mono\" id=\"srvHttpPath\" value=\"/\" placeholder=\"/\" />\n          </div>\n          <div class=\"form-field full\">\n            <label for=\"srvRemark\">备注（可选）</label>\n            <input class=\"input\" id=\"srvRemark\" placeholder=\"如：2C2G 搬瓦工 CN2 GIA\" />\n          </div>\n        </div>\n      </div>\n      <div class=\"modal-foot\">\n        <button class=\"btn\" onclick=\"closeModal('serverModal')\">取消</button>\n        <button class=\"btn btn-primary\" id=\"btnSaveServer\">保存服务器</button>\n      </div>\n    </div>\n  </div>\n\n  <!-- 添加 / 批量导入 VLESS 弹窗 -->\n  <div class=\"modal-backdrop hidden\" id=\"vlessModal\">\n    <div class=\"modal modal-lg\">\n      <div class=\"modal-head\">\n        <h2 id=\"vlessModalTitle\">导入 / 添加 VLESS 节点</h2>\n        <button class=\"btn btn-sm\" onclick=\"closeModal('vlessModal')\">✕</button>\n      </div>\n      <div class=\"modal-body\">\n        <div class=\"tabs\" id=\"vlessTabs\">\n          <button class=\"tab-btn active\" data-tab=\"import\">智能导入（Clash / v2rayN / Shadowrocket）</button>\n          <button class=\"tab-btn\" data-tab=\"manual\">手动填写 / 编辑单个节点</button>\n        </div>\n\n        <div id=\"vlessTabImport\">\n          <div class=\"form-grid\" style=\"margin-bottom:10px\">\n            <div class=\"form-field full\">\n              <label for=\"subUrlInput\">方式一：粘贴订阅链接自动拉取（支持 Clash YAML / Base64 / 明文链接）</label>\n              <div style=\"display:flex;gap:8px\">\n                <input class=\"input mono\" id=\"subUrlInput\" placeholder=\"https://example.com/sub?token=...\" style=\"flex:1\" />\n                <button class=\"btn\" id=\"btnFetchSub\">拉取并解析</button>\n              </div>\n              <div style=\"display:flex;align-items:center;gap:10px;flex-wrap:wrap;margin-top:6px\">\n                <label class=\"checkbox-row\" style=\"font-size:12.5px\">\n                  <input type=\"checkbox\" id=\"saveAsSubChk\" /> 同时保存为订阅组（后续可在“订阅组”中一键更新与筛选）\n                </label>\n                <input class=\"input\" id=\"saveAsSubName\" placeholder=\"订阅组名称（如：机场A）\" style=\"height:30px;width:200px\" />\n              </div>\n            </div>\n            <div class=\"form-field full\">\n              <label for=\"importText\">方式二：直接粘贴 vless:// 链接（可多行）、Base64 订阅内容、Shadowrocket 链接或 Clash YAML 配置</label>\n              <textarea class=\"textarea\" id=\"importText\" rows=\"6\" placeholder=\"支持格式示例：&#10;1. vless://uuid@host:443?type=ws&security=tls&sni=a.com&path=/ws#香港节点&#10;2. Shadowrocket vless://base64(...) 链接&#10;3. Clash / Mihomo YAML (proxies: - name: ... type: vless ...)&#10;4. v2rayN / Shadowrocket Base64 编码订阅文本\"></textarea>\n            </div>\n          </div>\n          <div style=\"display:flex;align-items:center;justify-content:space-between;gap:10px;flex-wrap:wrap\">\n            <div style=\"display:flex;align-items:center;gap:12px\">\n              <button class=\"btn\" id=\"btnParseImport\">解析预览</button>\n              <label class=\"checkbox-row\">\n                <input type=\"checkbox\" id=\"importDedup\" checked /> 自动跳过重复节点\n              </label>\n            </div>\n            <span class=\"muted\" id=\"parseSummary\">等待粘贴内容...</span>\n          </div>\n          <div id=\"previewList\" class=\"preview-list hidden\"></div>\n        </div>\n\n        <div id=\"vlessTabManual\" class=\"hidden\">\n          <input type=\"hidden\" id=\"vlId\" />\n          <div class=\"form-grid\">\n            <div class=\"form-field\">\n              <label for=\"vlName\">节点名称</label>\n              <input class=\"input\" id=\"vlName\" placeholder=\"例如：新加坡 WS+TLS\" />\n            </div>\n            <div class=\"form-field\">\n              <label for=\"vlTag\">分组标签（可选）</label>\n              <input class=\"input\" id=\"vlTag\" placeholder=\"例如：SG / 机场A\" />\n            </div>\n            <div class=\"form-field\">\n              <label for=\"vlHost\">服务器地址 (address)</label>\n              <input class=\"input mono\" id=\"vlHost\" placeholder=\"example.com 或 IP\" />\n            </div>\n            <div class=\"form-field\">\n              <label for=\"vlPort\">端口 (port)</label>\n              <input class=\"input mono\" id=\"vlPort\" type=\"number\" value=\"443\" min=\"1\" max=\"65535\" />\n            </div>\n            <div class=\"form-field full\">\n              <label for=\"vlUuid\">UUID</label>\n              <input class=\"input mono\" id=\"vlUuid\" placeholder=\"xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx\" />\n            </div>\n            <div class=\"form-field\">\n              <label for=\"vlNetwork\">传输协议 (network)</label>\n              <select class=\"select\" id=\"vlNetwork\">\n                <option value=\"ws\">ws (WebSocket · 原生支持测落地)</option>\n                <option value=\"tcp\">tcp (原生支持测落地)</option>\n                <option value=\"httpupgrade\">httpupgrade (原生支持测落地)</option>\n                <option value=\"grpc\">grpc (需 Xray/中继测落地)</option>\n                <option value=\"xhttp\">xhttp / splithttp (需 Xray 测落地)</option>\n              </select>\n            </div>\n            <div class=\"form-field\">\n              <label for=\"vlSecurity\">传输安全 (security)</label>\n              <select class=\"select\" id=\"vlSecurity\">\n                <option value=\"tls\">tls</option>\n                <option value=\"none\">none</option>\n                <option value=\"reality\">reality (需 Xray/中继测落地)</option>\n              </select>\n            </div>\n            <div class=\"form-field\">\n              <label for=\"vlSni\">SNI / serverName</label>\n              <input class=\"input mono\" id=\"vlSni\" placeholder=\"留空默认使用服务器地址\" />\n            </div>\n            <div class=\"form-field\">\n              <label for=\"vlWsHost\">WS / HTTP Host</label>\n              <input class=\"input mono\" id=\"vlWsHost\" placeholder=\"伪装域名（可选）\" />\n            </div>\n            <div class=\"form-field\">\n              <label for=\"vlWsPath\">WS / HTTP 路径 (path)</label>\n              <input class=\"input mono\" id=\"vlWsPath\" value=\"/\" placeholder=\"/ws?ed=2048\" />\n            </div>\n            <div class=\"form-field\">\n              <label for=\"vlGrpc\">gRPC serviceName</label>\n              <input class=\"input mono\" id=\"vlGrpc\" placeholder=\"仅 gRPC 需要\" />\n            </div>\n            <div class=\"form-field\">\n              <label for=\"vlFlow\">Flow（如 xtls-rprx-vision）</label>\n              <input class=\"input mono\" id=\"vlFlow\" placeholder=\"留空表示无 flow\" />\n            </div>\n            <div class=\"form-field\">\n              <label for=\"vlFp\">uTLS 指纹 (fp)</label>\n              <input class=\"input mono\" id=\"vlFp\" value=\"chrome\" placeholder=\"chrome / firefox / safari\" />\n            </div>\n            <div class=\"form-field\">\n              <label for=\"vlPbk\">Reality PublicKey (pbk)</label>\n              <input class=\"input mono\" id=\"vlPbk\" placeholder=\"仅 Reality 需要\" />\n            </div>\n            <div class=\"form-field\">\n              <label for=\"vlSid\">Reality ShortId (sid)</label>\n              <input class=\"input mono\" id=\"vlSid\" placeholder=\"仅 Reality 需要\" />\n            </div>\n          </div>\n        </div>\n      </div>\n      <div class=\"modal-foot\">\n        <button class=\"btn\" onclick=\"closeModal('vlessModal')\">取消</button>\n        <button class=\"btn btn-primary\" id=\"btnConfirmImport\">导入选中节点</button>\n        <button class=\"btn btn-primary hidden\" id=\"btnSaveVless\">保存 VLESS 节点</button>\n      </div>\n    </div>\n  </div>\n\n  <!-- 订阅组管理弹窗 -->\n  <div class=\"modal-backdrop hidden\" id=\"subsModal\">\n    <div class=\"modal modal-lg\">\n      <div class=\"modal-head\">\n        <h2>订阅组管理</h2>\n        <button class=\"btn btn-sm\" onclick=\"closeModal('subsModal')\">✕</button>\n      </div>\n      <div class=\"modal-body\">\n        <div class=\"sub-editor\">\n          <input type=\"hidden\" id=\"subEditId\" />\n          <div class=\"form-grid\">\n            <div class=\"form-field\">\n              <label for=\"subEditName\">订阅组名称</label>\n              <input class=\"input\" id=\"subEditName\" placeholder=\"例如：主用机场 / 自建订阅\" />\n            </div>\n            <div class=\"form-field\">\n              <label for=\"subEditUrl\">订阅链接 (Clash YAML / Base64 / 明文)</label>\n              <input class=\"input mono\" id=\"subEditUrl\" placeholder=\"https://example.com/sub?token=...\" />\n            </div>\n          </div>\n          <div style=\"display:flex;align-items:center;gap:8px;flex-wrap:wrap;margin-top:12px\">\n            <button class=\"btn btn-primary btn-sm\" id=\"btnSaveAndSyncSub\">保存并立即更新节点</button>\n            <button class=\"btn btn-sm\" id=\"btnSaveSubOnly\">仅保存</button>\n            <button class=\"btn btn-sm hidden\" id=\"btnCancelEditSub\">取消编辑</button>\n            <span class=\"muted\" style=\"margin-left:auto\">更新订阅时会自动保留未变动节点的历史测速结果</span>\n          </div>\n        </div>\n\n        <div class=\"sub-list-head\">\n          <span>已保存的订阅组 (<span id=\"subsCount\">0</span>)</span>\n          <button class=\"btn btn-sm\" id=\"btnSyncAllSubs\">一键更新全部订阅</button>\n        </div>\n        <div id=\"subsList\" class=\"sub-list\"></div>\n      </div>\n      <div class=\"modal-foot\">\n        <button class=\"btn\" onclick=\"closeModal('subsModal')\">关闭</button>\n      </div>\n    </div>\n  </div>\n\n  <!-- 落地 IP 深度体检弹窗 (ipok.io) -->\n  <div class=\"modal-backdrop hidden\" id=\"ipDetailModal\">\n    <div class=\"modal modal-lg\">\n      <div class=\"modal-head\">\n        <div style=\"display:flex;align-items:center;gap:10px;min-width:0;flex-wrap:wrap\">\n          <h2>IP 深度体检</h2>\n          <span class=\"chip mono\" id=\"ipDetailBadge\">--</span>\n        </div>\n        <div class=\"quick-ip-row\">\n          <input class=\"input mono\" id=\"quickIpInput\" placeholder=\"输入任意公网 IP 查询...\" style=\"height:29px;width:165px;font-size:12px\" />\n          <button class=\"btn btn-sm btn-primary\" id=\"btnQuickIpGo\">查询</button>\n          <button class=\"btn btn-sm\" onclick=\"closeModal('ipDetailModal')\">✕</button>\n        </div>\n      </div>\n      <div class=\"modal-body\" id=\"ipDetailBody\">\n        <div class=\"empty-state\" style=\"padding:32px\">输入公网 IP 或点击节点行上的“IP 详情”即可查看风控与解锁报告。</div>\n      </div>\n      <div class=\"modal-foot\">\n        <span class=\"muted\" id=\"ipDetailQuota\" style=\"margin-right:auto\">数据来源：ipok.io</span>\n        <button class=\"btn btn-sm\" id=\"btnRefreshIpDetail\">强制刷新</button>\n        <button class=\"btn\" onclick=\"closeModal('ipDetailModal')\">关闭</button>\n      </div>\n    </div>\n  </div>\n\n  <!-- 导出节点弹窗 -->\n  <div class=\"modal-backdrop hidden\" id=\"exportModal\">\n    <div class=\"modal modal-lg\">\n      <div class=\"modal-head\">\n        <h2>导出可用 VLESS 节点</h2>\n        <button class=\"btn btn-sm\" onclick=\"closeModal('exportModal')\">✕</button>\n      </div>\n      <div class=\"modal-body\">\n        <div class=\"form-grid\" style=\"margin-bottom:12px\">\n          <div class=\"form-field\">\n            <label for=\"exportScope\">导出范围</label>\n            <select class=\"select\" id=\"exportScope\">\n              <option value=\"online\">仅在线 VLESS 节点（推荐）</option>\n              <option value=\"filtered\">当前筛选列表中的 VLESS 节点</option>\n              <option value=\"selected\">已勾选的 VLESS 节点</option>\n              <option value=\"all\">全部 VLESS 节点</option>\n            </select>\n          </div>\n          <div class=\"form-field\">\n            <label for=\"exportFormat\">导出格式</label>\n            <select class=\"select\" id=\"exportFormat\">\n              <option value=\"uri\">标准 vless:// 链接列表（v2rayN / Shadowrocket）</option>\n              <option value=\"base64\">Base64 订阅内容</option>\n              <option value=\"clash\">Clash / Mihomo YAML (proxies:)</option>\n            </select>\n          </div>\n        </div>\n        <div style=\"display:flex;align-items:center;justify-content:space-between;margin-bottom:6px\">\n          <span class=\"muted\" id=\"exportCountHint\">共 0 个节点</span>\n          <label class=\"checkbox-row\" style=\"font-size:12px\"><input type=\"checkbox\" id=\"exportSortLatency\" checked /> 按延迟由低到高排序</label>\n        </div>\n        <textarea class=\"textarea\" id=\"exportOutput\" rows=\"10\" readonly placeholder=\"暂无可导出的 VLESS 节点...\"></textarea>\n      </div>\n      <div class=\"modal-foot\">\n        <button class=\"btn\" onclick=\"closeModal('exportModal')\">关闭</button>\n        <button class=\"btn\" id=\"btnDownloadExport\">下载文件</button>\n        <button class=\"btn btn-primary\" id=\"btnCopyExport\">一键复制</button>\n      </div>\n    </div>\n  </div>\n\n  <!-- 内置确认弹窗（替代浏览器原生 confirm，彻底兼容各类容器/移动端） -->\n  <div class=\"modal-backdrop hidden\" id=\"confirmModal\" style=\"z-index:150\">\n    <div class=\"modal\" style=\"max-width:420px\">\n      <div class=\"modal-head\">\n        <h2 id=\"confirmTitle\">确认操作</h2>\n        <button class=\"btn btn-sm\" id=\"btnConfirmClose\">✕</button>\n      </div>\n      <div class=\"modal-body\">\n        <div id=\"confirmMessage\" style=\"font-size:13.5px;color:var(--text-secondary)\"></div>\n        <label id=\"confirmCheckWrap\" class=\"checkbox-row hidden\" style=\"margin-top:12px\">\n          <input type=\"checkbox\" id=\"confirmCheckInput\" />\n          <span id=\"confirmCheckLabel\"></span>\n        </label>\n      </div>\n      <div class=\"modal-foot\">\n        <button class=\"btn\" id=\"btnConfirmCancel\">取消</button>\n        <button class=\"btn btn-danger\" id=\"btnConfirmOk\">确认</button>\n      </div>\n    </div>\n  </div>\n\n  <!-- 系统设置弹窗（全量 KV 持久化，无需配置敏感环境变量） -->\n  <div class=\"modal-backdrop hidden\" id=\"settingsModal\">\n    <div class=\"modal modal-lg\">\n      <div class=\"modal-head\">\n        <h2>系统设置（后台直配 · 全量持久化）</h2>\n        <button class=\"btn btn-sm\" onclick=\"closeModal('settingsModal')\">✕</button>\n      </div>\n      <div class=\"modal-body\">\n        <div class=\"tabs\" id=\"settingsTabs\">\n          <button class=\"tab-btn active\" data-stab=\"network\">检测与 ProxyIP 路由</button>\n          <button class=\"tab-btn\" data-stab=\"appearance\">站点与外观</button>\n          <button class=\"tab-btn\" data-stab=\"access\">权限与隐私</button>\n          <button class=\"tab-btn\" data-stab=\"admin\">账号与备份</button>\n        </div>\n\n        <!-- Tab 1: 检测与 ProxyIP 路由 -->\n        <div id=\"stab-network\">\n          <div class=\"form-grid\">\n            <div class=\"form-field\">\n              <label for=\"setTimeout\">单节点超时时间（秒，3-20）</label>\n              <input class=\"input mono\" id=\"setTimeout\" type=\"number\" min=\"3\" max=\"20\" value=\"8\" />\n            </div>\n            <div class=\"form-field\">\n              <label for=\"setConcurrency\">一键测试并发数（1-8）</label>\n              <input class=\"input mono\" id=\"setConcurrency\" type=\"number\" min=\"1\" max=\"8\" value=\"4\" />\n            </div>\n            <div class=\"form-field\">\n              <label for=\"setExitProvider\">优先落地 IP 检测接口</label>\n              <select class=\"select\" id=\"setExitProvider\">\n                <option value=\"auto\">自动轮询（ip-api -> ipify -> cf-trace）</option>\n                <option value=\"ip-api\">ip-api.com（含中文归属地与 ISP）</option>\n                <option value=\"ipify\">api.ipify.org（兼容性极高）</option>\n                <option value=\"cf-trace\">1.1.1.1/cdn-cgi/trace（极速低延迟）</option>\n                <option value=\"custom\">优先自定义 HTTP 接口</option>\n              </select>\n            </div>\n            <div class=\"form-field\">\n              <label for=\"setCustomExitUrl\">自定义落地 IP 检测 URL（可选，HTTP）</label>\n              <input class=\"input mono\" id=\"setCustomExitUrl\" placeholder=\"例如 http://ifconfig.me/ip\" />\n            </div>\n            <div class=\"form-field full\">\n              <label for=\"setIpokApiTpl\">IP 深度体检 API 模板（{ip} 为占位符）</label>\n              <input class=\"input mono\" id=\"setIpokApiTpl\" placeholder=\"https://ipok.io/api/ip?ip={ip}\" />\n            </div>\n            <div class=\"form-field full\">\n              <label class=\"checkbox-row\"><input type=\"checkbox\" id=\"setAutoIpok\" /> 测出落地 IP 后自动调用 IP 体检接口（注意每日免费配额；关闭时可随时点“IP 详情”按需查询）</label>\n            </div>\n\n            <!-- CF 边缘专属：全 KV ProxyIP / 出站路由（零环境变量） -->\n            <div class=\"form-field full hidden\" id=\"cfRouteSettings\">\n              <label for=\"setOutboundRoute\">ProxyIP / 出站路由（存入 KV，无需环境变量！直接导入任意 ProxyIP：TXT 域名自动补 :443、IP:端口、.tp端口、逗号多地址、socks5://、http://）</label>\n              <div style=\"display:flex;gap:8px\">\n                <input class=\"input mono\" id=\"setOutboundRoute\" style=\"flex:1\" placeholder=\"直接填入 ProxyIP：如 TXT域名(自动补:443)、1.2.3.4:443、.tp443、socks5://user:pass@ip:port\" />\n                <button class=\"btn\" id=\"btnTestRoute\" type=\"button\">测试解析</button>\n              </div>\n              <div class=\"info-box\" id=\"cfRoutePreview\" style=\"margin-top:6px\">未配置 ProxyIP / 出站路由（非 CF 普通服务器始终直连；需测试 CF 托管站点或同源节点时直接在此填入 ProxyIP 并保存，无需配置任何环境变量）</div>\n              <label class=\"checkbox-row\" style=\"margin-top:6px\"><input type=\"checkbox\" id=\"setForceProxy\" /> 仅对 SOCKS5 / HTTP 正向代理生效：强制所有目标走代理（ProxyIP 始终智能分流，仅访问 CF 目标时启用）</label>\n            </div>\n            <div class=\"form-field hidden\" id=\"cfDohWrap\">\n              <label for=\"setDohProvider\">DNS / TXT 解析 DoH 上游</label>\n              <select class=\"select\" id=\"setDohProvider\">\n                <option value=\"auto\">自动轮询（1.1.1.1 -> Cloudflare -> Google）</option>\n                <option value=\"cloudflare\">Cloudflare DoH</option>\n                <option value=\"google\">Google DNS DoH</option>\n                <option value=\"custom\">自定义 DoH 地址</option>\n              </select>\n            </div>\n            <div class=\"form-field hidden\" id=\"cfCustomDohWrap\">\n              <label for=\"setCustomDohUrl\">自定义 DoH URL（JSON 格式，可选）</label>\n              <input class=\"input mono\" id=\"setCustomDohUrl\" placeholder=\"https://dns.alidns.com/resolve\" />\n            </div>\n            <div class=\"form-field hidden\" id=\"cfRelaySettings\">\n              <label for=\"setRelayUrl\">外部 Reality/gRPC 检测中继地址（可选）</label>\n              <input class=\"input mono\" id=\"setRelayUrl\" placeholder=\"https://your-vps.com/index.php?api=test\" />\n            </div>\n            <div class=\"form-field hidden\" id=\"cfRelayTokenWrap\">\n              <label for=\"setCfRelayToken\">外部中继 API Token</label>\n              <input class=\"input mono\" id=\"setCfRelayToken\" placeholder=\"与 PHP 端设置的 Token 一致\" />\n            </div>\n\n            <!-- PHP 专属 -->\n            <div class=\"form-field full\" id=\"phpEngineSettings\">\n              <label for=\"setXrayPath\">本地 Xray / Sing-box 可执行文件路径（可选，用于实测 Reality / gRPC 落地 IP）</label>\n              <input class=\"input mono\" id=\"setXrayPath\" placeholder=\"留空自动探测 ./xray、/usr/local/bin/xray、/usr/local/bin/sing-box\" />\n            </div>\n            <div class=\"form-field full\" id=\"phpRelayTokenWrap\">\n              <label for=\"setRelayApiToken\">对外提供中继测试 API Token（可选，供 CF 版转发 Reality 检测）</label>\n              <input class=\"input mono\" id=\"setRelayApiToken\" placeholder=\"自定义强随机字符串，留空关闭\" />\n            </div>\n          </div>\n        </div>\n\n        <!-- Tab 2: 站点与外观 -->\n        <div id=\"stab-appearance\" class=\"hidden\">\n          <div class=\"form-grid\">\n            <div class=\"form-field\">\n              <label for=\"setSiteTitle\">站点标题</label>\n              <input class=\"input\" id=\"setSiteTitle\" />\n            </div>\n            <div class=\"form-field\">\n              <label for=\"setDefaultTheme\">访客默认主题</label>\n              <select class=\"select\" id=\"setDefaultTheme\">\n                <option value=\"system\">跟随系统自动切换</option>\n                <option value=\"light\">浅色主题</option>\n                <option value=\"dark\">深色主题</option>\n              </select>\n            </div>\n            <div class=\"form-field full\">\n              <label for=\"setSiteSub\">站点副标题</label>\n              <input class=\"input\" id=\"setSiteSub\" />\n            </div>\n            <div class=\"form-field full\">\n              <label for=\"setFooterText\">自定义页脚说明（留空使用默认提示）</label>\n              <input class=\"input\" id=\"setFooterText\" placeholder=\"例如：仅供个人网络连通性自测使用\" />\n            </div>\n            <div class=\"form-field full\">\n              <label class=\"checkbox-row\"><input type=\"checkbox\" id=\"setHideEngineBadge\" /> 隐藏标题旁的运行环境标签（更低调简洁）</label>\n            </div>\n          </div>\n        </div>\n\n        <!-- Tab 3: 权限与隐私 -->\n        <div id=\"stab-access\" class=\"hidden\">\n          <div class=\"form-grid\">\n            <div class=\"form-field full\" style=\"gap:10px\">\n              <label class=\"checkbox-row\"><input type=\"checkbox\" id=\"setPublicView\" /> 允许未登录游客查看节点列表与检测结果（节点 UUID、订阅链接与路由配置永远隐藏）</label>\n              <label class=\"checkbox-row\"><input type=\"checkbox\" id=\"setAllowGuestTest\" /> 允许未登录游客点击“一键测试”与“IP 详情 / 查 IP”</label>\n              <label class=\"checkbox-row\"><input type=\"checkbox\" id=\"setMaskEntrance\" /> 对游客隐藏入口地址中间段</label>\n              <label class=\"checkbox-row\"><input type=\"checkbox\" id=\"setMaskExitIp\" /> 对游客隐藏落地 IP 后两段</label>\n            </div>\n          </div>\n        </div>\n\n        <!-- Tab 4: 账号与备份 -->\n        <div id=\"stab-admin\" class=\"hidden\">\n          <div class=\"form-grid\" style=\"margin-bottom:16px\">\n            <div class=\"form-field\">\n              <label for=\"setNewUser\">修改管理员账号（留空不变，直接存 KV）</label>\n              <input class=\"input\" id=\"setNewUser\" placeholder=\"admin\" />\n            </div>\n            <div class=\"form-field\">\n              <label for=\"setNewPass\">修改管理员密码（至少6位，留空不变）</label>\n              <input class=\"input\" id=\"setNewPass\" type=\"password\" placeholder=\"输入新密码\" />\n            </div>\n          </div>\n\n          <div class=\"info-box\" style=\"margin-bottom:12px\">\n            <div style=\"font-weight:600;color:var(--text);margin-bottom:6px\">全量配置备份与迁移（KV / 本地数据通用）</div>\n            <p style=\"margin:0 0 10px\">导出的 JSON 包含所有系统设置、出站路由、订阅组与节点列表（不含管理员密码哈希），重装项目或更换账号时可一键还原。</p>\n            <div style=\"display:flex;gap:8px;flex-wrap:wrap;align-items:center\">\n              <button class=\"btn btn-sm\" id=\"btnExportBackup\" type=\"button\">导出备份 JSON</button>\n              <button class=\"btn btn-sm\" id=\"btnImportBackupReplace\" type=\"button\">覆盖导入备份</button>\n              <button class=\"btn btn-sm\" id=\"btnImportBackupMerge\" type=\"button\">合并导入备份</button>\n              <input type=\"file\" id=\"backupFileInput\" accept=\".json,application/json\" class=\"hidden\" />\n            </div>\n          </div>\n\n          <div class=\"info-box\">\n            <div style=\"font-weight:600;color:var(--text);margin-bottom:6px\">数据维护</div>\n            <div style=\"display:flex;gap:8px;flex-wrap:wrap\">\n              <button class=\"btn btn-sm btn-danger\" id=\"btnClearResults\" type=\"button\">清空全部测速与历史记录</button>\n            </div>\n          </div>\n        </div>\n      </div>\n      <div class=\"modal-foot\">\n        <button class=\"btn\" onclick=\"closeModal('settingsModal')\">取消</button>\n        <button class=\"btn btn-primary\" id=\"btnSaveSettings\">保存设置</button>\n      </div>\n    </div>\n  </div>\n\n  <div class=\"toast-box\" id=\"toastBox\"></div>\n\n  <script>\n    const state = {\n      engine: 'php',\n      authenticated: false,\n      canView: true,\n      capabilities: {},\n      settings: {},\n      items: [],\n      subscriptions: [],\n      filter: 'all',\n      subFilter: 'all',\n      countryFilter: 'all',\n      search: '',\n      sort: 'default',\n      selectedIds: new Set(),\n      testingIds: new Set(),\n      batchRunning: false,\n      batchCancel: false,\n      parsedPreview: [],\n      ipDetailCtx: { itemId: '', ip: '' },\n      backupImportMode: 'replace',\n    };\n\n    const $ = (id) => document.getElementById(id);\n\n    function apiUrl(action) {\n      return `?api=${encodeURIComponent(action)}`;\n    }\n\n    async function apiCall(action, method = 'GET', body = null) {\n      const opts = { method, credentials: 'same-origin', headers: {} };\n      if (body !== null) {\n        opts.headers['Content-Type'] = 'application/json';\n        opts.body = JSON.stringify(body);\n      }\n      const res = await fetch(apiUrl(action), opts);\n      const data = await res.json().catch(() => ({ ok: false, error: `HTTP ${res.status}` }));\n      if (!res.ok && data.ok !== false) {\n        return { ok: false, error: data.error || `HTTP ${res.status}` };\n      }\n      return data;\n    }\n\n    function toast(msg) {\n      const el = document.createElement('div');\n      el.className = 'toast';\n      el.textContent = msg;\n      $('toastBox').appendChild(el);\n      setTimeout(() => el.remove(), 3200);\n    }\n\n    function esc(s) {\n      return String(s ?? '').replace(/[&<>\"']/g, (c) => ({\n        '&': '&amp;', '<': '&lt;', '>': '&gt;', '\"': '&quot;', \"'\": '&#39;'\n      }[c]));\n    }\n\n    function countryFlag(code) {\n      if (!code || code.length !== 2 || !/^[A-Za-z]{2}$/.test(code)) return '🌐';\n      return String.fromCodePoint(...code.toUpperCase().split('').map((c) => 127397 + c.charCodeAt(0)));\n    }\n\n    function formatTime(ts) {\n      if (!ts) return '未测试';\n      const d = new Date(ts * 1000);\n      const pad = (n) => String(n).padStart(2, '0');\n      return `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;\n    }\n\n    function formatDateTime(ts) {\n      if (!ts) return '尚未更新';\n      const d = new Date(ts * 1000);\n      const pad = (n) => String(n).padStart(2, '0');\n      return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}`;\n    }\n\n    function copyText(text, customToast = '') {\n      if (!text) return;\n      navigator.clipboard?.writeText(text)\n        .then(() => toast(customToast || `已复制: ${text.length > 48 ? text.slice(0, 48) + '...' : text}`))\n        .catch(() => toast('复制失败'));\n    }\n\n    function openModal(id) { $(id).classList.remove('hidden'); }\n    function closeModal(id) { $(id).classList.add('hidden'); }\n\n    // ------------------------------------------------------------------------\n    // 内置确认弹窗（不依赖浏览器 window.confirm）\n    // ------------------------------------------------------------------------\n    function showConfirm({\n      title = '确认操作',\n      message = '',\n      confirmText = '确认',\n      danger = true,\n      checkboxLabel = '',\n      checkboxDefault = false,\n    }) {\n      return new Promise((resolve) => {\n        $('confirmTitle').textContent = title;\n        $('confirmMessage').textContent = message;\n        const okBtn = $('btnConfirmOk');\n        okBtn.textContent = confirmText;\n        okBtn.className = danger ? 'btn btn-danger' : 'btn btn-primary';\n        const chkWrap = $('confirmCheckWrap');\n        const chkInput = $('confirmCheckInput');\n        if (checkboxLabel) {\n          $('confirmCheckLabel').textContent = checkboxLabel;\n          chkInput.checked = !!checkboxDefault;\n          chkWrap.classList.remove('hidden');\n        } else {\n          chkWrap.classList.add('hidden');\n        }\n        openModal('confirmModal');\n\n        const cleanup = (confirmed) => {\n          closeModal('confirmModal');\n          okBtn.onclick = null;\n          $('btnConfirmCancel').onclick = null;\n          $('btnConfirmClose').onclick = null;\n          resolve({ confirmed, checked: chkInput.checked });\n        };\n        okBtn.onclick = () => cleanup(true);\n        $('btnConfirmCancel').onclick = () => cleanup(false);\n        $('btnConfirmClose').onclick = () => cleanup(false);\n      });\n    }\n\n    // 写操作返回权威数据后直接更新本地状态，避免 KV 最终一致性导致的延迟读回滚\n    function applyAuthoritativeState(res) {\n      if (Array.isArray(res.items)) state.items = res.items;\n      if (Array.isArray(res.subscriptions)) state.subscriptions = res.subscriptions;\n      const validIds = new Set(state.items.map((x) => x.id));\n      for (const id of [...state.selectedIds]) {\n        if (!validIds.has(id)) state.selectedIds.delete(id);\n      }\n      if (state.subFilter !== 'all' && state.subFilter !== 'none') {\n        if (!state.subscriptions.some((s) => s.id === state.subFilter)) {\n          state.subFilter = 'all';\n        }\n      }\n      renderAll();\n    }\n\n    // ------------------------------------------------------------------------\n    // 主题切换（支持后台自定义默认主题 + 访客本地记忆）\n    // ------------------------------------------------------------------------\n    function applyTheme(serverDefault = 'system') {\n      const saved = localStorage.getItem('netprobe_theme');\n      if (saved === 'dark' || saved === 'light') {\n        document.documentElement.dataset.theme = saved;\n        return;\n      }\n      if (serverDefault === 'dark' || serverDefault === 'light') {\n        document.documentElement.dataset.theme = serverDefault;\n        return;\n      }\n      const preferDark = window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches;\n      document.documentElement.dataset.theme = preferDark ? 'dark' : 'light';\n    }\n    $('btnTheme').addEventListener('click', () => {\n      const next = document.documentElement.dataset.theme === 'dark' ? 'light' : 'dark';\n      document.documentElement.dataset.theme = next;\n      localStorage.setItem('netprobe_theme', next);\n    });\n\n    // ------------------------------------------------------------------------\n    // 初始化加载\n    // ------------------------------------------------------------------------\n    async function loadInit() {\n      const res = await apiCall('init');\n      if (!res.ok) {\n        toast(res.error || '初始化加载失败');\n        return;\n      }\n      state.engine = res.engine || 'php';\n      state.authenticated = !!res.authenticated;\n      state.canView = res.canView !== false;\n      state.capabilities = res.capabilities || {};\n      state.settings = res.settings || {};\n      state.items = Array.isArray(res.items) ? res.items : [];\n      state.subscriptions = Array.isArray(res.subscriptions) ? res.subscriptions : [];\n      if (!state.authenticated) state.selectedIds.clear();\n\n      applyTheme(state.settings.defaultTheme || 'system');\n\n      $('siteTitle').textContent = state.settings.siteTitle || 'NetProbe 节点检测';\n      $('siteSubtitle').textContent = state.settings.siteSubtitle || '服务器与 VLESS 节点连通性及落地 IP 一键测试';\n      document.title = $('siteTitle').textContent;\n      $('customFooterText').textContent = state.settings.footerText\n        || '提示：点击任意 IP 可复制到剪贴板；支持 Clash / v2rayN / Shadowrocket 链接导入与导出';\n\n      const isCfEngine = state.engine === 'cf-worker' || state.engine === 'cf-pages';\n      $('engineBadge').textContent = isCfEngine ? 'CLOUDFLARE EDGE' : `PHP ${res.phpVersion || ''}`.trim();\n      $('engineBadge').classList.toggle('hidden', !!state.settings.hideEngineBadge);\n\n      // 按钮权限可见性\n      const canQueryIp = state.authenticated || !!state.settings.allowGuestTest;\n      $('btnQuickIp').classList.toggle('hidden', !canQueryIp);\n      $('btnAddServer').classList.toggle('hidden', !state.authenticated);\n      $('btnImportVless').classList.toggle('hidden', !state.authenticated);\n      $('btnSubs').classList.toggle('hidden', !state.authenticated);\n      $('btnExportNodes').classList.toggle('hidden', !state.authenticated);\n      $('btnSettings').classList.toggle('hidden', !state.authenticated);\n      $('btnCleanOffline').classList.toggle('hidden', !state.authenticated);\n      $('btnDedupNodes').classList.toggle('hidden', !state.authenticated);\n      $('btnAuth').textContent = state.authenticated ? '退出登录' : '管理员登录';\n\n      // 默认密码提示\n      $('defaultPassBanner').classList.toggle('hidden', !(state.authenticated && state.settings.isDefaultPass));\n\n      // 环境提示（如 KV 未绑定 / 目录不可写）\n      const envMsgs = [];\n      if (isCfEngine && state.capabilities.kvBound === false) {\n        envMsgs.push('未检测到 PROBE_KV 命名空间绑定：当前为临时模式，请在 Cloudflare 项目绑定中仅需绑定 KV 变量名 PROBE_KV 即可（无需配置任何环境变量）。');\n      }\n      if (state.engine === 'php' && state.capabilities.storageWritable === false) {\n        envMsgs.push('当前 PHP 目录不可写，无法保存节点配置，请为所在目录赋予写权限。');\n      }\n      if (envMsgs.length > 0) {\n        $('envBannerText').textContent = envMsgs.join(' ');\n        $('envBanner').classList.remove('hidden');\n      } else {\n        $('envBanner').classList.add('hidden');\n      }\n\n      // 引擎能力脚注\n      if (state.engine === 'php') {\n        const coreInfo = state.capabilities.xrayAvailable\n          ? `已检测到本地 ${state.capabilities.xrayBinary} 核心（支持 Reality / gRPC / Vision 实测落地 IP）`\n          : '纯 PHP 原生模式（支持 VLESS TCP/WS/HTTPUpgrade 实测落地 IP；放入 xray/sing-box 可扩展 Reality 落地实测）';\n        $('capabilityFooter').textContent = `引擎: PHP 单文件 · ${coreInfo}`;\n      } else {\n        const txtBadge = state.capabilities.routeTxtCount > 0\n          ? ` · TXT 解析 ${state.capabilities.routeTxtCount} 节点`\n          : '';\n        const routeInfo = state.capabilities.routeConfigured\n          ? `已启用边缘出站路由(${(state.capabilities.routeMode || 'relay').toUpperCase()}${txtBadge} · 全量 KV 存储 · 仅 CF 目标分流)`\n          : '未配置边缘出站路由（可在后台设置中直接配置，无需环境变量）';\n        const relayInfo = state.capabilities.relayConfigured\n          ? '已配置外部中继'\n          : '内置纯JS TLS 1.3 + 原生 VLESS 实测落地 IP';\n        $('capabilityFooter').textContent = `引擎: Cloudflare Edge · ${routeInfo} · ${relayInfo}`;\n      }\n\n      renderAll();\n    }\n\n    // ------------------------------------------------------------------------\n    // 渲染统计、订阅/地区筛选器、批量栏与主表格\n    // ------------------------------------------------------------------------\n    function renderSubFilter() {\n      const sel = $('subFilterSelect');\n      const ungroupedCount = state.items.filter((x) => !x.subId).length;\n      const counts = {};\n      for (const it of state.items) {\n        if (it.subId) counts[it.subId] = (counts[it.subId] || 0) + 1;\n      }\n      const opts = [\n        `<option value=\"all\">全部订阅组 (${state.items.length})</option>`,\n        `<option value=\"none\">手动 / 未分组 (${ungroupedCount})</option>`,\n        ...state.subscriptions.map((s) => `<option value=\"${esc(s.id)}\">${esc(s.name)} (${counts[s.id] ?? s.nodeCount ?? 0})</option>`),\n      ];\n      sel.innerHTML = opts.join('');\n      sel.value = state.subFilter;\n      if (sel.value !== state.subFilter) {\n        state.subFilter = 'all';\n        sel.value = 'all';\n      }\n    }\n\n    function renderCountryFilter() {\n      const sel = $('countryFilterSelect');\n      const map = new Map();\n      for (const it of state.items) {\n        const cc = String(it.lastResult?.geo?.countryCode || '').toUpperCase();\n        const cname = String(it.lastResult?.geo?.country || cc);\n        if (!cc) continue;\n        const cur = map.get(cc) || { code: cc, name: cname, count: 0 };\n        cur.count++;\n        map.set(cc, cur);\n      }\n      const sorted = [...map.values()].sort((a, b) => b.count - a.count);\n      const opts = [\n        `<option value=\"all\">全部地区</option>`,\n        ...sorted.map((c) => `<option value=\"${esc(c.code)}\">${countryFlag(c.code)} ${esc(c.name)} (${c.count})</option>`),\n      ];\n      sel.innerHTML = opts.join('');\n      sel.value = state.countryFilter;\n      if (sel.value !== state.countryFilter) {\n        state.countryFilter = 'all';\n        sel.value = 'all';\n      }\n    }\n\n    function renderBatchBar(filteredList) {\n      const thChk = $('thSelectAll');\n      thChk.classList.toggle('hidden', !state.authenticated);\n      const bar = $('batchBar');\n      if (!state.authenticated || state.selectedIds.size === 0) {\n        bar.classList.add('hidden');\n      } else {\n        $('batchCount').textContent = state.selectedIds.size;\n        bar.classList.remove('hidden');\n      }\n      const chkAll = $('chkSelectAll');\n      if (state.authenticated && filteredList.length > 0) {\n        const selectedInView = filteredList.filter((x) => state.selectedIds.has(x.id)).length;\n        chkAll.checked = selectedInView === filteredList.length;\n        chkAll.indeterminate = selectedInView > 0 && selectedInView < filteredList.length;\n      } else {\n        chkAll.checked = false;\n        chkAll.indeterminate = false;\n      }\n    }\n\n    function renderStats() {\n      const items = state.items;\n      const servers = items.filter((i) => i.kind === 'server').length;\n      const vless = items.length - servers;\n      let online = 0, partial = 0, offline = 0, untested = 0, tunnelOk = 0, sumMs = 0, msCount = 0, lastTs = 0;\n      const uniqueExitIps = new Set();\n\n      for (const it of items) {\n        const r = it.lastResult;\n        if (!r) { untested++; continue; }\n        if (r.testedAt > lastTs) lastTs = r.testedAt;\n        if (r.status === 'online') {\n          online++;\n          if (r.latencyMs > 0) { sumMs += r.latencyMs; msCount++; }\n        } else if (r.status === 'partial') {\n          partial++;\n        } else {\n          offline++;\n        }\n        if (r.status === 'online' && r.exitIp && (r.exitType === 'tunnel' || r.exitType === 'direct')) {\n          tunnelOk++;\n          uniqueExitIps.add(r.exitIp);\n        }\n      }\n\n      $('statTotal').textContent = items.length;\n      $('statSplit').textContent = `${servers} 服务器 · ${vless} VLESS`;\n      $('statOnline').textContent = online;\n      $('statPartial').textContent = `${partial} 仅握手`;\n      $('statOffline').textContent = offline;\n      $('statUntested').textContent = `${untested} 未检测`;\n      $('statAvgMs').textContent = msCount > 0 ? `${Math.round(sumMs / msCount)} ms` : '--';\n      $('statTunnel').textContent = tunnelOk;\n      $('statLastRun').textContent = `${uniqueExitIps.size} 独立 IP · ${lastTs ? formatTime(lastTs) : '尚未运行'}`;\n    }\n\n    function getFilteredItems() {\n      const q = state.search.trim().toLowerCase();\n      let list = state.items.filter((it) => {\n        if (state.filter === 'server' && it.kind !== 'server') return false;\n        if (state.filter === 'vless' && it.kind !== 'vless') return false;\n        if (state.filter === 'online' && it.lastResult?.status !== 'online') return false;\n        if (state.filter === 'offline' && (!it.lastResult || it.lastResult.status === 'online')) return false;\n        if (state.subFilter === 'none' && it.subId) return false;\n        if (state.subFilter !== 'all' && state.subFilter !== 'none' && it.subId !== state.subFilter) return false;\n        if (state.countryFilter !== 'all') {\n          const cc = String(it.lastResult?.geo?.countryCode || '').toUpperCase();\n          if (cc !== state.countryFilter) return false;\n        }\n        if (q) {\n          const hay = [\n            it.name, it.host, it.tag, it.subName, it.remark,\n            it.lastResult?.exitIp, it.lastResult?.geo?.country,\n            it.lastResult?.geo?.city, it.lastResult?.geo?.isp, it.lastResult?.geo?.asn,\n          ].filter(Boolean).join(' ').toLowerCase();\n          if (!hay.includes(q)) return false;\n        }\n        return true;\n      });\n\n      if (state.sort === 'latency') {\n        list = [...list].sort((a, b) => {\n          const la = a.lastResult?.status === 'online' ? (a.lastResult.latencyMs || 99999) : 999999;\n          const lb = b.lastResult?.status === 'online' ? (b.lastResult.latencyMs || 99999) : 999999;\n          return la - lb;\n        });\n      } else if (state.sort === 'status') {\n        const rank = { online: 0, partial: 1, offline: 2 };\n        list = [...list].sort((a, b) => (rank[a.lastResult?.status] ?? 3) - (rank[b.lastResult?.status] ?? 3));\n      } else if (state.sort === 'risk') {\n        list = [...list].sort((a, b) => {\n          const ra = a.lastResult?.ipokSummary?.risk ?? 999;\n          const rb = b.lastResult?.ipokSummary?.risk ?? 999;\n          return ra - rb;\n        });\n      }\n      return list;\n    }\n\n    function renderIpokMiniChips(summary) {\n      if (!summary) return '';\n      const chips = [];\n      if (summary.risk !== null && summary.risk !== undefined) {\n        const r = Number(summary.risk);\n        const cls = r <= 20 ? 'chip-ok' : (r <= 50 ? 'chip-warn' : 'chip-err');\n        chips.push(`<span class=\"chip ${cls}\">风险 ${r}</span>`);\n      }\n      const typeLabel = [summary.nativeType, summary.ipType || summary.usageType].filter(Boolean).join(' · ');\n      if (typeLabel) {\n        chips.push(`<span class=\"chip\">${esc(typeLabel)}</span>`);\n      }\n      if (summary.aiTotal > 0) {\n        const cls = summary.aiOk === summary.aiTotal ? 'chip-ok' : (summary.aiOk > 0 ? 'chip-warn' : 'chip-err');\n        chips.push(`<span class=\"chip ${cls}\">AI ${summary.aiOk}/${summary.aiTotal}</span>`);\n      }\n      if (summary.mediaTotal > 0) {\n        chips.push(`<span class=\"chip\">流媒体 ${summary.mediaOk}/${summary.mediaTotal}</span>`);\n      }\n      return chips.length ? `<div class=\"ipok-mini-row\">${chips.join('')}</div>` : '';\n    }\n\n    function renderSparkline(history) {\n      if (!Array.isArray(history) || history.length < 2) return '';\n      const recent = history.slice(-8);\n      const maxMs = Math.max(150, ...recent.map((h) => Number(h.m || 0)));\n      const okCnt = recent.filter((h) => h.s === 'online').length;\n      const pct = Math.round((okCnt / recent.length) * 100);\n      const bars = recent.map((h) => {\n        const pctH = h.s === 'offline' ? 28 : Math.max(32, Math.min(100, Math.round((Number(h.m || 50) / maxMs) * 100)));\n        const tip = `${formatTime(h.t)} · ${h.s === 'offline' ? '离线' : `${h.m}ms`}`;\n        return `<span class=\"spark-bar ${esc(h.s || 'offline')}\" style=\"height:${pctH}%\" title=\"${esc(tip)}\"></span>`;\n      }).join('');\n      return `<div><span class=\"spark-wrap\">${bars}</span><span class=\"spark-rate\">${pct}%</span></div>`;\n    }\n\n    function renderTable() {\n      const tbody = $('nodeTableBody');\n      const colSpan = state.authenticated ? 6 : 5;\n      if (!state.canView) {\n        renderBatchBar([]);\n        tbody.innerHTML = `<tr><td colspan=\"${colSpan}\" class=\"empty-state\">\n          <h3>当前面板已设为仅管理员可见</h3>\n          <p>请点击右上角“管理员登录”查看并测试节点。</p>\n        </td></tr>`;\n        return;\n      }\n      const list = getFilteredItems();\n      renderBatchBar(list);\n\n      if (list.length === 0) {\n        tbody.innerHTML = `<tr><td colspan=\"${colSpan}\" class=\"empty-state\">\n          <h3>${state.items.length === 0 ? '还没有添加任何服务器或 VLESS 节点' : '没有匹配筛选条件的节点'}</h3>\n          <p>${state.authenticated ? '点击右上角“+ 服务器”、“+ 导入”或“订阅组”添加节点，然后一键测试连通性与落地 IP。' : '等待管理员添加节点，或登录后进行管理。'}</p>\n        </td></tr>`;\n        return;\n      }\n\n      const canTest = state.authenticated || !!state.settings.allowGuestTest;\n      tbody.innerHTML = list.map((it) => {\n        const isTesting = state.testingIds.has(it.id);\n        const r = it.lastResult;\n        const dotCls = isTesting ? 'testing' : (r ? r.status : '');\n        const checked = state.selectedIds.has(it.id);\n\n        // 类型、订阅组与标签\n        let protoChip = '';\n        if (it.kind === 'vless') {\n          const net = (it.network || 'tcp').toUpperCase();\n          const sec = (it.security && it.security !== 'none') ? `+${it.security.toUpperCase()}` : '';\n          protoChip = `<span class=\"chip chip-vless\">VLESS · ${esc(net + sec)}</span>`;\n        } else {\n          protoChip = `<span class=\"chip\">SERVER · ${esc((it.checkType || 'tcp').toUpperCase())}</span>`;\n        }\n        const subChip = it.subId && it.subName\n          ? `<span class=\"chip chip-sub\" onclick=\"filterBySub('${esc(it.subId)}')\" title=\"点击仅看该订阅组\">订阅: ${esc(it.subName)}</span>`\n          : '';\n        const tagChip = it.tag ? `<span class=\"chip\">${esc(it.tag)}</span>` : '';\n\n        // 延迟列 + 历史趋势微图\n        let latHtml = `<span class=\"muted\">未测试</span>`;\n        if (isTesting) {\n          latHtml = `<span class=\"mono\" style=\"color:var(--accent)\"><span class=\"spin\">◌</span> 检测中...</span>`;\n        } else if (r) {\n          if (r.status === 'online') {\n            const cls = r.latencyMs <= 180 ? 'lat-fast' : (r.latencyMs <= 450 ? 'lat-mid' : 'lat-bad');\n            latHtml = `<div class=\"latency-val ${cls}\">${r.latencyMs} ms</div>\n                       <div class=\"muted\">${esc(r.method || '')} · ${formatTime(r.testedAt)}</div>`;\n          } else if (r.status === 'partial') {\n            latHtml = `<div class=\"latency-val lat-mid\">${r.latencyMs} ms</div>\n                       <div class=\"muted\">端口可达 · ${formatTime(r.testedAt)}</div>`;\n          } else {\n            latHtml = `<div class=\"latency-val lat-bad\">不可达</div>\n                       <div class=\"muted\">${formatTime(r.testedAt)}</div>`;\n          }\n          latHtml += renderSparkline(it.history);\n        }\n\n        // 落地 IP 列\n        let exitHtml = `<span class=\"muted\">--</span>`;\n        if (isTesting) {\n          exitHtml = `<span class=\"muted\">正在请求出口 IP...</span>`;\n        } else if (r) {\n          const geo = r.geo || {};\n          const flag = countryFlag(geo.countryCode);\n          const locParts = [geo.country, geo.city && geo.city !== geo.country ? geo.city : ''].filter(Boolean).join(' · ');\n          const netParts = [geo.asn, geo.isp].filter(Boolean).join(' ');\n\n          let badge = '';\n          if (r.exitIp) {\n            if (r.exitType === 'tunnel') badge = `<span class=\"chip chip-ok\">实测落地</span>`;\n            else if (r.exitType === 'direct') badge = `<span class=\"chip\">服务器 IP</span>`;\n            else if (r.exitType === 'entrance_only') badge = `<span class=\"chip chip-warn\">仅入口握手</span>`;\n          }\n\n          exitHtml = '';\n          if (r.exitIp) {\n            const detailBtn = canTest\n              ? `<button class=\"btn btn-ip-detail\" onclick=\"openIpDetail('${esc(it.id)}', '${esc(r.exitIp)}')\">IP 详情</button>`\n              : '';\n            exitHtml += `<div class=\"exit-line\">\n              <span>${flag}</span>\n              <span class=\"mono copyable\" onclick=\"copyText('${esc(r.exitIp)}')\" title=\"点击复制 IP\">${esc(r.exitIp)}</span>\n              ${badge}\n              ${detailBtn}\n            </div>`;\n          }\n          if (locParts || netParts) {\n            exitHtml += `<div class=\"geo-line\">${esc(locParts)}${locParts && netParts ? ' · ' : ''}<span class=\"muted\">${esc(netParts)}</span></div>`;\n          }\n          if (r.ipokSummary) {\n            exitHtml += renderIpokMiniChips(r.ipokSummary);\n          }\n          if (r.detail && r.status !== 'online') {\n            exitHtml += `<div class=\"muted\" style=\"margin-top:2px\">${esc(r.detail)}</div>`;\n          }\n          if (r.error) {\n            exitHtml += `<div class=\"err-line\">${esc(r.error)}</div>`;\n          }\n          if (!exitHtml) exitHtml = `<span class=\"muted\">--</span>`;\n        }\n\n        const chkCell = state.authenticated\n          ? `<td class=\"chk-col\"><input type=\"checkbox\" ${checked ? 'checked' : ''} onchange=\"toggleSelectItem('${esc(it.id)}', this.checked)\" aria-label=\"选择 ${esc(it.name)}\" /></td>`\n          : '';\n\n        const copyBtn = state.authenticated && it.kind === 'vless'\n          ? `<button class=\"btn btn-sm\" onclick=\"copyVlessUri('${esc(it.id)}')\" title=\"复制 vless:// 链接\">复制</button>`\n          : '';\n        const adminBtns = state.authenticated ? `\n          ${copyBtn}\n          <button class=\"btn btn-sm\" onclick=\"editItem('${esc(it.id)}')\">编辑</button>\n          <button class=\"btn btn-sm btn-danger\" onclick=\"deleteItem('${esc(it.id)}')\">删除</button>\n        ` : '';\n\n        return `<tr>\n          ${chkCell}\n          <td>\n            <div class=\"node-name-wrap\">\n              <span class=\"status-dot ${dotCls}\"></span>\n              <div>\n                <div class=\"node-title\">${esc(it.name)}</div>\n                <div class=\"node-meta\">${protoChip}${subChip}${tagChip}${it.remark ? `<span class=\"muted\">${esc(it.remark)}</span>` : ''}</div>\n              </div>\n            </div>\n          </td>\n          <td class=\"hide-sm\">\n            <div class=\"mono copyable\" onclick=\"copyText('${esc(it.host)}')\">${esc(it.host)}:${it.port}</div>\n            ${r?.entranceIp && r.entranceIp !== it.host ? `<div class=\"muted mono\">解析: ${esc(r.entranceIp)}</div>` : ''}\n          </td>\n          <td>${latHtml}</td>\n          <td>${exitHtml}</td>\n          <td>\n            <div class=\"row-actions\">\n              <button class=\"btn btn-sm\" ${(!canTest || isTesting) ? 'disabled' : ''} onclick=\"testSingle('${esc(it.id)}')\">${isTesting ? '测试中' : '测试'}</button>\n              ${adminBtns}\n            </div>\n          </td>\n        </tr>`;\n      }).join('');\n    }\n\n    function renderAll() {\n      renderSubFilter();\n      renderCountryFilter();\n      renderStats();\n      renderTable();\n      if (!$('subsModal').classList.contains('hidden')) {\n        renderSubsList();\n      }\n    }\n\n    // ------------------------------------------------------------------------\n    // 多选与批量操作 / 清理离线 / 去重\n    // ------------------------------------------------------------------------\n    window.toggleSelectItem = function (id, checked) {\n      if (checked) state.selectedIds.add(id);\n      else state.selectedIds.delete(id);\n      renderBatchBar(getFilteredItems());\n    };\n\n    $('chkSelectAll').addEventListener('change', (e) => {\n      const list = getFilteredItems();\n      if (e.target.checked) list.forEach((x) => state.selectedIds.add(x.id));\n      else list.forEach((x) => state.selectedIds.delete(x.id));\n      renderTable();\n    });\n\n    $('btnBatchClear').addEventListener('click', () => {\n      state.selectedIds.clear();\n      renderTable();\n    });\n\n    $('btnBatchTest').addEventListener('click', () => {\n      const list = state.items.filter((x) => state.selectedIds.has(x.id));\n      runBatchTest(list);\n    });\n\n    $('btnBatchExport').addEventListener('click', () => openExportModal('selected'));\n\n    $('btnBatchDelete').addEventListener('click', async () => {\n      const ids = [...state.selectedIds];\n      if (ids.length === 0) return;\n      const { confirmed } = await showConfirm({\n        title: '批量删除节点',\n        message: `确认永久删除已选中的 ${ids.length} 个节点吗？此操作不可撤销。`,\n        confirmText: `删除 ${ids.length} 个节点`,\n        danger: true,\n      });\n      if (!confirmed) return;\n      const res = await apiCall('delete_item', 'POST', { ids });\n      if (!res.ok) return toast(res.error || '批量删除失败');\n      state.selectedIds.clear();\n      applyAuthoritativeState(res);\n      toast(`已删除 ${res.deleted ?? ids.length} 个节点`);\n    });\n\n    $('btnCleanOffline').addEventListener('click', async () => {\n      const offlineIds = getFilteredItems()\n        .filter((x) => x.lastResult && x.lastResult.status === 'offline')\n        .map((x) => x.id);\n      if (offlineIds.length === 0) return toast('当前列表中没有已测出的离线节点');\n      const { confirmed } = await showConfirm({\n        title: '一键清理离线节点',\n        message: `将永久删除当前筛选范围内 ${offlineIds.length} 个不可达 / 超时节点，是否继续？`,\n        confirmText: `清理 ${offlineIds.length} 个离线节点`,\n        danger: true,\n      });\n      if (!confirmed) return;\n      const res = await apiCall('delete_item', 'POST', { ids: offlineIds });\n      if (!res.ok) return toast(res.error || '清理失败');\n      applyAuthoritativeState(res);\n      toast(`已清理 ${res.deleted ?? offlineIds.length} 个离线节点`);\n    });\n\n    $('btnDedupNodes').addEventListener('click', async () => {\n      const res = await apiCall('dedup_items', 'POST');\n      if (!res.ok) return toast(res.error || '去重失败');\n      applyAuthoritativeState(res);\n      toast(res.removed > 0 ? `已移除 ${res.removed} 个重复节点` : '当前没有重复节点');\n    });\n\n    // ------------------------------------------------------------------------\n    // 单节点测试 & 一键全部测试（并发池，实时更新进度，永不超时）\n    // ------------------------------------------------------------------------\n    async function testSingle(id, silent = false) {\n      if (state.testingIds.has(id)) return;\n      state.testingIds.add(id);\n      renderTable();\n      try {\n        const res = await apiCall('test', 'POST', { id });\n        if (res.ok && res.result) {\n          const item = state.items.find((x) => x.id === id);\n          if (item) {\n            item.lastResult = res.result;\n            if (Array.isArray(res.history)) item.history = res.history;\n          }\n        } else if (!silent) {\n          toast(res.error || '测试失败');\n        }\n      } catch (e) {\n        if (!silent) toast('网络请求异常');\n      } finally {\n        state.testingIds.delete(id);\n        renderAll();\n      }\n    }\n\n    async function runBatchTest(customTargets = null) {\n      if (state.batchRunning) return;\n      if (!state.authenticated && !state.settings.allowGuestTest) {\n        toast('当前仅允许管理员测试，请先登录');\n        openModal('loginModal');\n        return;\n      }\n      const targets = Array.isArray(customTargets) ? customTargets : getFilteredItems();\n      if (targets.length === 0) {\n        toast('没有可测试的节点');\n        return;\n      }\n\n      state.batchRunning = true;\n      state.batchCancel = false;\n      $('btnTestAll').disabled = true;\n      $('testAllIcon').innerHTML = '<span class=\"spin\">◌</span>';\n      $('testAllLabel').textContent = '测试中...';\n      $('progressWrap').classList.remove('hidden');\n\n      let done = 0;\n      const total = targets.length;\n      const updateProgress = () => {\n        const pct = Math.round((done / total) * 100);\n        $('progressBar').style.width = `${pct}%`;\n        $('progressText').textContent = `正在并发检测连通性与落地 IP：${done} / ${total} (${pct}%)`;\n      };\n      updateProgress();\n\n      const queue = [...targets];\n      const cfgConc = Math.max(1, Math.min(8, Number(state.settings.concurrency || 4)));\n      const concurrency = Math.min(cfgConc, total);\n      const workers = Array.from({ length: concurrency }, async () => {\n        while (queue.length > 0 && !state.batchCancel) {\n          const item = queue.shift();\n          if (!item) break;\n          await testSingle(item.id, true);\n          done++;\n          updateProgress();\n        }\n      });\n\n      await Promise.all(workers);\n      state.batchRunning = false;\n      $('btnTestAll').disabled = false;\n      $('testAllIcon').textContent = '▶';\n      $('testAllLabel').textContent = '一键全部测试';\n      setTimeout(() => $('progressWrap').classList.add('hidden'), 1000);\n      toast(state.batchCancel ? `已停止测试（完成 ${done}/${total}）` : `全部测试完成（共 ${total} 项）`);\n    }\n\n    $('btnTestAll').addEventListener('click', () => runBatchTest());\n    $('btnCancelTest').addEventListener('click', () => { state.batchCancel = true; });\n\n    // ------------------------------------------------------------------------\n    // 筛选 / 订阅组 / 地区 / 搜索 / 排序\n    // ------------------------------------------------------------------------\n    $('filterGroup').addEventListener('click', (e) => {\n      const btn = e.target.closest('[data-filter]');\n      if (!btn) return;\n      state.filter = btn.dataset.filter;\n      $('filterGroup').querySelectorAll('.seg-btn').forEach((b) => b.classList.toggle('active', b === btn));\n      renderTable();\n    });\n    $('subFilterSelect').addEventListener('change', (e) => {\n      state.subFilter = e.target.value;\n      renderTable();\n    });\n    $('countryFilterSelect').addEventListener('change', (e) => {\n      state.countryFilter = e.target.value;\n      renderTable();\n    });\n    $('searchInput').addEventListener('input', (e) => { state.search = e.target.value; renderTable(); });\n    $('sortSelect').addEventListener('change', (e) => { state.sort = e.target.value; renderTable(); });\n\n    window.filterBySub = function (subId) {\n      state.subFilter = subId || 'all';\n      $('subFilterSelect').value = state.subFilter;\n      closeModal('subsModal');\n      renderTable();\n    };\n\n    // ------------------------------------------------------------------------\n    // 管理员登录 / 退出\n    // ------------------------------------------------------------------------\n    $('btnAuth').addEventListener('click', async () => {\n      if (state.authenticated) {\n        await apiCall('logout', 'POST');\n        toast('已退出管理员登录');\n        await loadInit();\n      } else {\n        $('loginError').classList.add('hidden');\n        openModal('loginModal');\n        setTimeout(() => $('loginPass').focus(), 50);\n      }\n    });\n\n    async function submitLogin() {\n      const username = $('loginUser').value.trim();\n      const password = $('loginPass').value;\n      $('loginError').classList.add('hidden');\n      const res = await apiCall('login', 'POST', { username, password });\n      if (!res.ok) {\n        $('loginError').textContent = res.error || '登录失败';\n        $('loginError').classList.remove('hidden');\n        return;\n      }\n      $('loginPass').value = '';\n      closeModal('loginModal');\n      toast('管理员登录成功');\n      await loadInit();\n    }\n    $('btnSubmitLogin').addEventListener('click', submitLogin);\n    $('loginForm').addEventListener('submit', (e) => { e.preventDefault(); submitLogin(); });\n\n    // ------------------------------------------------------------------------\n    // 添加 / 编辑 / 删除服务器与节点\n    // ------------------------------------------------------------------------\n    $('btnAddServer').addEventListener('click', () => {\n      $('serverModalTitle').textContent = '添加服务器';\n      $('srvId').value = '';\n      $('srvName').value = '';\n      $('srvTag').value = '';\n      $('srvHost').value = '';\n      $('srvPort').value = '22';\n      $('srvCheckType').value = 'tcp';\n      $('srvHttpPath').value = '/';\n      $('srvRemark').value = '';\n      openModal('serverModal');\n    });\n\n    $('btnSaveServer').addEventListener('click', async () => {\n      const payload = {\n        id: $('srvId').value,\n        kind: 'server',\n        name: $('srvName').value.trim(),\n        tag: $('srvTag').value.trim(),\n        host: $('srvHost').value.trim(),\n        port: Number($('srvPort').value) || 80,\n        checkType: $('srvCheckType').value,\n        httpPath: $('srvHttpPath').value.trim() || '/',\n        remark: $('srvRemark').value.trim(),\n      };\n      const res = await apiCall('save_item', 'POST', payload);\n      if (!res.ok) return toast(res.error || '保存失败');\n      closeModal('serverModal');\n      applyAuthoritativeState(res);\n      toast('服务器已保存');\n    });\n\n    window.editItem = function (id) {\n      const it = state.items.find((x) => x.id === id);\n      if (!it) return;\n      if (it.kind === 'server') {\n        $('serverModalTitle').textContent = '编辑服务器';\n        $('srvId').value = it.id;\n        $('srvName').value = it.name || '';\n        $('srvTag').value = it.tag || '';\n        $('srvHost').value = it.host || '';\n        $('srvPort').value = it.port || 22;\n        $('srvCheckType').value = it.checkType || 'tcp';\n        $('srvHttpPath').value = it.httpPath || '/';\n        $('srvRemark').value = it.remark || '';\n        openModal('serverModal');\n      } else {\n        $('vlessModalTitle').textContent = '编辑 VLESS 节点';\n        switchVlessTab('manual');\n        $('vlId').value = it.id;\n        $('vlName').value = it.name || '';\n        $('vlTag').value = it.tag || '';\n        $('vlHost').value = it.host || '';\n        $('vlPort').value = it.port || 443;\n        $('vlUuid').value = it.uuid || '';\n        $('vlNetwork').value = it.network || 'tcp';\n        $('vlSecurity').value = it.security || 'none';\n        $('vlSni').value = it.sni || '';\n        $('vlWsHost').value = it.wsHost || '';\n        $('vlWsPath').value = it.wsPath || '/';\n        $('vlGrpc').value = it.grpcServiceName || '';\n        $('vlFlow').value = it.flow || '';\n        $('vlFp').value = it.fp || 'chrome';\n        $('vlPbk').value = it.pbk || '';\n        $('vlSid').value = it.sid || '';\n        openModal('vlessModal');\n      }\n    };\n\n    window.deleteItem = async function (id) {\n      const it = state.items.find((x) => x.id === id);\n      const { confirmed } = await showConfirm({\n        title: '删除节点',\n        message: `确认删除「${it?.name || id}」吗？`,\n        confirmText: '确认删除',\n        danger: true,\n      });\n      if (!confirmed) return;\n      const res = await apiCall('delete_item', 'POST', { id });\n      if (!res.ok) return toast(res.error || '删除失败');\n      state.selectedIds.delete(id);\n      applyAuthoritativeState(res);\n      toast('已删除');\n    };\n\n    // ------------------------------------------------------------------------\n    // VLESS 多格式解析器：v2rayN / Shadowrocket / Base64 / Clash (Mihomo) YAML\n    // ------------------------------------------------------------------------\n    function safeBase64Decode(str) {\n      try {\n        let s = str.trim().replace(/-/g, '+').replace(/_/g, '/').replace(/\\s+/g, '');\n        while (s.length % 4 !== 0) s += '=';\n        const bin = atob(s);\n        const bytes = Uint8Array.from(bin, (c) => c.charCodeAt(0));\n        return new TextDecoder('utf-8', { fatal: false }).decode(bytes);\n      } catch {\n        return null;\n      }\n    }\n\n    function parseVlessUri(line) {\n      const raw = line.trim();\n      if (!raw.toLowerCase().startsWith('vless://')) return null;\n\n      let body = raw.slice(8);\n      let hashName = '';\n      const hashIdx = body.indexOf('#');\n      if (hashIdx !== -1) {\n        hashName = decodeURIComponent(body.slice(hashIdx + 1).replace(/\\+/g, ' '));\n        body = body.slice(0, hashIdx);\n      }\n\n      let queryStr = '';\n      const qIdx = body.indexOf('?');\n      if (qIdx !== -1) {\n        queryStr = body.slice(qIdx + 1);\n        body = body.slice(0, qIdx);\n      }\n      const params = new URLSearchParams(queryStr);\n\n      // 兼容 Shadowrocket base64 authority 变体: vless://base64(auto:uuid@host:port)?...\n      if (!body.includes('@')) {\n        const dec = safeBase64Decode(body);\n        if (dec && dec.includes('@')) {\n          body = dec;\n        }\n      }\n\n      const atIdx = body.lastIndexOf('@');\n      if (atIdx === -1) return null;\n      let userPart = body.slice(0, atIdx);\n      const hostPort = body.slice(atIdx + 1).replace(/\\/$/, '');\n\n      // Shadowrocket 常见 auto:uuid 或 none:uuid\n      if (userPart.includes(':')) {\n        userPart = userPart.split(':').pop();\n      }\n      const uuid = decodeURIComponent(userPart).trim();\n\n      let host = '', port = 443;\n      if (hostPort.startsWith('[')) {\n        const m = hostPort.match(/^\\[([^\\]]+)\\]:?(\\d+)?$/);\n        if (!m) return null;\n        host = m[1];\n        port = Number(m[2]) || 443;\n      } else {\n        const colon = hostPort.lastIndexOf(':');\n        if (colon === -1) return null;\n        host = hostPort.slice(0, colon);\n        port = Number(hostPort.slice(colon + 1)) || 443;\n      }\n\n      // 兼容 Shadowrocket 参数名：obfs / obfsParam / peer / tls=1 / remarks\n      let network = (params.get('type') || params.get('obfs') || 'tcp').toLowerCase();\n      if (network === 'websocket') network = 'ws';\n      if (network === 'none') network = 'tcp';\n\n      let security = (params.get('security') || '').toLowerCase();\n      if (!security) {\n        if (params.get('pbk')) security = 'reality';\n        else if (params.get('tls') === '1' || params.get('tls') === 'true' || params.get('xtls')) security = 'tls';\n        else security = 'none';\n      }\n\n      let wsHost = params.get('host') || '';\n      const obfsParam = params.get('obfsParam') || '';\n      if (!wsHost && obfsParam) {\n        try {\n          const obj = JSON.parse(obfsParam);\n          wsHost = obj.Host || obj.host || '';\n        } catch {\n          wsHost = obfsParam;\n        }\n      }\n\n      const sni = params.get('sni') || params.get('peer') || params.get('servername') || '';\n      const wsPath = params.get('path') || '/';\n      const remarkName = params.get('remarks') || hashName || `${host}:${port}`;\n\n      return {\n        kind: 'vless',\n        name: remarkName.trim(),\n        host: host.trim(),\n        port,\n        uuid,\n        network,\n        security,\n        sni: sni.trim(),\n        wsHost: wsHost.trim(),\n        wsPath: wsPath.trim() || '/',\n        grpcServiceName: (params.get('serviceName') || params.get('service-name') || '').trim(),\n        flow: (params.get('flow') || '').trim(),\n        pbk: (params.get('pbk') || '').trim(),\n        sid: (params.get('sid') || '').trim(),\n        fp: (params.get('fp') || 'chrome').trim(),\n        spx: (params.get('spx') || '/').trim(),\n        allowInsecure: params.get('allowInsecure') === '1' || params.get('insecure') === '1',\n      };\n    }\n\n    // 轻量 Clash / Mihomo YAML proxies 解析器（同时支持行内 { ... } 和缩进块结构）\n    function unquoteYaml(v) {\n      const s = String(v ?? '').trim();\n      if ((s.startsWith('\"') && s.endsWith('\"')) || (s.startsWith(\"'\") && s.endsWith(\"'\"))) {\n        return s.slice(1, -1);\n      }\n      return s;\n    }\n\n    function parseYamlFlowObject(str) {\n      const inner = str.trim().replace(/^\\{/, '').replace(/\\}$/, '');\n      const obj = {};\n      let key = '', val = '', inKey = true, quote = null, depth = 0;\n      const pushPair = () => {\n        const k = unquoteYaml(key);\n        const rawV = val.trim();\n        if (k) {\n          if (rawV.startsWith('{') && rawV.endsWith('}')) obj[k] = parseYamlFlowObject(rawV);\n          else obj[k] = unquoteYaml(rawV);\n        }\n        key = ''; val = ''; inKey = true;\n      };\n      for (let i = 0; i < inner.length; i++) {\n        const ch = inner[i];\n        if (quote) {\n          if (ch === quote && inner[i - 1] !== '\\\\') quote = null;\n          if (inKey) key += ch; else val += ch;\n          continue;\n        }\n        if (ch === '\"' || ch === \"'\") {\n          quote = ch;\n          if (inKey) key += ch; else val += ch;\n          continue;\n        }\n        if (ch === '{' || ch === '[') depth++;\n        if (ch === '}' || ch === ']') depth--;\n        if (depth === 0 && inKey && ch === ':') {\n          inKey = false; continue;\n        }\n        if (depth === 0 && ch === ',') {\n          pushPair(); continue;\n        }\n        if (inKey) key += ch; else val += ch;\n      }\n      if (key.trim()) pushPair();\n      return obj;\n    }\n\n    function clashObjToVless(p) {\n      if (!p || String(p.type || '').toLowerCase() !== 'vless') return null;\n      const host = String(p.server || '').trim();\n      const port = Number(p.port) || 443;\n      const uuid = String(p.uuid || '').trim();\n      if (!host || !uuid) return null;\n\n      const net = String(p.network || 'tcp').toLowerCase();\n      const reality = p['reality-opts'] || {};\n      const wsOpts = p['ws-opts'] || {};\n      const wsHeaders = wsOpts.headers || {};\n      const grpcOpts = p['grpc-opts'] || {};\n\n      let security = 'none';\n      if (reality['public-key'] || reality.publicKey) security = 'reality';\n      else if (String(p.tls).toLowerCase() === 'true' || p.tls === true) security = 'tls';\n\n      return {\n        kind: 'vless',\n        name: String(p.name || `${host}:${port}`).trim(),\n        host,\n        port,\n        uuid,\n        network: net === 'websocket' ? 'ws' : net,\n        security,\n        sni: String(p.servername || p.sni || '').trim(),\n        wsHost: String(wsHeaders.Host || wsHeaders.host || '').trim(),\n        wsPath: String(wsOpts.path || '/').trim(),\n        grpcServiceName: String(grpcOpts['grpc-service-name'] || '').trim(),\n        flow: String(p.flow || '').trim(),\n        pbk: String(reality['public-key'] || reality.publicKey || '').trim(),\n        sid: String(reality['short-id'] || reality.shortId || '').trim(),\n        fp: String(p['client-fingerprint'] || 'chrome').trim(),\n        spx: '/',\n        allowInsecure: String(p['skip-cert-verify']).toLowerCase() === 'true',\n      };\n    }\n\n    function parseClashYaml(text) {\n      const results = [];\n      const lines = text.replace(/\\r\\n/g, '\\n').split('\\n');\n      let inProxies = !/^\\s*proxies\\s*:/m.test(text);\n      let current = null;\n      let subSection = null;\n      let subSubSection = null;\n      let itemIndent = -1;\n\n      const flush = () => {\n        if (current) {\n          const node = clashObjToVless(current);\n          if (node) results.push(node);\n          current = null;\n          subSection = null;\n          subSubSection = null;\n        }\n      };\n\n      for (const rawLine of lines) {\n        const trimmed = rawLine.trim();\n        if (!trimmed || trimmed.startsWith('#')) continue;\n        const indent = rawLine.search(/\\S/);\n\n        if (/^proxies\\s*:\\s*$/.test(trimmed)) {\n          inProxies = true;\n          itemIndent = -1;\n          continue;\n        }\n        if (inProxies && indent === 0 && !trimmed.startsWith('-') && /^[a-zA-Z0-9_-]+\\s*:/.test(trimmed)) {\n          flush();\n          inProxies = false;\n          continue;\n        }\n        if (!inProxies) continue;\n\n        // 行内 JSON 风格节点: - {name: ..., type: vless, ...}\n        if (/^-\\s*\\{/.test(trimmed)) {\n          flush();\n          const obj = parseYamlFlowObject(trimmed.replace(/^-\\s*/, ''));\n          const node = clashObjToVless(obj);\n          if (node) results.push(node);\n          continue;\n        }\n\n        // 块级列表新节点: - name: xxx\n        if (trimmed.startsWith('- ')) {\n          if (itemIndent === -1 || indent <= itemIndent) {\n            flush();\n            itemIndent = indent;\n            current = {};\n            const rest = trimmed.slice(2).trim();\n            const colon = rest.indexOf(':');\n            if (colon !== -1) {\n              current[rest.slice(0, colon).trim()] = unquoteYaml(rest.slice(colon + 1));\n            }\n            continue;\n          }\n        }\n\n        if (!current) continue;\n        const colon = trimmed.indexOf(':');\n        if (colon === -1) continue;\n        const k = trimmed.slice(0, colon).trim();\n        const vRaw = trimmed.slice(colon + 1).trim();\n\n        if (indent <= itemIndent + 2) {\n          subSection = null;\n          subSubSection = null;\n          if (vRaw === '') {\n            current[k] = {};\n            subSection = k;\n          } else if (vRaw.startsWith('{') && vRaw.endsWith('}')) {\n            current[k] = parseYamlFlowObject(vRaw);\n          } else {\n            current[k] = unquoteYaml(vRaw);\n          }\n        } else if (subSection) {\n          if (indent <= itemIndent + 4) {\n            subSubSection = null;\n            if (vRaw === '') {\n              current[subSection][k] = {};\n              subSubSection = k;\n            } else if (vRaw.startsWith('{') && vRaw.endsWith('}')) {\n              current[subSection][k] = parseYamlFlowObject(vRaw);\n            } else {\n              current[subSection][k] = unquoteYaml(vRaw);\n            }\n          } else if (subSubSection) {\n            current[subSection][subSubSection][k] = unquoteYaml(vRaw);\n          }\n        }\n      }\n      flush();\n      return results;\n    }\n\n    function parseImportContent(rawText) {\n      let text = String(rawText || '').trim();\n      if (!text) return { nodes: [], format: '空内容' };\n\n      // 1. 检测是否为 Clash YAML\n      if (/type\\s*:\\s*[\"']?vless[\"']?/i.test(text) && (/proxies\\s*:/i.test(text) || /^\\s*-\\s*(\\{|name\\s*:)/m.test(text))) {\n        const nodes = parseClashYaml(text);\n        return { nodes, format: 'Clash / Mihomo YAML' };\n      }\n\n      // 2. 如果不含协议头，尝试 Base64 整段解码（v2rayN / Shadowrocket 订阅常见格式）\n      let format = 'vless:// 链接';\n      if (!/vless:\\/\\//i.test(text) && !/\\s/.test(text.replace(/[\\r\\n]/g, ''))) {\n        const dec = safeBase64Decode(text);\n        if (dec && /vless:\\/\\//i.test(dec)) {\n          text = dec;\n          format = 'Base64 订阅内容';\n        }\n      }\n\n      // 3. 逐行提取 vless:// 链接\n      const lines = text.split(/[\\r\\n]+/);\n      const nodes = [];\n      let otherCount = 0;\n      for (const line of lines) {\n        const t = line.trim();\n        if (!t) continue;\n        if (t.toLowerCase().startsWith('vless://')) {\n          const parsed = parseVlessUri(t);\n          if (parsed) nodes.push(parsed);\n        } else if (/^(vmess|ss|ssr|trojan|hysteria2|hy2|tuic):\\/\\//i.test(t)) {\n          otherCount++;\n        }\n      }\n      if (otherCount > 0) format += `（已忽略 ${otherCount} 条非 VLESS 协议）`;\n      return { nodes, format };\n    }\n\n    function switchVlessTab(tab) {\n      const isImport = tab === 'import';\n      $('vlessTabImport').classList.toggle('hidden', !isImport);\n      $('vlessTabManual').classList.toggle('hidden', isImport);\n      $('btnConfirmImport').classList.toggle('hidden', !isImport);\n      $('btnSaveVless').classList.toggle('hidden', isImport);\n      $('vlessTabs').querySelectorAll('.tab-btn').forEach((b) => {\n        b.classList.toggle('active', b.dataset.tab === tab);\n      });\n    }\n\n    $('vlessTabs').addEventListener('click', (e) => {\n      const btn = e.target.closest('[data-tab]');\n      if (btn) switchVlessTab(btn.dataset.tab);\n    });\n\n    $('btnImportVless').addEventListener('click', () => {\n      $('vlessModalTitle').textContent = '导入 / 添加 VLESS 节点';\n      switchVlessTab('import');\n      $('vlId').value = '';\n      $('vlName').value = '';\n      $('vlTag').value = '';\n      $('vlHost').value = '';\n      $('vlPort').value = '443';\n      $('vlUuid').value = '';\n      $('vlNetwork').value = 'ws';\n      $('vlSecurity').value = 'tls';\n      $('vlSni').value = '';\n      $('vlWsHost').value = '';\n      $('vlWsPath').value = '/';\n      $('vlGrpc').value = '';\n      $('vlFlow').value = '';\n      $('vlFp').value = 'chrome';\n      $('vlPbk').value = '';\n      $('vlSid').value = '';\n      $('saveAsSubChk').checked = false;\n      $('saveAsSubName').value = '';\n      $('previewList').classList.add('hidden');\n      state.parsedPreview = [];\n      $('parseSummary').textContent = '等待粘贴内容...';\n      openModal('vlessModal');\n    });\n\n    function runParsePreview() {\n      const { nodes, format } = parseImportContent($('importText').value);\n      state.parsedPreview = nodes.map((n) => ({ ...n, _checked: true }));\n      $('parseSummary').textContent = nodes.length > 0\n        ? `识别格式：${format}，共解析出 ${nodes.length} 个 VLESS 节点`\n        : `未解析出有效 VLESS 节点（${format}）`;\n\n      const box = $('previewList');\n      if (nodes.length === 0) {\n        box.classList.add('hidden');\n        return;\n      }\n      box.classList.remove('hidden');\n      box.innerHTML = state.parsedPreview.map((n, idx) => `\n        <label class=\"preview-row\" style=\"cursor:pointer\">\n          <input type=\"checkbox\" checked onchange=\"state.parsedPreview[${idx}]._checked = this.checked\" />\n          <span style=\"font-weight:600;min-width:140px\">${esc(n.name)}</span>\n          <span class=\"mono muted\" style=\"flex:1\">${esc(n.host)}:${n.port}</span>\n          <span class=\"chip chip-vless\">${esc(n.network.toUpperCase())}${n.security !== 'none' ? '+' + esc(n.security.toUpperCase()) : ''}</span>\n        </label>\n      `).join('');\n    }\n\n    $('btnParseImport').addEventListener('click', runParsePreview);\n\n    $('btnFetchSub').addEventListener('click', async () => {\n      const url = $('subUrlInput').value.trim();\n      if (!url) return toast('请输入订阅链接');\n      $('btnFetchSub').disabled = true;\n      $('btnFetchSub').textContent = '拉取中...';\n      try {\n        const res = await apiCall('fetch_sub', 'POST', { url });\n        if (!res.ok) return toast(res.error || '拉取订阅失败');\n        $('importText').value = res.content || '';\n        runParsePreview();\n        if (!$('saveAsSubName').value.trim()) {\n          try {\n            $('saveAsSubName').value = new URL(url).hostname;\n          } catch {}\n        }\n        toast('订阅拉取完成');\n      } finally {\n        $('btnFetchSub').disabled = false;\n        $('btnFetchSub').textContent = '拉取并解析';\n      }\n    });\n\n    $('btnConfirmImport').addEventListener('click', async () => {\n      if (state.parsedPreview.length === 0 && $('importText').value.trim()) {\n        runParsePreview();\n      }\n      const selected = state.parsedPreview.filter((n) => n._checked).map(({ _checked, ...rest }) => rest);\n      if (selected.length === 0) return toast('请先解析并勾选至少 1 个节点');\n\n      const saveAsSub = $('saveAsSubChk').checked;\n      const subUrl = $('subUrlInput').value.trim();\n      if (saveAsSub) {\n        if (!/^https?:\\/\\//i.test(subUrl)) {\n          return toast('勾选“保存为订阅组”时，请先填写有效的 http(s):// 订阅链接');\n        }\n        let subName = $('saveAsSubName').value.trim();\n        if (!subName) {\n          try { subName = new URL(subUrl).hostname; } catch { subName = '未命名订阅'; }\n        }\n        const subRes = await apiCall('save_sub', 'POST', { name: subName, url: subUrl });\n        if (!subRes.ok) return toast(subRes.error || '保存订阅组失败');\n        const applyRes = await apiCall('apply_sub_nodes', 'POST', {\n          subId: subRes.sub.id,\n          items: selected,\n        });\n        if (!applyRes.ok) return toast(applyRes.error || '写入订阅组节点失败');\n        closeModal('vlessModal');\n        applyAuthoritativeState(applyRes);\n        toast(`已创建订阅组「${subName}」，导入 ${applyRes.total} 个节点`);\n        return;\n      }\n\n      const res = await apiCall('import_items', 'POST', {\n        items: selected,\n        dedup: $('importDedup').checked,\n      });\n      if (!res.ok) return toast(res.error || '导入失败');\n      closeModal('vlessModal');\n      applyAuthoritativeState(res);\n      toast(`导入完成：新增 ${res.added} 个，跳过 ${res.skipped} 个`);\n    });\n\n    $('btnSaveVless').addEventListener('click', async () => {\n      const payload = {\n        id: $('vlId').value,\n        kind: 'vless',\n        name: $('vlName').value.trim(),\n        tag: $('vlTag').value.trim(),\n        host: $('vlHost').value.trim(),\n        port: Number($('vlPort').value) || 443,\n        uuid: $('vlUuid').value.trim(),\n        network: $('vlNetwork').value,\n        security: $('vlSecurity').value,\n        sni: $('vlSni').value.trim(),\n        wsHost: $('vlWsHost').value.trim(),\n        wsPath: $('vlWsPath').value.trim() || '/',\n        grpcServiceName: $('vlGrpc').value.trim(),\n        flow: $('vlFlow').value.trim(),\n        fp: $('vlFp').value.trim() || 'chrome',\n        pbk: $('vlPbk').value.trim(),\n        sid: $('vlSid').value.trim(),\n      };\n      const res = await apiCall('save_item', 'POST', payload);\n      if (!res.ok) return toast(res.error || '保存失败');\n      closeModal('vlessModal');\n      applyAuthoritativeState(res);\n      toast('VLESS 节点已保存');\n    });\n\n    // ------------------------------------------------------------------------\n    // 订阅组管理（保存 / 一键更新同步 / 筛选 / 删除）\n    // ------------------------------------------------------------------------\n    function resetSubForm() {\n      $('subEditId').value = '';\n      $('subEditName').value = '';\n      $('subEditUrl').value = '';\n      $('btnCancelEditSub').classList.add('hidden');\n    }\n\n    function renderSubsList() {\n      const subs = state.subscriptions || [];\n      $('subsCount').textContent = subs.length;\n      const box = $('subsList');\n      if (subs.length === 0) {\n        box.innerHTML = `<div class=\"empty-state\" style=\"padding:28px\">\n          <p style=\"margin:0\">还没有保存任何订阅组，可在上方填写名称和订阅链接并立即拉取节点。</p>\n        </div>`;\n        return;\n      }\n      box.innerHTML = subs.map((s) => {\n        const count = state.items.filter((x) => x.subId === s.id).length;\n        return `<div class=\"sub-row\">\n          <div class=\"sub-row-main\">\n            <div class=\"sub-row-title\">\n              <span>${esc(s.name)}</span>\n              <span class=\"chip\">${count} 节点</span>\n              <span class=\"muted\" style=\"font-weight:400\">更新于 ${esc(formatDateTime(s.lastUpdatedAt))}</span>\n            </div>\n            <div class=\"sub-row-url\" title=\"${esc(s.url || '')}\">${esc(s.url || '')}</div>\n          </div>\n          <div class=\"sub-row-actions\">\n            <button class=\"btn btn-sm btn-primary\" onclick=\"syncSingleSub('${esc(s.id)}', this)\">更新订阅</button>\n            <button class=\"btn btn-sm\" onclick=\"filterBySub('${esc(s.id)}')\">筛选查看</button>\n            <button class=\"btn btn-sm\" onclick=\"editSub('${esc(s.id)}')\">编辑</button>\n            <button class=\"btn btn-sm btn-danger\" onclick=\"deleteSub('${esc(s.id)}')\">删除</button>\n          </div>\n        </div>`;\n      }).join('');\n    }\n\n    function openSubsModal() {\n      resetSubForm();\n      renderSubsList();\n      openModal('subsModal');\n    }\n    $('btnSubs').addEventListener('click', openSubsModal);\n    $('btnCancelEditSub').addEventListener('click', resetSubForm);\n\n    async function saveSubForm(autoSync) {\n      const id = $('subEditId').value.trim();\n      const name = $('subEditName').value.trim();\n      const url = $('subEditUrl').value.trim();\n      if (!name || !/^https?:\\/\\//i.test(url)) {\n        return toast('请填写订阅组名称和有效的 http(s):// 订阅链接');\n      }\n      const btn = autoSync ? $('btnSaveAndSyncSub') : $('btnSaveSubOnly');\n      btn.disabled = true;\n      try {\n        const res = await apiCall('save_sub', 'POST', { id, name, url });\n        if (!res.ok) return toast(res.error || '保存订阅组失败');\n        applyAuthoritativeState(res);\n        resetSubForm();\n        if (autoSync && res.sub?.id) {\n          await syncSingleSub(res.sub.id);\n        } else {\n          toast('订阅组已保存');\n        }\n      } finally {\n        btn.disabled = false;\n      }\n    }\n    $('btnSaveAndSyncSub').addEventListener('click', () => saveSubForm(true));\n    $('btnSaveSubOnly').addEventListener('click', () => saveSubForm(false));\n\n    window.editSub = function (subId) {\n      const s = state.subscriptions.find((x) => x.id === subId);\n      if (!s) return;\n      $('subEditId').value = s.id;\n      $('subEditName').value = s.name || '';\n      $('subEditUrl').value = s.url || '';\n      $('btnCancelEditSub').classList.remove('hidden');\n      $('subEditName').focus();\n    };\n\n    window.syncSingleSub = async function (subId, btnEl = null) {\n      const sub = state.subscriptions.find((x) => x.id === subId);\n      if (!sub) return false;\n      const oldText = btnEl ? btnEl.textContent : '';\n      if (btnEl) { btnEl.disabled = true; btnEl.textContent = '拉取中...'; }\n      try {\n        const fetched = await apiCall('fetch_sub', 'POST', { subId });\n        if (!fetched.ok) {\n          toast(`「${sub.name}」拉取失败: ${fetched.error || '未知错误'}`);\n          return false;\n        }\n        const { nodes } = parseImportContent(fetched.content || '');\n        if (nodes.length === 0) {\n          toast(`「${sub.name}」未解析出有效 VLESS 节点，已保留原节点`);\n          return false;\n        }\n        const applied = await apiCall('apply_sub_nodes', 'POST', { subId, items: nodes });\n        if (!applied.ok) {\n          toast(`「${sub.name}」同步失败: ${applied.error || '未知错误'}`);\n          return false;\n        }\n        applyAuthoritativeState(applied);\n        toast(`「${sub.name}」同步完成：共 ${applied.total} 个（新增 ${applied.added}，保留 ${applied.kept}，移除 ${applied.removed}）`);\n        return true;\n      } finally {\n        if (btnEl) { btnEl.disabled = false; btnEl.textContent = oldText; }\n      }\n    };\n\n    $('btnSyncAllSubs').addEventListener('click', async () => {\n      if (state.subscriptions.length === 0) return toast('暂无订阅组可更新');\n      const btn = $('btnSyncAllSubs');\n      btn.disabled = true;\n      btn.textContent = '更新中...';\n      let okCount = 0;\n      try {\n        for (const sub of [...state.subscriptions]) {\n          const ok = await syncSingleSub(sub.id);\n          if (ok) okCount++;\n        }\n        toast(`全部订阅更新结束：成功 ${okCount}/${state.subscriptions.length}`);\n      } finally {\n        btn.disabled = false;\n        btn.textContent = '一键更新全部订阅';\n      }\n    });\n\n    window.deleteSub = async function (subId) {\n      const sub = state.subscriptions.find((x) => x.id === subId);\n      if (!sub) return;\n      const nodeCnt = state.items.filter((x) => x.subId === subId).length;\n      const { confirmed, checked } = await showConfirm({\n        title: '删除订阅组',\n        message: `确认删除订阅组「${sub.name}」吗？`,\n        confirmText: '确认删除',\n        danger: true,\n        checkboxLabel: `同时删除该订阅组下的 ${nodeCnt} 个节点（取消勾选则仅解绑并保留节点）`,\n        checkboxDefault: true,\n      });\n      if (!confirmed) return;\n      const res = await apiCall('delete_sub', 'POST', { id: subId, deleteNodes: checked });\n      if (!res.ok) return toast(res.error || '删除订阅组失败');\n      applyAuthoritativeState(res);\n      toast(checked ? `已删除订阅组及 ${res.deletedNodes ?? 0} 个节点` : '已删除订阅组（节点已保留为未分组）');\n    };\n\n    // ------------------------------------------------------------------------\n    // ipok.io 落地 IP 深度体检弹窗\n    // ------------------------------------------------------------------------\n    function statusPillHtml(status, label) {\n      const s = String(status || '').toLowerCase();\n      let cls = '';\n      let txt = label || status || '未知';\n      if (['available', 'ok', 'unlocked', 'yes'].includes(s)) {\n        cls = 'chip-ok';\n        if (!label) txt = '可用';\n      } else if (['blocked', 'no', 'unavailable', 'denied', 'restricted'].includes(s)) {\n        cls = 'chip-err';\n        if (!label) txt = '受限';\n      } else if (['partial', 'limited', 'originals'].includes(s)) {\n        cls = 'chip-warn';\n      }\n      return `<span class=\"chip ${cls}\">${esc(txt)}</span>`;\n    }\n\n    function renderIpDetail(data, cached = false) {\n      const geo = data.geo || {};\n      const risk = data.risk !== undefined && data.risk !== null ? Number(data.risk) : null;\n      const riskColor = risk === null ? 'var(--text)' : (risk <= 20 ? 'var(--ok)' : (risk <= 50 ? 'var(--warn)' : 'var(--err)'));\n      const purity = data.purityBand || {};\n      const shared = data.sharedUsers || {};\n      const seg = data.segment || {};\n      const bl = data.blocklist || {};\n      const rdap = data.rdap || {};\n      const intel = data.intel || {};\n\n      const locText = [geo.country, geo.region, geo.city].filter(Boolean).join(' · ') || '--';\n      const blText = bl.listed ? `命中 ${bl.hits || 1} 项` : '未命中黑名单';\n      const blColor = bl.listed ? 'var(--err)' : 'var(--ok)';\n\n      let html = `\n        <div class=\"ipok-hero\">\n          <div class=\"ipok-metric\">\n            <div class=\"ipok-metric-label\">综合风险分</div>\n            <div class=\"ipok-metric-val\" style=\"color:${riskColor}\">${risk !== null ? `${risk} / 100` : '--'}</div>\n            <div class=\"ipok-metric-sub\">${esc(purity.label || data.riskAssessment?.status || '综合评估')}${cached ? ' · 本地缓存' : ''}</div>\n          </div>\n          <div class=\"ipok-metric\">\n            <div class=\"ipok-metric-label\">IP 属性 / 性质</div>\n            <div class=\"ipok-metric-val\" style=\"font-size:15px\">${esc(data.ipType || data.usageType || '--')}</div>\n            <div class=\"ipok-metric-sub\">${esc([data.nativeType, data.usageType && data.usageType !== data.ipType ? data.usageType : ''].filter(Boolean).join(' · ') || '标准归类')}</div>\n          </div>\n          <div class=\"ipok-metric\">\n            <div class=\"ipok-metric-label\">共享人数估算</div>\n            <div class=\"ipok-metric-val\" style=\"font-size:15px\">${esc(shared.range || '--')}</div>\n            <div class=\"ipok-metric-sub\">${esc(shared.label || seg.label || '共享度评估')}</div>\n          </div>\n          <div class=\"ipok-metric\">\n            <div class=\"ipok-metric-label\">黑名单 / 信号</div>\n            <div class=\"ipok-metric-val\" style=\"font-size:15px;color:${blColor}\">${esc(blText)}</div>\n            <div class=\"ipok-metric-sub\">${esc((data.signals || []).join(', ') || '无异常信号')}</div>\n          </div>\n        </div>\n      `;\n\n      // 基础地理与网络画像\n      const kvRows = [\n        ['归属地', `${countryFlag(geo.countryCode)} ${locText}`],\n        ['时区 / 坐标', [geo.timezone, (geo.lat != null && geo.lon != null) ? `${geo.lat}, ${geo.lon}` : ''].filter(Boolean).join(' · ') || '--'],\n        ['ASN / 自治域', [geo.asn, geo.asName].filter(Boolean).join(' ') || '--'],\n        ['ISP / 运营商', geo.isp || '--'],\n        ['组织 / 公司', geo.org || intel.company?.name || '--'],\n        ['网段 / CIDR', seg.subnet || rdap.cidr || intel.asn?.route || '--'],\n        ['反向解析 (rDNS)', geo.reverse || '--'],\n        ['Anycast / 机房', [geo.anycast, intel.datacenter?.datacenter].filter(Boolean).join(' · ') || '--'],\n      ];\n      html += `\n        <div class=\"ipok-section\">\n          <div class=\"ipok-section-title\">\n            <span>地理与网络归属</span>\n            ${rdap.rir ? `<span class=\"chip\">${esc(rdap.rir)}</span>` : ''}\n          </div>\n          <div class=\"ipok-kv-grid\">\n            ${kvRows.map(([k, v]) => `<div class=\"ipok-kv\"><span class=\"ipok-kv-k\">${esc(k)}</span><span class=\"ipok-kv-v mono\">${esc(v)}</span></div>`).join('')}\n          </div>\n        </div>\n      `;\n\n      // AI 服务可用性\n      if (Array.isArray(data.services) && data.services.length > 0) {\n        html += `\n          <div class=\"ipok-section\">\n            <div class=\"ipok-section-title\"><span>AI 服务解锁评估</span></div>\n            <div class=\"ipok-pill-grid\">\n              ${data.services.map((sv) => `<div class=\"ipok-pill-card\">\n                <span style=\"font-weight:500\">${esc(sv.name || sv.id || '')}</span>\n                ${statusPillHtml(sv.status, sv.label)}\n              </div>`).join('')}\n            </div>\n          </div>\n        `;\n      }\n\n      // 流媒体可用性\n      if (Array.isArray(data.media) && data.media.length > 0) {\n        html += `\n          <div class=\"ipok-section\">\n            <div class=\"ipok-section-title\"><span>流媒体解锁评估</span></div>\n            <div class=\"ipok-pill-grid\">\n              ${data.media.map((md) => `<div class=\"ipok-pill-card\">\n                <span style=\"font-weight:500\">${esc(md.name || md.id || '')}${md.region ? ` <span class=\"muted\">(${esc(md.region)})</span>` : ''}</span>\n                ${statusPillHtml(md.status, md.label)}\n              </div>`).join('')}\n            </div>\n          </div>\n        `;\n      }\n\n      // 适用场景评分\n      if (Array.isArray(data.scenarios) && data.scenarios.length > 0) {\n        html += `\n          <div class=\"ipok-section\">\n            <div class=\"ipok-section-title\"><span>适用场景评分</span></div>\n            <div class=\"ipok-pill-grid\">\n              ${data.scenarios.map((sc) => {\n                const stars = Math.max(0, Math.min(5, Math.round(Number(sc.stars ?? sc.score ?? 0))));\n                const starStr = '★'.repeat(stars) + '☆'.repeat(5 - stars);\n                return `<div class=\"ipok-pill-card\">\n                  <span>${esc(sc.name || sc.label || sc.id || '')}</span>\n                  <span class=\"mono\" style=\"color:var(--warn)\">${starStr}</span>\n                </div>`;\n              }).join('')}\n            </div>\n          </div>\n        `;\n      }\n\n      // 多数据源风险明细\n      if (Array.isArray(data.sources) && data.sources.length > 0) {\n        html += `\n          <div class=\"ipok-section\">\n            <div class=\"ipok-section-title\">\n              <span>多数据源风险明细 (${data.sources.length} 源)</span>\n              ${data.upstream ? `<span class=\"chip\">${esc(data.upstream)}</span>` : ''}\n            </div>\n            <div style=\"overflow-x:auto\">\n              <table class=\"ipok-src-table\">\n                <thead>\n                  <tr>\n                    <th>数据源</th>\n                    <th>风险分</th>\n                    <th>标记</th>\n                    <th>状态</th>\n                  </tr>\n                </thead>\n                <tbody>\n                  ${data.sources.map((src) => {\n                    const flags = src.flags && typeof src.flags === 'object'\n                      ? Object.entries(src.flags).filter(([, v]) => v === true).map(([k]) => k)\n                      : [];\n                    const riskVal = src.risk !== undefined && src.risk !== null ? Number(src.risk) : null;\n                    const rCls = riskVal === null ? '' : (riskVal <= 20 ? 'chip-ok' : (riskVal <= 50 ? 'chip-warn' : 'chip-err'));\n                    return `<tr>\n                      <td style=\"font-weight:500\">${esc(src.source || '')}</td>\n                      <td>${riskVal !== null ? `<span class=\"chip ${rCls}\">${riskVal}</span>` : '<span class=\"muted\">--</span>'}</td>\n                      <td>${flags.length ? flags.map((f) => `<span class=\"chip\" style=\"margin-right:4px\">${esc(f)}</span>`).join('') : '<span class=\"muted\">clean</span>'}</td>\n                      <td>${src.ok ? '<span style=\"color:var(--ok)\">正常</span>' : '<span style=\"color:var(--err)\">异常</span>'}</td>\n                    </tr>`;\n                  }).join('')}\n                </tbody>\n              </table>\n            </div>\n          </div>\n        `;\n      }\n\n      $('ipDetailBody').innerHTML = html;\n\n      // 配额与来源提示\n      const arb = data.quota?.arbitraryLookup;\n      const quotaParts = ['数据来源：ipok.io'];\n      if (data.upstream) quotaParts.push(`模式：${data.upstream}`);\n      if (arb && arb.remaining !== undefined) {\n        quotaParts.push(`今日新鲜配额剩余：${arb.remaining}/${arb.limit ?? '-'}`);\n      }\n      $('ipDetailQuota').textContent = quotaParts.join(' · ');\n    }\n\n    window.openIpDetail = async function (itemId, ip, force = false) {\n      state.ipDetailCtx = { itemId, ip };\n      $('ipDetailBadge').textContent = ip || '--';\n      $('quickIpInput').value = ip || '';\n      $('ipDetailQuota').textContent = '数据来源：ipok.io';\n      $('ipDetailBody').innerHTML = `<div class=\"empty-state\" style=\"padding:36px\">\n        <span class=\"spin\" style=\"font-size:18px;color:var(--accent)\">◌</span>\n        <p style=\"margin:10px 0 0\">正在查询 ${esc(ip)} 的风控与解锁详情...</p>\n      </div>`;\n      openModal('ipDetailModal');\n\n      const btn = $('btnRefreshIpDetail');\n      btn.disabled = true;\n      try {\n        const res = await apiCall('ip_detail', 'POST', { itemId, ip, force });\n        if (!res.ok) {\n          $('ipDetailBody').innerHTML = `<div class=\"empty-state\" style=\"padding:32px\">\n            <h3 style=\"color:var(--err)\">查询失败</h3>\n            <p>${esc(res.error || '无法连接 IP 情报接口')}</p>\n          </div>`;\n          return;\n        }\n        if (res.summary && itemId) {\n          const item = state.items.find((x) => x.id === itemId);\n          if (item && item.lastResult) {\n            item.lastResult.ipokSummary = res.summary;\n            renderTable();\n          }\n        }\n        renderIpDetail(res.data || {}, !!res.cached);\n      } catch (e) {\n        $('ipDetailBody').innerHTML = `<div class=\"empty-state\" style=\"padding:32px\">\n          <h3 style=\"color:var(--err)\">请求异常</h3>\n          <p>${esc(e?.message || '网络错误')}</p>\n        </div>`;\n      } finally {\n        btn.disabled = false;\n      }\n    };\n\n    $('btnRefreshIpDetail').addEventListener('click', () => {\n      const { itemId, ip } = state.ipDetailCtx;\n      if (ip || itemId) openIpDetail(itemId, ip, true);\n    });\n\n    $('btnQuickIp').addEventListener('click', () => {\n      state.ipDetailCtx = { itemId: '', ip: '' };\n      $('ipDetailBadge').textContent = '任意 IP';\n      $('quickIpInput').value = '';\n      $('ipDetailQuota').textContent = '数据来源：ipok.io';\n      $('ipDetailBody').innerHTML = `<div class=\"empty-state\" style=\"padding:36px\">\n        <h3>手动查询公网 IP 体检报告</h3>\n        <p>在右上角输入框填入任意 IPv4 / IPv6 地址并点击“查询”，即可查看综合风险分、AI 与流媒体解锁评估。</p>\n      </div>`;\n      openModal('ipDetailModal');\n      setTimeout(() => $('quickIpInput').focus(), 50);\n    });\n\n    function runQuickIpLookup() {\n      const ip = $('quickIpInput').value.trim();\n      if (!ip) return toast('请输入要查询的 IP 地址');\n      openIpDetail('', ip, false);\n    }\n    $('btnQuickIpGo').addEventListener('click', runQuickIpLookup);\n    $('quickIpInput').addEventListener('keydown', (e) => { if (e.key === 'Enter') runQuickIpLookup(); });\n\n    // ------------------------------------------------------------------------\n    // 一键导出可用 VLESS 节点（vless:// 链接 / Base64 订阅 / Clash YAML）\n    // ------------------------------------------------------------------------\n    function buildVlessUri(it) {\n      const hostFmt = (it.host || '').includes(':') && !(it.host || '').startsWith('[') ? `[${it.host}]` : (it.host || '');\n      const params = new URLSearchParams();\n      params.set('encryption', 'none');\n      params.set('security', it.security || 'none');\n      params.set('type', it.network || 'tcp');\n      if (it.sni) params.set('sni', it.sni);\n      if (it.fp && (it.security === 'tls' || it.security === 'reality')) params.set('fp', it.fp);\n      if (it.flow) params.set('flow', it.flow);\n      if (it.network === 'ws' || it.network === 'httpupgrade' || it.network === 'xhttp') {\n        if (it.wsHost) params.set('host', it.wsHost);\n        if (it.wsPath) params.set('path', it.wsPath);\n      } else if (it.network === 'grpc' && it.grpcServiceName) {\n        params.set('serviceName', it.grpcServiceName);\n      }\n      if (it.security === 'reality') {\n        if (it.pbk) params.set('pbk', it.pbk);\n        if (it.sid) params.set('sid', it.sid);\n        if (it.spx) params.set('spx', it.spx);\n      }\n      if (it.allowInsecure) params.set('allowInsecure', '1');\n      const frag = encodeURIComponent(it.name || `${it.host}:${it.port}`);\n      return `vless://${encodeURIComponent(it.uuid || '')}@${hostFmt}:${it.port}?${params.toString()}#${frag}`;\n    }\n\n    function buildClashYaml(list) {\n      const lines = ['proxies:'];\n      for (const it of list) {\n        const q = (v) => JSON.stringify(String(v ?? ''));\n        lines.push(`  - name: ${q(it.name || `${it.host}:${it.port}`)}`);\n        lines.push(`    type: vless`);\n        lines.push(`    server: ${q(it.host)}`);\n        lines.push(`    port: ${Number(it.port) || 443}`);\n        lines.push(`    uuid: ${q(it.uuid)}`);\n        lines.push(`    network: ${q(it.network || 'tcp')}`);\n        lines.push(`    tls: ${it.security === 'tls' || it.security === 'reality' ? 'true' : 'false'}`);\n        if (it.sni) lines.push(`    servername: ${q(it.sni)}`);\n        if (it.flow) lines.push(`    flow: ${q(it.flow)}`);\n        if (it.fp) lines.push(`    client-fingerprint: ${q(it.fp)}`);\n        if (it.allowInsecure) lines.push(`    skip-cert-verify: true`);\n        if (it.network === 'ws') {\n          lines.push(`    ws-opts:`);\n          lines.push(`      path: ${q(it.wsPath || '/')}`);\n          if (it.wsHost) {\n            lines.push(`      headers:`);\n            lines.push(`        Host: ${q(it.wsHost)}`);\n          }\n        } else if (it.network === 'grpc' && it.grpcServiceName) {\n          lines.push(`    grpc-opts:`);\n          lines.push(`      grpc-service-name: ${q(it.grpcServiceName)}`);\n        }\n        if (it.security === 'reality') {\n          lines.push(`    reality-opts:`);\n          lines.push(`      public-key: ${q(it.pbk || '')}`);\n          if (it.sid) lines.push(`      short-id: ${q(it.sid)}`);\n        }\n      }\n      return lines.join('\\n');\n    }\n\n    window.copyVlessUri = function (id) {\n      const it = state.items.find((x) => x.id === id);\n      if (!it || it.kind !== 'vless' || !it.uuid) return toast('无法生成该节点链接');\n      copyText(buildVlessUri(it), `已复制「${it.name}」的 vless:// 链接`);\n    };\n\n    function refreshExportOutput() {\n      const scope = $('exportScope').value;\n      const fmt = $('exportFormat').value;\n      let pool = [];\n      if (scope === 'online') pool = state.items.filter((x) => x.kind === 'vless' && x.lastResult?.status === 'online');\n      else if (scope === 'filtered') pool = getFilteredItems().filter((x) => x.kind === 'vless');\n      else if (scope === 'selected') pool = state.items.filter((x) => x.kind === 'vless' && state.selectedIds.has(x.id));\n      else pool = state.items.filter((x) => x.kind === 'vless');\n\n      if ($('exportSortLatency').checked) {\n        pool = [...pool].sort((a, b) => {\n          const la = a.lastResult?.status === 'online' ? (a.lastResult.latencyMs || 99999) : 999999;\n          const lb = b.lastResult?.status === 'online' ? (b.lastResult.latencyMs || 99999) : 999999;\n          return la - lb;\n        });\n      }\n\n      $('exportCountHint').textContent = `共 ${pool.length} 个可导出 VLESS 节点`;\n      if (pool.length === 0) {\n        $('exportOutput').value = '';\n        return;\n      }\n      if (fmt === 'clash') {\n        $('exportOutput').value = buildClashYaml(pool);\n      } else {\n        const raw = pool.map(buildVlessUri).join('\\n');\n        if (fmt === 'base64') {\n          const bytes = new TextEncoder().encode(raw);\n          let bin = '';\n          for (const b of bytes) bin += String.fromCharCode(b);\n          $('exportOutput').value = btoa(bin);\n        } else {\n          $('exportOutput').value = raw;\n        }\n      }\n    }\n\n    function openExportModal(defaultScope = 'online') {\n      $('exportScope').value = defaultScope;\n      refreshExportOutput();\n      openModal('exportModal');\n    }\n    $('btnExportNodes').addEventListener('click', () => openExportModal('online'));\n    $('exportScope').addEventListener('change', refreshExportOutput);\n    $('exportFormat').addEventListener('change', refreshExportOutput);\n    $('exportSortLatency').addEventListener('change', refreshExportOutput);\n\n    $('btnCopyExport').addEventListener('click', () => {\n      const val = $('exportOutput').value;\n      if (!val) return toast('没有可复制的内容');\n      copyText(val, '导出内容已复制到剪贴板');\n    });\n\n    $('btnDownloadExport').addEventListener('click', () => {\n      const val = $('exportOutput').value;\n      if (!val) return toast('没有可下载的内容');\n      const fmt = $('exportFormat').value;\n      const ext = fmt === 'clash' ? 'yaml' : 'txt';\n      const blob = new Blob([val], { type: 'text/plain;charset=utf-8' });\n      const a = document.createElement('a');\n      a.href = URL.createObjectURL(blob);\n      a.download = `netprobe-vless-${fmt}.${ext}`;\n      a.click();\n      URL.revokeObjectURL(a.href);\n    });\n\n    // ------------------------------------------------------------------------\n    // 系统设置（4 标签页 · 全 KV 持久化 · 在线路由测试 · 全量备份恢复）\n    // ------------------------------------------------------------------------\n    function switchSettingsTab(tab) {\n      ['network', 'appearance', 'access', 'admin'].forEach((k) => {\n        $(`stab-${k}`).classList.toggle('hidden', k !== tab);\n      });\n      $('settingsTabs').querySelectorAll('.tab-btn').forEach((b) => {\n        b.classList.toggle('active', b.dataset.stab === tab);\n      });\n    }\n    $('settingsTabs').addEventListener('click', (e) => {\n      const btn = e.target.closest('[data-stab]');\n      if (btn) switchSettingsTab(btn.dataset.stab);\n    });\n\n    window.openSettingsModal = function (initialTab = 'network') {\n      const s = state.settings;\n      switchSettingsTab(initialTab);\n      $('setSiteTitle').value = s.siteTitle || '';\n      $('setSiteSub').value = s.siteSubtitle || '';\n      $('setFooterText').value = s.footerText || '';\n      $('setDefaultTheme').value = s.defaultTheme || 'system';\n      $('setHideEngineBadge').checked = !!s.hideEngineBadge;\n      $('setTimeout').value = s.timeoutSec || 8;\n      $('setConcurrency').value = s.concurrency || 4;\n      $('setExitProvider').value = s.exitCheckProvider || 'auto';\n      $('setCustomExitUrl').value = s.customExitUrl || '';\n      $('setIpokApiTpl').value = s.ipokApiTemplate || 'https://ipok.io/api/ip?ip={ip}';\n      $('setPublicView').checked = !!s.publicView;\n      $('setAllowGuestTest').checked = !!s.allowGuestTest;\n      $('setMaskEntrance').checked = !!s.maskEntranceForGuest;\n      $('setMaskExitIp').checked = !!s.maskExitIpForGuest;\n      $('setAutoIpok').checked = !!s.autoIpokOnTest;\n      $('setNewUser').value = '';\n      $('setNewPass').value = '';\n\n      const isCf = state.engine === 'cf-worker' || state.engine === 'cf-pages';\n      $('phpEngineSettings').classList.toggle('hidden', isCf);\n      $('phpRelayTokenWrap').classList.toggle('hidden', isCf);\n      $('cfRouteSettings').classList.toggle('hidden', !isCf);\n      $('cfDohWrap').classList.toggle('hidden', !isCf);\n      $('cfCustomDohWrap').classList.toggle('hidden', !isCf);\n      $('cfRelaySettings').classList.toggle('hidden', !isCf);\n      $('cfRelayTokenWrap').classList.toggle('hidden', !isCf);\n\n      if (isCf) {\n        $('setOutboundRoute').value = s.outboundRoute || '';\n        $('setForceProxy').checked = !!s.forceProxy;\n        $('setDohProvider').value = s.dohProvider || 'auto';\n        $('setCustomDohUrl').value = s.customDohUrl || '';\n        $('setRelayUrl').value = s.relayUrl || '';\n        $('setCfRelayToken').value = s.relayToken || '';\n        const resolved = state.capabilities.routeResolvedSample || [];\n        $('cfRoutePreview').textContent = state.capabilities.routeConfigured\n          ? `ProxyIP 已生效（${state.capabilities.routeSource === 'kv' ? 'KV 后台配置' : '外部配置'} · ${(state.capabilities.routeMode || 'relay').toUpperCase()}）：${resolved.length ? resolved.join(', ') + (state.capabilities.routeTotalCount > resolved.length ? ` 等共 ${state.capabilities.routeTotalCount} 个候选` : '') : '已启用'}`\n          : '未配置 ProxyIP / 出站路由（非 CF 普通服务器始终直连；需测试 CF 托管站点/节点时直接在此填入 ProxyIP 或 TXT 域名并保存即可，无需配置任何环境变量）';\n      } else {\n        $('setXrayPath').value = s.xrayPath || '';\n        $('setRelayApiToken').value = s.relayApiToken || '';\n      }\n      openModal('settingsModal');\n    };\n    $('btnSettings').addEventListener('click', () => openSettingsModal('network'));\n\n    $('btnTestRoute').addEventListener('click', async () => {\n      const routeSpec = $('setOutboundRoute').value.trim();\n      if (!routeSpec) return toast('请先输入要测试的 ProxyIP / TXT 域名或代理地址');\n      const btn = $('btnTestRoute');\n      btn.disabled = true;\n      btn.textContent = '解析中...';\n      try {\n        const res = await apiCall('test_route', 'POST', {\n          outboundRoute: routeSpec,\n          dohProvider: $('setDohProvider').value,\n          customDohUrl: $('setCustomDohUrl').value.trim(),\n        });\n        if (!res.ok) {\n          $('cfRoutePreview').textContent = `解析失败：${res.error || '未知错误'}`;\n          return toast(res.error || '解析失败');\n        }\n        const list = res.entries || [];\n        $('cfRoutePreview').textContent = list.length > 0\n          ? `ProxyIP 解析成功（模式：${String(res.mode || '').toUpperCase()} · 耗时 ${res.ms}ms · 共 ${list.length} 个候选）：${list.slice(0, 8).join(', ')}${list.length > 8 ? ` ...` : ''}`\n          : '未解析到有效 ProxyIP / 出站节点，请检查格式或域名 TXT 记录';\n      } finally {\n        btn.disabled = false;\n        btn.textContent = '测试解析';\n      }\n    });\n\n    $('btnSaveSettings').addEventListener('click', async () => {\n      const payload = {\n        siteTitle: $('setSiteTitle').value.trim(),\n        siteSubtitle: $('setSiteSub').value.trim(),\n        footerText: $('setFooterText').value.trim(),\n        defaultTheme: $('setDefaultTheme').value,\n        hideEngineBadge: $('setHideEngineBadge').checked,\n        timeoutSec: Number($('setTimeout').value) || 8,\n        concurrency: Number($('setConcurrency').value) || 4,\n        exitCheckProvider: $('setExitProvider').value,\n        customExitUrl: $('setCustomExitUrl').value.trim(),\n        ipokApiTemplate: $('setIpokApiTpl').value.trim(),\n        publicView: $('setPublicView').checked,\n        allowGuestTest: $('setAllowGuestTest').checked,\n        maskEntranceForGuest: $('setMaskEntrance').checked,\n        maskExitIpForGuest: $('setMaskExitIp').checked,\n        autoIpokOnTest: $('setAutoIpok').checked,\n        newUsername: $('setNewUser').value.trim(),\n        newPassword: $('setNewPass').value,\n      };\n      if (state.engine === 'cf-worker' || state.engine === 'cf-pages') {\n        payload.outboundRoute = $('setOutboundRoute').value.trim();\n        payload.forceProxy = $('setForceProxy').checked;\n        payload.dohProvider = $('setDohProvider').value;\n        payload.customDohUrl = $('setCustomDohUrl').value.trim();\n        payload.relayUrl = $('setRelayUrl').value.trim();\n        payload.relayToken = $('setCfRelayToken').value.trim();\n      } else {\n        payload.xrayPath = $('setXrayPath').value.trim();\n        payload.relayApiToken = $('setRelayApiToken').value.trim();\n      }\n      const res = await apiCall('save_settings', 'POST', payload);\n      if (!res.ok) return toast(res.error || '保存设置失败');\n      closeModal('settingsModal');\n      toast('设置已保存到持久化存储');\n      await loadInit();\n    });\n\n    // 全量备份导出 / 导入 / 清空测速结果\n    $('btnExportBackup').addEventListener('click', async () => {\n      const res = await apiCall('export_backup', 'GET');\n      if (!res.ok || !res.backup) return toast(res.error || '导出备份失败');\n      const d = new Date();\n      const stamp = `${d.getFullYear()}${String(d.getMonth() + 1).padStart(2, '0')}${String(d.getDate()).padStart(2, '0')}`;\n      const blob = new Blob([JSON.stringify(res.backup, null, 2)], { type: 'application/json;charset=utf-8' });\n      const a = document.createElement('a');\n      a.href = URL.createObjectURL(blob);\n      a.download = `netprobe-backup-${stamp}.json`;\n      a.click();\n      URL.revokeObjectURL(a.href);\n      toast('完整配置备份 JSON 已下载');\n    });\n\n    $('btnImportBackupReplace').addEventListener('click', () => {\n      state.backupImportMode = 'replace';\n      $('backupFileInput').value = '';\n      $('backupFileInput').click();\n    });\n    $('btnImportBackupMerge').addEventListener('click', () => {\n      state.backupImportMode = 'merge';\n      $('backupFileInput').value = '';\n      $('backupFileInput').click();\n    });\n    $('backupFileInput').addEventListener('change', async (e) => {\n      const file = e.target.files?.[0];\n      if (!file) return;\n      try {\n        const text = await file.text();\n        const backup = JSON.parse(text);\n        const mode = state.backupImportMode;\n        const { confirmed } = await showConfirm({\n          title: mode === 'replace' ? '覆盖导入备份' : '合并导入备份',\n          message: mode === 'replace'\n            ? `将用「${file.name}」覆盖当前全部设置、订阅组和节点列表，是否继续？`\n            : `将把「${file.name}」中的设置、订阅组和未重复节点合并到当前面板，是否继续？`,\n          confirmText: '确认导入',\n          danger: mode === 'replace',\n        });\n        if (!confirmed) return;\n        const res = await apiCall('import_backup', 'POST', { backup, mode });\n        if (!res.ok) return toast(res.error || '导入备份失败');\n        closeModal('settingsModal');\n        toast('备份恢复成功');\n        await loadInit();\n      } catch {\n        toast('无法解析所选 JSON 文件');\n      }\n    });\n\n    $('btnClearResults').addEventListener('click', async () => {\n      const { confirmed } = await showConfirm({\n        title: '清空测速结果',\n        message: '确认清空所有节点的历史延迟与落地 IP 记录吗？（节点与订阅组配置本身不会被删除）',\n        confirmText: '确认清空',\n        danger: true,\n      });\n      if (!confirmed) return;\n      const res = await apiCall('clear_results', 'POST');\n      if (!res.ok) return toast(res.error || '清空失败');\n      applyAuthoritativeState(res);\n      toast('已清空全部测速与历史记录');\n    });\n\n    // 键盘 Escape & 点击遮罩关闭弹窗\n    document.addEventListener('keydown', (e) => {\n      if (e.key !== 'Escape') return;\n      if (!$('confirmModal').classList.contains('hidden')) {\n        $('btnConfirmCancel').click();\n        return;\n      }\n      ['exportModal', 'ipDetailModal', 'subsModal', 'settingsModal', 'vlessModal', 'serverModal', 'loginModal']\n        .forEach((id) => closeModal(id));\n    });\n    document.querySelectorAll('.modal-backdrop').forEach((el) => {\n      if (el.id === 'confirmModal') return;\n      el.addEventListener('click', (e) => {\n        if (e.target === el) closeModal(el.id);\n      });\n    });\n\n    // 启动\n    applyTheme('system');\n    loadInit();\n  </script>\n</body>\n</html>\n";

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    let api = url.searchParams.get('api');
    if (!api) {
      const m = url.pathname.match(/\/api\/([a-z0-9_]+)$/i);
      if (m) api = m[1].toLowerCase();
    }

    if (!api) {
      return new Response(HTML_PAGE, {
        status: 200,
        headers: { 'Content-Type': 'text/html; charset=utf-8' },
      });
    }

    const { data, kvBound } = await loadState(env);
    const cookies = parseCookies(request.headers.get('Cookie') || '');
    const isAdmin = await verifyAuthToken(cookies[COOKIE_NAME], data, env);
    const method = request.method.toUpperCase();
    const isHttps = url.protocol === 'https:';
    const routeConfig = (api === 'init' || api === 'test' || api === 'fetch_sub' || api === 'ip_detail')
      ? await resolveOutboundConfig(env, data.settings)
      : { configured: false, source: '', mode: '', entries: [], txtResolvedCount: 0, forceProxy: false };

    if (api === 'init') {
      const canView = isAdmin || !!data.settings.publicView;
      const items = canView ? data.items.map((it) => sanitizeItem(it, isAdmin, data.settings)) : [];
      const subs = canView ? data.subscriptions.map((sub) => sanitizeSub(sub, isAdmin)) : [];
      const pubSettings = {
        siteTitle: data.settings.siteTitle,
        siteSubtitle: data.settings.siteSubtitle,
        footerText: String(data.settings.footerText || ''),
        defaultTheme: String(data.settings.defaultTheme || 'system'),
        hideEngineBadge: !!data.settings.hideEngineBadge,
        publicView: !!data.settings.publicView,
        allowGuestTest: !!data.settings.allowGuestTest,
        maskEntranceForGuest: !!data.settings.maskEntranceForGuest,
        maskExitIpForGuest: !!data.settings.maskExitIpForGuest,
        autoIpokOnTest: !!data.settings.autoIpokOnTest,
        exitCheckProvider: data.settings.exitCheckProvider,
        timeoutSec: Number(data.settings.timeoutSec || 8),
        concurrency: Math.max(1, Math.min(8, Number(data.settings.concurrency || 4))),
      };
      const capabilities = {
        vlessNative: ['tcp', 'ws', 'httpupgrade'],
        kvBound,
        routeConfigured: routeConfig.configured,
        routeMode: routeConfig.mode,
        routeSource: routeConfig.source,
        routeTxtCount: routeConfig.txtResolvedCount || 0,
        relayConfigured: !!String(data.settings.relayUrl || '').trim(),
      };
      if (isAdmin) {
        pubSettings.outboundRoute = data.settings.outboundRoute || '';
        pubSettings.dohProvider = data.settings.dohProvider || 'auto';
        pubSettings.customDohUrl = data.settings.customDohUrl || '';
        pubSettings.customExitUrl = data.settings.customExitUrl || '';
        pubSettings.ipokApiTemplate = data.settings.ipokApiTemplate || 'https://ipok.io/api/ip?ip={ip}';
        pubSettings.forceProxy = !!data.settings.forceProxy;
        pubSettings.relayUrl = data.settings.relayUrl || '';
        pubSettings.relayToken = data.settings.relayToken || '';
        pubSettings.isDefaultPass = !!data.admin.isDefaultPass;
        pubSettings.adminUser = data.admin.username;
        capabilities.routeTotalCount = routeConfig.entries.length;
        capabilities.routeResolvedSample = routeConfig.entries
          .slice(0, 4)
          .map((e) => (e.type === 'relay' ? `${e.hostname}:${e.port}` : `${e.type}://${e.hostname}:${e.port}`));
      }
      return jsonResponse({
        ok: true,
        engine: 'cf-worker',
        authenticated: isAdmin,
        canView,
        capabilities,
        settings: pubSettings,
        subscriptions: subs,
        items,
      });
    }

    if (api === 'login' && method === 'POST') {
      const body = await request.json().catch(() => ({}));
      const user = String(body.username || '').trim();
      const pass = String(body.password || '');
      const validUser = timingSafeEqual(data.admin.username, user);
      const validPass = await verifyPassword(pass, data.admin.passwordHash);
      if (!validUser || !validPass) {
        return jsonResponse({ ok: false, error: '管理员账号或密码错误' }, 401);
      }
      const token = await makeAuthToken(user, env?.AUTH_SECRET || data.secret);
      return jsonResponse(
        { ok: true },
        200,
        { 'Set-Cookie': buildCookieHeader(token, TOKEN_TTL_SEC, isHttps) }
      );
    }

    if (api === 'logout' && method === 'POST') {
      return jsonResponse(
        { ok: true },
        200,
        { 'Set-Cookie': buildCookieHeader('', 0, isHttps) }
      );
    }

    if (api === 'test' && method === 'POST') {
      if (!isAdmin && !data.settings.allowGuestTest) {
        return jsonResponse({ ok: false, error: '当前仅允许管理员执行测试，请先登录' }, 403);
      }
      const body = await request.json().catch(() => ({}));
      let targetItem = null;
      let itemIndex = -1;
      if (body.item && typeof body.item === 'object') {
        if (!isAdmin) return jsonResponse({ ok: false, error: '未登录禁止测试自定义节点' }, 403);
        targetItem = body.item;
      } else if (body.id) {
        itemIndex = data.items.findIndex((x) => x.id === body.id);
        if (itemIndex >= 0) targetItem = data.items[itemIndex];
      }
      if (!targetItem) {
        return jsonResponse({ ok: false, error: '未找到待测试的目标节点' }, 404);
      }

      const result = targetItem.kind === 'vless'
        ? await testVless(targetItem, data.settings, routeConfig)
        : await testServer(targetItem, data.settings, routeConfig);

      if (data.settings.autoIpokOnTest && result.exitIp) {
        const ipok = await fetchIpok(result.exitIp, routeConfig, false, data.settings.ipokApiTemplate);
        if (ipok.ok) {
          result.ipokSummary = ipok.summary;
        }
      }

      let updatedHistory = null;
      if (itemIndex >= 0 && kvBound) {
        const fresh = (await loadState(env)).data;
        const idx = fresh.items.findIndex((x) => x.id === targetItem.id);
        if (idx >= 0) {
          fresh.items[idx].lastResult = result;
          const hist = Array.isArray(fresh.items[idx].history) ? fresh.items[idx].history : [];
          hist.push({
            t: Number(result.testedAt || Math.floor(Date.now() / 1000)),
            s: String(result.status || 'offline'),
            m: Number(result.latencyMs || 0),
          });
          fresh.items[idx].history = hist.slice(-8);
          updatedHistory = fresh.items[idx].history;
          await saveState(env, fresh);
        }
      }

      const clientRes = structuredClone(result);
      if (!isAdmin && data.settings.maskExitIpForGuest) {
        if (clientRes.exitIp) clientRes.exitIp = maskIpOrHost(clientRes.exitIp);
        if (clientRes.entranceIp) clientRes.entranceIp = maskIpOrHost(clientRes.entranceIp);
      }
      return jsonResponse({ ok: true, result: clientRes, history: updatedHistory });
    }

    if (api === 'ip_detail' && method === 'POST') {
      if (!isAdmin && !data.settings.allowGuestTest) {
        return jsonResponse({ ok: false, error: '当前仅允许管理员查询 IP 详情，请先登录' }, 403);
      }
      const body = await request.json().catch(() => ({}));
      const itemId = String(body.itemId || '').trim();
      let ip = '';
      if (itemId) {
        const found = data.items.find((x) => x.id === itemId);
        if (found?.lastResult) {
          ip = String(found.lastResult.exitIp || found.lastResult.entranceIp || '').trim();
        }
      }
      if (!ip) {
        const reqIp = String(body.ip || '').trim();
        if (reqIp && (isAdmin || data.settings.allowGuestTest)) {
          ip = reqIp;
        }
      }
      if (!ip || !isIp(ip)) {
        return jsonResponse({ ok: false, error: '未找到有效的可查询 IP 地址' }, 400);
      }

      const ipok = await fetchIpok(ip, routeConfig, !!body.force, data.settings.ipokApiTemplate);
      if (!ipok.ok) {
        return jsonResponse({ ok: false, error: ipok.error }, 502);
      }

      if (itemId && kvBound) {
        const fresh = (await loadState(env)).data;
        const idx = fresh.items.findIndex((x) => x.id === itemId);
        if (idx >= 0 && fresh.items[idx].lastResult) {
          fresh.items[idx].lastResult.ipokSummary = ipok.summary;
          await saveState(env, fresh);
        }
      }

      const outData = structuredClone(ipok.data);
      if (!isAdmin && data.settings.maskExitIpForGuest && outData?.geo?.ip) {
        outData.geo.ip = maskIpOrHost(outData.geo.ip);
      }
      return jsonResponse({ ok: true, data: outData, summary: ipok.summary, cached: !!ipok.cached });
    }

    if (!isAdmin) {
      return jsonResponse({ ok: false, error: '需要管理员登录权限' }, 401);
    }

    if (api === 'test_route' && method === 'POST') {
      const body = await request.json().catch(() => ({}));
      const testSettings = {
        ...data.settings,
        outboundRoute: String(body.outboundRoute || '').trim(),
        dohProvider: body.dohProvider || data.settings.dohProvider || 'auto',
        customDohUrl: body.customDohUrl !== undefined ? String(body.customDohUrl).trim() : (data.settings.customDohUrl || ''),
      };
      const t0 = Date.now();
      const cfg = await resolveOutboundConfig({}, testSettings, { forceRefresh: true });
      const ms = Date.now() - t0;
      return jsonResponse({
        ok: true,
        configured: cfg.configured,
        mode: cfg.mode,
        txtCount: cfg.txtResolvedCount || 0,
        ms,
        entries: cfg.entries.map((e) => (e.type === 'relay' ? `${e.hostname}:${e.port}` : `${e.type}://${e.hostname}:${e.port}`)),
      });
    }

    if (api === 'save_item' && method === 'POST') {
      if (!kvBound) return jsonResponse({ ok: false, error: '未绑定 PROBE_KV，无法持久化保存节点' }, 400);
      const body = await request.json().catch(() => ({}));
      const kind = body.kind === 'vless' ? 'vless' : 'server';
      const host = String(body.host || '').trim();
      const port = Number(body.port || (kind === 'vless' ? 443 : 80));
      if (!host || port < 1 || port > 65535) {
        return jsonResponse({ ok: false, error: '请填写有效的主机地址和端口 (1-65535)' }, 400);
      }
      const existingIdx = body.id ? data.items.findIndex((x) => x.id === body.id) : -1;
      const prev = existingIdx >= 0 ? data.items[existingIdx] : {};
      const id = existingIdx >= 0 ? prev.id : `n_${randomHex(6)}`;
      const item = {
        id,
        kind,
        name: String(body.name || '').trim() || `${host}:${port}`,
        host,
        port,
        tag: String(body.tag || '').trim(),
        subId: body.subId !== undefined ? String(body.subId || '').trim() : String(prev.subId || ''),
        subName: body.subName !== undefined ? String(body.subName || '').trim() : String(prev.subName || ''),
        remark: String(body.remark || '').trim(),
        createdAt: existingIdx >= 0 ? (prev.createdAt || Math.floor(Date.now() / 1000)) : Math.floor(Date.now() / 1000),
        lastResult: existingIdx >= 0 ? (prev.lastResult || null) : null,
        history: existingIdx >= 0 && Array.isArray(prev.history) ? prev.history : [],
      };
      if (kind === 'server') {
        item.checkType = ['tcp', 'http', 'https', 'ip_url'].includes(body.checkType) ? body.checkType : 'tcp';
        item.httpPath = String(body.httpPath || '/').trim() || '/';
      } else {
        const uuid = String(body.uuid || '').trim();
        if (!uuid) return jsonResponse({ ok: false, error: 'VLESS 节点必须填写 UUID' }, 400);
        item.uuid = uuid;
        item.network = String(body.network || 'tcp').trim().toLowerCase() || 'tcp';
        item.security = String(body.security || 'none').trim().toLowerCase() || 'none';
        item.sni = String(body.sni || '').trim();
        item.wsHost = String(body.wsHost || '').trim();
        item.wsPath = String(body.wsPath || '/').trim() || '/';
        item.grpcServiceName = String(body.grpcServiceName || '').trim();
        item.flow = String(body.flow || '').trim();
        item.pbk = String(body.pbk || '').trim();
        item.sid = String(body.sid || '').trim();
        item.fp = String(body.fp || 'chrome').trim();
        item.spx = String(body.spx || '/').trim();
        item.allowInsecure = !!body.allowInsecure;
      }
      if (existingIdx >= 0) data.items[existingIdx] = item;
      else data.items.push(item);
      await saveState(env, data);
      return jsonResponse({ ok: true, item, items: data.items, subscriptions: data.subscriptions });
    }

    if (api === 'import_items' && method === 'POST') {
      if (!kvBound) return jsonResponse({ ok: false, error: '未绑定 PROBE_KV，无法导入节点' }, 400);
      const body = await request.json().catch(() => ({}));
      const list = Array.isArray(body.items) ? body.items : [];
      const dedup = body.dedup !== false;
      const subId = String(body.subId || '').trim();
      const subName = String(body.subName || '').trim();
      if (list.length === 0) return jsonResponse({ ok: false, error: '没有可导入的节点' }, 400);

      const seen = new Set(data.items.map((it) => `${it.kind}|${it.host}|${it.port}|${it.uuid || ''}`));
      let added = 0;
      let skipped = 0;
      for (const raw of list) {
        if (!raw || typeof raw !== 'object') continue;
        const kind = raw.kind === 'server' ? 'server' : 'vless';
        const host = String(raw.host || '').trim();
        const port = Number(raw.port || 443);
        const uuid = String(raw.uuid || '').trim();
        if (!host || port < 1 || port > 65535 || (kind === 'vless' && !uuid)) { skipped++; continue; }
        const key = `${kind}|${host}|${port}|${uuid}`;
        if (dedup && seen.has(key)) { skipped++; continue; }
        seen.add(key);
        const item = {
          id: `n_${randomHex(6)}`,
          kind,
          name: String(raw.name || '').trim() || `${host}:${port}`,
          host,
          port,
          tag: String(raw.tag || '').trim(),
          subId: subId || String(raw.subId || '').trim(),
          subName: subName || String(raw.subName || '').trim(),
          remark: String(raw.remark || '').trim(),
          createdAt: Math.floor(Date.now() / 1000),
          lastResult: null,
          history: [],
        };
        if (kind === 'vless') {
          item.uuid = uuid;
          item.network = String(raw.network || 'tcp').trim().toLowerCase() || 'tcp';
          item.security = String(raw.security || 'none').trim().toLowerCase() || 'none';
          item.sni = String(raw.sni || '').trim();
          item.wsHost = String(raw.wsHost || '').trim();
          item.wsPath = String(raw.wsPath || '/').trim() || '/';
          item.grpcServiceName = String(raw.grpcServiceName || '').trim();
          item.flow = String(raw.flow || '').trim();
          item.pbk = String(raw.pbk || '').trim();
          item.sid = String(raw.sid || '').trim();
          item.fp = String(raw.fp || 'chrome').trim();
          item.spx = String(raw.spx || '/').trim();
          item.allowInsecure = !!raw.allowInsecure;
        } else {
          item.checkType = raw.checkType || 'tcp';
          item.httpPath = raw.httpPath || '/';
        }
        data.items.push(item);
        added++;
      }
      await saveState(env, data);
      return jsonResponse({ ok: true, added, skipped, items: data.items, subscriptions: data.subscriptions });
    }

    if (api === 'delete_item' && method === 'POST') {
      if (!kvBound) return jsonResponse({ ok: false, error: '未绑定 PROBE_KV' }, 400);
      const body = await request.json().catch(() => ({}));
      const ids = new Set(Array.isArray(body.ids) ? body.ids.map(String) : (body.id ? [String(body.id)] : []));
      const before = data.items.length;
      data.items = data.items.filter((x) => !ids.has(String(x.id)));
      for (const sub of data.subscriptions) {
        sub.nodeCount = data.items.filter((x) => x.subId === sub.id).length;
      }
      await saveState(env, data);
      return jsonResponse({
        ok: true,
        deleted: before - data.items.length,
        items: data.items,
        subscriptions: data.subscriptions,
      });
    }

    if (api === 'save_sub' && method === 'POST') {
      if (!kvBound) return jsonResponse({ ok: false, error: '未绑定 PROBE_KV，无法保存订阅组' }, 400);
      const body = await request.json().catch(() => ({}));
      const name = String(body.name || '').trim();
      const subUrl = String(body.url || '').trim();
      if (!name || !/^https?:\/\//i.test(subUrl)) {
        return jsonResponse({ ok: false, error: '请填写订阅组名称和有效的 http(s):// 订阅链接' }, 400);
      }
      const id = String(body.id || '').trim();
      const idx = id ? data.subscriptions.findIndex((s) => s.id === id) : -1;
      let sub;
      if (idx >= 0) {
        data.subscriptions[idx].name = name;
        data.subscriptions[idx].url = subUrl;
        sub = data.subscriptions[idx];
        for (const it of data.items) {
          if (it.subId === id) it.subName = name;
        }
      } else {
        sub = {
          id: `sub_${randomHex(5)}`,
          name,
          url: subUrl,
          createdAt: Math.floor(Date.now() / 1000),
          lastUpdatedAt: 0,
          nodeCount: 0,
        };
        data.subscriptions.push(sub);
      }
      await saveState(env, data);
      return jsonResponse({ ok: true, sub, subscriptions: data.subscriptions, items: data.items });
    }

    if (api === 'apply_sub_nodes' && method === 'POST') {
      if (!kvBound) return jsonResponse({ ok: false, error: '未绑定 PROBE_KV，无法同步订阅组' }, 400);
      const body = await request.json().catch(() => ({}));
      const subId = String(body.subId || '').trim();
      const list = Array.isArray(body.items) ? body.items : [];
      const subIdx = data.subscriptions.findIndex((s) => s.id === subId);
      if (subIdx < 0) {
        return jsonResponse({ ok: false, error: '未找到对应的订阅组' }, 404);
      }
      const subName = String(data.subscriptions[subIdx].name || '');
      const prevByKey = new Map();
      const otherItems = [];
      for (const it of data.items) {
        if (it.subId === subId) {
          prevByKey.set(`${it.host || ''}|${it.port || ''}|${it.uuid || ''}`, it);
        } else {
          otherItems.push(it);
        }
      }

      const newSubItems = [];
      const seen = new Set();
      let added = 0;
      let kept = 0;
      const nowSec = Math.floor(Date.now() / 1000);
      for (const raw of list) {
        if (!raw || typeof raw !== 'object') continue;
        const host = String(raw.host || '').trim();
        const port = Number(raw.port || 443);
        const uuid = String(raw.uuid || '').trim();
        if (!host || port < 1 || port > 65535 || !uuid) continue;
        const k = `${host}|${port}|${uuid}`;
        if (seen.has(k)) continue;
        seen.add(k);
        const prev = prevByKey.get(k);
        if (prev) kept++; else added++;
        newSubItems.push({
          id: prev ? String(prev.id) : `n_${randomHex(6)}`,
          kind: 'vless',
          name: String(raw.name || '').trim() || `${host}:${port}`,
          host,
          port,
          tag: String(raw.tag || '').trim(),
          subId,
          subName,
          remark: String(raw.remark || '').trim(),
          uuid,
          network: String(raw.network || 'tcp').trim().toLowerCase() || 'tcp',
          security: String(raw.security || 'none').trim().toLowerCase() || 'none',
          sni: String(raw.sni || '').trim(),
          wsHost: String(raw.wsHost || '').trim(),
          wsPath: String(raw.wsPath || '/').trim() || '/',
          grpcServiceName: String(raw.grpcServiceName || '').trim(),
          flow: String(raw.flow || '').trim(),
          pbk: String(raw.pbk || '').trim(),
          sid: String(raw.sid || '').trim(),
          fp: String(raw.fp || 'chrome').trim(),
          spx: String(raw.spx || '/').trim(),
          allowInsecure: !!raw.allowInsecure,
          createdAt: prev ? Number(prev.createdAt || nowSec) : nowSec,
          lastResult: prev ? (prev.lastResult || null) : null,
          history: prev && Array.isArray(prev.history) ? prev.history : [],
        });
      }

      const removed = Math.max(0, prevByKey.size - kept);
      data.items = [...otherItems, ...newSubItems];
      data.subscriptions[subIdx].lastUpdatedAt = nowSec;
      data.subscriptions[subIdx].nodeCount = newSubItems.length;
      await saveState(env, data);
      return jsonResponse({
        ok: true,
        added,
        kept,
        removed,
        total: newSubItems.length,
        items: data.items,
        subscriptions: data.subscriptions,
      });
    }

    if (api === 'delete_sub' && method === 'POST') {
      if (!kvBound) return jsonResponse({ ok: false, error: '未绑定 PROBE_KV' }, 400);
      const body = await request.json().catch(() => ({}));
      const subId = String(body.id || '').trim();
      const deleteNodes = body.deleteNodes !== false;
      data.subscriptions = data.subscriptions.filter((s) => s.id !== subId);
      let deletedNodes = 0;
      if (deleteNodes) {
        const before = data.items.length;
        data.items = data.items.filter((it) => it.subId !== subId);
        deletedNodes = before - data.items.length;
      } else {
        for (const it of data.items) {
          if (it.subId === subId) {
            it.subId = '';
            it.subName = '';
          }
        }
      }
      await saveState(env, data);
      return jsonResponse({
        ok: true,
        deletedNodes,
        items: data.items,
        subscriptions: data.subscriptions,
      });
    }

    if (api === 'fetch_sub' && method === 'POST') {
      const body = await request.json().catch(() => ({}));
      let subUrl = String(body.url || '').trim();
      if (!subUrl && body.subId) {
        const foundSub = data.subscriptions.find((s) => s.id === body.subId);
        if (foundSub) subUrl = String(foundSub.url || '').trim();
      }
      if (!/^https?:\/\//i.test(subUrl)) {
        return jsonResponse({ ok: false, error: '订阅链接必须以 http:// 或 https:// 开头' }, 400);
      }
      let subHost = '';
      try { subHost = new URL(subUrl).hostname; } catch {}
      const subIp = await resolveHostDoH(subHost, data.settings);
      const subIsCf = isCloudflareTarget(subHost, subIp);
      const cfRoutes = getEligibleRoutes(routeConfig, subIsCf, false);

      let errMsg = '';
      if (subIsCf && cfRoutes.length > 0) {
        const pRes = await httpGetViaProxy(subUrl, cfRoutes, 12000);
        if (pRes.ok && pRes.status < 400) {
          return jsonResponse({ ok: true, content: pRes.body });
        }
        errMsg = pRes.error || `HTTP ${pRes.status}`;
      }
      try {
        const resp = await fetchWithTimeout(
          subUrl,
          { headers: { 'User-Agent': 'NetProbe/1.0 (ClashMeta; v2rayN)' } },
          12000
        );
        if (resp.ok) return jsonResponse({ ok: true, content: await resp.text() });
        errMsg = `HTTP ${resp.status}`;
      } catch (e) {
        errMsg = String(e?.message || e);
      }
      if (!subIsCf && routeConfig.configured) {
        const fallback = getEligibleRoutes(routeConfig, false, isCfBlockedError(errMsg));
        if (fallback.length > 0) {
          const pRes = await httpGetViaProxy(subUrl, fallback, 12000);
          if (pRes.ok && pRes.status < 400) {
            return jsonResponse({ ok: true, content: pRes.body });
          }
        }
      }
      return jsonResponse({ ok: false, error: `拉取订阅失败: ${errMsg}` }, 502);
    }

    if (api === 'clear_results' && method === 'POST') {
      if (!kvBound) return jsonResponse({ ok: false, error: '未绑定 PROBE_KV' }, 400);
      for (const it of data.items) {
        it.lastResult = null;
        it.history = [];
      }
      await saveState(env, data);
      return jsonResponse({ ok: true, items: data.items, subscriptions: data.subscriptions });
    }

    if (api === 'dedup_items' && method === 'POST') {
      if (!kvBound) return jsonResponse({ ok: false, error: '未绑定 PROBE_KV' }, 400);
      const seen = new Set();
      const kept = [];
      let removed = 0;
      for (const it of data.items) {
        const k = `${it.kind || ''}|${it.host || ''}|${it.port || ''}|${it.uuid || ''}`;
        if (seen.has(k)) { removed++; continue; }
        seen.add(k);
        kept.push(it);
      }
      data.items = kept;
      for (const sub of data.subscriptions) {
        sub.nodeCount = data.items.filter((x) => x.subId === sub.id).length;
      }
      await saveState(env, data);
      return jsonResponse({ ok: true, removed, items: data.items, subscriptions: data.subscriptions });
    }

    if (api === 'export_backup') {
      return jsonResponse({
        ok: true,
        backup: {
          version: 2,
          exportedAt: Math.floor(Date.now() / 1000),
          engine: 'cf-worker',
          settings: data.settings,
          subscriptions: data.subscriptions,
          items: data.items,
        },
      });
    }

    if (api === 'import_backup' && method === 'POST') {
      if (!kvBound) return jsonResponse({ ok: false, error: '未绑定 PROBE_KV，无法导入备份' }, 400);
      const body = await request.json().catch(() => ({}));
      const bk = (body.backup && typeof body.backup === 'object') ? body.backup : body;
      const mode = body.mode === 'merge' ? 'merge' : 'replace';
      if (!bk || typeof bk !== 'object' || (!bk.items && !bk.settings && !bk.subscriptions)) {
        return jsonResponse({ ok: false, error: '备份 JSON 格式无效' }, 400);
      }
      if (bk.settings && typeof bk.settings === 'object') {
        const defSettings = (await defaultState(env)).settings;
        for (const k of Object.keys(defSettings)) {
          if (Object.prototype.hasOwnProperty.call(bk.settings, k)) {
            data.settings[k] = bk.settings[k];
          }
        }
      }
      if (mode === 'replace') {
        if (Array.isArray(bk.subscriptions)) data.subscriptions = bk.subscriptions;
        if (Array.isArray(bk.items)) data.items = bk.items;
      } else {
        if (Array.isArray(bk.subscriptions)) {
          const subIds = new Set(data.subscriptions.map((s) => String(s.id || '')));
          for (const s of bk.subscriptions) {
            if (s && s.id && !subIds.has(String(s.id))) {
              data.subscriptions.push(s);
              subIds.add(String(s.id));
            }
          }
        }
        if (Array.isArray(bk.items)) {
          const keys = new Set(data.items.map((it) => `${it.kind || ''}|${it.host || ''}|${it.port || ''}|${it.uuid || ''}`));
          for (const it of bk.items) {
            if (!it || typeof it !== 'object') continue;
            const k = `${it.kind || ''}|${it.host || ''}|${it.port || ''}|${it.uuid || ''}`;
            if (!keys.has(k)) {
              data.items.push({ ...it, id: it.id || `n_${randomHex(6)}` });
              keys.add(k);
            }
          }
        }
      }
      await saveState(env, data);
      return jsonResponse({ ok: true, items: data.items, subscriptions: data.subscriptions });
    }

    if (api === 'save_settings' && method === 'POST') {
      if (!kvBound) return jsonResponse({ ok: false, error: '未绑定 PROBE_KV，无法保存设置' }, 400);
      const body = await request.json().catch(() => ({}));
      const s = data.settings;
      if (body.siteTitle !== undefined) s.siteTitle = String(body.siteTitle).trim() || 'NetProbe 节点检测';
      if (body.siteSubtitle !== undefined) s.siteSubtitle = String(body.siteSubtitle).trim();
      if (body.footerText !== undefined) s.footerText = String(body.footerText).trim();
      if (['system', 'light', 'dark'].includes(body.defaultTheme)) s.defaultTheme = body.defaultTheme;
      if (body.hideEngineBadge !== undefined) s.hideEngineBadge = !!body.hideEngineBadge;
      if (body.publicView !== undefined) s.publicView = !!body.publicView;
      if (body.allowGuestTest !== undefined) s.allowGuestTest = !!body.allowGuestTest;
      if (body.maskEntranceForGuest !== undefined) s.maskEntranceForGuest = !!body.maskEntranceForGuest;
      if (body.maskExitIpForGuest !== undefined) s.maskExitIpForGuest = !!body.maskExitIpForGuest;
      if (body.autoIpokOnTest !== undefined) s.autoIpokOnTest = !!body.autoIpokOnTest;
      if (['auto', 'ip-api', 'ipify', 'cf-trace', 'custom'].includes(body.exitCheckProvider)) {
        s.exitCheckProvider = body.exitCheckProvider;
      }
      if (body.customExitUrl !== undefined) s.customExitUrl = String(body.customExitUrl).trim();
      if (body.ipokApiTemplate !== undefined) {
        const tpl = String(body.ipokApiTemplate).trim();
        s.ipokApiTemplate = tpl || 'https://ipok.io/api/ip?ip={ip}';
      }
      if (body.timeoutSec !== undefined) s.timeoutSec = Math.max(3, Math.min(20, Number(body.timeoutSec) || 8));
      if (body.concurrency !== undefined) s.concurrency = Math.max(1, Math.min(8, Number(body.concurrency) || 4));
      if (body.outboundRoute !== undefined) s.outboundRoute = String(body.outboundRoute).trim();
      if (['auto', 'cloudflare', 'google', 'custom'].includes(body.dohProvider)) {
        s.dohProvider = body.dohProvider;
      }
      if (body.customDohUrl !== undefined) s.customDohUrl = String(body.customDohUrl).trim();
      if (body.forceProxy !== undefined) s.forceProxy = !!body.forceProxy;
      if (body.relayUrl !== undefined) s.relayUrl = String(body.relayUrl).trim();
      if (body.relayToken !== undefined) s.relayToken = String(body.relayToken).trim();

      let extraHeaders = {};
      const newUser = String(body.newUsername || '').trim();
      const newPass = String(body.newPassword || '');
      if (newUser) data.admin.username = newUser;
      if (newPass) {
        if (newPass.length < 6) return jsonResponse({ ok: false, error: '新密码长度至少 6 位' }, 400);
        data.admin.passwordHash = await hashPassword(newPass);
        data.admin.isDefaultPass = false;
        if (!env?.AUTH_SECRET) data.secret = randomHex(32);
        const token = await makeAuthToken(data.admin.username, env?.AUTH_SECRET || data.secret);
        extraHeaders['Set-Cookie'] = buildCookieHeader(token, TOKEN_TTL_SEC, isHttps);
      } else if (newUser) {
        const token = await makeAuthToken(data.admin.username, env?.AUTH_SECRET || data.secret);
        extraHeaders['Set-Cookie'] = buildCookieHeader(token, TOKEN_TTL_SEC, isHttps);
      }

      await saveState(env, data);
      return jsonResponse({ ok: true }, 200, extraHeaders);
    }

    return jsonResponse({ ok: false, error: '未知 API 接口' }, 404);
  },
};
