<?php
/**
 * NetProbe — 单文件服务器 & VLESS 节点连通性与落地 IP 检测面板
 *
 * 特性：
 * - 单文件部署，无需数据库（自动生成带防下载保护的 probe_data.php 存储数据）
 * - 后台管理员登录管理服务器与 VLESS 节点，支持公开查看 / 游客一键测试开关
 * - 支持导入 v2rayN / Shadowrocket / Clash (Mihomo) YAML / Base64 订阅文本与订阅链接
 * - 纯 PHP 原生 VLESS 协议客户端（支持 TCP / WS / HTTPUpgrade + TLS / None）直连隧道实测落地 IP
 * - 自动检测本机 xray / sing-box 核心，存在时可进一步实测 VLESS + Reality / gRPC / Vision 落地 IP
 *
 * 部署方式：上传本文件为 index.php 到支持 PHP 7.4+ 的目录即可使用。
 */

declare(strict_types=1);

// ===================== 基础配置（首次使用建议修改默认密码） =====================
define('PROBE_DEFAULT_USER', 'admin');
define('PROBE_DEFAULT_PASS', 'admin123'); // 首次登录后可在后台“系统设置”修改并加密保存
define('PROBE_DATA_FILE', __DIR__ . '/probe_data.php');
define('PROBE_COOKIE_NAME', 'netprobe_auth');
define('PROBE_TOKEN_TTL', 86400 * 7); // 登录态 7 天有效
// ==============================================================================

error_reporting(E_ALL & ~E_NOTICE & ~E_WARNING);
ini_set('display_errors', '0');

// ------------------------------------------------------------------------------
// 数据持久化层（使用带 PHP exit 保护头的 .php 文件存储 JSON，防止被直接下载）
// ------------------------------------------------------------------------------
function probe_default_data(): array {
    return [
        'secret' => bin2hex(random_bytes(32)),
        'admin' => [
            'username' => PROBE_DEFAULT_USER,
            'passwordHash' => password_hash(PROBE_DEFAULT_PASS, PASSWORD_DEFAULT),
            'isDefaultPass' => true,
        ],
        'settings' => [
            'siteTitle' => 'NetProbe 节点检测',
            'siteSubtitle' => '服务器与 VLESS 节点连通性及落地 IP 一键测试',
            'footerText' => '',
            'defaultTheme' => 'system', // system | light | dark
            'hideEngineBadge' => false,
            'publicView' => true,
            'allowGuestTest' => true,
            'maskEntranceForGuest' => false,
            'maskExitIpForGuest' => false,
            'exitCheckProvider' => 'auto', // auto | ip-api | cf-trace | ipify | custom
            'customExitUrl' => '',
            'timeoutSec' => 8,
            'concurrency' => 4,
            'autoIpokOnTest' => false,
            'ipokApiTemplate' => 'https://ipok.io/api/ip?ip={ip}',
            'xrayPath' => '',
            'relayApiToken' => '',
        ],
        'subscriptions' => [],
        'items' => [],
    ];
}

function probe_load_data(): array {
    if (!is_file(PROBE_DATA_FILE)) {
        $data = probe_default_data();
        @probe_save_data($data);
        return $data;
    }
    $raw = @file_get_contents(PROBE_DATA_FILE);
    if ($raw === false) {
        return probe_default_data();
    }
    $pos = strpos($raw, "\n");
    $json = $pos !== false ? substr($raw, $pos + 1) : $raw;
    $decoded = json_decode($json, true);
    if (!is_array($decoded)) {
        return probe_default_data();
    }
    $defaults = probe_default_data();
    $decoded['settings'] = array_merge($defaults['settings'], $decoded['settings'] ?? []);
    if (empty($decoded['secret'])) {
        $decoded['secret'] = $defaults['secret'];
    }
    if (empty($decoded['admin']['username'])) {
        $decoded['admin'] = $defaults['admin'];
    }
    if (!isset($decoded['subscriptions']) || !is_array($decoded['subscriptions'])) {
        $decoded['subscriptions'] = [];
    }
    if (!isset($decoded['items']) || !is_array($decoded['items'])) {
        $decoded['items'] = [];
    }
    return $decoded;
}

function probe_save_data(array $data): bool {
    $header = "<?php http_response_code(403); exit('Forbidden'); ?>\n";
    $payload = $header . json_encode($data, JSON_UNESCAPED_UNICODE | JSON_PRETTY_PRINT);
    $tmpFile = PROBE_DATA_FILE . '.tmp.' . getmypid() . '.' . mt_rand(1000, 9999);
    if (@file_put_contents($tmpFile, $payload, LOCK_EX) === false) {
        return false;
    }
    @chmod($tmpFile, 0600);
    if (!@rename($tmpFile, PROBE_DATA_FILE)) {
        @unlink($tmpFile);
        return @file_put_contents(PROBE_DATA_FILE, $payload, LOCK_EX) !== false;
    }
    return true;
}

// ------------------------------------------------------------------------------
// 身份认证（HMAC-SHA256 签名 Cookie + 可选 Relay API Token）
// ------------------------------------------------------------------------------
function probe_make_token(string $username, string $secret): string {
    $exp = time() + PROBE_TOKEN_TTL;
    $payload = base64_encode(json_encode(['u' => $username, 'exp' => $exp]));
    $sig = hash_hmac('sha256', $payload, $secret);
    return $payload . '.' . $sig;
}

function probe_verify_token(?string $token, array $data): bool {
    if (!$token || strpos($token, '.') === false) {
        return false;
    }
    [$payload, $sig] = explode('.', $token, 2);
    $expected = hash_hmac('sha256', $payload, $data['secret']);
    if (!hash_equals($expected, $sig)) {
        return false;
    }
    $decoded = json_decode((string)base64_decode($payload, true), true);
    if (!is_array($decoded) || empty($decoded['exp']) || $decoded['exp'] < time()) {
        return false;
    }
    return ($decoded['u'] ?? '') === ($data['admin']['username'] ?? PROBE_DEFAULT_USER);
}

function probe_is_authenticated(array $data): bool {
    $cookie = $_COOKIE[PROBE_COOKIE_NAME] ?? null;
    if (probe_verify_token($cookie, $data)) {
        return true;
    }
    $relayToken = trim((string)($data['settings']['relayApiToken'] ?? ''));
    $headerToken = $_SERVER['HTTP_X_PROBE_TOKEN'] ?? '';
    if ($relayToken !== '' && $headerToken !== '' && hash_equals($relayToken, $headerToken)) {
        return true;
    }
    return false;
}

function probe_set_auth_cookie(string $value, int $expires): void {
    $secure = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off')
        || (($_SERVER['HTTP_X_FORWARDED_PROTO'] ?? '') === 'https');
    setcookie(PROBE_COOKIE_NAME, $value, [
        'expires' => $expires,
        'path' => '/',
        'secure' => $secure,
        'httponly' => true,
        'samesite' => 'Lax',
    ]);
}

// ------------------------------------------------------------------------------
// 工具函数
// ------------------------------------------------------------------------------
function probe_json_response(array $payload, int $status = 200): void {
    http_response_code($status);
    header('Content-Type: application/json; charset=utf-8');
    header('Cache-Control: no-store, no-cache, must-revalidate');
    echo json_encode($payload, JSON_UNESCAPED_UNICODE);
    exit;
}

function probe_read_json_body(): array {
    $raw = file_get_contents('php://input');
    if (!$raw) {
        return [];
    }
    $decoded = json_decode($raw, true);
    return is_array($decoded) ? $decoded : [];
}

function probe_gen_id(): string {
    return 'n_' . bin2hex(random_bytes(6));
}

function probe_is_ipv6(string $host): bool {
    return filter_var(trim($host, '[]'), FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) !== false;
}

function probe_format_host(string $host): string {
    $clean = trim($host, '[]');
    return probe_is_ipv6($clean) ? '[' . $clean . ']' : $clean;
}

function probe_mask_ip_or_host(string $val): string {
    $val = trim($val);
    if ($val === '') return '';
    if (filter_var($val, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
        $parts = explode('.', $val);
        return $parts[0] . '.' . $parts[1] . '.*.*';
    }
    if (filter_var($val, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6)) {
        $parts = explode(':', $val);
        return ($parts[0] ?? '') . ':' . ($parts[1] ?? '') . '::****';
    }
    $parts = explode('.', $val);
    if (count($parts) >= 2) {
        $first = $parts[0];
        $masked = substr($first, 0, min(2, strlen($first))) . '***';
        $parts[0] = $masked;
        return implode('.', $parts);
    }
    return substr($val, 0, 2) . '***';
}

function probe_sanitize_item_for_client(array $item, bool $isAdmin, array $settings): array {
    if ($isAdmin) {
        return $item;
    }
    $safe = [
        'id' => $item['id'] ?? '',
        'kind' => $item['kind'] ?? 'server',
        'name' => $item['name'] ?? 'Unnamed',
        'tag' => $item['tag'] ?? '',
        'subId' => $item['subId'] ?? '',
        'subName' => $item['subName'] ?? '',
        'remark' => $item['remark'] ?? '',
        'host' => !empty($settings['maskEntranceForGuest'])
            ? probe_mask_ip_or_host((string)($item['host'] ?? ''))
            : ($item['host'] ?? ''),
        'port' => (int)($item['port'] ?? 0),
        'createdAt' => $item['createdAt'] ?? 0,
        'lastResult' => $item['lastResult'] ?? null,
        'history' => is_array($item['history'] ?? null) ? array_slice($item['history'], -8) : [],
    ];
    if ($safe['kind'] === 'server') {
        $safe['checkType'] = $item['checkType'] ?? 'tcp';
    } else {
        // 严格隐藏 UUID、Reality PublicKey、ShortId、路径等敏感节点凭证
        $safe['network'] = $item['network'] ?? 'tcp';
        $safe['security'] = $item['security'] ?? 'none';
        $safe['flow'] = !empty($item['flow']) ? 'vision' : '';
    }
    if (!empty($settings['maskExitIpForGuest']) && is_array($safe['lastResult'])) {
        if (!empty($safe['lastResult']['exitIp'])) {
            $safe['lastResult']['exitIp'] = probe_mask_ip_or_host($safe['lastResult']['exitIp']);
        }
        if (!empty($safe['lastResult']['entranceIp'])) {
            $safe['lastResult']['entranceIp'] = probe_mask_ip_or_host($safe['lastResult']['entranceIp']);
        }
    }
    return $safe;
}

function probe_sanitize_sub_for_client(array $sub, bool $isAdmin): array {
    if ($isAdmin) {
        return $sub;
    }
    return [
        'id' => $sub['id'] ?? '',
        'name' => $sub['name'] ?? '未命名订阅',
        'nodeCount' => (int)($sub['nodeCount'] ?? 0),
        'lastUpdatedAt' => (int)($sub['lastUpdatedAt'] ?? 0),
    ];
}

function probe_build_ipok_summary(array $d): array {
    $services = is_array($d['services'] ?? null) ? $d['services'] : [];
    $media = is_array($d['media'] ?? null) ? $d['media'] : [];
    $aiOk = 0;
    foreach ($services as $sv) {
        if (in_array(strtolower((string)($sv['status'] ?? '')), ['available', 'ok', 'unlocked', 'yes'], true)) {
            $aiOk++;
        }
    }
    $mediaOk = 0;
    foreach ($media as $md) {
        if (in_array(strtolower((string)($md['status'] ?? '')), ['available', 'ok', 'unlocked', 'yes'], true)) {
            $mediaOk++;
        }
    }
    return [
        'risk' => isset($d['risk']) ? (int)$d['risk'] : null,
        'ipType' => (string)($d['ipType'] ?? ''),
        'usageType' => (string)($d['usageType'] ?? ''),
        'nativeType' => (string)($d['nativeType'] ?? ''),
        'purityLabel' => (string)($d['purityBand']['label'] ?? ''),
        'purityTone' => (string)($d['purityBand']['tone'] ?? ''),
        'sharedRange' => (string)($d['sharedUsers']['range'] ?? ''),
        'aiOk' => $aiOk,
        'aiTotal' => count($services),
        'mediaOk' => $mediaOk,
        'mediaTotal' => count($media),
        'fetchedAt' => time(),
    ];
}

function probe_fetch_ipok(string $ip, int $timeout = 12, bool $force = false, string $apiTemplate = ''): array {
    if ($ip === '' || !filter_var($ip, FILTER_VALIDATE_IP)) {
        return ['ok' => false, 'error' => '无效的 IP 地址'];
    }
    if (!filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE)) {
        return ['ok' => false, 'error' => '内网/保留 IP 无法查询公网画像'];
    }
    $tpl = trim($apiTemplate) ?: 'https://ipok.io/api/ip?ip={ip}';
    $url = strpos($tpl, '{ip}') !== false ? str_replace('{ip}', rawurlencode($ip), $tpl) : ($tpl . rawurlencode($ip));
    $cacheFile = sys_get_temp_dir() . '/netprobe_ipok_' . md5($url) . '.json';
    if (!$force && is_file($cacheFile) && (time() - (int)@filemtime($cacheFile)) < 1800) {
        $cachedRaw = @file_get_contents($cacheFile);
        $cachedJson = is_string($cachedRaw) ? json_decode($cachedRaw, true) : null;
        if (is_array($cachedJson) && !empty($cachedJson['geo'])) {
            return ['ok' => true, 'data' => $cachedJson, 'summary' => probe_build_ipok_summary($cachedJson), 'cached' => true];
        }
    }
    $res = probe_http_get($url, $timeout, ['Accept: application/json']);
    if (!$res['ok'] || $res['code'] >= 400) {
        return ['ok' => false, 'error' => 'IP 情报接口请求失败: ' . ($res['error'] ?: "HTTP {$res['code']}")];
    }
    $json = json_decode($res['body'], true);
    if (!is_array($json) || empty($json['geo'])) {
        return ['ok' => false, 'error' => 'IP 情报接口返回数据格式异常'];
    }
    @file_put_contents($cacheFile, $res['body']);
    return ['ok' => true, 'data' => $json, 'summary' => probe_build_ipok_summary($json), 'cached' => false];
}

function probe_detect_core(array $settings): array {
    $disabled = array_map('trim', explode(',', (string)ini_get('disable_functions')));
    if (!function_exists('proc_open') || in_array('proc_open', $disabled, true)) {
        return ['available' => false, 'type' => '', 'path' => ''];
    }
    $candidates = [];
    $custom = trim((string)($settings['xrayPath'] ?? ''));
    if ($custom !== '') {
        $candidates[] = $custom;
    }
    $candidates = array_merge($candidates, [
        __DIR__ . '/xray',
        __DIR__ . '/sing-box',
        '/usr/local/bin/xray',
        '/usr/bin/xray',
        '/usr/local/bin/sing-box',
        '/usr/bin/sing-box',
    ]);
    foreach ($candidates as $path) {
        if ($path !== '' && is_file($path) && is_executable($path)) {
            $base = strtolower(basename($path));
            $type = strpos($base, 'sing') !== false ? 'sing-box' : 'xray';
            return ['available' => true, 'type' => $type, 'path' => $path];
        }
    }
    return ['available' => false, 'type' => '', 'path' => ''];
}

// ------------------------------------------------------------------------------
// 网络与 HTTP 工具（无强依赖 cURL，同时兼容纯 Socket）
// ------------------------------------------------------------------------------
function probe_http_get(string $url, int $timeout = 8, array $headers = []): array {
    $t0 = microtime(true);
    if (function_exists('curl_init')) {
        $ch = curl_init($url);
        curl_setopt_array($ch, [
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_FOLLOWLOCATION => true,
            CURLOPT_MAXREDIRS => 4,
            CURLOPT_CONNECTTIMEOUT => min(5, $timeout),
            CURLOPT_TIMEOUT => $timeout,
            CURLOPT_SSL_VERIFYPEER => false,
            CURLOPT_SSL_VERIFYHOST => 0,
            CURLOPT_USERAGENT => 'NetProbe/1.0 (ClashMeta; v2rayN)',
            CURLOPT_HTTPHEADER => $headers,
        ]);
        $body = curl_exec($ch);
        $code = (int)curl_getinfo($ch, CURLINFO_HTTP_CODE);
        $err = curl_error($ch);
        curl_close($ch);
        $ms = (int)round((microtime(true) - $t0) * 1000);
        if ($body === false) {
            return ['ok' => false, 'code' => $code, 'body' => '', 'error' => $err ?: 'cURL 请求失败', 'ms' => $ms];
        }
        return ['ok' => true, 'code' => $code, 'body' => (string)$body, 'error' => '', 'ms' => $ms];
    }

    $hdrLines = array_merge(['User-Agent: NetProbe/1.0 (ClashMeta; v2rayN)'], $headers);
    $ctx = stream_context_create([
        'http' => [
            'method' => 'GET',
            'timeout' => $timeout,
            'ignore_errors' => true,
            'header' => implode("\r\n", $hdrLines) . "\r\n",
        ],
        'ssl' => [
            'verify_peer' => false,
            'verify_peer_name' => false,
        ],
    ]);
    $body = @file_get_contents($url, false, $ctx);
    $ms = (int)round((microtime(true) - $t0) * 1000);
    $code = 0;
    if (isset($http_response_header[0]) && preg_match('#HTTP/\S+\s+(\d{3})#', $http_response_header[0], $m)) {
        $code = (int)$m[1];
    }
    if ($body === false) {
        return ['ok' => false, 'code' => $code, 'body' => '', 'error' => 'HTTP 请求失败', 'ms' => $ms];
    }
    return ['ok' => true, 'code' => $code, 'body' => (string)$body, 'error' => '', 'ms' => $ms];
}

function probe_resolve_ip(string $host): string {
    $clean = trim($host, '[]');
    if (filter_var($clean, FILTER_VALIDATE_IP)) {
        return $clean;
    }
    $ip = @gethostbyname($clean);
    if ($ip && $ip !== $clean && filter_var($ip, FILTER_VALIDATE_IP)) {
        return $ip;
    }
    $aaaa = @dns_get_record($clean, DNS_AAAA);
    if (!empty($aaaa[0]['ipv6'])) {
        return $aaaa[0]['ipv6'];
    }
    return '';
}

function probe_lookup_geo(string $ip, int $timeout = 5): array {
    $empty = [
        'country' => '',
        'countryCode' => '',
        'region' => '',
        'city' => '',
        'isp' => '',
        'org' => '',
        'asn' => '',
    ];
    if ($ip === '' || !filter_var($ip, FILTER_VALIDATE_IP)) {
        return $empty;
    }
    if (!filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE)) {
        return array_merge($empty, ['country' => '内网/保留地址', 'countryCode' => 'LAN', 'isp' => 'Private Network']);
    }

    // 主数据源: ip-api.com (中文地名 + 完整 ISP/ASN)
    $r1 = probe_http_get(
        'http://ip-api.com/json/' . rawurlencode($ip) . '?fields=status,country,countryCode,regionName,city,isp,org,as,query&lang=zh-CN',
        min(5, $timeout)
    );
    if ($r1['ok'] && $r1['code'] === 200) {
        $j = json_decode($r1['body'], true);
        if (is_array($j) && ($j['status'] ?? '') === 'success') {
            $asn = '';
            if (!empty($j['as']) && preg_match('/^(AS\d+)/i', $j['as'], $m)) {
                $asn = strtoupper($m[1]);
            }
            return [
                'country' => (string)($j['country'] ?? ''),
                'countryCode' => strtoupper((string)($j['countryCode'] ?? '')),
                'region' => (string)($j['regionName'] ?? ''),
                'city' => (string)($j['city'] ?? ''),
                'isp' => (string)($j['isp'] ?? ($j['org'] ?? '')),
                'org' => (string)($j['org'] ?? ''),
                'asn' => $asn,
            ];
        }
    }

    // 备用数据源: ipwho.is
    $r2 = probe_http_get('https://ipwho.is/' . rawurlencode($ip), min(5, $timeout));
    if ($r2['ok'] && $r2['code'] === 200) {
        $j = json_decode($r2['body'], true);
        if (is_array($j) && !empty($j['success'])) {
            return [
                'country' => (string)($j['country'] ?? ''),
                'countryCode' => strtoupper((string)($j['country_code'] ?? '')),
                'region' => (string)($j['region'] ?? ''),
                'city' => (string)($j['city'] ?? ''),
                'isp' => (string)($j['connection']['isp'] ?? ($j['connection']['org'] ?? '')),
                'org' => (string)($j['connection']['org'] ?? ''),
                'asn' => !empty($j['connection']['asn']) ? 'AS' . $j['connection']['asn'] : '',
            ];
        }
    }

    return $empty;
}

function probe_decode_http_response(string $raw): array {
    $sep = strpos($raw, "\r\n\r\n");
    if ($sep === false) {
        return ['status' => 0, 'headers' => [], 'body' => $raw];
    }
    $hdrRaw = substr($raw, 0, $sep);
    $body = substr($raw, $sep + 4);
    $lines = explode("\r\n", $hdrRaw);
    $status = 0;
    if (!empty($lines[0]) && preg_match('#HTTP/\S+\s+(\d{3})#', $lines[0], $m)) {
        $status = (int)$m[1];
    }
    $headers = [];
    for ($i = 1; $i < count($lines); $i++) {
        $p = strpos($lines[$i], ':');
        if ($p !== false) {
            $k = strtolower(trim(substr($lines[$i], 0, $p)));
            $v = trim(substr($lines[$i], $p + 1));
            $headers[$k] = $v;
        }
    }
    if (isset($headers['transfer-encoding']) && stripos($headers['transfer-encoding'], 'chunked') !== false) {
        $body = probe_decode_chunked($body);
    }
    return ['status' => $status, 'headers' => $headers, 'body' => $body];
}

function probe_decode_chunked(string $data): string {
    $out = '';
    $offset = 0;
    $len = strlen($data);
    while ($offset < $len) {
        $pos = strpos($data, "\r\n", $offset);
        if ($pos === false) {
            break;
        }
        $hex = trim(explode(';', substr($data, $offset, $pos - $offset))[0]);
        if ($hex === '' || !ctype_xdigit($hex)) {
            break;
        }
        $chunkLen = hexdec($hex);
        $offset = $pos + 2;
        if ($chunkLen === 0) {
            break;
        }
        $out .= substr($data, $offset, $chunkLen);
        $offset += $chunkLen + 2;
    }
    return $out;
}

function probe_parse_exit_body(string $body, string $provider): array {
    $trim = trim($body);
    if ($trim === '') {
        return ['ok' => false, 'ip' => '', 'geo' => null];
    }
    if ($provider === 'cf-trace' || strpos($trim, 'ip=') !== false) {
        if (preg_match('/^ip=([^\r\n]+)/m', $trim, $m)) {
            $ip = trim($m[1]);
            if (filter_var($ip, FILTER_VALIDATE_IP)) {
                return ['ok' => true, 'ip' => $ip, 'geo' => null];
            }
        }
    }
    $json = json_decode($trim, true);
    if (is_array($json)) {
        if (!empty($json['query']) && filter_var($json['query'], FILTER_VALIDATE_IP)) {
            $asn = '';
            if (!empty($json['as']) && preg_match('/^(AS\d+)/i', $json['as'], $m)) {
                $asn = strtoupper($m[1]);
            }
            return [
                'ok' => true,
                'ip' => $json['query'],
                'geo' => [
                    'country' => (string)($json['country'] ?? ''),
                    'countryCode' => strtoupper((string)($json['countryCode'] ?? '')),
                    'region' => (string)($json['regionName'] ?? ''),
                    'city' => (string)($json['city'] ?? ''),
                    'isp' => (string)($json['isp'] ?? ($json['org'] ?? '')),
                    'org' => (string)($json['org'] ?? ''),
                    'asn' => $asn,
                ],
            ];
        }
        if (!empty($json['ip']) && filter_var($json['ip'], FILTER_VALIDATE_IP)) {
            return ['ok' => true, 'ip' => $json['ip'], 'geo' => null];
        }
    }
    if (filter_var($trim, FILTER_VALIDATE_IP)) {
        return ['ok' => true, 'ip' => $trim, 'geo' => null];
    }
    return ['ok' => false, 'ip' => '', 'geo' => null];
}

function probe_get_exit_targets(string $preferred, string $customUrl = ''): array {
    $all = [
        'ip-api' => [
            'name' => 'ip-api',
            'host' => 'ip-api.com',
            'port' => 80,
            'httpReq' => "GET /json/?fields=status,country,countryCode,regionName,city,isp,org,as,query&lang=zh-CN HTTP/1.1\r\nHost: ip-api.com\r\nUser-Agent: curl/8.4.0\r\nAccept: application/json\r\nConnection: close\r\n\r\n",
        ],
        'ipify' => [
            'name' => 'ipify',
            'host' => 'api.ipify.org',
            'port' => 80,
            'httpReq' => "GET /?format=json HTTP/1.1\r\nHost: api.ipify.org\r\nUser-Agent: curl/8.4.0\r\nConnection: close\r\n\r\n",
        ],
        'cf-trace' => [
            'name' => 'cf-trace',
            'host' => '1.1.1.1',
            'port' => 80,
            'httpReq' => "GET /cdn-cgi/trace HTTP/1.1\r\nHost: 1.1.1.1\r\nUser-Agent: curl/8.4.0\r\nConnection: close\r\n\r\n",
        ],
    ];
    $customTarget = null;
    $trimmedCustom = trim($customUrl);
    if ($trimmedCustom !== '' && preg_match('#^http://([^/:]+)(?::(\d+))?(/.*)?$#i', $trimmedCustom, $m)) {
        $cHost = $m[1];
        $cPort = !empty($m[2]) ? (int)$m[2] : 80;
        $cPath = !empty($m[3]) ? $m[3] : '/';
        $hostHdr = $cPort !== 80 ? "{$cHost}:{$cPort}" : $cHost;
        $customTarget = [
            'name' => 'custom',
            'host' => $cHost,
            'port' => $cPort,
            'httpReq' => "GET {$cPath} HTTP/1.1\r\nHost: {$hostHdr}\r\nUser-Agent: curl/8.4.0\r\nAccept: application/json,text/plain\r\nConnection: close\r\n\r\n",
        ];
    }
    if ($preferred === 'custom' && $customTarget) {
        return array_merge([$customTarget], array_values($all));
    }
    if ($preferred !== 'auto' && isset($all[$preferred])) {
        $first = [$all[$preferred]];
        foreach ($all as $k => $v) {
            if ($k !== $preferred) $first[] = $v;
        }
        if ($customTarget) $first[] = $customTarget;
        return $first;
    }
    $list = array_values($all);
    if ($customTarget) $list[] = $customTarget;
    return $list;
}

// ------------------------------------------------------------------------------
// 纯 PHP 原生 VLESS 协议客户端（支持 TCP / WS / HTTPUpgrade + TLS / None）
// ------------------------------------------------------------------------------
function probe_build_vless_packet(string $uuid, string $destHost, int $destPort, string $payload): ?string {
    $hex = strtolower(str_replace('-', '', trim($uuid)));
    if (strlen($hex) !== 32 || !ctype_xdigit($hex)) {
        return null;
    }
    $uuidBin = hex2bin($hex);
    if ($uuidBin === false || strlen($uuidBin) !== 16) {
        return null;
    }

    $pkt = "\x00" . $uuidBin . "\x00" . "\x01" . pack('n', $destPort);
    if (filter_var($destHost, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
        $pkt .= "\x01" . inet_pton($destHost);
    } elseif (filter_var($destHost, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6)) {
        $pkt .= "\x03" . inet_pton($destHost);
    } else {
        $pkt .= "\x02" . chr(strlen($destHost)) . $destHost;
    }
    return $pkt . $payload;
}

function probe_ws_encode_frame(string $payload, int $opcode = 0x02): string {
    $len = strlen($payload);
    $frame = chr(0x80 | ($opcode & 0x0F));
    if ($len <= 125) {
        $frame .= chr(0x80 | $len);
    } elseif ($len <= 65535) {
        $frame .= chr(0x80 | 126) . pack('n', $len);
    } else {
        $frame .= chr(0x80 | 127) . pack('J', $len);
    }
    $mask = random_bytes(4);
    $frame .= $mask;
    $masked = '';
    for ($i = 0; $i < $len; $i++) {
        $masked .= $payload[$i] ^ $mask[$i & 3];
    }
    return $frame . $masked;
}

function probe_read_exact($fp, string &$buf, int $need, float $deadline): bool {
    while (strlen($buf) < $need) {
        $rem = $deadline - microtime(true);
        if ($rem <= 0) return false;
        stream_set_timeout($fp, max(1, (int)ceil($rem)));
        $chunk = @fread($fp, max(4096, $need - strlen($buf)));
        if ($chunk === '' || $chunk === false) {
            $meta = stream_get_meta_data($fp);
            if ($meta['eof'] || $meta['timed_out']) {
                return false;
            }
            usleep(10000);
            continue;
        }
        $buf .= $chunk;
    }
    return true;
}

function probe_socket_write_all($fp, string $data): bool {
    $total = strlen($data);
    $written = 0;
    while ($written < $total) {
        $n = @fwrite($fp, substr($data, $written));
        if ($n === false || $n === 0) {
            return false;
        }
        $written += $n;
    }
    return true;
}

function probe_vless_native_test(array $node, array $settings): array {
    $host = trim((string)($node['host'] ?? ''));
    $port = (int)($node['port'] ?? 443);
    $uuid = trim((string)($node['uuid'] ?? ''));
    $network = strtolower(trim((string)($node['network'] ?? 'tcp')));
    $security = strtolower(trim((string)($node['security'] ?? 'none')));
    $sni = trim((string)($node['sni'] ?? ''));
    $wsHost = trim((string)($node['wsHost'] ?? ''));
    $wsPath = trim((string)($node['wsPath'] ?? '/'));
    if ($wsPath === '') $wsPath = '/';
    if ($wsPath[0] !== '/') $wsPath = '/' . $wsPath;

    $timeout = max(3, min(20, (int)($settings['timeoutSec'] ?? 8)));
    $targets = probe_get_exit_targets((string)($settings['exitCheckProvider'] ?? 'auto'), (string)($settings['customExitUrl'] ?? ''));

    $scheme = ($security === 'tls') ? 'ssl' : 'tcp';
    $peerName = $sni !== '' ? $sni : ($wsHost !== '' ? $wsHost : $host);
    $ctx = stream_context_create([
        'ssl' => [
            'peer_name' => $peerName,
            'SNI_enabled' => true,
            'verify_peer' => false,
            'verify_peer_name' => false,
            'allow_self_signed' => true,
        ],
    ]);

    $lastError = '';
    $connectMs = 0;

    foreach ($targets as $target) {
        $t0 = microtime(true);
        $vlessPkt = probe_build_vless_packet($uuid, $target['host'], $target['port'], $target['httpReq']);
        if ($vlessPkt === null) {
            return ['ok' => false, 'error' => '无效的 VLESS UUID 格式', 'connectMs' => 0, 'latencyMs' => 0];
        }

        $remoteAddr = $scheme . '://' . probe_format_host($host) . ':' . $port;
        $errno = 0;
        $errstr = '';
        $fp = @stream_socket_client($remoteAddr, $errno, $errstr, min(5, $timeout), STREAM_CLIENT_CONNECT, $ctx);
        if (!$fp) {
            return [
                'ok' => false,
                'error' => '连接节点失败: ' . ($errstr ?: "errno {$errno}"),
                'connectMs' => 0,
                'latencyMs' => (int)round((microtime(true) - $t0) * 1000),
            ];
        }

        $connectMs = (int)round((microtime(true) - $t0) * 1000);
        stream_set_timeout($fp, $timeout);
        $deadline = microtime(true) + $timeout;
        $readBuf = '';

        try {
            if ($network === 'ws' || $network === 'httpupgrade') {
                $httpHost = $wsHost !== '' ? $wsHost : ($sni !== '' ? $sni : $host);
                $req = "GET {$wsPath} HTTP/1.1\r\n"
                    . "Host: {$httpHost}\r\n"
                    . "Upgrade: websocket\r\n"
                    . "Connection: Upgrade\r\n"
                    . "User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36\r\n";
                if ($network === 'ws') {
                    $wsKey = base64_encode(random_bytes(16));
                    $req .= "Sec-WebSocket-Key: {$wsKey}\r\nSec-WebSocket-Version: 13\r\n";
                }
                $req .= "\r\n";

                if (!probe_socket_write_all($fp, $req)) {
                    throw new RuntimeException('发送 WebSocket 握手失败');
                }

                // 读取 HTTP 101 升级响应，保留 \r\n\r\n 后的粘包数据
                while (strpos($readBuf, "\r\n\r\n") === false) {
                    if (microtime(true) >= $deadline) {
                        throw new RuntimeException('WebSocket 握手超时');
                    }
                    $chunk = @fread($fp, 4096);
                    if ($chunk === '' || $chunk === false) {
                        throw new RuntimeException('WebSocket 握手中断');
                    }
                    $readBuf .= $chunk;
                    if (strlen($readBuf) > 16384) {
                        throw new RuntimeException('WebSocket 响应头过长');
                    }
                }
                $hdrEnd = strpos($readBuf, "\r\n\r\n");
                $hdrPart = substr($readBuf, 0, $hdrEnd);
                $readBuf = substr($readBuf, $hdrEnd + 4);
                if (stripos($hdrPart, ' 101 ') === false) {
                    $firstLine = strtok($hdrPart, "\r\n");
                    throw new RuntimeException('WebSocket 升级被拒绝: ' . $firstLine);
                }
            }

            if ($network === 'ws') {
                $frame = probe_ws_encode_frame($vlessPkt, 0x02);
                if (!probe_socket_write_all($fp, $frame)) {
                    throw new RuntimeException('发送 VLESS WS 帧失败');
                }
                $vlessStream = '';
                while (microtime(true) < $deadline) {
                    if (!probe_read_exact($fp, $readBuf, 2, $deadline)) {
                        break;
                    }
                    $b0 = ord($readBuf[0]);
                    $b1 = ord($readBuf[1]);
                    $readBuf = substr($readBuf, 2);
                    $opcode = $b0 & 0x0F;
                    $masked = ($b1 & 0x80) !== 0;
                    $plen = $b1 & 0x7F;
                    if ($plen === 126) {
                        if (!probe_read_exact($fp, $readBuf, 2, $deadline)) break;
                        $plen = unpack('n', substr($readBuf, 0, 2))[1];
                        $readBuf = substr($readBuf, 2);
                    } elseif ($plen === 127) {
                        if (!probe_read_exact($fp, $readBuf, 8, $deadline)) break;
                        $plen = unpack('J', substr($readBuf, 0, 8))[1];
                        $readBuf = substr($readBuf, 8);
                    }
                    $maskKey = '';
                    if ($masked) {
                        if (!probe_read_exact($fp, $readBuf, 4, $deadline)) break;
                        $maskKey = substr($readBuf, 0, 4);
                        $readBuf = substr($readBuf, 4);
                    }
                    if ($plen > 0) {
                        if (!probe_read_exact($fp, $readBuf, (int)$plen, $deadline)) break;
                        $payload = substr($readBuf, 0, (int)$plen);
                        $readBuf = substr($readBuf, (int)$plen);
                        if ($masked) {
                            $unmasked = '';
                            for ($i = 0; $i < $plen; $i++) {
                                $unmasked .= $payload[$i] ^ $maskKey[$i & 3];
                            }
                            $payload = $unmasked;
                        }
                    } else {
                        $payload = '';
                    }

                    if ($opcode === 0x08) { // Close
                        break;
                    } elseif ($opcode === 0x09) { // Ping -> Pong
                        @probe_socket_write_all($fp, probe_ws_encode_frame($payload, 0x0A));
                        continue;
                    } elseif ($opcode === 0x0A) { // Pong
                        continue;
                    }

                    $vlessStream .= $payload;
                    if (strlen($vlessStream) > 4) {
                        $addonsLen = ord($vlessStream[1]);
                        if (strlen($vlessStream) > 2 + $addonsLen) {
                            $httpRaw = substr($vlessStream, 2 + $addonsLen);
                            $parsedHttp = probe_decode_http_response($httpRaw);
                            $exitParsed = probe_parse_exit_body($parsedHttp['body'], $target['name']);
                            if ($exitParsed['ok']) {
                                @fclose($fp);
                                $latencyMs = (int)round((microtime(true) - $t0) * 1000);
                                $geo = $exitParsed['geo'] ?: probe_lookup_geo($exitParsed['ip'], $timeout);
                                return [
                                    'ok' => true,
                                    'exitIp' => $exitParsed['ip'],
                                    'geo' => $geo,
                                    'connectMs' => $connectMs,
                                    'latencyMs' => $latencyMs,
                                    'provider' => $target['name'],
                                    'method' => "vless-{$network}-{$security}",
                                ];
                            }
                        }
                    }
                }
            } else {
                // VLESS + TCP 或 VLESS + HTTPUpgrade（升级后裸字节流）
                if (!probe_socket_write_all($fp, $vlessPkt)) {
                    throw new RuntimeException('发送 VLESS 数据包失败');
                }
                $vlessStream = $readBuf;
                while (microtime(true) < $deadline) {
                    $rem = $deadline - microtime(true);
                    stream_set_timeout($fp, max(1, (int)ceil($rem)));
                    $chunk = @fread($fp, 8192);
                    if ($chunk === '' || $chunk === false) {
                        break;
                    }
                    $vlessStream .= $chunk;
                    if (strlen($vlessStream) > 4) {
                        $addonsLen = ord($vlessStream[1]);
                        if (strlen($vlessStream) > 2 + $addonsLen) {
                            $httpRaw = substr($vlessStream, 2 + $addonsLen);
                            $parsedHttp = probe_decode_http_response($httpRaw);
                            $exitParsed = probe_parse_exit_body($parsedHttp['body'], $target['name']);
                            if ($exitParsed['ok']) {
                                @fclose($fp);
                                $latencyMs = (int)round((microtime(true) - $t0) * 1000);
                                $geo = $exitParsed['geo'] ?: probe_lookup_geo($exitParsed['ip'], $timeout);
                                return [
                                    'ok' => true,
                                    'exitIp' => $exitParsed['ip'],
                                    'geo' => $geo,
                                    'connectMs' => $connectMs,
                                    'latencyMs' => $latencyMs,
                                    'provider' => $target['name'],
                                    'method' => "vless-{$network}-{$security}",
                                ];
                            }
                        }
                    }
                }
            }

            // 循环结束后再做一次最终解析
            if (isset($vlessStream) && strlen($vlessStream) >= 2 && ord($vlessStream[0]) === 0x00) {
                $addonsLen = ord($vlessStream[1]);
                $httpRaw = substr($vlessStream, 2 + $addonsLen);
                $parsedHttp = probe_decode_http_response($httpRaw);
                $exitParsed = probe_parse_exit_body($parsedHttp['body'], $target['name']);
                if ($exitParsed['ok']) {
                    @fclose($fp);
                    $latencyMs = (int)round((microtime(true) - $t0) * 1000);
                    $geo = $exitParsed['geo'] ?: probe_lookup_geo($exitParsed['ip'], $timeout);
                    return [
                        'ok' => true,
                        'exitIp' => $exitParsed['ip'],
                        'geo' => $geo,
                        'connectMs' => $connectMs,
                        'latencyMs' => $latencyMs,
                        'provider' => $target['name'],
                        'method' => "vless-{$network}-{$security}",
                    ];
                }
                $lastError = '隧道已建立但未解析出有效落地 IP（可能 UUID 不匹配或服务端强制 Vision）';
            } else {
                $lastError = '未收到有效 VLESS 响应头（请检查 UUID、传输协议或路径配置）';
            }
        } catch (Throwable $e) {
            $lastError = $e->getMessage();
        } finally {
            if (is_resource($fp)) {
                @fclose($fp);
            }
        }
    }

    return [
        'ok' => false,
        'error' => $lastError ?: 'VLESS 隧道测试失败',
        'connectMs' => $connectMs,
        'latencyMs' => $connectMs,
    ];
}

// ------------------------------------------------------------------------------
// 可选本地 Xray / Sing-box 核心测试（用于 Reality / gRPC / Vision / XHTTP 实测落地 IP）
// ------------------------------------------------------------------------------
function probe_pick_free_port(): int {
    $srv = @stream_socket_server('tcp://127.0.0.1:0', $errno, $errstr);
    if (!$srv) return mt_rand(20000, 45000);
    $name = stream_socket_get_name($srv, false);
    @fclose($srv);
    $parts = explode(':', (string)$name);
    return (int)end($parts);
}

function probe_socks5_http_get(int $socksPort, string $targetHost, int $targetPort, string $httpReq, int $timeout): ?string {
    $fp = @stream_socket_client("tcp://127.0.0.1:{$socksPort}", $errno, $errstr, min(3, $timeout));
    if (!$fp) return null;
    stream_set_timeout($fp, $timeout);
    // SOCKS5 握手（无认证）
    if (!probe_socket_write_all($fp, "\x05\x01\x00")) { @fclose($fp); return null; }
    $resp = @fread($fp, 2);
    if ($resp !== "\x05\x00") { @fclose($fp); return null; }
    // CONNECT 请求（ATYP=Domain）
    $req = "\x05\x01\x00\x03" . chr(strlen($targetHost)) . $targetHost . pack('n', $targetPort);
    if (!probe_socket_write_all($fp, $req)) { @fclose($fp); return null; }
    $hdr = @fread($fp, 4);
    if (strlen($hdr) < 4 || ord($hdr[1]) !== 0x00) { @fclose($fp); return null; }
    $atyp = ord($hdr[3]);
    if ($atyp === 1) @fread($fp, 6);
    elseif ($atyp === 3) { $l = ord((string)@fread($fp, 1)); @fread($fp, $l + 2); }
    elseif ($atyp === 4) @fread($fp, 18);

    if (!probe_socket_write_all($fp, $httpReq)) { @fclose($fp); return null; }
    $raw = '';
    $deadline = microtime(true) + $timeout;
    while (!feof($fp) && microtime(true) < $deadline) {
        $chunk = @fread($fp, 8192);
        if ($chunk === '' || $chunk === false) break;
        $raw .= $chunk;
    }
    @fclose($fp);
    return $raw;
}

function probe_vless_core_test(array $node, array $core, array $settings): array {
    $timeout = max(4, min(20, (int)($settings['timeoutSec'] ?? 8)));
    $localPort = probe_pick_free_port();
    $cfgFile = sys_get_temp_dir() . '/netprobe_core_' . bin2hex(random_bytes(5)) . '.json';

    $host = trim((string)($node['host'] ?? ''));
    $port = (int)($node['port'] ?? 443);
    $uuid = trim((string)($node['uuid'] ?? ''));
    $network = strtolower(trim((string)($node['network'] ?? 'tcp')));
    $security = strtolower(trim((string)($node['security'] ?? 'none')));
    $sni = trim((string)($node['sni'] ?? $host));
    $wsHost = trim((string)($node['wsHost'] ?? $sni));
    $wsPath = trim((string)($node['wsPath'] ?? '/'));
    $grpcService = trim((string)($node['grpcServiceName'] ?? ''));
    $flow = trim((string)($node['flow'] ?? ''));
    $pbk = trim((string)($node['pbk'] ?? ''));
    $sid = trim((string)($node['sid'] ?? ''));
    $fp = trim((string)($node['fp'] ?? 'chrome'));
    $spx = trim((string)($node['spx'] ?? '/'));

    if ($core['type'] === 'sing-box') {
        $outbound = [
            'type' => 'vless',
            'tag' => 'proxy',
            'server' => $host,
            'server_port' => $port,
            'uuid' => $uuid,
        ];
        if ($flow !== '') $outbound['flow'] = $flow;
        if ($security === 'tls' || $security === 'reality') {
            $tls = ['enabled' => true, 'server_name' => $sni ?: $host, 'insecure' => true];
            if ($fp !== '') $tls['utls'] = ['enabled' => true, 'fingerprint' => $fp];
            if ($security === 'reality') {
                $tls['reality'] = ['enabled' => true, 'public_key' => $pbk, 'short_id' => $sid];
            }
            $outbound['tls'] = $tls;
        }
        if ($network === 'ws') {
            $outbound['transport'] = ['type' => 'ws', 'path' => $wsPath ?: '/', 'headers' => ['Host' => $wsHost ?: $host]];
        } elseif ($network === 'grpc') {
            $outbound['transport'] = ['type' => 'grpc', 'service_name' => $grpcService];
        } elseif ($network === 'httpupgrade') {
            $outbound['transport'] = ['type' => 'httpupgrade', 'path' => $wsPath ?: '/', 'host' => $wsHost ?: $host];
        }
        $config = [
            'log' => ['level' => 'error'],
            'inbounds' => [['type' => 'socks', 'tag' => 'in', 'listen' => '127.0.0.1', 'listen_port' => $localPort]],
            'outbounds' => [$outbound],
        ];
        $cmd = escapeshellarg($core['path']) . ' run -c ' . escapeshellarg($cfgFile);
    } else {
        $stream = ['network' => $network === 'xhttp' ? 'xhttp' : $network, 'security' => $security];
        if ($security === 'tls') {
            $stream['tlsSettings'] = ['serverName' => $sni ?: $host, 'allowInsecure' => true, 'fingerprint' => $fp ?: 'chrome'];
        } elseif ($security === 'reality') {
            $stream['realitySettings'] = [
                'serverName' => $sni ?: $host,
                'fingerprint' => $fp ?: 'chrome',
                'publicKey' => $pbk,
                'shortId' => $sid,
                'spiderX' => $spx ?: '/',
            ];
        }
        if ($network === 'ws') {
            $stream['wsSettings'] = ['path' => $wsPath ?: '/', 'headers' => ['Host' => $wsHost ?: $host]];
        } elseif ($network === 'grpc') {
            $stream['grpcSettings'] = ['serviceName' => $grpcService];
        } elseif ($network === 'httpupgrade') {
            $stream['httpupgradeSettings'] = ['path' => $wsPath ?: '/', 'host' => $wsHost ?: $host];
        } elseif ($network === 'xhttp' || $network === 'splithttp') {
            $stream['network'] = 'xhttp';
            $stream['xhttpSettings'] = ['path' => $wsPath ?: '/', 'host' => $wsHost ?: $host];
        }
        $userObj = ['id' => $uuid, 'encryption' => 'none'];
        if ($flow !== '') $userObj['flow'] = $flow;
        $config = [
            'log' => ['loglevel' => 'none'],
            'inbounds' => [[
                'listen' => '127.0.0.1',
                'port' => $localPort,
                'protocol' => 'socks',
                'settings' => ['udp' => false],
            ]],
            'outbounds' => [[
                'protocol' => 'vless',
                'settings' => [
                    'vnext' => [[
                        'address' => $host,
                        'port' => $port,
                        'users' => [$userObj],
                    ]],
                ],
                'streamSettings' => $stream,
            ]],
        ];
        $cmd = escapeshellarg($core['path']) . ' run -c ' . escapeshellarg($cfgFile);
    }

    @file_put_contents($cfgFile, json_encode($config, JSON_UNESCAPED_SLASHES));
    $proc = @proc_open($cmd, [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes);
    if (!is_resource($proc)) {
        @unlink($cfgFile);
        return ['ok' => false, 'error' => '无法启动本地 ' . $core['type'] . ' 核心'];
    }

    try {
        // 等待本地 SOCKS5 端口就绪
        $ready = false;
        for ($i = 0; $i < 25; $i++) {
            $chk = @stream_socket_client("tcp://127.0.0.1:{$localPort}", $e1, $e2, 0.2);
            if ($chk) {
                @fclose($chk);
                $ready = true;
                break;
            }
            usleep(50000);
        }
        if (!$ready) {
            return ['ok' => false, 'error' => $core['type'] . ' 核心启动超时或配置有误'];
        }

        $targets = probe_get_exit_targets((string)($settings['exitCheckProvider'] ?? 'auto'), (string)($settings['customExitUrl'] ?? ''));
        foreach ($targets as $target) {
            $t0 = microtime(true);
            $raw = probe_socks5_http_get($localPort, $target['host'], $target['port'], $target['httpReq'], $timeout);
            if ($raw) {
                $parsedHttp = probe_decode_http_response($raw);
                $exitParsed = probe_parse_exit_body($parsedHttp['body'], $target['name']);
                if ($exitParsed['ok']) {
                    $latencyMs = (int)round((microtime(true) - $t0) * 1000);
                    $geo = $exitParsed['geo'] ?: probe_lookup_geo($exitParsed['ip'], $timeout);
                    return [
                        'ok' => true,
                        'exitIp' => $exitParsed['ip'],
                        'geo' => $geo,
                        'connectMs' => $latencyMs,
                        'latencyMs' => $latencyMs,
                        'provider' => $target['name'],
                        'method' => $core['type'] . "-{$network}-{$security}",
                    ];
                }
            }
        }
        return ['ok' => false, 'error' => $core['type'] . ' 隧道无法获取落地 IP（节点不可用或目标被拦截）'];
    } finally {
        foreach ($pipes as $p) {
            if (is_resource($p)) @fclose($p);
        }
        @proc_terminate($proc, 9);
        @proc_close($proc);
        @unlink($cfgFile);
    }
}

// ------------------------------------------------------------------------------
// 统一节点 & 服务器测试入口
// ------------------------------------------------------------------------------
function probe_test_server(array $item, array $settings): array {
    $host = trim((string)($item['host'] ?? ''));
    $port = (int)($item['port'] ?? 80);
    $checkType = strtolower(trim((string)($item['checkType'] ?? 'tcp')));
    $httpPath = trim((string)($item['httpPath'] ?? '/'));
    if ($httpPath === '') $httpPath = '/';
    $timeout = max(3, min(20, (int)($settings['timeoutSec'] ?? 8)));

    $resolvedIp = probe_resolve_ip($host);
    $t0 = microtime(true);

    if ($checkType === 'http' || $checkType === 'https' || $checkType === 'ip_url') {
        if ($checkType === 'ip_url' && preg_match('#^https?://#i', $host)) {
            $url = $host;
            $parsedHost = (string)parse_url($url, PHP_URL_HOST);
            $resolvedIp = probe_resolve_ip($parsedHost);
        } else {
            $scheme = $checkType === 'https' ? 'https' : 'http';
            $defaultPort = $scheme === 'https' ? 443 : 80;
            $portPart = ($port > 0 && $port !== $defaultPort) ? ':' . $port : '';
            $url = $scheme . '://' . probe_format_host($host) . $portPart . $httpPath;
        }

        $res = probe_http_get($url, $timeout);
        if (!$res['ok']) {
            return [
                'id' => $item['id'] ?? '',
                'testedAt' => time(),
                'status' => 'offline',
                'latencyMs' => $res['ms'],
                'connectMs' => $res['ms'],
                'method' => $checkType . '-check',
                'exitIp' => $resolvedIp,
                'exitType' => 'direct',
                'entranceIp' => $resolvedIp,
                'geo' => $resolvedIp ? probe_lookup_geo($resolvedIp, $timeout) : null,
                'httpCode' => $res['code'],
                'detail' => '',
                'error' => $res['error'],
            ];
        }

        $exitIp = $resolvedIp;
        $exitGeo = null;
        if ($checkType === 'ip_url') {
            $parsed = probe_parse_exit_body($res['body'], 'auto');
            if ($parsed['ok']) {
                $exitIp = $parsed['ip'];
                $exitGeo = $parsed['geo'];
            }
        }
        $geo = $exitGeo ?: ($exitIp ? probe_lookup_geo($exitIp, $timeout) : null);
        $online = $res['code'] >= 200 && $res['code'] < 500;
        return [
            'id' => $item['id'] ?? '',
            'testedAt' => time(),
            'status' => $online ? 'online' : 'partial',
            'latencyMs' => $res['ms'],
            'connectMs' => $res['ms'],
            'method' => $checkType . '-check',
            'exitIp' => $exitIp,
            'exitType' => 'direct',
            'entranceIp' => $resolvedIp,
            'geo' => $geo,
            'httpCode' => $res['code'],
            'detail' => "HTTP {$res['code']} 响应正常",
            'error' => $online ? '' : "HTTP 状态码 {$res['code']}",
        ];
    }

    // 默认 TCPing 连通性检测
    $errno = 0;
    $errstr = '';
    $fp = @stream_socket_client('tcp://' . probe_format_host($host) . ':' . $port, $errno, $errstr, min(5, $timeout));
    $ms = (int)round((microtime(true) - $t0) * 1000);
    if ($fp) {
        @fclose($fp);
        $geo = $resolvedIp ? probe_lookup_geo($resolvedIp, $timeout) : null;
        return [
            'id' => $item['id'] ?? '',
            'testedAt' => time(),
            'status' => 'online',
            'latencyMs' => $ms,
            'connectMs' => $ms,
            'method' => 'tcp-ping',
            'exitIp' => $resolvedIp,
            'exitType' => 'direct',
            'entranceIp' => $resolvedIp,
            'geo' => $geo,
            'httpCode' => 0,
            'detail' => "TCP :{$port} 连通正常",
            'error' => '',
        ];
    }

    return [
        'id' => $item['id'] ?? '',
        'testedAt' => time(),
        'status' => 'offline',
        'latencyMs' => $ms,
        'connectMs' => $ms,
        'method' => 'tcp-ping',
        'exitIp' => '',
        'exitType' => 'direct',
        'entranceIp' => $resolvedIp,
        'geo' => $resolvedIp ? probe_lookup_geo($resolvedIp, $timeout) : null,
        'httpCode' => 0,
        'detail' => '',
        'error' => "TCP 连接失败: " . ($errstr ?: "errno {$errno}"),
    ];
}

function probe_test_vless(array $item, array $settings): array {
    $host = trim((string)($item['host'] ?? ''));
    $port = (int)($item['port'] ?? 443);
    $network = strtolower(trim((string)($item['network'] ?? 'tcp')));
    $security = strtolower(trim((string)($item['security'] ?? 'none')));
    $sni = trim((string)($item['sni'] ?? ''));
    $flow = trim((string)($item['flow'] ?? ''));
    $timeout = max(3, min(20, (int)($settings['timeoutSec'] ?? 8)));
    $entranceIp = probe_resolve_ip($host);

    $core = probe_detect_core($settings);
    $nativeSupported = in_array($network, ['tcp', 'ws', 'httpupgrade'], true)
        && in_array($security, ['none', '', 'tls'], true)
        && $flow === '';

    // 1. 若需要 Reality / gRPC / Vision / XHTTP 且本机有 xray/sing-box，优先调用本地核心实测落地 IP
    if (!$nativeSupported && $core['available']) {
        $coreRes = probe_vless_core_test($item, $core, $settings);
        if ($coreRes['ok']) {
            return [
                'id' => $item['id'] ?? '',
                'testedAt' => time(),
                'status' => 'online',
                'latencyMs' => $coreRes['latencyMs'],
                'connectMs' => $coreRes['connectMs'],
                'method' => $coreRes['method'],
                'exitIp' => $coreRes['exitIp'],
                'exitType' => 'tunnel',
                'entranceIp' => $entranceIp,
                'geo' => $coreRes['geo'],
                'httpCode' => 200,
                'detail' => strtoupper($core['type']) . " 隧道实测落地 ({$coreRes['provider']})",
                'error' => '',
            ];
        }
        return [
            'id' => $item['id'] ?? '',
            'testedAt' => time(),
            'status' => 'offline',
            'latencyMs' => 0,
            'connectMs' => 0,
            'method' => $core['type'] . "-{$network}-{$security}",
            'exitIp' => '',
            'exitType' => 'tunnel',
            'entranceIp' => $entranceIp,
            'geo' => $entranceIp ? probe_lookup_geo($entranceIp, $timeout) : null,
            'httpCode' => 0,
            'detail' => '',
            'error' => $coreRes['error'] ?? '核心测试失败',
        ];
    }

    // 2. 纯 PHP 原生 VLESS 隧道实测（TCP / WS / HTTPUpgrade + TLS / None）
    if ($nativeSupported) {
        $native = probe_vless_native_test($item, $settings);
        if ($native['ok']) {
            return [
                'id' => $item['id'] ?? '',
                'testedAt' => time(),
                'status' => 'online',
                'latencyMs' => $native['latencyMs'],
                'connectMs' => $native['connectMs'],
                'method' => $native['method'],
                'exitIp' => $native['exitIp'],
                'exitType' => 'tunnel',
                'entranceIp' => $entranceIp,
                'geo' => $native['geo'],
                'httpCode' => 200,
                'detail' => "原生 VLESS 隧道实测落地 ({$native['provider']})",
                'error' => '',
            ];
        }
        // 原生失败时，如果本机恰好有 xray/sing-box，再兜底测一次（例如 TLS 指纹严格的服务端）
        if ($core['available']) {
            $coreRes = probe_vless_core_test($item, $core, $settings);
            if ($coreRes['ok']) {
                return [
                    'id' => $item['id'] ?? '',
                    'testedAt' => time(),
                    'status' => 'online',
                    'latencyMs' => $coreRes['latencyMs'],
                    'connectMs' => $coreRes['connectMs'],
                    'method' => $coreRes['method'],
                    'exitIp' => $coreRes['exitIp'],
                    'exitType' => 'tunnel',
                    'entranceIp' => $entranceIp,
                    'geo' => $coreRes['geo'],
                    'httpCode' => 200,
                    'detail' => strtoupper($core['type']) . " 兜底实测落地 ({$coreRes['provider']})",
                    'error' => '',
                ];
            }
        }
        return [
            'id' => $item['id'] ?? '',
            'testedAt' => time(),
            'status' => 'offline',
            'latencyMs' => $native['latencyMs'],
            'connectMs' => $native['connectMs'],
            'method' => "vless-{$network}-{$security}",
            'exitIp' => '',
            'exitType' => 'tunnel',
            'entranceIp' => $entranceIp,
            'geo' => $entranceIp ? probe_lookup_geo($entranceIp, $timeout) : null,
            'httpCode' => 0,
            'detail' => '',
            'error' => $native['error'],
        ];
    }

    // 3. Reality / gRPC / Vision / XHTTP 在无 xray 核心环境下：降级为 TCP + TLS 握手连通性检测并明确标注“入口 IP”
    $t0 = microtime(true);
    $scheme = ($security === 'tls') ? 'ssl' : 'tcp';
    $ctx = stream_context_create([
        'ssl' => [
            'peer_name' => $sni ?: $host,
            'SNI_enabled' => true,
            'verify_peer' => false,
            'verify_peer_name' => false,
        ],
    ]);
    $errno = 0;
    $errstr = '';
    $fp = @stream_socket_client($scheme . '://' . probe_format_host($host) . ':' . $port, $errno, $errstr, min(5, $timeout), STREAM_CLIENT_CONNECT, $ctx);
    $ms = (int)round((microtime(true) - $t0) * 1000);
    $geo = $entranceIp ? probe_lookup_geo($entranceIp, $timeout) : null;

    if ($fp) {
        @fclose($fp);
        $reason = $security === 'reality' ? 'Reality' : ($flow !== '' ? 'Vision' : strtoupper($network));
        return [
            'id' => $item['id'] ?? '',
            'testedAt' => time(),
            'status' => 'partial',
            'latencyMs' => $ms,
            'connectMs' => $ms,
            'method' => $scheme . '-handshake',
            'exitIp' => $entranceIp,
            'exitType' => 'entrance_only',
            'entranceIp' => $entranceIp,
            'geo' => $geo,
            'httpCode' => 0,
            'detail' => "端口握手连通；{$reason} 实测落地 IP 需在服务器放置 xray/sing-box 二进制",
            'error' => '',
        ];
    }

    return [
        'id' => $item['id'] ?? '',
        'testedAt' => time(),
        'status' => 'offline',
        'latencyMs' => $ms,
        'connectMs' => $ms,
        'method' => $scheme . '-handshake',
        'exitIp' => '',
        'exitType' => 'entrance_only',
        'entranceIp' => $entranceIp,
        'geo' => $geo,
        'httpCode' => 0,
        'detail' => '',
        'error' => '端口连接失败: ' . ($errstr ?: "errno {$errno}"),
    ];
}

// ------------------------------------------------------------------------------
// API 路由处理
// ------------------------------------------------------------------------------
$api = $_GET['api'] ?? null;
if ($api === null) {
    $uriPath = (string)parse_url($_SERVER['REQUEST_URI'] ?? '/', PHP_URL_PATH);
    if (preg_match('#/api/([a-z0-9_]+)$#i', $uriPath, $m)) {
        $api = strtolower($m[1]);
    }
}

if ($api !== null) {
    $data = probe_load_data();
    $isAdmin = probe_is_authenticated($data);
    $method = strtoupper($_SERVER['REQUEST_METHOD'] ?? 'GET');

    if ($api === 'init') {
        $core = probe_detect_core($data['settings']);
        $canView = $isAdmin || !empty($data['settings']['publicView']);
        $items = [];
        $subs = [];
        if ($canView) {
            foreach ($data['items'] as $it) {
                $items[] = probe_sanitize_item_for_client($it, $isAdmin, $data['settings']);
            }
            foreach ($data['subscriptions'] as $sub) {
                $subs[] = probe_sanitize_sub_for_client($sub, $isAdmin);
            }
        }
        $pubSettings = [
            'siteTitle' => $data['settings']['siteTitle'],
            'siteSubtitle' => $data['settings']['siteSubtitle'],
            'footerText' => (string)($data['settings']['footerText'] ?? ''),
            'defaultTheme' => (string)($data['settings']['defaultTheme'] ?? 'system'),
            'hideEngineBadge' => !empty($data['settings']['hideEngineBadge']),
            'publicView' => (bool)$data['settings']['publicView'],
            'allowGuestTest' => (bool)$data['settings']['allowGuestTest'],
            'maskEntranceForGuest' => (bool)$data['settings']['maskEntranceForGuest'],
            'maskExitIpForGuest' => (bool)$data['settings']['maskExitIpForGuest'],
            'exitCheckProvider' => $data['settings']['exitCheckProvider'],
            'timeoutSec' => (int)$data['settings']['timeoutSec'],
            'concurrency' => max(1, min(8, (int)($data['settings']['concurrency'] ?? 4))),
            'autoIpokOnTest' => !empty($data['settings']['autoIpokOnTest']),
        ];
        if ($isAdmin) {
            $pubSettings['customExitUrl'] = (string)($data['settings']['customExitUrl'] ?? '');
            $pubSettings['ipokApiTemplate'] = (string)($data['settings']['ipokApiTemplate'] ?? 'https://ipok.io/api/ip?ip={ip}');
            $pubSettings['xrayPath'] = $data['settings']['xrayPath'];
            $pubSettings['relayApiToken'] = $data['settings']['relayApiToken'];
            $pubSettings['isDefaultPass'] = !empty($data['admin']['isDefaultPass']);
            $pubSettings['adminUser'] = $data['admin']['username'];
        }
        probe_json_response([
            'ok' => true,
            'engine' => 'php',
            'phpVersion' => PHP_VERSION,
            'authenticated' => $isAdmin,
            'canView' => $canView,
            'capabilities' => [
                'vlessNative' => ['tcp', 'ws', 'httpupgrade'],
                'xrayAvailable' => $core['available'],
                'xrayBinary' => $core['type'],
                'xrayPathDetected' => $isAdmin ? $core['path'] : '',
                'storageWritable' => is_writable(__DIR__) || (is_file(PROBE_DATA_FILE) && is_writable(PROBE_DATA_FILE)),
            ],
            'settings' => $pubSettings,
            'subscriptions' => $subs,
            'items' => $items,
        ]);
    }

    if ($api === 'login' && $method === 'POST') {
        $body = probe_read_json_body();
        $user = trim((string)($body['username'] ?? ''));
        $pass = (string)($body['password'] ?? '');
        $validUser = hash_equals((string)$data['admin']['username'], $user);
        $validPass = password_verify($pass, (string)$data['admin']['passwordHash']);
        if (!$validUser || !$validPass) {
            probe_json_response(['ok' => false, 'error' => '管理员账号或密码错误'], 401);
        }
        $token = probe_make_token($user, $data['secret']);
        probe_set_auth_cookie($token, time() + PROBE_TOKEN_TTL);
        probe_json_response(['ok' => true]);
    }

    if ($api === 'logout' && $method === 'POST') {
        probe_set_auth_cookie('', time() - 3600);
        probe_json_response(['ok' => true]);
    }

    if ($api === 'test' && $method === 'POST') {
        if (!$isAdmin && empty($data['settings']['allowGuestTest'])) {
            probe_json_response(['ok' => false, 'error' => '当前仅允许管理员执行测试，请先登录'], 403);
        }
        $body = probe_read_json_body();
        $targetItem = null;
        $itemIndex = -1;

        if (!empty($body['item']) && is_array($body['item'])) {
            if (!$isAdmin) {
                probe_json_response(['ok' => false, 'error' => '未登录禁止测试自定义临时节点'], 403);
            }
            $targetItem = $body['item'];
        } elseif (!empty($body['id'])) {
            foreach ($data['items'] as $idx => $it) {
                if (($it['id'] ?? '') === $body['id']) {
                    $targetItem = $it;
                    $itemIndex = $idx;
                    break;
                }
            }
        }

        if (!$targetItem) {
            probe_json_response(['ok' => false, 'error' => '未找到待测试的目标节点'], 404);
        }

        $result = (($targetItem['kind'] ?? 'server') === 'vless')
            ? probe_test_vless($targetItem, $data['settings'])
            : probe_test_server($targetItem, $data['settings']);

        $ipokTpl = (string)($data['settings']['ipokApiTemplate'] ?? '');
        if (!empty($data['settings']['autoIpokOnTest']) && !empty($result['exitIp'])) {
            $ipok = probe_fetch_ipok((string)$result['exitIp'], 10, false, $ipokTpl);
            if ($ipok['ok']) {
                $result['ipokSummary'] = $ipok['summary'];
            }
        }

        $updatedHistory = null;
        if ($itemIndex >= 0) {
            $fresh = probe_load_data();
            foreach ($fresh['items'] as $i => $it) {
                if (($it['id'] ?? '') === $targetItem['id']) {
                    $fresh['items'][$i]['lastResult'] = $result;
                    $hist = is_array($fresh['items'][$i]['history'] ?? null) ? $fresh['items'][$i]['history'] : [];
                    $hist[] = [
                        't' => (int)($result['testedAt'] ?? time()),
                        's' => (string)($result['status'] ?? 'offline'),
                        'm' => (int)($result['latencyMs'] ?? 0),
                    ];
                    $fresh['items'][$i]['history'] = array_slice($hist, -8);
                    $updatedHistory = $fresh['items'][$i]['history'];
                    break;
                }
            }
            probe_save_data($fresh);
        }

        $clientRes = $result;
        if (!$isAdmin && !empty($data['settings']['maskExitIpForGuest'])) {
            if (!empty($clientRes['exitIp'])) $clientRes['exitIp'] = probe_mask_ip_or_host($clientRes['exitIp']);
            if (!empty($clientRes['entranceIp'])) $clientRes['entranceIp'] = probe_mask_ip_or_host($clientRes['entranceIp']);
        }
        probe_json_response(['ok' => true, 'result' => $clientRes, 'history' => $updatedHistory]);
    }

    if ($api === 'ip_detail' && $method === 'POST') {
        if (!$isAdmin && empty($data['settings']['allowGuestTest'])) {
            probe_json_response(['ok' => false, 'error' => '当前仅允许管理员查询 IP 详情，请先登录'], 403);
        }
        $body = probe_read_json_body();
        $itemId = trim((string)($body['itemId'] ?? ''));
        $ip = '';
        if ($itemId !== '') {
            foreach ($data['items'] as $it) {
                if (($it['id'] ?? '') === $itemId) {
                    $ip = trim((string)($it['lastResult']['exitIp'] ?? ($it['lastResult']['entranceIp'] ?? '')));
                    break;
                }
            }
        }
        if ($ip === '') {
            $reqIp = trim((string)($body['ip'] ?? ''));
            if ($reqIp !== '' && ($isAdmin || !empty($data['settings']['allowGuestTest']))) {
                $ip = $reqIp;
            }
        }
        if ($ip === '' || !filter_var($ip, FILTER_VALIDATE_IP)) {
            probe_json_response(['ok' => false, 'error' => '未找到有效的可查询 IP 地址'], 400);
        }
        $force = !empty($body['force']);
        $ipokTpl = (string)($data['settings']['ipokApiTemplate'] ?? '');
        $ipok = probe_fetch_ipok($ip, 14, $force, $ipokTpl);
        if (!$ipok['ok']) {
            probe_json_response(['ok' => false, 'error' => $ipok['error']], 502);
        }
        if ($itemId !== '') {
            $fresh = probe_load_data();
            foreach ($fresh['items'] as $i => $it) {
                if (($it['id'] ?? '') === $itemId && is_array($fresh['items'][$i]['lastResult'] ?? null)) {
                    $fresh['items'][$i]['lastResult']['ipokSummary'] = $ipok['summary'];
                    break;
                }
            }
            probe_save_data($fresh);
        }
        $outData = $ipok['data'];
        if (!$isAdmin && !empty($data['settings']['maskExitIpForGuest']) && !empty($outData['geo']['ip'])) {
            $outData['geo']['ip'] = probe_mask_ip_or_host((string)$outData['geo']['ip']);
        }
        probe_json_response(['ok' => true, 'data' => $outData, 'summary' => $ipok['summary'], 'cached' => !empty($ipok['cached'])]);
    }

    // 以下所有接口均要求管理员权限
    if (!$isAdmin) {
        probe_json_response(['ok' => false, 'error' => '需要管理员登录权限'], 401);
    }

    if ($api === 'save_item' && $method === 'POST') {
        $body = probe_read_json_body();
        $kind = ($body['kind'] ?? 'server') === 'vless' ? 'vless' : 'server';
        $host = trim((string)($body['host'] ?? ''));
        $port = (int)($body['port'] ?? ($kind === 'vless' ? 443 : 80));
        if ($host === '' || $port < 1 || $port > 65535) {
            probe_json_response(['ok' => false, 'error' => '请填写有效的主机地址和端口 (1-65535)'], 400);
        }
        $id = trim((string)($body['id'] ?? ''));
        $existingIdx = -1;
        if ($id !== '') {
            foreach ($data['items'] as $idx => $it) {
                if (($it['id'] ?? '') === $id) {
                    $existingIdx = $idx;
                    break;
                }
            }
        }
        if ($id === '' || $existingIdx < 0) {
            $id = probe_gen_id();
        }
        $prev = $existingIdx >= 0 ? $data['items'][$existingIdx] : [];
        $item = [
            'id' => $id,
            'kind' => $kind,
            'name' => trim((string)($body['name'] ?? '')) ?: "{$host}:{$port}",
            'host' => $host,
            'port' => $port,
            'tag' => trim((string)($body['tag'] ?? '')),
            'subId' => isset($body['subId']) ? trim((string)$body['subId']) : (string)($prev['subId'] ?? ''),
            'subName' => isset($body['subName']) ? trim((string)$body['subName']) : (string)($prev['subName'] ?? ''),
            'remark' => trim((string)($body['remark'] ?? '')),
            'createdAt' => $existingIdx >= 0 ? ($prev['createdAt'] ?? time()) : time(),
            'lastResult' => $existingIdx >= 0 ? ($prev['lastResult'] ?? null) : null,
            'history' => $existingIdx >= 0 && is_array($prev['history'] ?? null) ? $prev['history'] : [],
        ];
        if ($kind === 'server') {
            $item['checkType'] = in_array($body['checkType'] ?? 'tcp', ['tcp', 'http', 'https', 'ip_url'], true)
                ? $body['checkType'] : 'tcp';
            $item['httpPath'] = trim((string)($body['httpPath'] ?? '/')) ?: '/';
        } else {
            $uuid = trim((string)($body['uuid'] ?? ''));
            if ($uuid === '') {
                probe_json_response(['ok' => false, 'error' => 'VLESS 节点必须填写 UUID'], 400);
            }
            $item['uuid'] = $uuid;
            $item['network'] = strtolower(trim((string)($body['network'] ?? 'tcp'))) ?: 'tcp';
            $item['security'] = strtolower(trim((string)($body['security'] ?? 'none'))) ?: 'none';
            $item['sni'] = trim((string)($body['sni'] ?? ''));
            $item['wsHost'] = trim((string)($body['wsHost'] ?? ''));
            $item['wsPath'] = trim((string)($body['wsPath'] ?? '/'));
            $item['grpcServiceName'] = trim((string)($body['grpcServiceName'] ?? ''));
            $item['flow'] = trim((string)($body['flow'] ?? ''));
            $item['pbk'] = trim((string)($body['pbk'] ?? ''));
            $item['sid'] = trim((string)($body['sid'] ?? ''));
            $item['fp'] = trim((string)($body['fp'] ?? 'chrome'));
            $item['spx'] = trim((string)($body['spx'] ?? '/'));
            $item['allowInsecure'] = !empty($body['allowInsecure']);
        }
        if ($existingIdx >= 0) {
            $data['items'][$existingIdx] = $item;
        } else {
            $data['items'][] = $item;
        }
        if (!probe_save_data($data)) {
            probe_json_response(['ok' => false, 'error' => '写入数据文件失败，请检查目录写权限'], 500);
        }
        probe_json_response(['ok' => true, 'item' => $item, 'items' => $data['items'], 'subscriptions' => $data['subscriptions']]);
    }

    if ($api === 'import_items' && $method === 'POST') {
        $body = probe_read_json_body();
        $list = $body['items'] ?? [];
        $dedup = !isset($body['dedup']) || (bool)$body['dedup'];
        $subId = trim((string)($body['subId'] ?? ''));
        $subName = trim((string)($body['subName'] ?? ''));
        if (!is_array($list) || empty($list)) {
            probe_json_response(['ok' => false, 'error' => '没有可导入的节点'], 400);
        }

        $existingKeys = [];
        foreach ($data['items'] as $it) {
            $k = ($it['kind'] ?? '') . '|' . ($it['host'] ?? '') . '|' . ($it['port'] ?? '') . '|' . ($it['uuid'] ?? '');
            $existingKeys[$k] = true;
        }

        $added = 0;
        $skipped = 0;
        foreach ($list as $raw) {
            if (!is_array($raw)) continue;
            $kind = ($raw['kind'] ?? 'vless') === 'server' ? 'server' : 'vless';
            $host = trim((string)($raw['host'] ?? ''));
            $port = (int)($raw['port'] ?? 443);
            $uuid = trim((string)($raw['uuid'] ?? ''));
            if ($host === '' || $port < 1 || $port > 65535) { $skipped++; continue; }
            if ($kind === 'vless' && $uuid === '') { $skipped++; continue; }
            $key = "{$kind}|{$host}|{$port}|{$uuid}";
            if ($dedup && isset($existingKeys[$key])) {
                $skipped++;
                continue;
            }
            $existingKeys[$key] = true;
            $item = [
                'id' => probe_gen_id(),
                'kind' => $kind,
                'name' => trim((string)($raw['name'] ?? '')) ?: "{$host}:{$port}",
                'host' => $host,
                'port' => $port,
                'tag' => trim((string)($raw['tag'] ?? '')),
                'subId' => $subId !== '' ? $subId : trim((string)($raw['subId'] ?? '')),
                'subName' => $subName !== '' ? $subName : trim((string)($raw['subName'] ?? '')),
                'remark' => trim((string)($raw['remark'] ?? '')),
                'createdAt' => time(),
                'lastResult' => null,
            ];
            if ($kind === 'vless') {
                $item['uuid'] = $uuid;
                $item['network'] = strtolower(trim((string)($raw['network'] ?? 'tcp'))) ?: 'tcp';
                $item['security'] = strtolower(trim((string)($raw['security'] ?? 'none'))) ?: 'none';
                $item['sni'] = trim((string)($raw['sni'] ?? ''));
                $item['wsHost'] = trim((string)($raw['wsHost'] ?? ''));
                $item['wsPath'] = trim((string)($raw['wsPath'] ?? '/'));
                $item['grpcServiceName'] = trim((string)($raw['grpcServiceName'] ?? ''));
                $item['flow'] = trim((string)($raw['flow'] ?? ''));
                $item['pbk'] = trim((string)($raw['pbk'] ?? ''));
                $item['sid'] = trim((string)($raw['sid'] ?? ''));
                $item['fp'] = trim((string)($raw['fp'] ?? 'chrome'));
                $item['spx'] = trim((string)($raw['spx'] ?? '/'));
                $item['allowInsecure'] = !empty($raw['allowInsecure']);
            } else {
                $item['checkType'] = $raw['checkType'] ?? 'tcp';
                $item['httpPath'] = $raw['httpPath'] ?? '/';
            }
            $data['items'][] = $item;
            $added++;
        }

        if (!probe_save_data($data)) {
            probe_json_response(['ok' => false, 'error' => '保存导入数据失败，请检查目录权限'], 500);
        }
        probe_json_response(['ok' => true, 'added' => $added, 'skipped' => $skipped, 'items' => $data['items'], 'subscriptions' => $data['subscriptions']]);
    }

    if ($api === 'delete_item' && $method === 'POST') {
        $body = probe_read_json_body();
        $ids = [];
        if (!empty($body['ids']) && is_array($body['ids'])) {
            $ids = array_flip(array_map('strval', $body['ids']));
        } elseif (!empty($body['id'])) {
            $ids[(string)$body['id']] = true;
        }
        $before = count($data['items']);
        $data['items'] = array_values(array_filter($data['items'], static function ($it) use ($ids) {
            return !isset($ids[(string)($it['id'] ?? '')]);
        }));
        // 重新统计各订阅组节点数
        foreach ($data['subscriptions'] as $si => $sub) {
            $cnt = 0;
            foreach ($data['items'] as $it) {
                if (($it['subId'] ?? '') === ($sub['id'] ?? '')) $cnt++;
            }
            $data['subscriptions'][$si]['nodeCount'] = $cnt;
        }
        probe_save_data($data);
        probe_json_response([
            'ok' => true,
            'deleted' => $before - count($data['items']),
            'items' => $data['items'],
            'subscriptions' => $data['subscriptions'],
        ]);
    }

    if ($api === 'save_sub' && $method === 'POST') {
        $body = probe_read_json_body();
        $name = trim((string)($body['name'] ?? ''));
        $url = trim((string)($body['url'] ?? ''));
        if ($name === '' || !preg_match('#^https?://#i', $url)) {
            probe_json_response(['ok' => false, 'error' => '请填写订阅组名称和有效的 http(s):// 订阅链接'], 400);
        }
        $id = trim((string)($body['id'] ?? ''));
        $idx = -1;
        if ($id !== '') {
            foreach ($data['subscriptions'] as $i => $s) {
                if (($s['id'] ?? '') === $id) { $idx = $i; break; }
            }
        }
        if ($idx >= 0) {
            $data['subscriptions'][$idx]['name'] = $name;
            $data['subscriptions'][$idx]['url'] = $url;
            $sub = $data['subscriptions'][$idx];
            foreach ($data['items'] as $ii => $it) {
                if (($it['subId'] ?? '') === $id) {
                    $data['items'][$ii]['subName'] = $name;
                }
            }
        } else {
            $sub = [
                'id' => 'sub_' . bin2hex(random_bytes(5)),
                'name' => $name,
                'url' => $url,
                'createdAt' => time(),
                'lastUpdatedAt' => 0,
                'nodeCount' => 0,
            ];
            $data['subscriptions'][] = $sub;
        }
        if (!probe_save_data($data)) {
            probe_json_response(['ok' => false, 'error' => '保存订阅组失败'], 500);
        }
        probe_json_response(['ok' => true, 'sub' => $sub, 'subscriptions' => $data['subscriptions'], 'items' => $data['items']]);
    }

    if ($api === 'apply_sub_nodes' && $method === 'POST') {
        $body = probe_read_json_body();
        $subId = trim((string)($body['subId'] ?? ''));
        $list = $body['items'] ?? [];
        $subIdx = -1;
        foreach ($data['subscriptions'] as $i => $s) {
            if (($s['id'] ?? '') === $subId) { $subIdx = $i; break; }
        }
        if ($subIdx < 0) {
            probe_json_response(['ok' => false, 'error' => '未找到对应的订阅组'], 404);
        }
        $subName = (string)$data['subscriptions'][$subIdx]['name'];
        $prevByKey = [];
        $otherItems = [];
        foreach ($data['items'] as $it) {
            if (($it['subId'] ?? '') === $subId) {
                $k = ($it['host'] ?? '') . '|' . ($it['port'] ?? '') . '|' . ($it['uuid'] ?? '');
                $prevByKey[$k] = $it;
            } else {
                $otherItems[] = $it;
            }
        }
        $newSubItems = [];
        $seen = [];
        $added = 0;
        $kept = 0;
        if (is_array($list)) {
            foreach ($list as $raw) {
                if (!is_array($raw)) continue;
                $host = trim((string)($raw['host'] ?? ''));
                $port = (int)($raw['port'] ?? 443);
                $uuid = trim((string)($raw['uuid'] ?? ''));
                if ($host === '' || $port < 1 || $port > 65535 || $uuid === '') continue;
                $k = "{$host}|{$port}|{$uuid}";
                if (isset($seen[$k])) continue;
                $seen[$k] = true;
                $prev = $prevByKey[$k] ?? null;
                if ($prev) $kept++; else $added++;
                $newSubItems[] = [
                    'id' => $prev ? (string)$prev['id'] : probe_gen_id(),
                    'kind' => 'vless',
                    'name' => trim((string)($raw['name'] ?? '')) ?: "{$host}:{$port}",
                    'host' => $host,
                    'port' => $port,
                    'tag' => trim((string)($raw['tag'] ?? '')),
                    'subId' => $subId,
                    'subName' => $subName,
                    'remark' => trim((string)($raw['remark'] ?? '')),
                    'uuid' => $uuid,
                    'network' => strtolower(trim((string)($raw['network'] ?? 'tcp'))) ?: 'tcp',
                    'security' => strtolower(trim((string)($raw['security'] ?? 'none'))) ?: 'none',
                    'sni' => trim((string)($raw['sni'] ?? '')),
                    'wsHost' => trim((string)($raw['wsHost'] ?? '')),
                    'wsPath' => trim((string)($raw['wsPath'] ?? '/')),
                    'grpcServiceName' => trim((string)($raw['grpcServiceName'] ?? '')),
                    'flow' => trim((string)($raw['flow'] ?? '')),
                    'pbk' => trim((string)($raw['pbk'] ?? '')),
                    'sid' => trim((string)($raw['sid'] ?? '')),
                    'fp' => trim((string)($raw['fp'] ?? 'chrome')),
                    'spx' => trim((string)($raw['spx'] ?? '/')),
                    'allowInsecure' => !empty($raw['allowInsecure']),
                    'createdAt' => $prev ? (int)($prev['createdAt'] ?? time()) : time(),
                    'lastResult' => $prev ? ($prev['lastResult'] ?? null) : null,
                    'history' => ($prev && is_array($prev['history'] ?? null)) ? $prev['history'] : [],
                ];
            }
        }
        $removed = max(0, count($prevByKey) - $kept);
        $data['items'] = array_merge($otherItems, $newSubItems);
        $data['subscriptions'][$subIdx]['lastUpdatedAt'] = time();
        $data['subscriptions'][$subIdx]['nodeCount'] = count($newSubItems);
        if (!probe_save_data($data)) {
            probe_json_response(['ok' => false, 'error' => '同步订阅组节点失败'], 500);
        }
        probe_json_response([
            'ok' => true,
            'added' => $added,
            'kept' => $kept,
            'removed' => $removed,
            'total' => count($newSubItems),
            'items' => $data['items'],
            'subscriptions' => $data['subscriptions'],
        ]);
    }

    if ($api === 'delete_sub' && $method === 'POST') {
        $body = probe_read_json_body();
        $subId = trim((string)($body['id'] ?? ''));
        $deleteNodes = !isset($body['deleteNodes']) || (bool)$body['deleteNodes'];
        $data['subscriptions'] = array_values(array_filter($data['subscriptions'], static function ($s) use ($subId) {
            return ($s['id'] ?? '') !== $subId;
        }));
        $deletedNodes = 0;
        if ($deleteNodes) {
            $before = count($data['items']);
            $data['items'] = array_values(array_filter($data['items'], static function ($it) use ($subId) {
                return ($it['subId'] ?? '') !== $subId;
            }));
            $deletedNodes = $before - count($data['items']);
        } else {
            foreach ($data['items'] as $i => $it) {
                if (($it['subId'] ?? '') === $subId) {
                    $data['items'][$i]['subId'] = '';
                    $data['items'][$i]['subName'] = '';
                }
            }
        }
        probe_save_data($data);
        probe_json_response([
            'ok' => true,
            'deletedNodes' => $deletedNodes,
            'items' => $data['items'],
            'subscriptions' => $data['subscriptions'],
        ]);
    }

    if ($api === 'fetch_sub' && $method === 'POST') {
        $body = probe_read_json_body();
        $url = trim((string)($body['url'] ?? ''));
        if ($url === '' && !empty($body['subId'])) {
            foreach ($data['subscriptions'] as $s) {
                if (($s['id'] ?? '') === $body['subId']) {
                    $url = (string)($s['url'] ?? '');
                    break;
                }
            }
        }
        if (!preg_match('#^https?://#i', $url)) {
            probe_json_response(['ok' => false, 'error' => '订阅链接必须以 http:// 或 https:// 开头'], 400);
        }
        $res = probe_http_get($url, 12);
        if (!$res['ok'] || $res['code'] >= 400) {
            probe_json_response(['ok' => false, 'error' => '拉取订阅失败: ' . ($res['error'] ?: "HTTP {$res['code']}")], 502);
        }
        probe_json_response(['ok' => true, 'content' => $res['body']]);
    }

    if ($api === 'clear_results' && $method === 'POST') {
        foreach ($data['items'] as $i => $it) {
            $data['items'][$i]['lastResult'] = null;
            $data['items'][$i]['history'] = [];
        }
        probe_save_data($data);
        probe_json_response(['ok' => true, 'items' => $data['items'], 'subscriptions' => $data['subscriptions']]);
    }

    if ($api === 'dedup_items' && $method === 'POST') {
        $seen = [];
        $kept = [];
        $removed = 0;
        foreach ($data['items'] as $it) {
            $k = ($it['kind'] ?? '') . '|' . ($it['host'] ?? '') . '|' . ($it['port'] ?? '') . '|' . ($it['uuid'] ?? '');
            if (isset($seen[$k])) {
                $removed++;
                continue;
            }
            $seen[$k] = true;
            $kept[] = $it;
        }
        $data['items'] = $kept;
        foreach ($data['subscriptions'] as $si => $sub) {
            $cnt = 0;
            foreach ($data['items'] as $it) {
                if (($it['subId'] ?? '') === ($sub['id'] ?? '')) $cnt++;
            }
            $data['subscriptions'][$si]['nodeCount'] = $cnt;
        }
        probe_save_data($data);
        probe_json_response(['ok' => true, 'removed' => $removed, 'items' => $data['items'], 'subscriptions' => $data['subscriptions']]);
    }

    if ($api === 'export_backup') {
        probe_json_response([
            'ok' => true,
            'backup' => [
                'version' => 2,
                'exportedAt' => time(),
                'engine' => 'php',
                'settings' => $data['settings'],
                'subscriptions' => $data['subscriptions'],
                'items' => $data['items'],
            ],
        ]);
    }

    if ($api === 'import_backup' && $method === 'POST') {
        $body = probe_read_json_body();
        $bk = is_array($body['backup'] ?? null) ? $body['backup'] : $body;
        $mode = ($body['mode'] ?? 'replace') === 'merge' ? 'merge' : 'replace';
        if (!is_array($bk) || (!isset($bk['items']) && !isset($bk['settings']) && !isset($bk['subscriptions']))) {
            probe_json_response(['ok' => false, 'error' => '备份 JSON 格式无效'], 400);
        }
        if (isset($bk['settings']) && is_array($bk['settings'])) {
            $defaults = probe_default_data()['settings'];
            foreach ($defaults as $k => $v) {
                if (array_key_exists($k, $bk['settings'])) {
                    $data['settings'][$k] = $bk['settings'][$k];
                }
            }
        }
        if ($mode === 'replace') {
            if (isset($bk['subscriptions']) && is_array($bk['subscriptions'])) {
                $data['subscriptions'] = array_values($bk['subscriptions']);
            }
            if (isset($bk['items']) && is_array($bk['items'])) {
                $data['items'] = array_values($bk['items']);
            }
        } else {
            if (isset($bk['subscriptions']) && is_array($bk['subscriptions'])) {
                $subIds = array_flip(array_map(static fn($s) => (string)($s['id'] ?? ''), $data['subscriptions']));
                foreach ($bk['subscriptions'] as $s) {
                    if (is_array($s) && !empty($s['id']) && !isset($subIds[(string)$s['id']])) {
                        $data['subscriptions'][] = $s;
                        $subIds[(string)$s['id']] = true;
                    }
                }
            }
            if (isset($bk['items']) && is_array($bk['items'])) {
                $keys = [];
                foreach ($data['items'] as $it) {
                    $keys[($it['kind'] ?? '') . '|' . ($it['host'] ?? '') . '|' . ($it['port'] ?? '') . '|' . ($it['uuid'] ?? '')] = true;
                }
                foreach ($bk['items'] as $it) {
                    if (!is_array($it)) continue;
                    $k = ($it['kind'] ?? '') . '|' . ($it['host'] ?? '') . '|' . ($it['port'] ?? '') . '|' . ($it['uuid'] ?? '');
                    if (!isset($keys[$k])) {
                        if (empty($it['id'])) $it['id'] = probe_gen_id();
                        $data['items'][] = $it;
                        $keys[$k] = true;
                    }
                }
            }
        }
        if (!probe_save_data($data)) {
            probe_json_response(['ok' => false, 'error' => '写入恢复数据失败'], 500);
        }
        probe_json_response([
            'ok' => true,
            'items' => $data['items'],
            'subscriptions' => $data['subscriptions'],
        ]);
    }

    if ($api === 'save_settings' && $method === 'POST') {
        $body = probe_read_json_body();
        $s = &$data['settings'];
        if (isset($body['siteTitle'])) $s['siteTitle'] = trim((string)$body['siteTitle']) ?: 'NetProbe 节点检测';
        if (isset($body['siteSubtitle'])) $s['siteSubtitle'] = trim((string)$body['siteSubtitle']);
        if (isset($body['footerText'])) $s['footerText'] = trim((string)$body['footerText']);
        if (isset($body['defaultTheme']) && in_array($body['defaultTheme'], ['system', 'light', 'dark'], true)) {
            $s['defaultTheme'] = $body['defaultTheme'];
        }
        if (isset($body['hideEngineBadge'])) $s['hideEngineBadge'] = (bool)$body['hideEngineBadge'];
        if (isset($body['publicView'])) $s['publicView'] = (bool)$body['publicView'];
        if (isset($body['allowGuestTest'])) $s['allowGuestTest'] = (bool)$body['allowGuestTest'];
        if (isset($body['maskEntranceForGuest'])) $s['maskEntranceForGuest'] = (bool)$body['maskEntranceForGuest'];
        if (isset($body['maskExitIpForGuest'])) $s['maskExitIpForGuest'] = (bool)$body['maskExitIpForGuest'];
        if (isset($body['autoIpokOnTest'])) $s['autoIpokOnTest'] = (bool)$body['autoIpokOnTest'];
        if (isset($body['exitCheckProvider']) && in_array($body['exitCheckProvider'], ['auto', 'ip-api', 'ipify', 'cf-trace', 'custom'], true)) {
            $s['exitCheckProvider'] = $body['exitCheckProvider'];
        }
        if (isset($body['customExitUrl'])) $s['customExitUrl'] = trim((string)$body['customExitUrl']);
        if (isset($body['ipokApiTemplate'])) {
            $tpl = trim((string)$body['ipokApiTemplate']);
            $s['ipokApiTemplate'] = $tpl !== '' ? $tpl : 'https://ipok.io/api/ip?ip={ip}';
        }
        if (isset($body['timeoutSec'])) $s['timeoutSec'] = max(3, min(20, (int)$body['timeoutSec']));
        if (isset($body['concurrency'])) $s['concurrency'] = max(1, min(8, (int)$body['concurrency']));
        if (isset($body['xrayPath'])) $s['xrayPath'] = trim((string)$body['xrayPath']);
        if (isset($body['relayApiToken'])) $s['relayApiToken'] = trim((string)$body['relayApiToken']);

        $newUser = trim((string)($body['newUsername'] ?? ''));
        $newPass = (string)($body['newPassword'] ?? '');
        if ($newUser !== '') {
            $data['admin']['username'] = $newUser;
        }
        if ($newPass !== '') {
            if (strlen($newPass) < 6) {
                probe_json_response(['ok' => false, 'error' => '新密码长度至少 6 位'], 400);
            }
            $data['admin']['passwordHash'] = password_hash($newPass, PASSWORD_DEFAULT);
            $data['admin']['isDefaultPass'] = false;
            $data['secret'] = bin2hex(random_bytes(32));
            probe_set_auth_cookie(probe_make_token($data['admin']['username'], $data['secret']), time() + PROBE_TOKEN_TTL);
        } elseif ($newUser !== '') {
            probe_set_auth_cookie(probe_make_token($data['admin']['username'], $data['secret']), time() + PROBE_TOKEN_TTL);
        }

        if (!probe_save_data($data)) {
            probe_json_response(['ok' => false, 'error' => '保存设置失败'], 500);
        }
        probe_json_response(['ok' => true]);
    }

    probe_json_response(['ok' => false, 'error' => '未知 API 接口'], 404);
}
?>
<!DOCTYPE html>
<html lang="zh-CN">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>NetProbe — 节点连通性与落地 IP 检测</title>
  <meta name="description" content="服务器与 VLESS 节点连通性及真实落地 IP 一键检测工具，支持 Clash、v2rayN、Shadowrocket 链接导入。" />
  <style>
    :root {
      --bg: #f6f7f9;
      --surface: #ffffff;
      --surface-subtle: #f9fafb;
      --surface-hover: #f3f5f8;
      --border: #e4e7ec;
      --border-strong: #d0d5dd;
      --text: #111827;
      --text-secondary: #4b5563;
      --text-muted: #6b7280;
      --accent: #1d4ed8;
      --accent-hover: #1e40af;
      --accent-soft: #eff6ff;
      --ok: #047857;
      --ok-bg: #ecfdf5;
      --ok-border: #a7f3d0;
      --warn: #b45309;
      --warn-bg: #fffbeb;
      --warn-border: #fde68a;
      --err: #b91c1c;
      --err-bg: #fef2f2;
      --err-border: #fecaca;
      --shadow-xs: 0 1px 2px rgba(16, 24, 40, 0.04);
      --shadow-md: 0 10px 28px rgba(16, 24, 40, 0.10);
      --radius: 10px;
      --radius-sm: 6px;
      --font-sans: -apple-system, BlinkMacSystemFont, "PingFang SC", "Hiragino Sans GB", "Microsoft YaHei", "Segoe UI", Roboto, sans-serif;
      --font-mono: ui-monospace, "SFMono-Regular", "JetBrains Mono", Menlo, Monaco, Consolas, monospace;
    }

    [data-theme="dark"] {
      --bg: #0f1115;
      --surface: #171a21;
      --surface-subtle: #1c2029;
      --surface-hover: #212631;
      --border: #262c38;
      --border-strong: #353d4d;
      --text: #f3f4f6;
      --text-secondary: #cbd5e1;
      --text-muted: #94a3b8;
      --accent: #3b82f6;
      --accent-hover: #2563eb;
      --accent-soft: rgba(59, 130, 246, 0.14);
      --ok: #34d399;
      --ok-bg: rgba(16, 185, 129, 0.12);
      --ok-border: rgba(52, 211, 153, 0.25);
      --warn: #fbbf24;
      --warn-bg: rgba(245, 158, 11, 0.12);
      --warn-border: rgba(251, 191, 36, 0.25);
      --err: #f87171;
      --err-bg: rgba(239, 68, 68, 0.12);
      --err-border: rgba(248, 113, 113, 0.25);
      --shadow-xs: 0 1px 2px rgba(0, 0, 0, 0.24);
      --shadow-md: 0 16px 36px rgba(0, 0, 0, 0.45);
    }

    * { box-sizing: border-box; }
    body {
      margin: 0;
      font-family: var(--font-sans);
      background: var(--bg);
      color: var(--text);
      line-height: 1.5;
      -webkit-font-smoothing: antialiased;
    }

    .container {
      max-width: 1220px;
      margin: 0 auto;
      padding: 24px 20px 64px;
    }

    /* Header */
    .topbar {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 16px;
      flex-wrap: wrap;
      margin-bottom: 20px;
    }
    .brand {
      display: flex;
      align-items: center;
      gap: 12px;
      min-width: 0;
    }
    .brand-mark {
      width: 38px;
      height: 38px;
      border-radius: 9px;
      background: var(--text);
      color: var(--surface);
      display: grid;
      place-items: center;
      flex-shrink: 0;
      font-family: var(--font-mono);
      font-weight: 700;
      font-size: 15px;
      letter-spacing: -0.04em;
    }
    .brand-title {
      margin: 0;
      font-size: 20px;
      font-weight: 700;
      letter-spacing: -0.02em;
      display: flex;
      align-items: center;
      gap: 8px;
      flex-wrap: wrap;
    }
    .brand-sub {
      margin: 2px 0 0;
      font-size: 13px;
      color: var(--text-muted);
    }
    .engine-tag {
      font-size: 11px;
      font-family: var(--font-mono);
      font-weight: 600;
      padding: 2px 7px;
      border-radius: 5px;
      background: var(--surface);
      border: 1px solid var(--border);
      color: var(--text-secondary);
    }

    .actions {
      display: flex;
      align-items: center;
      gap: 8px;
      flex-wrap: wrap;
    }

    /* Buttons */
    .btn {
      display: inline-flex;
      align-items: center;
      justify-content: center;
      gap: 6px;
      height: 36px;
      padding: 0 13px;
      border-radius: var(--radius-sm);
      border: 1px solid var(--border);
      background: var(--surface);
      color: var(--text);
      font-size: 13px;
      font-weight: 500;
      font-family: inherit;
      cursor: pointer;
      transition: background 0.15s, border-color 0.15s, transform 0.1s;
      white-space: nowrap;
    }
    .btn:hover:not(:disabled) {
      background: var(--surface-hover);
      border-color: var(--border-strong);
    }
    .btn:active:not(:disabled) { transform: translateY(0.5px); }
    .btn:disabled { opacity: 0.55; cursor: not-allowed; }
    .btn-primary {
      background: var(--accent);
      border-color: var(--accent);
      color: #ffffff;
    }
    .btn-primary:hover:not(:disabled) {
      background: var(--accent-hover);
      border-color: var(--accent-hover);
    }
    .btn-danger {
      color: var(--err);
      border-color: var(--err-border);
      background: var(--err-bg);
    }
    .btn-danger:hover:not(:disabled) {
      filter: brightness(0.96);
    }
    .btn-sm {
      height: 29px;
      padding: 0 9px;
      font-size: 12px;
    }
    .btn-icon {
      width: 34px;
      padding: 0;
    }

    /* Alert Banners */
    .banner {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 12px;
      padding: 11px 14px;
      border-radius: var(--radius);
      border: 1px solid var(--warn-border);
      background: var(--warn-bg);
      color: var(--warn);
      font-size: 13px;
      margin-bottom: 16px;
    }
    .banner-info {
      border-color: var(--border);
      background: var(--surface);
      color: var(--text-secondary);
    }
    .hidden { display: none !important; }

    /* Progress Bar */
    .progress-wrap {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: var(--radius);
      padding: 12px 16px;
      margin-bottom: 16px;
      box-shadow: var(--shadow-xs);
    }
    .progress-head {
      display: flex;
      justify-content: space-between;
      align-items: center;
      font-size: 13px;
      margin-bottom: 8px;
    }
    .progress-track {
      height: 6px;
      background: var(--surface-hover);
      border-radius: 99px;
      overflow: hidden;
    }
    .progress-bar {
      height: 100%;
      width: 0%;
      background: var(--accent);
      border-radius: 99px;
      transition: width 0.25s ease;
    }

    /* Summary Strip */
    .stats-strip {
      display: grid;
      grid-template-columns: repeat(5, minmax(0, 1fr));
      gap: 1px;
      background: var(--border);
      border: 1px solid var(--border);
      border-radius: var(--radius);
      overflow: hidden;
      margin-bottom: 18px;
      box-shadow: var(--shadow-xs);
    }
    .stat-cell {
      background: var(--surface);
      padding: 14px 16px;
    }
    .stat-label {
      font-size: 12px;
      color: var(--text-muted);
      margin-bottom: 4px;
    }
    .stat-value {
      font-size: 22px;
      font-weight: 700;
      font-family: var(--font-mono);
      font-variant-numeric: tabular-nums;
      letter-spacing: -0.02em;
      line-height: 1.2;
    }
    .stat-sub {
      font-size: 11px;
      color: var(--text-muted);
      margin-top: 3px;
    }

    /* Toolbar */
    .toolbar {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 12px;
      flex-wrap: wrap;
      margin-bottom: 12px;
    }
    .seg-group {
      display: inline-flex;
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: var(--radius-sm);
      padding: 2px;
      gap: 2px;
    }
    .seg-btn {
      border: none;
      background: transparent;
      color: var(--text-secondary);
      font-size: 12.5px;
      font-weight: 500;
      padding: 5px 11px;
      border-radius: 4px;
      cursor: pointer;
      font-family: inherit;
    }
    .seg-btn.active {
      background: var(--text);
      color: var(--surface);
    }
    .toolbar-right {
      display: flex;
      align-items: center;
      gap: 8px;
      flex-wrap: wrap;
    }
    .input, .select, .textarea {
      font-family: inherit;
      font-size: 13px;
      color: var(--text);
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: var(--radius-sm);
      padding: 0 10px;
      height: 34px;
      outline: none;
      transition: border-color 0.15s;
    }
    .input:focus, .select:focus, .textarea:focus {
      border-color: var(--accent);
    }
    .textarea {
      height: auto;
      padding: 10px 12px;
      width: 100%;
      resize: vertical;
      font-family: var(--font-mono);
      font-size: 12px;
      line-height: 1.5;
    }

    /* Main Table Panel */
    .panel {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: var(--radius);
      box-shadow: var(--shadow-xs);
      overflow: hidden;
    }
    .table-wrap {
      overflow-x: auto;
    }
    table {
      width: 100%;
      border-collapse: collapse;
      font-size: 13px;
    }
    th {
      text-align: left;
      padding: 10px 14px;
      font-size: 11.5px;
      font-weight: 600;
      text-transform: uppercase;
      letter-spacing: 0.03em;
      color: var(--text-muted);
      background: var(--surface-subtle);
      border-bottom: 1px solid var(--border);
      white-space: nowrap;
    }
    td {
      padding: 12px 14px;
      border-bottom: 1px solid var(--border);
      vertical-align: middle;
    }
    tr:last-child td { border-bottom: none; }
    tbody tr:hover { background: var(--surface-hover); }

    .node-name-wrap {
      display: flex;
      align-items: flex-start;
      gap: 10px;
      min-width: 190px;
    }
    .status-dot {
      width: 9px;
      height: 9px;
      border-radius: 50%;
      margin-top: 6px;
      flex-shrink: 0;
      background: var(--border-strong);
    }
    .status-dot.online { background: var(--ok); }
    .status-dot.partial { background: var(--warn); }
    .status-dot.offline { background: var(--err); }
    .status-dot.testing {
      background: var(--accent);
      animation: pulse 0.9s infinite ease-in-out;
    }
    @keyframes pulse {
      0%, 100% { opacity: 1; transform: scale(1); }
      50% { opacity: 0.35; transform: scale(0.8); }
    }

    .node-title {
      font-weight: 600;
      color: var(--text);
      word-break: break-word;
    }
    .node-meta {
      display: flex;
      align-items: center;
      gap: 5px;
      flex-wrap: wrap;
      margin-top: 3px;
    }
    .chip {
      display: inline-flex;
      align-items: center;
      padding: 1px 6px;
      border-radius: 4px;
      font-size: 11px;
      font-family: var(--font-mono);
      border: 1px solid var(--border);
      background: var(--surface-subtle);
      color: var(--text-secondary);
    }
    .chip-vless {
      border-color: rgba(29, 78, 216, 0.25);
      background: var(--accent-soft);
      color: var(--accent);
    }
    .chip-ok {
      border-color: var(--ok-border);
      background: var(--ok-bg);
      color: var(--ok);
    }
    .chip-warn {
      border-color: var(--warn-border);
      background: var(--warn-bg);
      color: var(--warn);
    }
    .chip-err {
      border-color: var(--err-border);
      background: var(--err-bg);
      color: var(--err);
    }

    .mono {
      font-family: var(--font-mono);
      font-variant-numeric: tabular-nums;
    }
    .muted { color: var(--text-muted); font-size: 12px; }
    .copyable {
      cursor: pointer;
      border-bottom: 1px dashed transparent;
      transition: border-color 0.15s;
    }
    .copyable:hover { border-bottom-color: var(--accent); color: var(--accent); }

    .latency-val {
      font-family: var(--font-mono);
      font-weight: 600;
      font-size: 13px;
    }
    .lat-fast { color: var(--ok); }
    .lat-mid { color: var(--warn); }
    .lat-bad { color: var(--err); }

    .exit-line {
      display: flex;
      align-items: center;
      gap: 6px;
      flex-wrap: wrap;
    }
    .geo-line {
      margin-top: 3px;
      font-size: 12px;
      color: var(--text-secondary);
      max-width: 300px;
    }
    .err-line {
      margin-top: 3px;
      font-size: 12px;
      color: var(--err);
      max-width: 280px;
    }

    .row-actions {
      display: flex;
      align-items: center;
      justify-content: flex-end;
      gap: 5px;
      white-space: nowrap;
    }

    .empty-state {
      padding: 56px 24px;
      text-align: center;
      color: var(--text-muted);
    }
    .empty-state h3 {
      margin: 0 0 6px;
      color: var(--text);
      font-size: 16px;
    }

    /* Modals */
    .modal-backdrop {
      position: fixed;
      inset: 0;
      background: rgba(15, 17, 21, 0.52);
      display: flex;
      align-items: center;
      justify-content: center;
      padding: 18px;
      z-index: 100;
      backdrop-filter: blur(2px);
    }
    .modal {
      width: 100%;
      max-width: 560px;
      max-height: 90vh;
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 12px;
      box-shadow: var(--shadow-md);
      display: flex;
      flex-direction: column;
      overflow: hidden;
    }
    .modal-lg { max-width: 780px; }
    .modal-head {
      padding: 16px 20px;
      border-bottom: 1px solid var(--border);
      display: flex;
      align-items: center;
      justify-content: space-between;
    }
    .modal-head h2 {
      margin: 0;
      font-size: 16px;
      font-weight: 600;
    }
    .modal-body {
      padding: 18px 20px;
      overflow-y: auto;
    }
    .modal-foot {
      padding: 14px 20px;
      border-top: 1px solid var(--border);
      display: flex;
      align-items: center;
      justify-content: flex-end;
      gap: 8px;
      background: var(--surface-subtle);
    }

    .form-grid {
      display: grid;
      grid-template-columns: repeat(2, minmax(0, 1fr));
      gap: 12px;
    }
    .form-field {
      display: flex;
      flex-direction: column;
      gap: 5px;
    }
    .form-field.full { grid-column: 1 / -1; }
    .form-field label {
      font-size: 12.5px;
      font-weight: 500;
      color: var(--text-secondary);
    }
    .form-field .input, .form-field .select {
      width: 100%;
      height: 36px;
    }
    .checkbox-row {
      display: flex;
      align-items: center;
      gap: 8px;
      font-size: 13px;
      color: var(--text);
      cursor: pointer;
    }
    .tabs {
      display: flex;
      gap: 4px;
      border-bottom: 1px solid var(--border);
      margin-bottom: 14px;
    }
    .tab-btn {
      border: none;
      background: transparent;
      padding: 8px 14px;
      font-size: 13px;
      font-weight: 500;
      color: var(--text-muted);
      cursor: pointer;
      border-bottom: 2px solid transparent;
      margin-bottom: -1px;
      font-family: inherit;
    }
    .tab-btn.active {
      color: var(--accent);
      border-bottom-color: var(--accent);
    }

    .preview-list {
      max-height: 220px;
      overflow-y: auto;
      border: 1px solid var(--border);
      border-radius: var(--radius-sm);
      margin-top: 10px;
    }
    .preview-row {
      display: flex;
      align-items: center;
      gap: 10px;
      padding: 7px 10px;
      border-bottom: 1px solid var(--border);
      font-size: 12px;
    }
    .preview-row:last-child { border-bottom: none; }

    .toast-box {
      position: fixed;
      right: 20px;
      bottom: 20px;
      z-index: 200;
      display: flex;
      flex-direction: column;
      gap: 8px;
    }
    .toast {
      background: var(--text);
      color: var(--surface);
      padding: 10px 14px;
      border-radius: var(--radius-sm);
      font-size: 13px;
      box-shadow: var(--shadow-md);
      max-width: 340px;
    }
    .spin {
      display: inline-block;
      animation: spin 0.8s linear infinite;
    }
    @keyframes spin { to { transform: rotate(360deg); } }

    .footer-note {
      margin-top: 22px;
      font-size: 12px;
      color: var(--text-muted);
      display: flex;
      justify-content: space-between;
      flex-wrap: wrap;
      gap: 8px;
    }

    /* Batch Action Bar & Checkboxes */
    .chk-col {
      width: 36px;
      padding-left: 14px;
      padding-right: 4px;
      text-align: center;
    }
    .batch-bar {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 10px;
      flex-wrap: wrap;
      padding: 9px 14px;
      background: var(--accent-soft);
      border-bottom: 1px solid var(--border);
      font-size: 13px;
    }
    .batch-actions {
      display: flex;
      align-items: center;
      gap: 8px;
      flex-wrap: wrap;
    }
    .chip-sub {
      cursor: pointer;
      border-color: var(--border-strong);
      background: var(--surface);
      color: var(--text-secondary);
    }
    .chip-sub:hover {
      border-color: var(--accent);
      color: var(--accent);
    }
    .ipok-mini-row {
      display: flex;
      align-items: center;
      gap: 5px;
      flex-wrap: wrap;
      margin-top: 4px;
    }
    .btn-ip-detail {
      height: 22px;
      padding: 0 7px;
      font-size: 11px;
      border-radius: 4px;
    }

    /* Subscription Group Manager */
    .sub-editor {
      background: var(--surface-subtle);
      border: 1px solid var(--border);
      border-radius: var(--radius-sm);
      padding: 14px;
      margin-bottom: 16px;
    }
    .sub-list-head {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 10px;
      margin-bottom: 10px;
      font-size: 13px;
      font-weight: 600;
    }
    .sub-list {
      border: 1px solid var(--border);
      border-radius: var(--radius-sm);
      overflow: hidden;
    }
    .sub-row {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 12px;
      padding: 12px 14px;
      border-bottom: 1px solid var(--border);
      background: var(--surface);
    }
    .sub-row:last-child { border-bottom: none; }
    .sub-row-main { min-width: 0; flex: 1; }
    .sub-row-title {
      display: flex;
      align-items: center;
      gap: 8px;
      flex-wrap: wrap;
      font-weight: 600;
      font-size: 13.5px;
    }
    .sub-row-url {
      margin-top: 3px;
      font-size: 11.5px;
      color: var(--text-muted);
      font-family: var(--font-mono);
      overflow: hidden;
      text-overflow: ellipsis;
      white-space: nowrap;
    }
    .sub-row-actions {
      display: flex;
      align-items: center;
      gap: 6px;
      flex-wrap: wrap;
      flex-shrink: 0;
    }

    /* ipok.io IP Intelligence Modal */
    .ipok-hero {
      display: grid;
      grid-template-columns: repeat(4, minmax(0, 1fr));
      gap: 1px;
      background: var(--border);
      border: 1px solid var(--border);
      border-radius: var(--radius-sm);
      overflow: hidden;
      margin-bottom: 16px;
    }
    .ipok-metric {
      background: var(--surface-subtle);
      padding: 12px 14px;
    }
    .ipok-metric-label {
      font-size: 11.5px;
      color: var(--text-muted);
      margin-bottom: 4px;
    }
    .ipok-metric-val {
      font-size: 17px;
      font-weight: 700;
      font-family: var(--font-mono);
      line-height: 1.25;
    }
    .ipok-metric-sub {
      font-size: 11px;
      color: var(--text-muted);
      margin-top: 3px;
    }
    .ipok-section {
      margin-bottom: 16px;
    }
    .ipok-section:last-child { margin-bottom: 0; }
    .ipok-section-title {
      font-size: 12px;
      font-weight: 600;
      text-transform: uppercase;
      letter-spacing: 0.03em;
      color: var(--text-muted);
      margin: 0 0 8px;
      display: flex;
      align-items: center;
      justify-content: space-between;
    }
    .ipok-kv-grid {
      display: grid;
      grid-template-columns: repeat(2, minmax(0, 1fr));
      gap: 8px 16px;
      padding: 12px 14px;
      background: var(--surface-subtle);
      border: 1px solid var(--border);
      border-radius: var(--radius-sm);
      font-size: 12.5px;
    }
    .ipok-kv {
      display: flex;
      justify-content: space-between;
      gap: 10px;
      min-width: 0;
    }
    .ipok-kv-k { color: var(--text-muted); flex-shrink: 0; }
    .ipok-kv-v {
      text-align: right;
      font-weight: 500;
      word-break: break-all;
    }
    .ipok-pill-grid {
      display: grid;
      grid-template-columns: repeat(auto-fill, minmax(150px, 1fr));
      gap: 8px;
    }
    .ipok-pill-card {
      border: 1px solid var(--border);
      border-radius: var(--radius-sm);
      padding: 8px 10px;
      background: var(--surface);
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 8px;
      font-size: 12.5px;
    }
    .ipok-src-table {
      width: 100%;
      border: 1px solid var(--border);
      border-radius: var(--radius-sm);
      border-collapse: collapse;
      font-size: 12px;
      overflow: hidden;
    }
    .ipok-src-table th, .ipok-src-table td {
      padding: 7px 10px;
      border-bottom: 1px solid var(--border);
    }
    .ipok-src-table tr:last-child td { border-bottom: none; }

    /* History Sparkline */
    .spark-wrap {
      display: inline-flex;
      align-items: flex-end;
      gap: 2px;
      height: 14px;
      margin-top: 4px;
      vertical-align: middle;
    }
    .spark-bar {
      width: 4px;
      border-radius: 1.5px;
      background: var(--border-strong);
      min-height: 4px;
    }
    .spark-bar.online { background: var(--ok); }
    .spark-bar.partial { background: var(--warn); }
    .spark-bar.offline { background: var(--err); height: 4px !important; }
    .spark-rate {
      font-size: 11px;
      font-family: var(--font-mono);
      color: var(--text-muted);
      margin-left: 5px;
    }

    /* Route Test & Backup Box */
    .info-box {
      padding: 10px 12px;
      border: 1px solid var(--border);
      border-radius: var(--radius-sm);
      background: var(--surface-subtle);
      font-size: 12px;
      color: var(--text-secondary);
      line-height: 1.55;
    }
    .quick-ip-row {
      display: flex;
      align-items: center;
      gap: 6px;
    }

    @media (max-width: 820px) {
      .stats-strip { grid-template-columns: repeat(2, minmax(0, 1fr)); }
      .stats-strip .stat-cell:last-child { grid-column: 1 / -1; }
      .form-grid, .ipok-kv-grid { grid-template-columns: 1fr; }
      .ipok-hero { grid-template-columns: repeat(2, minmax(0, 1fr)); }
      .sub-row { flex-direction: column; align-items: stretch; }
      .hide-sm { display: none; }
    }
  </style>
</head>
<body>
  <div class="container">
    <header class="topbar">
      <div class="brand">
        <div class="brand-mark">NP</div>
        <div>
          <h1 class="brand-title">
            <span id="siteTitle">NetProbe 节点检测</span>
            <span class="engine-tag" id="engineBadge">LOADING</span>
          </h1>
          <p class="brand-sub" id="siteSubtitle">服务器与 VLESS 节点连通性及落地 IP 一键测试</p>
        </div>
      </div>
      <div class="actions">
        <button class="btn btn-primary" id="btnTestAll">
          <span id="testAllIcon">▶</span>
          <span id="testAllLabel">一键全部测试</span>
        </button>
        <button class="btn" id="btnQuickIp" title="输入任意公网 IP 查看风控与解锁详情">查 IP</button>
        <button class="btn hidden" id="btnAddServer">+ 服务器</button>
        <button class="btn hidden" id="btnImportVless">+ 导入</button>
        <button class="btn hidden" id="btnSubs">订阅组</button>
        <button class="btn hidden" id="btnExportNodes">导出</button>
        <button class="btn hidden" id="btnSettings">设置</button>
        <button class="btn" id="btnAuth">管理员登录</button>
        <button class="btn btn-icon" id="btnTheme" title="切换明暗主题">◐</button>
      </div>
    </header>

    <div id="defaultPassBanner" class="banner hidden">
      <span>当前仍在使用默认管理员密码（admin / admin123），建议立即进入“设置 → 账号与备份”修改密码（全量存入 KV，无需环境变量）。</span>
      <button class="btn btn-sm" onclick="openSettingsModal('admin')">立即修改</button>
    </div>

    <div id="envBanner" class="banner banner-info hidden">
      <span id="envBannerText"></span>
    </div>

    <div id="progressWrap" class="progress-wrap hidden">
      <div class="progress-head">
        <span id="progressText">正在测试节点...</span>
        <button class="btn btn-sm" id="btnCancelTest">停止</button>
      </div>
      <div class="progress-track">
        <div class="progress-bar" id="progressBar"></div>
      </div>
    </div>

    <section class="stats-strip" aria-label="统计概览">
      <div class="stat-cell">
        <div class="stat-label">监控目标</div>
        <div class="stat-value" id="statTotal">0</div>
        <div class="stat-sub" id="statSplit">0 服务器 · 0 VLESS</div>
      </div>
      <div class="stat-cell">
        <div class="stat-label">连通在线</div>
        <div class="stat-value" id="statOnline" style="color:var(--ok)">0</div>
        <div class="stat-sub" id="statPartial">0 仅握手</div>
      </div>
      <div class="stat-cell">
        <div class="stat-label">不可达 / 超时</div>
        <div class="stat-value" id="statOffline" style="color:var(--err)">0</div>
        <div class="stat-sub" id="statUntested">0 未检测</div>
      </div>
      <div class="stat-cell">
        <div class="stat-label">平均延迟</div>
        <div class="stat-value" id="statAvgMs">--</div>
        <div class="stat-sub">仅统计在线节点</div>
      </div>
      <div class="stat-cell">
        <div class="stat-label">实测落地 IP</div>
        <div class="stat-value" id="statTunnel">0</div>
        <div class="stat-sub" id="statLastRun">0 独立 IP · 尚未运行</div>
      </div>
    </section>

    <div class="toolbar">
      <div class="seg-group" id="filterGroup">
        <button class="seg-btn active" data-filter="all">全部</button>
        <button class="seg-btn" data-filter="server">服务器</button>
        <button class="seg-btn" data-filter="vless">VLESS</button>
        <button class="seg-btn" data-filter="online">在线</button>
        <button class="seg-btn" data-filter="offline">异常</button>
      </div>
      <div class="toolbar-right">
        <select class="select" id="subFilterSelect" aria-label="按订阅组筛选" style="max-width:170px">
          <option value="all">全部订阅组</option>
        </select>
        <select class="select" id="countryFilterSelect" aria-label="按国家地区筛选" style="max-width:140px">
          <option value="all">全部地区</option>
        </select>
        <input class="input" id="searchInput" type="search" placeholder="搜索名称 / IP / ISP..." style="width:190px" />
        <select class="select" id="sortSelect" aria-label="排序方式">
          <option value="default">默认排序</option>
          <option value="latency">延迟由低到高</option>
          <option value="status">按状态分组</option>
          <option value="risk">按风险由低到高</option>
        </select>
        <button class="btn btn-sm hidden" id="btnCleanOffline" title="一键删除当前所有离线节点">清理离线</button>
        <button class="btn btn-sm hidden" id="btnDedupNodes" title="移除重复的同地址同 UUID 节点">去重</button>
      </div>
    </div>

    <main class="panel">
      <div id="batchBar" class="batch-bar hidden">
        <span>已选择 <strong id="batchCount">0</strong> 个节点</span>
        <div class="batch-actions">
          <button class="btn btn-sm" id="btnBatchTest">测试选中</button>
          <button class="btn btn-sm" id="btnBatchExport">导出选中</button>
          <button class="btn btn-sm btn-danger" id="btnBatchDelete">删除选中</button>
          <button class="btn btn-sm" id="btnBatchClear">取消选择</button>
        </div>
      </div>
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th class="chk-col hidden" id="thSelectAll"><input type="checkbox" id="chkSelectAll" aria-label="全选当前列表" /></th>
              <th>节点 / 服务器</th>
              <th class="hide-sm">入口地址</th>
              <th>连通与延迟</th>
              <th>落地 IP 与归属地</th>
              <th style="text-align:right">操作</th>
            </tr>
          </thead>
          <tbody id="nodeTableBody">
            <tr><td colspan="5" class="empty-state">加载中...</td></tr>
          </tbody>
        </table>
      </div>
    </main>

    <footer class="footer-note">
      <span id="capabilityFooter">检测引擎初始化中...</span>
      <span id="customFooterText">提示：点击任意 IP 可复制到剪贴板；支持 Clash / v2rayN / Shadowrocket 链接导入与导出</span>
    </footer>
  </div>

  <!-- 登录弹窗 -->
  <div class="modal-backdrop hidden" id="loginModal">
    <div class="modal" style="max-width:400px">
      <div class="modal-head">
        <h2>管理员登录</h2>
        <button class="btn btn-sm" onclick="closeModal('loginModal')">✕</button>
      </div>
      <div class="modal-body">
        <form id="loginForm" class="form-grid" style="grid-template-columns:1fr">
          <div class="form-field">
            <label for="loginUser">账号</label>
            <input class="input" id="loginUser" value="admin" required autocomplete="username" />
          </div>
          <div class="form-field">
            <label for="loginPass">密码</label>
            <input class="input" id="loginPass" type="password" required autocomplete="current-password" placeholder="默认 admin123" />
          </div>
          <div id="loginError" class="err-line hidden"></div>
        </form>
      </div>
      <div class="modal-foot">
        <button class="btn" onclick="closeModal('loginModal')">取消</button>
        <button class="btn btn-primary" id="btnSubmitLogin">登录</button>
      </div>
    </div>
  </div>

  <!-- 添加/编辑服务器弹窗 -->
  <div class="modal-backdrop hidden" id="serverModal">
    <div class="modal">
      <div class="modal-head">
        <h2 id="serverModalTitle">添加服务器</h2>
        <button class="btn btn-sm" onclick="closeModal('serverModal')">✕</button>
      </div>
      <div class="modal-body">
        <input type="hidden" id="srvId" />
        <div class="form-grid">
          <div class="form-field">
            <label for="srvName">显示名称</label>
            <input class="input" id="srvName" placeholder="例如：东京 VPS-01" />
          </div>
          <div class="form-field">
            <label for="srvTag">分组 / 标签（可选）</label>
            <input class="input" id="srvTag" placeholder="例如：JP / 生产" />
          </div>
          <div class="form-field">
            <label for="srvHost">IP / 域名（或 IP 检测 URL）</label>
            <input class="input mono" id="srvHost" placeholder="1.2.3.4 或 example.com" />
          </div>
          <div class="form-field">
            <label for="srvPort">检测端口</label>
            <input class="input mono" id="srvPort" type="number" value="22" min="1" max="65535" />
          </div>
          <div class="form-field">
            <label for="srvCheckType">检测模式</label>
            <select class="select" id="srvCheckType">
              <option value="tcp">TCP 端口连通性 (TCPing)</option>
              <option value="http">HTTP 连通性检测</option>
              <option value="https">HTTPS 连通性检测</option>
              <option value="ip_url">自定义出口 IP 接口 URL</option>
            </select>
          </div>
          <div class="form-field">
            <label for="srvHttpPath">HTTP 路径（HTTP/HTTPS 模式）</label>
            <input class="input mono" id="srvHttpPath" value="/" placeholder="/" />
          </div>
          <div class="form-field full">
            <label for="srvRemark">备注（可选）</label>
            <input class="input" id="srvRemark" placeholder="如：2C2G 搬瓦工 CN2 GIA" />
          </div>
        </div>
      </div>
      <div class="modal-foot">
        <button class="btn" onclick="closeModal('serverModal')">取消</button>
        <button class="btn btn-primary" id="btnSaveServer">保存服务器</button>
      </div>
    </div>
  </div>

  <!-- 添加 / 批量导入 VLESS 弹窗 -->
  <div class="modal-backdrop hidden" id="vlessModal">
    <div class="modal modal-lg">
      <div class="modal-head">
        <h2 id="vlessModalTitle">导入 / 添加 VLESS 节点</h2>
        <button class="btn btn-sm" onclick="closeModal('vlessModal')">✕</button>
      </div>
      <div class="modal-body">
        <div class="tabs" id="vlessTabs">
          <button class="tab-btn active" data-tab="import">智能导入（Clash / v2rayN / Shadowrocket）</button>
          <button class="tab-btn" data-tab="manual">手动填写 / 编辑单个节点</button>
        </div>

        <div id="vlessTabImport">
          <div class="form-grid" style="margin-bottom:10px">
            <div class="form-field full">
              <label for="subUrlInput">方式一：粘贴订阅链接自动拉取（支持 Clash YAML / Base64 / 明文链接）</label>
              <div style="display:flex;gap:8px">
                <input class="input mono" id="subUrlInput" placeholder="https://example.com/sub?token=..." style="flex:1" />
                <button class="btn" id="btnFetchSub">拉取并解析</button>
              </div>
              <div style="display:flex;align-items:center;gap:10px;flex-wrap:wrap;margin-top:6px">
                <label class="checkbox-row" style="font-size:12.5px">
                  <input type="checkbox" id="saveAsSubChk" /> 同时保存为订阅组（后续可在“订阅组”中一键更新与筛选）
                </label>
                <input class="input" id="saveAsSubName" placeholder="订阅组名称（如：机场A）" style="height:30px;width:200px" />
              </div>
            </div>
            <div class="form-field full">
              <label for="importText">方式二：直接粘贴 vless:// 链接（可多行）、Base64 订阅内容、Shadowrocket 链接或 Clash YAML 配置</label>
              <textarea class="textarea" id="importText" rows="6" placeholder="支持格式示例：&#10;1. vless://uuid@host:443?type=ws&security=tls&sni=a.com&path=/ws#香港节点&#10;2. Shadowrocket vless://base64(...) 链接&#10;3. Clash / Mihomo YAML (proxies: - name: ... type: vless ...)&#10;4. v2rayN / Shadowrocket Base64 编码订阅文本"></textarea>
            </div>
          </div>
          <div style="display:flex;align-items:center;justify-content:space-between;gap:10px;flex-wrap:wrap">
            <div style="display:flex;align-items:center;gap:12px">
              <button class="btn" id="btnParseImport">解析预览</button>
              <label class="checkbox-row">
                <input type="checkbox" id="importDedup" checked /> 自动跳过重复节点
              </label>
            </div>
            <span class="muted" id="parseSummary">等待粘贴内容...</span>
          </div>
          <div id="previewList" class="preview-list hidden"></div>
        </div>

        <div id="vlessTabManual" class="hidden">
          <input type="hidden" id="vlId" />
          <div class="form-grid">
            <div class="form-field">
              <label for="vlName">节点名称</label>
              <input class="input" id="vlName" placeholder="例如：新加坡 WS+TLS" />
            </div>
            <div class="form-field">
              <label for="vlTag">分组标签（可选）</label>
              <input class="input" id="vlTag" placeholder="例如：SG / 机场A" />
            </div>
            <div class="form-field">
              <label for="vlHost">服务器地址 (address)</label>
              <input class="input mono" id="vlHost" placeholder="example.com 或 IP" />
            </div>
            <div class="form-field">
              <label for="vlPort">端口 (port)</label>
              <input class="input mono" id="vlPort" type="number" value="443" min="1" max="65535" />
            </div>
            <div class="form-field full">
              <label for="vlUuid">UUID</label>
              <input class="input mono" id="vlUuid" placeholder="xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx" />
            </div>
            <div class="form-field">
              <label for="vlNetwork">传输协议 (network)</label>
              <select class="select" id="vlNetwork">
                <option value="ws">ws (WebSocket · 原生支持测落地)</option>
                <option value="tcp">tcp (原生支持测落地)</option>
                <option value="httpupgrade">httpupgrade (原生支持测落地)</option>
                <option value="grpc">grpc (需 Xray/中继测落地)</option>
                <option value="xhttp">xhttp / splithttp (需 Xray 测落地)</option>
              </select>
            </div>
            <div class="form-field">
              <label for="vlSecurity">传输安全 (security)</label>
              <select class="select" id="vlSecurity">
                <option value="tls">tls</option>
                <option value="none">none</option>
                <option value="reality">reality (需 Xray/中继测落地)</option>
              </select>
            </div>
            <div class="form-field">
              <label for="vlSni">SNI / serverName</label>
              <input class="input mono" id="vlSni" placeholder="留空默认使用服务器地址" />
            </div>
            <div class="form-field">
              <label for="vlWsHost">WS / HTTP Host</label>
              <input class="input mono" id="vlWsHost" placeholder="伪装域名（可选）" />
            </div>
            <div class="form-field">
              <label for="vlWsPath">WS / HTTP 路径 (path)</label>
              <input class="input mono" id="vlWsPath" value="/" placeholder="/ws?ed=2048" />
            </div>
            <div class="form-field">
              <label for="vlGrpc">gRPC serviceName</label>
              <input class="input mono" id="vlGrpc" placeholder="仅 gRPC 需要" />
            </div>
            <div class="form-field">
              <label for="vlFlow">Flow（如 xtls-rprx-vision）</label>
              <input class="input mono" id="vlFlow" placeholder="留空表示无 flow" />
            </div>
            <div class="form-field">
              <label for="vlFp">uTLS 指纹 (fp)</label>
              <input class="input mono" id="vlFp" value="chrome" placeholder="chrome / firefox / safari" />
            </div>
            <div class="form-field">
              <label for="vlPbk">Reality PublicKey (pbk)</label>
              <input class="input mono" id="vlPbk" placeholder="仅 Reality 需要" />
            </div>
            <div class="form-field">
              <label for="vlSid">Reality ShortId (sid)</label>
              <input class="input mono" id="vlSid" placeholder="仅 Reality 需要" />
            </div>
          </div>
        </div>
      </div>
      <div class="modal-foot">
        <button class="btn" onclick="closeModal('vlessModal')">取消</button>
        <button class="btn btn-primary" id="btnConfirmImport">导入选中节点</button>
        <button class="btn btn-primary hidden" id="btnSaveVless">保存 VLESS 节点</button>
      </div>
    </div>
  </div>

  <!-- 订阅组管理弹窗 -->
  <div class="modal-backdrop hidden" id="subsModal">
    <div class="modal modal-lg">
      <div class="modal-head">
        <h2>订阅组管理</h2>
        <button class="btn btn-sm" onclick="closeModal('subsModal')">✕</button>
      </div>
      <div class="modal-body">
        <div class="sub-editor">
          <input type="hidden" id="subEditId" />
          <div class="form-grid">
            <div class="form-field">
              <label for="subEditName">订阅组名称</label>
              <input class="input" id="subEditName" placeholder="例如：主用机场 / 自建订阅" />
            </div>
            <div class="form-field">
              <label for="subEditUrl">订阅链接 (Clash YAML / Base64 / 明文)</label>
              <input class="input mono" id="subEditUrl" placeholder="https://example.com/sub?token=..." />
            </div>
          </div>
          <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;margin-top:12px">
            <button class="btn btn-primary btn-sm" id="btnSaveAndSyncSub">保存并立即更新节点</button>
            <button class="btn btn-sm" id="btnSaveSubOnly">仅保存</button>
            <button class="btn btn-sm hidden" id="btnCancelEditSub">取消编辑</button>
            <span class="muted" style="margin-left:auto">更新订阅时会自动保留未变动节点的历史测速结果</span>
          </div>
        </div>

        <div class="sub-list-head">
          <span>已保存的订阅组 (<span id="subsCount">0</span>)</span>
          <button class="btn btn-sm" id="btnSyncAllSubs">一键更新全部订阅</button>
        </div>
        <div id="subsList" class="sub-list"></div>
      </div>
      <div class="modal-foot">
        <button class="btn" onclick="closeModal('subsModal')">关闭</button>
      </div>
    </div>
  </div>

  <!-- 落地 IP 深度体检弹窗 (ipok.io) -->
  <div class="modal-backdrop hidden" id="ipDetailModal">
    <div class="modal modal-lg">
      <div class="modal-head">
        <div style="display:flex;align-items:center;gap:10px;min-width:0;flex-wrap:wrap">
          <h2>IP 深度体检</h2>
          <span class="chip mono" id="ipDetailBadge">--</span>
        </div>
        <div class="quick-ip-row">
          <input class="input mono" id="quickIpInput" placeholder="输入任意公网 IP 查询..." style="height:29px;width:165px;font-size:12px" />
          <button class="btn btn-sm btn-primary" id="btnQuickIpGo">查询</button>
          <button class="btn btn-sm" onclick="closeModal('ipDetailModal')">✕</button>
        </div>
      </div>
      <div class="modal-body" id="ipDetailBody">
        <div class="empty-state" style="padding:32px">输入公网 IP 或点击节点行上的“IP 详情”即可查看风控与解锁报告。</div>
      </div>
      <div class="modal-foot">
        <span class="muted" id="ipDetailQuota" style="margin-right:auto">数据来源：ipok.io</span>
        <button class="btn btn-sm" id="btnRefreshIpDetail">强制刷新</button>
        <button class="btn" onclick="closeModal('ipDetailModal')">关闭</button>
      </div>
    </div>
  </div>

  <!-- 导出节点弹窗 -->
  <div class="modal-backdrop hidden" id="exportModal">
    <div class="modal modal-lg">
      <div class="modal-head">
        <h2>导出可用 VLESS 节点</h2>
        <button class="btn btn-sm" onclick="closeModal('exportModal')">✕</button>
      </div>
      <div class="modal-body">
        <div class="form-grid" style="margin-bottom:12px">
          <div class="form-field">
            <label for="exportScope">导出范围</label>
            <select class="select" id="exportScope">
              <option value="online">仅在线 VLESS 节点（推荐）</option>
              <option value="filtered">当前筛选列表中的 VLESS 节点</option>
              <option value="selected">已勾选的 VLESS 节点</option>
              <option value="all">全部 VLESS 节点</option>
            </select>
          </div>
          <div class="form-field">
            <label for="exportFormat">导出格式</label>
            <select class="select" id="exportFormat">
              <option value="uri">标准 vless:// 链接列表（v2rayN / Shadowrocket）</option>
              <option value="base64">Base64 订阅内容</option>
              <option value="clash">Clash / Mihomo YAML (proxies:)</option>
            </select>
          </div>
        </div>
        <div style="display:flex;align-items:center;justify-content:space-between;margin-bottom:6px">
          <span class="muted" id="exportCountHint">共 0 个节点</span>
          <label class="checkbox-row" style="font-size:12px"><input type="checkbox" id="exportSortLatency" checked /> 按延迟由低到高排序</label>
        </div>
        <textarea class="textarea" id="exportOutput" rows="10" readonly placeholder="暂无可导出的 VLESS 节点..."></textarea>
      </div>
      <div class="modal-foot">
        <button class="btn" onclick="closeModal('exportModal')">关闭</button>
        <button class="btn" id="btnDownloadExport">下载文件</button>
        <button class="btn btn-primary" id="btnCopyExport">一键复制</button>
      </div>
    </div>
  </div>

  <!-- 内置确认弹窗（替代浏览器原生 confirm，彻底兼容各类容器/移动端） -->
  <div class="modal-backdrop hidden" id="confirmModal" style="z-index:150">
    <div class="modal" style="max-width:420px">
      <div class="modal-head">
        <h2 id="confirmTitle">确认操作</h2>
        <button class="btn btn-sm" id="btnConfirmClose">✕</button>
      </div>
      <div class="modal-body">
        <div id="confirmMessage" style="font-size:13.5px;color:var(--text-secondary)"></div>
        <label id="confirmCheckWrap" class="checkbox-row hidden" style="margin-top:12px">
          <input type="checkbox" id="confirmCheckInput" />
          <span id="confirmCheckLabel"></span>
        </label>
      </div>
      <div class="modal-foot">
        <button class="btn" id="btnConfirmCancel">取消</button>
        <button class="btn btn-danger" id="btnConfirmOk">确认</button>
      </div>
    </div>
  </div>

  <!-- 系统设置弹窗（全量 KV 持久化，无需配置敏感环境变量） -->
  <div class="modal-backdrop hidden" id="settingsModal">
    <div class="modal modal-lg">
      <div class="modal-head">
        <h2>系统设置（后台直配 · 全量持久化）</h2>
        <button class="btn btn-sm" onclick="closeModal('settingsModal')">✕</button>
      </div>
      <div class="modal-body">
        <div class="tabs" id="settingsTabs">
          <button class="tab-btn active" data-stab="network">检测与 ProxyIP 路由</button>
          <button class="tab-btn" data-stab="appearance">站点与外观</button>
          <button class="tab-btn" data-stab="access">权限与隐私</button>
          <button class="tab-btn" data-stab="admin">账号与备份</button>
        </div>

        <!-- Tab 1: 检测与 ProxyIP 路由 -->
        <div id="stab-network">
          <div class="form-grid">
            <div class="form-field">
              <label for="setTimeout">单节点超时时间（秒，3-20）</label>
              <input class="input mono" id="setTimeout" type="number" min="3" max="20" value="8" />
            </div>
            <div class="form-field">
              <label for="setConcurrency">一键测试并发数（1-8）</label>
              <input class="input mono" id="setConcurrency" type="number" min="1" max="8" value="4" />
            </div>
            <div class="form-field">
              <label for="setExitProvider">优先落地 IP 检测接口</label>
              <select class="select" id="setExitProvider">
                <option value="auto">自动轮询（ip-api -> ipify -> cf-trace）</option>
                <option value="ip-api">ip-api.com（含中文归属地与 ISP）</option>
                <option value="ipify">api.ipify.org（兼容性极高）</option>
                <option value="cf-trace">1.1.1.1/cdn-cgi/trace（极速低延迟）</option>
                <option value="custom">优先自定义 HTTP 接口</option>
              </select>
            </div>
            <div class="form-field">
              <label for="setCustomExitUrl">自定义落地 IP 检测 URL（可选，HTTP）</label>
              <input class="input mono" id="setCustomExitUrl" placeholder="例如 http://ifconfig.me/ip" />
            </div>
            <div class="form-field full">
              <label for="setIpokApiTpl">IP 深度体检 API 模板（{ip} 为占位符）</label>
              <input class="input mono" id="setIpokApiTpl" placeholder="https://ipok.io/api/ip?ip={ip}" />
            </div>
            <div class="form-field full">
              <label class="checkbox-row"><input type="checkbox" id="setAutoIpok" /> 测出落地 IP 后自动调用 IP 体检接口（注意每日免费配额；关闭时可随时点“IP 详情”按需查询）</label>
            </div>

            <!-- CF 边缘专属：全 KV ProxyIP / 出站路由（零环境变量） -->
            <div class="form-field full hidden" id="cfRouteSettings">
              <label for="setOutboundRoute">ProxyIP / 出站路由（存入 KV，无需环境变量！直接导入任意 ProxyIP：TXT 域名自动补 :443、IP:端口、.tp端口、逗号多地址、socks5://、http://）</label>
              <div style="display:flex;gap:8px">
                <input class="input mono" id="setOutboundRoute" style="flex:1" placeholder="直接填入 ProxyIP：如 TXT域名(自动补:443)、1.2.3.4:443、.tp443、socks5://user:pass@ip:port" />
                <button class="btn" id="btnTestRoute" type="button">测试解析</button>
              </div>
              <div class="info-box" id="cfRoutePreview" style="margin-top:6px">未配置 ProxyIP / 出站路由（非 CF 普通服务器始终直连；需测试 CF 托管站点或同源节点时直接在此填入 ProxyIP 并保存，无需配置任何环境变量）</div>
              <label class="checkbox-row" style="margin-top:6px"><input type="checkbox" id="setForceProxy" /> 仅对 SOCKS5 / HTTP 正向代理生效：强制所有目标走代理（ProxyIP 始终智能分流，仅访问 CF 目标时启用）</label>
            </div>
            <div class="form-field hidden" id="cfDohWrap">
              <label for="setDohProvider">DNS / TXT 解析 DoH 上游</label>
              <select class="select" id="setDohProvider">
                <option value="auto">自动轮询（1.1.1.1 -> Cloudflare -> Google）</option>
                <option value="cloudflare">Cloudflare DoH</option>
                <option value="google">Google DNS DoH</option>
                <option value="custom">自定义 DoH 地址</option>
              </select>
            </div>
            <div class="form-field hidden" id="cfCustomDohWrap">
              <label for="setCustomDohUrl">自定义 DoH URL（JSON 格式，可选）</label>
              <input class="input mono" id="setCustomDohUrl" placeholder="https://dns.alidns.com/resolve" />
            </div>
            <div class="form-field hidden" id="cfRelaySettings">
              <label for="setRelayUrl">外部 Reality/gRPC 检测中继地址（可选）</label>
              <input class="input mono" id="setRelayUrl" placeholder="https://your-vps.com/index.php?api=test" />
            </div>
            <div class="form-field hidden" id="cfRelayTokenWrap">
              <label for="setCfRelayToken">外部中继 API Token</label>
              <input class="input mono" id="setCfRelayToken" placeholder="与 PHP 端设置的 Token 一致" />
            </div>

            <!-- PHP 专属 -->
            <div class="form-field full" id="phpEngineSettings">
              <label for="setXrayPath">本地 Xray / Sing-box 可执行文件路径（可选，用于实测 Reality / gRPC 落地 IP）</label>
              <input class="input mono" id="setXrayPath" placeholder="留空自动探测 ./xray、/usr/local/bin/xray、/usr/local/bin/sing-box" />
            </div>
            <div class="form-field full" id="phpRelayTokenWrap">
              <label for="setRelayApiToken">对外提供中继测试 API Token（可选，供 CF 版转发 Reality 检测）</label>
              <input class="input mono" id="setRelayApiToken" placeholder="自定义强随机字符串，留空关闭" />
            </div>
          </div>
        </div>

        <!-- Tab 2: 站点与外观 -->
        <div id="stab-appearance" class="hidden">
          <div class="form-grid">
            <div class="form-field">
              <label for="setSiteTitle">站点标题</label>
              <input class="input" id="setSiteTitle" />
            </div>
            <div class="form-field">
              <label for="setDefaultTheme">访客默认主题</label>
              <select class="select" id="setDefaultTheme">
                <option value="system">跟随系统自动切换</option>
                <option value="light">浅色主题</option>
                <option value="dark">深色主题</option>
              </select>
            </div>
            <div class="form-field full">
              <label for="setSiteSub">站点副标题</label>
              <input class="input" id="setSiteSub" />
            </div>
            <div class="form-field full">
              <label for="setFooterText">自定义页脚说明（留空使用默认提示）</label>
              <input class="input" id="setFooterText" placeholder="例如：仅供个人网络连通性自测使用" />
            </div>
            <div class="form-field full">
              <label class="checkbox-row"><input type="checkbox" id="setHideEngineBadge" /> 隐藏标题旁的运行环境标签（更低调简洁）</label>
            </div>
          </div>
        </div>

        <!-- Tab 3: 权限与隐私 -->
        <div id="stab-access" class="hidden">
          <div class="form-grid">
            <div class="form-field full" style="gap:10px">
              <label class="checkbox-row"><input type="checkbox" id="setPublicView" /> 允许未登录游客查看节点列表与检测结果（节点 UUID、订阅链接与路由配置永远隐藏）</label>
              <label class="checkbox-row"><input type="checkbox" id="setAllowGuestTest" /> 允许未登录游客点击“一键测试”与“IP 详情 / 查 IP”</label>
              <label class="checkbox-row"><input type="checkbox" id="setMaskEntrance" /> 对游客隐藏入口地址中间段</label>
              <label class="checkbox-row"><input type="checkbox" id="setMaskExitIp" /> 对游客隐藏落地 IP 后两段</label>
            </div>
          </div>
        </div>

        <!-- Tab 4: 账号与备份 -->
        <div id="stab-admin" class="hidden">
          <div class="form-grid" style="margin-bottom:16px">
            <div class="form-field">
              <label for="setNewUser">修改管理员账号（留空不变，直接存 KV）</label>
              <input class="input" id="setNewUser" placeholder="admin" />
            </div>
            <div class="form-field">
              <label for="setNewPass">修改管理员密码（至少6位，留空不变）</label>
              <input class="input" id="setNewPass" type="password" placeholder="输入新密码" />
            </div>
          </div>

          <div class="info-box" style="margin-bottom:12px">
            <div style="font-weight:600;color:var(--text);margin-bottom:6px">全量配置备份与迁移（KV / 本地数据通用）</div>
            <p style="margin:0 0 10px">导出的 JSON 包含所有系统设置、出站路由、订阅组与节点列表（不含管理员密码哈希），重装项目或更换账号时可一键还原。</p>
            <div style="display:flex;gap:8px;flex-wrap:wrap;align-items:center">
              <button class="btn btn-sm" id="btnExportBackup" type="button">导出备份 JSON</button>
              <button class="btn btn-sm" id="btnImportBackupReplace" type="button">覆盖导入备份</button>
              <button class="btn btn-sm" id="btnImportBackupMerge" type="button">合并导入备份</button>
              <input type="file" id="backupFileInput" accept=".json,application/json" class="hidden" />
            </div>
          </div>

          <div class="info-box">
            <div style="font-weight:600;color:var(--text);margin-bottom:6px">数据维护</div>
            <div style="display:flex;gap:8px;flex-wrap:wrap">
              <button class="btn btn-sm btn-danger" id="btnClearResults" type="button">清空全部测速与历史记录</button>
            </div>
          </div>
        </div>
      </div>
      <div class="modal-foot">
        <button class="btn" onclick="closeModal('settingsModal')">取消</button>
        <button class="btn btn-primary" id="btnSaveSettings">保存设置</button>
      </div>
    </div>
  </div>

  <div class="toast-box" id="toastBox"></div>

  <script>
    const state = {
      engine: 'php',
      authenticated: false,
      canView: true,
      capabilities: {},
      settings: {},
      items: [],
      subscriptions: [],
      filter: 'all',
      subFilter: 'all',
      countryFilter: 'all',
      search: '',
      sort: 'default',
      selectedIds: new Set(),
      testingIds: new Set(),
      batchRunning: false,
      batchCancel: false,
      parsedPreview: [],
      ipDetailCtx: { itemId: '', ip: '' },
      backupImportMode: 'replace',
    };

    const $ = (id) => document.getElementById(id);

    function apiUrl(action) {
      return `?api=${encodeURIComponent(action)}`;
    }

    async function apiCall(action, method = 'GET', body = null) {
      const opts = { method, credentials: 'same-origin', headers: {} };
      if (body !== null) {
        opts.headers['Content-Type'] = 'application/json';
        opts.body = JSON.stringify(body);
      }
      const res = await fetch(apiUrl(action), opts);
      const data = await res.json().catch(() => ({ ok: false, error: `HTTP ${res.status}` }));
      if (!res.ok && data.ok !== false) {
        return { ok: false, error: data.error || `HTTP ${res.status}` };
      }
      return data;
    }

    function toast(msg) {
      const el = document.createElement('div');
      el.className = 'toast';
      el.textContent = msg;
      $('toastBox').appendChild(el);
      setTimeout(() => el.remove(), 3200);
    }

    function esc(s) {
      return String(s ?? '').replace(/[&<>"']/g, (c) => ({
        '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'
      }[c]));
    }

    function countryFlag(code) {
      if (!code || code.length !== 2 || !/^[A-Za-z]{2}$/.test(code)) return '🌐';
      return String.fromCodePoint(...code.toUpperCase().split('').map((c) => 127397 + c.charCodeAt(0)));
    }

    function formatTime(ts) {
      if (!ts) return '未测试';
      const d = new Date(ts * 1000);
      const pad = (n) => String(n).padStart(2, '0');
      return `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
    }

    function formatDateTime(ts) {
      if (!ts) return '尚未更新';
      const d = new Date(ts * 1000);
      const pad = (n) => String(n).padStart(2, '0');
      return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}`;
    }

    function copyText(text, customToast = '') {
      if (!text) return;
      navigator.clipboard?.writeText(text)
        .then(() => toast(customToast || `已复制: ${text.length > 48 ? text.slice(0, 48) + '...' : text}`))
        .catch(() => toast('复制失败'));
    }

    function openModal(id) { $(id).classList.remove('hidden'); }
    function closeModal(id) { $(id).classList.add('hidden'); }

    // ------------------------------------------------------------------------
    // 内置确认弹窗（不依赖浏览器 window.confirm）
    // ------------------------------------------------------------------------
    function showConfirm({
      title = '确认操作',
      message = '',
      confirmText = '确认',
      danger = true,
      checkboxLabel = '',
      checkboxDefault = false,
    }) {
      return new Promise((resolve) => {
        $('confirmTitle').textContent = title;
        $('confirmMessage').textContent = message;
        const okBtn = $('btnConfirmOk');
        okBtn.textContent = confirmText;
        okBtn.className = danger ? 'btn btn-danger' : 'btn btn-primary';
        const chkWrap = $('confirmCheckWrap');
        const chkInput = $('confirmCheckInput');
        if (checkboxLabel) {
          $('confirmCheckLabel').textContent = checkboxLabel;
          chkInput.checked = !!checkboxDefault;
          chkWrap.classList.remove('hidden');
        } else {
          chkWrap.classList.add('hidden');
        }
        openModal('confirmModal');

        const cleanup = (confirmed) => {
          closeModal('confirmModal');
          okBtn.onclick = null;
          $('btnConfirmCancel').onclick = null;
          $('btnConfirmClose').onclick = null;
          resolve({ confirmed, checked: chkInput.checked });
        };
        okBtn.onclick = () => cleanup(true);
        $('btnConfirmCancel').onclick = () => cleanup(false);
        $('btnConfirmClose').onclick = () => cleanup(false);
      });
    }

    // 写操作返回权威数据后直接更新本地状态，避免 KV 最终一致性导致的延迟读回滚
    function applyAuthoritativeState(res) {
      if (Array.isArray(res.items)) state.items = res.items;
      if (Array.isArray(res.subscriptions)) state.subscriptions = res.subscriptions;
      const validIds = new Set(state.items.map((x) => x.id));
      for (const id of [...state.selectedIds]) {
        if (!validIds.has(id)) state.selectedIds.delete(id);
      }
      if (state.subFilter !== 'all' && state.subFilter !== 'none') {
        if (!state.subscriptions.some((s) => s.id === state.subFilter)) {
          state.subFilter = 'all';
        }
      }
      renderAll();
    }

    // ------------------------------------------------------------------------
    // 主题切换（支持后台自定义默认主题 + 访客本地记忆）
    // ------------------------------------------------------------------------
    function applyTheme(serverDefault = 'system') {
      const saved = localStorage.getItem('netprobe_theme');
      if (saved === 'dark' || saved === 'light') {
        document.documentElement.dataset.theme = saved;
        return;
      }
      if (serverDefault === 'dark' || serverDefault === 'light') {
        document.documentElement.dataset.theme = serverDefault;
        return;
      }
      const preferDark = window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches;
      document.documentElement.dataset.theme = preferDark ? 'dark' : 'light';
    }
    $('btnTheme').addEventListener('click', () => {
      const next = document.documentElement.dataset.theme === 'dark' ? 'light' : 'dark';
      document.documentElement.dataset.theme = next;
      localStorage.setItem('netprobe_theme', next);
    });

    // ------------------------------------------------------------------------
    // 初始化加载
    // ------------------------------------------------------------------------
    async function loadInit() {
      const res = await apiCall('init');
      if (!res.ok) {
        toast(res.error || '初始化加载失败');
        return;
      }
      state.engine = res.engine || 'php';
      state.authenticated = !!res.authenticated;
      state.canView = res.canView !== false;
      state.capabilities = res.capabilities || {};
      state.settings = res.settings || {};
      state.items = Array.isArray(res.items) ? res.items : [];
      state.subscriptions = Array.isArray(res.subscriptions) ? res.subscriptions : [];
      if (!state.authenticated) state.selectedIds.clear();

      applyTheme(state.settings.defaultTheme || 'system');

      $('siteTitle').textContent = state.settings.siteTitle || 'NetProbe 节点检测';
      $('siteSubtitle').textContent = state.settings.siteSubtitle || '服务器与 VLESS 节点连通性及落地 IP 一键测试';
      document.title = $('siteTitle').textContent;
      $('customFooterText').textContent = state.settings.footerText
        || '提示：点击任意 IP 可复制到剪贴板；支持 Clash / v2rayN / Shadowrocket 链接导入与导出';

      const isCfEngine = state.engine === 'cf-worker' || state.engine === 'cf-pages';
      $('engineBadge').textContent = isCfEngine ? 'CLOUDFLARE EDGE' : `PHP ${res.phpVersion || ''}`.trim();
      $('engineBadge').classList.toggle('hidden', !!state.settings.hideEngineBadge);

      // 按钮权限可见性
      const canQueryIp = state.authenticated || !!state.settings.allowGuestTest;
      $('btnQuickIp').classList.toggle('hidden', !canQueryIp);
      $('btnAddServer').classList.toggle('hidden', !state.authenticated);
      $('btnImportVless').classList.toggle('hidden', !state.authenticated);
      $('btnSubs').classList.toggle('hidden', !state.authenticated);
      $('btnExportNodes').classList.toggle('hidden', !state.authenticated);
      $('btnSettings').classList.toggle('hidden', !state.authenticated);
      $('btnCleanOffline').classList.toggle('hidden', !state.authenticated);
      $('btnDedupNodes').classList.toggle('hidden', !state.authenticated);
      $('btnAuth').textContent = state.authenticated ? '退出登录' : '管理员登录';

      // 默认密码提示
      $('defaultPassBanner').classList.toggle('hidden', !(state.authenticated && state.settings.isDefaultPass));

      // 环境提示（如 KV 未绑定 / 目录不可写）
      const envMsgs = [];
      if (isCfEngine && state.capabilities.kvBound === false) {
        envMsgs.push('未检测到 PROBE_KV 命名空间绑定：当前为临时模式，请在 Cloudflare 项目绑定中仅需绑定 KV 变量名 PROBE_KV 即可（无需配置任何环境变量）。');
      }
      if (state.engine === 'php' && state.capabilities.storageWritable === false) {
        envMsgs.push('当前 PHP 目录不可写，无法保存节点配置，请为所在目录赋予写权限。');
      }
      if (envMsgs.length > 0) {
        $('envBannerText').textContent = envMsgs.join(' ');
        $('envBanner').classList.remove('hidden');
      } else {
        $('envBanner').classList.add('hidden');
      }

      // 引擎能力脚注
      if (state.engine === 'php') {
        const coreInfo = state.capabilities.xrayAvailable
          ? `已检测到本地 ${state.capabilities.xrayBinary} 核心（支持 Reality / gRPC / Vision 实测落地 IP）`
          : '纯 PHP 原生模式（支持 VLESS TCP/WS/HTTPUpgrade 实测落地 IP；放入 xray/sing-box 可扩展 Reality 落地实测）';
        $('capabilityFooter').textContent = `引擎: PHP 单文件 · ${coreInfo}`;
      } else {
        const txtBadge = state.capabilities.routeTxtCount > 0
          ? ` · TXT 解析 ${state.capabilities.routeTxtCount} 节点`
          : '';
        const routeInfo = state.capabilities.routeConfigured
          ? `已启用边缘出站路由(${(state.capabilities.routeMode || 'relay').toUpperCase()}${txtBadge} · 全量 KV 存储 · 仅 CF 目标分流)`
          : '未配置边缘出站路由（可在后台设置中直接配置，无需环境变量）';
        const relayInfo = state.capabilities.relayConfigured
          ? '已配置外部中继'
          : '内置纯JS TLS 1.3 + 原生 VLESS 实测落地 IP';
        $('capabilityFooter').textContent = `引擎: Cloudflare Edge · ${routeInfo} · ${relayInfo}`;
      }

      renderAll();
    }

    // ------------------------------------------------------------------------
    // 渲染统计、订阅/地区筛选器、批量栏与主表格
    // ------------------------------------------------------------------------
    function renderSubFilter() {
      const sel = $('subFilterSelect');
      const ungroupedCount = state.items.filter((x) => !x.subId).length;
      const counts = {};
      for (const it of state.items) {
        if (it.subId) counts[it.subId] = (counts[it.subId] || 0) + 1;
      }
      const opts = [
        `<option value="all">全部订阅组 (${state.items.length})</option>`,
        `<option value="none">手动 / 未分组 (${ungroupedCount})</option>`,
        ...state.subscriptions.map((s) => `<option value="${esc(s.id)}">${esc(s.name)} (${counts[s.id] ?? s.nodeCount ?? 0})</option>`),
      ];
      sel.innerHTML = opts.join('');
      sel.value = state.subFilter;
      if (sel.value !== state.subFilter) {
        state.subFilter = 'all';
        sel.value = 'all';
      }
    }

    function renderCountryFilter() {
      const sel = $('countryFilterSelect');
      const map = new Map();
      for (const it of state.items) {
        const cc = String(it.lastResult?.geo?.countryCode || '').toUpperCase();
        const cname = String(it.lastResult?.geo?.country || cc);
        if (!cc) continue;
        const cur = map.get(cc) || { code: cc, name: cname, count: 0 };
        cur.count++;
        map.set(cc, cur);
      }
      const sorted = [...map.values()].sort((a, b) => b.count - a.count);
      const opts = [
        `<option value="all">全部地区</option>`,
        ...sorted.map((c) => `<option value="${esc(c.code)}">${countryFlag(c.code)} ${esc(c.name)} (${c.count})</option>`),
      ];
      sel.innerHTML = opts.join('');
      sel.value = state.countryFilter;
      if (sel.value !== state.countryFilter) {
        state.countryFilter = 'all';
        sel.value = 'all';
      }
    }

    function renderBatchBar(filteredList) {
      const thChk = $('thSelectAll');
      thChk.classList.toggle('hidden', !state.authenticated);
      const bar = $('batchBar');
      if (!state.authenticated || state.selectedIds.size === 0) {
        bar.classList.add('hidden');
      } else {
        $('batchCount').textContent = state.selectedIds.size;
        bar.classList.remove('hidden');
      }
      const chkAll = $('chkSelectAll');
      if (state.authenticated && filteredList.length > 0) {
        const selectedInView = filteredList.filter((x) => state.selectedIds.has(x.id)).length;
        chkAll.checked = selectedInView === filteredList.length;
        chkAll.indeterminate = selectedInView > 0 && selectedInView < filteredList.length;
      } else {
        chkAll.checked = false;
        chkAll.indeterminate = false;
      }
    }

    function renderStats() {
      const items = state.items;
      const servers = items.filter((i) => i.kind === 'server').length;
      const vless = items.length - servers;
      let online = 0, partial = 0, offline = 0, untested = 0, tunnelOk = 0, sumMs = 0, msCount = 0, lastTs = 0;
      const uniqueExitIps = new Set();

      for (const it of items) {
        const r = it.lastResult;
        if (!r) { untested++; continue; }
        if (r.testedAt > lastTs) lastTs = r.testedAt;
        if (r.status === 'online') {
          online++;
          if (r.latencyMs > 0) { sumMs += r.latencyMs; msCount++; }
        } else if (r.status === 'partial') {
          partial++;
        } else {
          offline++;
        }
        if (r.status === 'online' && r.exitIp && (r.exitType === 'tunnel' || r.exitType === 'direct')) {
          tunnelOk++;
          uniqueExitIps.add(r.exitIp);
        }
      }

      $('statTotal').textContent = items.length;
      $('statSplit').textContent = `${servers} 服务器 · ${vless} VLESS`;
      $('statOnline').textContent = online;
      $('statPartial').textContent = `${partial} 仅握手`;
      $('statOffline').textContent = offline;
      $('statUntested').textContent = `${untested} 未检测`;
      $('statAvgMs').textContent = msCount > 0 ? `${Math.round(sumMs / msCount)} ms` : '--';
      $('statTunnel').textContent = tunnelOk;
      $('statLastRun').textContent = `${uniqueExitIps.size} 独立 IP · ${lastTs ? formatTime(lastTs) : '尚未运行'}`;
    }

    function getFilteredItems() {
      const q = state.search.trim().toLowerCase();
      let list = state.items.filter((it) => {
        if (state.filter === 'server' && it.kind !== 'server') return false;
        if (state.filter === 'vless' && it.kind !== 'vless') return false;
        if (state.filter === 'online' && it.lastResult?.status !== 'online') return false;
        if (state.filter === 'offline' && (!it.lastResult || it.lastResult.status === 'online')) return false;
        if (state.subFilter === 'none' && it.subId) return false;
        if (state.subFilter !== 'all' && state.subFilter !== 'none' && it.subId !== state.subFilter) return false;
        if (state.countryFilter !== 'all') {
          const cc = String(it.lastResult?.geo?.countryCode || '').toUpperCase();
          if (cc !== state.countryFilter) return false;
        }
        if (q) {
          const hay = [
            it.name, it.host, it.tag, it.subName, it.remark,
            it.lastResult?.exitIp, it.lastResult?.geo?.country,
            it.lastResult?.geo?.city, it.lastResult?.geo?.isp, it.lastResult?.geo?.asn,
          ].filter(Boolean).join(' ').toLowerCase();
          if (!hay.includes(q)) return false;
        }
        return true;
      });

      if (state.sort === 'latency') {
        list = [...list].sort((a, b) => {
          const la = a.lastResult?.status === 'online' ? (a.lastResult.latencyMs || 99999) : 999999;
          const lb = b.lastResult?.status === 'online' ? (b.lastResult.latencyMs || 99999) : 999999;
          return la - lb;
        });
      } else if (state.sort === 'status') {
        const rank = { online: 0, partial: 1, offline: 2 };
        list = [...list].sort((a, b) => (rank[a.lastResult?.status] ?? 3) - (rank[b.lastResult?.status] ?? 3));
      } else if (state.sort === 'risk') {
        list = [...list].sort((a, b) => {
          const ra = a.lastResult?.ipokSummary?.risk ?? 999;
          const rb = b.lastResult?.ipokSummary?.risk ?? 999;
          return ra - rb;
        });
      }
      return list;
    }

    function renderIpokMiniChips(summary) {
      if (!summary) return '';
      const chips = [];
      if (summary.risk !== null && summary.risk !== undefined) {
        const r = Number(summary.risk);
        const cls = r <= 20 ? 'chip-ok' : (r <= 50 ? 'chip-warn' : 'chip-err');
        chips.push(`<span class="chip ${cls}">风险 ${r}</span>`);
      }
      const typeLabel = [summary.nativeType, summary.ipType || summary.usageType].filter(Boolean).join(' · ');
      if (typeLabel) {
        chips.push(`<span class="chip">${esc(typeLabel)}</span>`);
      }
      if (summary.aiTotal > 0) {
        const cls = summary.aiOk === summary.aiTotal ? 'chip-ok' : (summary.aiOk > 0 ? 'chip-warn' : 'chip-err');
        chips.push(`<span class="chip ${cls}">AI ${summary.aiOk}/${summary.aiTotal}</span>`);
      }
      if (summary.mediaTotal > 0) {
        chips.push(`<span class="chip">流媒体 ${summary.mediaOk}/${summary.mediaTotal}</span>`);
      }
      return chips.length ? `<div class="ipok-mini-row">${chips.join('')}</div>` : '';
    }

    function renderSparkline(history) {
      if (!Array.isArray(history) || history.length < 2) return '';
      const recent = history.slice(-8);
      const maxMs = Math.max(150, ...recent.map((h) => Number(h.m || 0)));
      const okCnt = recent.filter((h) => h.s === 'online').length;
      const pct = Math.round((okCnt / recent.length) * 100);
      const bars = recent.map((h) => {
        const pctH = h.s === 'offline' ? 28 : Math.max(32, Math.min(100, Math.round((Number(h.m || 50) / maxMs) * 100)));
        const tip = `${formatTime(h.t)} · ${h.s === 'offline' ? '离线' : `${h.m}ms`}`;
        return `<span class="spark-bar ${esc(h.s || 'offline')}" style="height:${pctH}%" title="${esc(tip)}"></span>`;
      }).join('');
      return `<div><span class="spark-wrap">${bars}</span><span class="spark-rate">${pct}%</span></div>`;
    }

    function renderTable() {
      const tbody = $('nodeTableBody');
      const colSpan = state.authenticated ? 6 : 5;
      if (!state.canView) {
        renderBatchBar([]);
        tbody.innerHTML = `<tr><td colspan="${colSpan}" class="empty-state">
          <h3>当前面板已设为仅管理员可见</h3>
          <p>请点击右上角“管理员登录”查看并测试节点。</p>
        </td></tr>`;
        return;
      }
      const list = getFilteredItems();
      renderBatchBar(list);

      if (list.length === 0) {
        tbody.innerHTML = `<tr><td colspan="${colSpan}" class="empty-state">
          <h3>${state.items.length === 0 ? '还没有添加任何服务器或 VLESS 节点' : '没有匹配筛选条件的节点'}</h3>
          <p>${state.authenticated ? '点击右上角“+ 服务器”、“+ 导入”或“订阅组”添加节点，然后一键测试连通性与落地 IP。' : '等待管理员添加节点，或登录后进行管理。'}</p>
        </td></tr>`;
        return;
      }

      const canTest = state.authenticated || !!state.settings.allowGuestTest;
      tbody.innerHTML = list.map((it) => {
        const isTesting = state.testingIds.has(it.id);
        const r = it.lastResult;
        const dotCls = isTesting ? 'testing' : (r ? r.status : '');
        const checked = state.selectedIds.has(it.id);

        // 类型、订阅组与标签
        let protoChip = '';
        if (it.kind === 'vless') {
          const net = (it.network || 'tcp').toUpperCase();
          const sec = (it.security && it.security !== 'none') ? `+${it.security.toUpperCase()}` : '';
          protoChip = `<span class="chip chip-vless">VLESS · ${esc(net + sec)}</span>`;
        } else {
          protoChip = `<span class="chip">SERVER · ${esc((it.checkType || 'tcp').toUpperCase())}</span>`;
        }
        const subChip = it.subId && it.subName
          ? `<span class="chip chip-sub" onclick="filterBySub('${esc(it.subId)}')" title="点击仅看该订阅组">订阅: ${esc(it.subName)}</span>`
          : '';
        const tagChip = it.tag ? `<span class="chip">${esc(it.tag)}</span>` : '';

        // 延迟列 + 历史趋势微图
        let latHtml = `<span class="muted">未测试</span>`;
        if (isTesting) {
          latHtml = `<span class="mono" style="color:var(--accent)"><span class="spin">◌</span> 检测中...</span>`;
        } else if (r) {
          if (r.status === 'online') {
            const cls = r.latencyMs <= 180 ? 'lat-fast' : (r.latencyMs <= 450 ? 'lat-mid' : 'lat-bad');
            latHtml = `<div class="latency-val ${cls}">${r.latencyMs} ms</div>
                       <div class="muted">${esc(r.method || '')} · ${formatTime(r.testedAt)}</div>`;
          } else if (r.status === 'partial') {
            latHtml = `<div class="latency-val lat-mid">${r.latencyMs} ms</div>
                       <div class="muted">端口可达 · ${formatTime(r.testedAt)}</div>`;
          } else {
            latHtml = `<div class="latency-val lat-bad">不可达</div>
                       <div class="muted">${formatTime(r.testedAt)}</div>`;
          }
          latHtml += renderSparkline(it.history);
        }

        // 落地 IP 列
        let exitHtml = `<span class="muted">--</span>`;
        if (isTesting) {
          exitHtml = `<span class="muted">正在请求出口 IP...</span>`;
        } else if (r) {
          const geo = r.geo || {};
          const flag = countryFlag(geo.countryCode);
          const locParts = [geo.country, geo.city && geo.city !== geo.country ? geo.city : ''].filter(Boolean).join(' · ');
          const netParts = [geo.asn, geo.isp].filter(Boolean).join(' ');

          let badge = '';
          if (r.exitIp) {
            if (r.exitType === 'tunnel') badge = `<span class="chip chip-ok">实测落地</span>`;
            else if (r.exitType === 'direct') badge = `<span class="chip">服务器 IP</span>`;
            else if (r.exitType === 'entrance_only') badge = `<span class="chip chip-warn">仅入口握手</span>`;
          }

          exitHtml = '';
          if (r.exitIp) {
            const detailBtn = canTest
              ? `<button class="btn btn-ip-detail" onclick="openIpDetail('${esc(it.id)}', '${esc(r.exitIp)}')">IP 详情</button>`
              : '';
            exitHtml += `<div class="exit-line">
              <span>${flag}</span>
              <span class="mono copyable" onclick="copyText('${esc(r.exitIp)}')" title="点击复制 IP">${esc(r.exitIp)}</span>
              ${badge}
              ${detailBtn}
            </div>`;
          }
          if (locParts || netParts) {
            exitHtml += `<div class="geo-line">${esc(locParts)}${locParts && netParts ? ' · ' : ''}<span class="muted">${esc(netParts)}</span></div>`;
          }
          if (r.ipokSummary) {
            exitHtml += renderIpokMiniChips(r.ipokSummary);
          }
          if (r.detail && r.status !== 'online') {
            exitHtml += `<div class="muted" style="margin-top:2px">${esc(r.detail)}</div>`;
          }
          if (r.error) {
            exitHtml += `<div class="err-line">${esc(r.error)}</div>`;
          }
          if (!exitHtml) exitHtml = `<span class="muted">--</span>`;
        }

        const chkCell = state.authenticated
          ? `<td class="chk-col"><input type="checkbox" ${checked ? 'checked' : ''} onchange="toggleSelectItem('${esc(it.id)}', this.checked)" aria-label="选择 ${esc(it.name)}" /></td>`
          : '';

        const copyBtn = state.authenticated && it.kind === 'vless'
          ? `<button class="btn btn-sm" onclick="copyVlessUri('${esc(it.id)}')" title="复制 vless:// 链接">复制</button>`
          : '';
        const adminBtns = state.authenticated ? `
          ${copyBtn}
          <button class="btn btn-sm" onclick="editItem('${esc(it.id)}')">编辑</button>
          <button class="btn btn-sm btn-danger" onclick="deleteItem('${esc(it.id)}')">删除</button>
        ` : '';

        return `<tr>
          ${chkCell}
          <td>
            <div class="node-name-wrap">
              <span class="status-dot ${dotCls}"></span>
              <div>
                <div class="node-title">${esc(it.name)}</div>
                <div class="node-meta">${protoChip}${subChip}${tagChip}${it.remark ? `<span class="muted">${esc(it.remark)}</span>` : ''}</div>
              </div>
            </div>
          </td>
          <td class="hide-sm">
            <div class="mono copyable" onclick="copyText('${esc(it.host)}')">${esc(it.host)}:${it.port}</div>
            ${r?.entranceIp && r.entranceIp !== it.host ? `<div class="muted mono">解析: ${esc(r.entranceIp)}</div>` : ''}
          </td>
          <td>${latHtml}</td>
          <td>${exitHtml}</td>
          <td>
            <div class="row-actions">
              <button class="btn btn-sm" ${(!canTest || isTesting) ? 'disabled' : ''} onclick="testSingle('${esc(it.id)}')">${isTesting ? '测试中' : '测试'}</button>
              ${adminBtns}
            </div>
          </td>
        </tr>`;
      }).join('');
    }

    function renderAll() {
      renderSubFilter();
      renderCountryFilter();
      renderStats();
      renderTable();
      if (!$('subsModal').classList.contains('hidden')) {
        renderSubsList();
      }
    }

    // ------------------------------------------------------------------------
    // 多选与批量操作 / 清理离线 / 去重
    // ------------------------------------------------------------------------
    window.toggleSelectItem = function (id, checked) {
      if (checked) state.selectedIds.add(id);
      else state.selectedIds.delete(id);
      renderBatchBar(getFilteredItems());
    };

    $('chkSelectAll').addEventListener('change', (e) => {
      const list = getFilteredItems();
      if (e.target.checked) list.forEach((x) => state.selectedIds.add(x.id));
      else list.forEach((x) => state.selectedIds.delete(x.id));
      renderTable();
    });

    $('btnBatchClear').addEventListener('click', () => {
      state.selectedIds.clear();
      renderTable();
    });

    $('btnBatchTest').addEventListener('click', () => {
      const list = state.items.filter((x) => state.selectedIds.has(x.id));
      runBatchTest(list);
    });

    $('btnBatchExport').addEventListener('click', () => openExportModal('selected'));

    $('btnBatchDelete').addEventListener('click', async () => {
      const ids = [...state.selectedIds];
      if (ids.length === 0) return;
      const { confirmed } = await showConfirm({
        title: '批量删除节点',
        message: `确认永久删除已选中的 ${ids.length} 个节点吗？此操作不可撤销。`,
        confirmText: `删除 ${ids.length} 个节点`,
        danger: true,
      });
      if (!confirmed) return;
      const res = await apiCall('delete_item', 'POST', { ids });
      if (!res.ok) return toast(res.error || '批量删除失败');
      state.selectedIds.clear();
      applyAuthoritativeState(res);
      toast(`已删除 ${res.deleted ?? ids.length} 个节点`);
    });

    $('btnCleanOffline').addEventListener('click', async () => {
      const offlineIds = getFilteredItems()
        .filter((x) => x.lastResult && x.lastResult.status === 'offline')
        .map((x) => x.id);
      if (offlineIds.length === 0) return toast('当前列表中没有已测出的离线节点');
      const { confirmed } = await showConfirm({
        title: '一键清理离线节点',
        message: `将永久删除当前筛选范围内 ${offlineIds.length} 个不可达 / 超时节点，是否继续？`,
        confirmText: `清理 ${offlineIds.length} 个离线节点`,
        danger: true,
      });
      if (!confirmed) return;
      const res = await apiCall('delete_item', 'POST', { ids: offlineIds });
      if (!res.ok) return toast(res.error || '清理失败');
      applyAuthoritativeState(res);
      toast(`已清理 ${res.deleted ?? offlineIds.length} 个离线节点`);
    });

    $('btnDedupNodes').addEventListener('click', async () => {
      const res = await apiCall('dedup_items', 'POST');
      if (!res.ok) return toast(res.error || '去重失败');
      applyAuthoritativeState(res);
      toast(res.removed > 0 ? `已移除 ${res.removed} 个重复节点` : '当前没有重复节点');
    });

    // ------------------------------------------------------------------------
    // 单节点测试 & 一键全部测试（并发池，实时更新进度，永不超时）
    // ------------------------------------------------------------------------
    async function testSingle(id, silent = false) {
      if (state.testingIds.has(id)) return;
      state.testingIds.add(id);
      renderTable();
      try {
        const res = await apiCall('test', 'POST', { id });
        if (res.ok && res.result) {
          const item = state.items.find((x) => x.id === id);
          if (item) {
            item.lastResult = res.result;
            if (Array.isArray(res.history)) item.history = res.history;
          }
        } else if (!silent) {
          toast(res.error || '测试失败');
        }
      } catch (e) {
        if (!silent) toast('网络请求异常');
      } finally {
        state.testingIds.delete(id);
        renderAll();
      }
    }

    async function runBatchTest(customTargets = null) {
      if (state.batchRunning) return;
      if (!state.authenticated && !state.settings.allowGuestTest) {
        toast('当前仅允许管理员测试，请先登录');
        openModal('loginModal');
        return;
      }
      const targets = Array.isArray(customTargets) ? customTargets : getFilteredItems();
      if (targets.length === 0) {
        toast('没有可测试的节点');
        return;
      }

      state.batchRunning = true;
      state.batchCancel = false;
      $('btnTestAll').disabled = true;
      $('testAllIcon').innerHTML = '<span class="spin">◌</span>';
      $('testAllLabel').textContent = '测试中...';
      $('progressWrap').classList.remove('hidden');

      let done = 0;
      const total = targets.length;
      const updateProgress = () => {
        const pct = Math.round((done / total) * 100);
        $('progressBar').style.width = `${pct}%`;
        $('progressText').textContent = `正在并发检测连通性与落地 IP：${done} / ${total} (${pct}%)`;
      };
      updateProgress();

      const queue = [...targets];
      const cfgConc = Math.max(1, Math.min(8, Number(state.settings.concurrency || 4)));
      const concurrency = Math.min(cfgConc, total);
      const workers = Array.from({ length: concurrency }, async () => {
        while (queue.length > 0 && !state.batchCancel) {
          const item = queue.shift();
          if (!item) break;
          await testSingle(item.id, true);
          done++;
          updateProgress();
        }
      });

      await Promise.all(workers);
      state.batchRunning = false;
      $('btnTestAll').disabled = false;
      $('testAllIcon').textContent = '▶';
      $('testAllLabel').textContent = '一键全部测试';
      setTimeout(() => $('progressWrap').classList.add('hidden'), 1000);
      toast(state.batchCancel ? `已停止测试（完成 ${done}/${total}）` : `全部测试完成（共 ${total} 项）`);
    }

    $('btnTestAll').addEventListener('click', () => runBatchTest());
    $('btnCancelTest').addEventListener('click', () => { state.batchCancel = true; });

    // ------------------------------------------------------------------------
    // 筛选 / 订阅组 / 地区 / 搜索 / 排序
    // ------------------------------------------------------------------------
    $('filterGroup').addEventListener('click', (e) => {
      const btn = e.target.closest('[data-filter]');
      if (!btn) return;
      state.filter = btn.dataset.filter;
      $('filterGroup').querySelectorAll('.seg-btn').forEach((b) => b.classList.toggle('active', b === btn));
      renderTable();
    });
    $('subFilterSelect').addEventListener('change', (e) => {
      state.subFilter = e.target.value;
      renderTable();
    });
    $('countryFilterSelect').addEventListener('change', (e) => {
      state.countryFilter = e.target.value;
      renderTable();
    });
    $('searchInput').addEventListener('input', (e) => { state.search = e.target.value; renderTable(); });
    $('sortSelect').addEventListener('change', (e) => { state.sort = e.target.value; renderTable(); });

    window.filterBySub = function (subId) {
      state.subFilter = subId || 'all';
      $('subFilterSelect').value = state.subFilter;
      closeModal('subsModal');
      renderTable();
    };

    // ------------------------------------------------------------------------
    // 管理员登录 / 退出
    // ------------------------------------------------------------------------
    $('btnAuth').addEventListener('click', async () => {
      if (state.authenticated) {
        await apiCall('logout', 'POST');
        toast('已退出管理员登录');
        await loadInit();
      } else {
        $('loginError').classList.add('hidden');
        openModal('loginModal');
        setTimeout(() => $('loginPass').focus(), 50);
      }
    });

    async function submitLogin() {
      const username = $('loginUser').value.trim();
      const password = $('loginPass').value;
      $('loginError').classList.add('hidden');
      const res = await apiCall('login', 'POST', { username, password });
      if (!res.ok) {
        $('loginError').textContent = res.error || '登录失败';
        $('loginError').classList.remove('hidden');
        return;
      }
      $('loginPass').value = '';
      closeModal('loginModal');
      toast('管理员登录成功');
      await loadInit();
    }
    $('btnSubmitLogin').addEventListener('click', submitLogin);
    $('loginForm').addEventListener('submit', (e) => { e.preventDefault(); submitLogin(); });

    // ------------------------------------------------------------------------
    // 添加 / 编辑 / 删除服务器与节点
    // ------------------------------------------------------------------------
    $('btnAddServer').addEventListener('click', () => {
      $('serverModalTitle').textContent = '添加服务器';
      $('srvId').value = '';
      $('srvName').value = '';
      $('srvTag').value = '';
      $('srvHost').value = '';
      $('srvPort').value = '22';
      $('srvCheckType').value = 'tcp';
      $('srvHttpPath').value = '/';
      $('srvRemark').value = '';
      openModal('serverModal');
    });

    $('btnSaveServer').addEventListener('click', async () => {
      const payload = {
        id: $('srvId').value,
        kind: 'server',
        name: $('srvName').value.trim(),
        tag: $('srvTag').value.trim(),
        host: $('srvHost').value.trim(),
        port: Number($('srvPort').value) || 80,
        checkType: $('srvCheckType').value,
        httpPath: $('srvHttpPath').value.trim() || '/',
        remark: $('srvRemark').value.trim(),
      };
      const res = await apiCall('save_item', 'POST', payload);
      if (!res.ok) return toast(res.error || '保存失败');
      closeModal('serverModal');
      applyAuthoritativeState(res);
      toast('服务器已保存');
    });

    window.editItem = function (id) {
      const it = state.items.find((x) => x.id === id);
      if (!it) return;
      if (it.kind === 'server') {
        $('serverModalTitle').textContent = '编辑服务器';
        $('srvId').value = it.id;
        $('srvName').value = it.name || '';
        $('srvTag').value = it.tag || '';
        $('srvHost').value = it.host || '';
        $('srvPort').value = it.port || 22;
        $('srvCheckType').value = it.checkType || 'tcp';
        $('srvHttpPath').value = it.httpPath || '/';
        $('srvRemark').value = it.remark || '';
        openModal('serverModal');
      } else {
        $('vlessModalTitle').textContent = '编辑 VLESS 节点';
        switchVlessTab('manual');
        $('vlId').value = it.id;
        $('vlName').value = it.name || '';
        $('vlTag').value = it.tag || '';
        $('vlHost').value = it.host || '';
        $('vlPort').value = it.port || 443;
        $('vlUuid').value = it.uuid || '';
        $('vlNetwork').value = it.network || 'tcp';
        $('vlSecurity').value = it.security || 'none';
        $('vlSni').value = it.sni || '';
        $('vlWsHost').value = it.wsHost || '';
        $('vlWsPath').value = it.wsPath || '/';
        $('vlGrpc').value = it.grpcServiceName || '';
        $('vlFlow').value = it.flow || '';
        $('vlFp').value = it.fp || 'chrome';
        $('vlPbk').value = it.pbk || '';
        $('vlSid').value = it.sid || '';
        openModal('vlessModal');
      }
    };

    window.deleteItem = async function (id) {
      const it = state.items.find((x) => x.id === id);
      const { confirmed } = await showConfirm({
        title: '删除节点',
        message: `确认删除「${it?.name || id}」吗？`,
        confirmText: '确认删除',
        danger: true,
      });
      if (!confirmed) return;
      const res = await apiCall('delete_item', 'POST', { id });
      if (!res.ok) return toast(res.error || '删除失败');
      state.selectedIds.delete(id);
      applyAuthoritativeState(res);
      toast('已删除');
    };

    // ------------------------------------------------------------------------
    // VLESS 多格式解析器：v2rayN / Shadowrocket / Base64 / Clash (Mihomo) YAML
    // ------------------------------------------------------------------------
    function safeBase64Decode(str) {
      try {
        let s = str.trim().replace(/-/g, '+').replace(/_/g, '/').replace(/\s+/g, '');
        while (s.length % 4 !== 0) s += '=';
        const bin = atob(s);
        const bytes = Uint8Array.from(bin, (c) => c.charCodeAt(0));
        return new TextDecoder('utf-8', { fatal: false }).decode(bytes);
      } catch {
        return null;
      }
    }

    function parseVlessUri(line) {
      const raw = line.trim();
      if (!raw.toLowerCase().startsWith('vless://')) return null;

      let body = raw.slice(8);
      let hashName = '';
      const hashIdx = body.indexOf('#');
      if (hashIdx !== -1) {
        hashName = decodeURIComponent(body.slice(hashIdx + 1).replace(/\+/g, ' '));
        body = body.slice(0, hashIdx);
      }

      let queryStr = '';
      const qIdx = body.indexOf('?');
      if (qIdx !== -1) {
        queryStr = body.slice(qIdx + 1);
        body = body.slice(0, qIdx);
      }
      const params = new URLSearchParams(queryStr);

      // 兼容 Shadowrocket base64 authority 变体: vless://base64(auto:uuid@host:port)?...
      if (!body.includes('@')) {
        const dec = safeBase64Decode(body);
        if (dec && dec.includes('@')) {
          body = dec;
        }
      }

      const atIdx = body.lastIndexOf('@');
      if (atIdx === -1) return null;
      let userPart = body.slice(0, atIdx);
      const hostPort = body.slice(atIdx + 1).replace(/\/$/, '');

      // Shadowrocket 常见 auto:uuid 或 none:uuid
      if (userPart.includes(':')) {
        userPart = userPart.split(':').pop();
      }
      const uuid = decodeURIComponent(userPart).trim();

      let host = '', port = 443;
      if (hostPort.startsWith('[')) {
        const m = hostPort.match(/^\[([^\]]+)\]:?(\d+)?$/);
        if (!m) return null;
        host = m[1];
        port = Number(m[2]) || 443;
      } else {
        const colon = hostPort.lastIndexOf(':');
        if (colon === -1) return null;
        host = hostPort.slice(0, colon);
        port = Number(hostPort.slice(colon + 1)) || 443;
      }

      // 兼容 Shadowrocket 参数名：obfs / obfsParam / peer / tls=1 / remarks
      let network = (params.get('type') || params.get('obfs') || 'tcp').toLowerCase();
      if (network === 'websocket') network = 'ws';
      if (network === 'none') network = 'tcp';

      let security = (params.get('security') || '').toLowerCase();
      if (!security) {
        if (params.get('pbk')) security = 'reality';
        else if (params.get('tls') === '1' || params.get('tls') === 'true' || params.get('xtls')) security = 'tls';
        else security = 'none';
      }

      let wsHost = params.get('host') || '';
      const obfsParam = params.get('obfsParam') || '';
      if (!wsHost && obfsParam) {
        try {
          const obj = JSON.parse(obfsParam);
          wsHost = obj.Host || obj.host || '';
        } catch {
          wsHost = obfsParam;
        }
      }

      const sni = params.get('sni') || params.get('peer') || params.get('servername') || '';
      const wsPath = params.get('path') || '/';
      const remarkName = params.get('remarks') || hashName || `${host}:${port}`;

      return {
        kind: 'vless',
        name: remarkName.trim(),
        host: host.trim(),
        port,
        uuid,
        network,
        security,
        sni: sni.trim(),
        wsHost: wsHost.trim(),
        wsPath: wsPath.trim() || '/',
        grpcServiceName: (params.get('serviceName') || params.get('service-name') || '').trim(),
        flow: (params.get('flow') || '').trim(),
        pbk: (params.get('pbk') || '').trim(),
        sid: (params.get('sid') || '').trim(),
        fp: (params.get('fp') || 'chrome').trim(),
        spx: (params.get('spx') || '/').trim(),
        allowInsecure: params.get('allowInsecure') === '1' || params.get('insecure') === '1',
      };
    }

    // 轻量 Clash / Mihomo YAML proxies 解析器（同时支持行内 { ... } 和缩进块结构）
    function unquoteYaml(v) {
      const s = String(v ?? '').trim();
      if ((s.startsWith('"') && s.endsWith('"')) || (s.startsWith("'") && s.endsWith("'"))) {
        return s.slice(1, -1);
      }
      return s;
    }

    function parseYamlFlowObject(str) {
      const inner = str.trim().replace(/^\{/, '').replace(/\}$/, '');
      const obj = {};
      let key = '', val = '', inKey = true, quote = null, depth = 0;
      const pushPair = () => {
        const k = unquoteYaml(key);
        const rawV = val.trim();
        if (k) {
          if (rawV.startsWith('{') && rawV.endsWith('}')) obj[k] = parseYamlFlowObject(rawV);
          else obj[k] = unquoteYaml(rawV);
        }
        key = ''; val = ''; inKey = true;
      };
      for (let i = 0; i < inner.length; i++) {
        const ch = inner[i];
        if (quote) {
          if (ch === quote && inner[i - 1] !== '\\') quote = null;
          if (inKey) key += ch; else val += ch;
          continue;
        }
        if (ch === '"' || ch === "'") {
          quote = ch;
          if (inKey) key += ch; else val += ch;
          continue;
        }
        if (ch === '{' || ch === '[') depth++;
        if (ch === '}' || ch === ']') depth--;
        if (depth === 0 && inKey && ch === ':') {
          inKey = false; continue;
        }
        if (depth === 0 && ch === ',') {
          pushPair(); continue;
        }
        if (inKey) key += ch; else val += ch;
      }
      if (key.trim()) pushPair();
      return obj;
    }

    function clashObjToVless(p) {
      if (!p || String(p.type || '').toLowerCase() !== 'vless') return null;
      const host = String(p.server || '').trim();
      const port = Number(p.port) || 443;
      const uuid = String(p.uuid || '').trim();
      if (!host || !uuid) return null;

      const net = String(p.network || 'tcp').toLowerCase();
      const reality = p['reality-opts'] || {};
      const wsOpts = p['ws-opts'] || {};
      const wsHeaders = wsOpts.headers || {};
      const grpcOpts = p['grpc-opts'] || {};

      let security = 'none';
      if (reality['public-key'] || reality.publicKey) security = 'reality';
      else if (String(p.tls).toLowerCase() === 'true' || p.tls === true) security = 'tls';

      return {
        kind: 'vless',
        name: String(p.name || `${host}:${port}`).trim(),
        host,
        port,
        uuid,
        network: net === 'websocket' ? 'ws' : net,
        security,
        sni: String(p.servername || p.sni || '').trim(),
        wsHost: String(wsHeaders.Host || wsHeaders.host || '').trim(),
        wsPath: String(wsOpts.path || '/').trim(),
        grpcServiceName: String(grpcOpts['grpc-service-name'] || '').trim(),
        flow: String(p.flow || '').trim(),
        pbk: String(reality['public-key'] || reality.publicKey || '').trim(),
        sid: String(reality['short-id'] || reality.shortId || '').trim(),
        fp: String(p['client-fingerprint'] || 'chrome').trim(),
        spx: '/',
        allowInsecure: String(p['skip-cert-verify']).toLowerCase() === 'true',
      };
    }

    function parseClashYaml(text) {
      const results = [];
      const lines = text.replace(/\r\n/g, '\n').split('\n');
      let inProxies = !/^\s*proxies\s*:/m.test(text);
      let current = null;
      let subSection = null;
      let subSubSection = null;
      let itemIndent = -1;

      const flush = () => {
        if (current) {
          const node = clashObjToVless(current);
          if (node) results.push(node);
          current = null;
          subSection = null;
          subSubSection = null;
        }
      };

      for (const rawLine of lines) {
        const trimmed = rawLine.trim();
        if (!trimmed || trimmed.startsWith('#')) continue;
        const indent = rawLine.search(/\S/);

        if (/^proxies\s*:\s*$/.test(trimmed)) {
          inProxies = true;
          itemIndent = -1;
          continue;
        }
        if (inProxies && indent === 0 && !trimmed.startsWith('-') && /^[a-zA-Z0-9_-]+\s*:/.test(trimmed)) {
          flush();
          inProxies = false;
          continue;
        }
        if (!inProxies) continue;

        // 行内 JSON 风格节点: - {name: ..., type: vless, ...}
        if (/^-\s*\{/.test(trimmed)) {
          flush();
          const obj = parseYamlFlowObject(trimmed.replace(/^-\s*/, ''));
          const node = clashObjToVless(obj);
          if (node) results.push(node);
          continue;
        }

        // 块级列表新节点: - name: xxx
        if (trimmed.startsWith('- ')) {
          if (itemIndent === -1 || indent <= itemIndent) {
            flush();
            itemIndent = indent;
            current = {};
            const rest = trimmed.slice(2).trim();
            const colon = rest.indexOf(':');
            if (colon !== -1) {
              current[rest.slice(0, colon).trim()] = unquoteYaml(rest.slice(colon + 1));
            }
            continue;
          }
        }

        if (!current) continue;
        const colon = trimmed.indexOf(':');
        if (colon === -1) continue;
        const k = trimmed.slice(0, colon).trim();
        const vRaw = trimmed.slice(colon + 1).trim();

        if (indent <= itemIndent + 2) {
          subSection = null;
          subSubSection = null;
          if (vRaw === '') {
            current[k] = {};
            subSection = k;
          } else if (vRaw.startsWith('{') && vRaw.endsWith('}')) {
            current[k] = parseYamlFlowObject(vRaw);
          } else {
            current[k] = unquoteYaml(vRaw);
          }
        } else if (subSection) {
          if (indent <= itemIndent + 4) {
            subSubSection = null;
            if (vRaw === '') {
              current[subSection][k] = {};
              subSubSection = k;
            } else if (vRaw.startsWith('{') && vRaw.endsWith('}')) {
              current[subSection][k] = parseYamlFlowObject(vRaw);
            } else {
              current[subSection][k] = unquoteYaml(vRaw);
            }
          } else if (subSubSection) {
            current[subSection][subSubSection][k] = unquoteYaml(vRaw);
          }
        }
      }
      flush();
      return results;
    }

    function parseImportContent(rawText) {
      let text = String(rawText || '').trim();
      if (!text) return { nodes: [], format: '空内容' };

      // 1. 检测是否为 Clash YAML
      if (/type\s*:\s*["']?vless["']?/i.test(text) && (/proxies\s*:/i.test(text) || /^\s*-\s*(\{|name\s*:)/m.test(text))) {
        const nodes = parseClashYaml(text);
        return { nodes, format: 'Clash / Mihomo YAML' };
      }

      // 2. 如果不含协议头，尝试 Base64 整段解码（v2rayN / Shadowrocket 订阅常见格式）
      let format = 'vless:// 链接';
      if (!/vless:\/\//i.test(text) && !/\s/.test(text.replace(/[\r\n]/g, ''))) {
        const dec = safeBase64Decode(text);
        if (dec && /vless:\/\//i.test(dec)) {
          text = dec;
          format = 'Base64 订阅内容';
        }
      }

      // 3. 逐行提取 vless:// 链接
      const lines = text.split(/[\r\n]+/);
      const nodes = [];
      let otherCount = 0;
      for (const line of lines) {
        const t = line.trim();
        if (!t) continue;
        if (t.toLowerCase().startsWith('vless://')) {
          const parsed = parseVlessUri(t);
          if (parsed) nodes.push(parsed);
        } else if (/^(vmess|ss|ssr|trojan|hysteria2|hy2|tuic):\/\//i.test(t)) {
          otherCount++;
        }
      }
      if (otherCount > 0) format += `（已忽略 ${otherCount} 条非 VLESS 协议）`;
      return { nodes, format };
    }

    function switchVlessTab(tab) {
      const isImport = tab === 'import';
      $('vlessTabImport').classList.toggle('hidden', !isImport);
      $('vlessTabManual').classList.toggle('hidden', isImport);
      $('btnConfirmImport').classList.toggle('hidden', !isImport);
      $('btnSaveVless').classList.toggle('hidden', isImport);
      $('vlessTabs').querySelectorAll('.tab-btn').forEach((b) => {
        b.classList.toggle('active', b.dataset.tab === tab);
      });
    }

    $('vlessTabs').addEventListener('click', (e) => {
      const btn = e.target.closest('[data-tab]');
      if (btn) switchVlessTab(btn.dataset.tab);
    });

    $('btnImportVless').addEventListener('click', () => {
      $('vlessModalTitle').textContent = '导入 / 添加 VLESS 节点';
      switchVlessTab('import');
      $('vlId').value = '';
      $('vlName').value = '';
      $('vlTag').value = '';
      $('vlHost').value = '';
      $('vlPort').value = '443';
      $('vlUuid').value = '';
      $('vlNetwork').value = 'ws';
      $('vlSecurity').value = 'tls';
      $('vlSni').value = '';
      $('vlWsHost').value = '';
      $('vlWsPath').value = '/';
      $('vlGrpc').value = '';
      $('vlFlow').value = '';
      $('vlFp').value = 'chrome';
      $('vlPbk').value = '';
      $('vlSid').value = '';
      $('saveAsSubChk').checked = false;
      $('saveAsSubName').value = '';
      $('previewList').classList.add('hidden');
      state.parsedPreview = [];
      $('parseSummary').textContent = '等待粘贴内容...';
      openModal('vlessModal');
    });

    function runParsePreview() {
      const { nodes, format } = parseImportContent($('importText').value);
      state.parsedPreview = nodes.map((n) => ({ ...n, _checked: true }));
      $('parseSummary').textContent = nodes.length > 0
        ? `识别格式：${format}，共解析出 ${nodes.length} 个 VLESS 节点`
        : `未解析出有效 VLESS 节点（${format}）`;

      const box = $('previewList');
      if (nodes.length === 0) {
        box.classList.add('hidden');
        return;
      }
      box.classList.remove('hidden');
      box.innerHTML = state.parsedPreview.map((n, idx) => `
        <label class="preview-row" style="cursor:pointer">
          <input type="checkbox" checked onchange="state.parsedPreview[${idx}]._checked = this.checked" />
          <span style="font-weight:600;min-width:140px">${esc(n.name)}</span>
          <span class="mono muted" style="flex:1">${esc(n.host)}:${n.port}</span>
          <span class="chip chip-vless">${esc(n.network.toUpperCase())}${n.security !== 'none' ? '+' + esc(n.security.toUpperCase()) : ''}</span>
        </label>
      `).join('');
    }

    $('btnParseImport').addEventListener('click', runParsePreview);

    $('btnFetchSub').addEventListener('click', async () => {
      const url = $('subUrlInput').value.trim();
      if (!url) return toast('请输入订阅链接');
      $('btnFetchSub').disabled = true;
      $('btnFetchSub').textContent = '拉取中...';
      try {
        const res = await apiCall('fetch_sub', 'POST', { url });
        if (!res.ok) return toast(res.error || '拉取订阅失败');
        $('importText').value = res.content || '';
        runParsePreview();
        if (!$('saveAsSubName').value.trim()) {
          try {
            $('saveAsSubName').value = new URL(url).hostname;
          } catch {}
        }
        toast('订阅拉取完成');
      } finally {
        $('btnFetchSub').disabled = false;
        $('btnFetchSub').textContent = '拉取并解析';
      }
    });

    $('btnConfirmImport').addEventListener('click', async () => {
      if (state.parsedPreview.length === 0 && $('importText').value.trim()) {
        runParsePreview();
      }
      const selected = state.parsedPreview.filter((n) => n._checked).map(({ _checked, ...rest }) => rest);
      if (selected.length === 0) return toast('请先解析并勾选至少 1 个节点');

      const saveAsSub = $('saveAsSubChk').checked;
      const subUrl = $('subUrlInput').value.trim();
      if (saveAsSub) {
        if (!/^https?:\/\//i.test(subUrl)) {
          return toast('勾选“保存为订阅组”时，请先填写有效的 http(s):// 订阅链接');
        }
        let subName = $('saveAsSubName').value.trim();
        if (!subName) {
          try { subName = new URL(subUrl).hostname; } catch { subName = '未命名订阅'; }
        }
        const subRes = await apiCall('save_sub', 'POST', { name: subName, url: subUrl });
        if (!subRes.ok) return toast(subRes.error || '保存订阅组失败');
        const applyRes = await apiCall('apply_sub_nodes', 'POST', {
          subId: subRes.sub.id,
          items: selected,
        });
        if (!applyRes.ok) return toast(applyRes.error || '写入订阅组节点失败');
        closeModal('vlessModal');
        applyAuthoritativeState(applyRes);
        toast(`已创建订阅组「${subName}」，导入 ${applyRes.total} 个节点`);
        return;
      }

      const res = await apiCall('import_items', 'POST', {
        items: selected,
        dedup: $('importDedup').checked,
      });
      if (!res.ok) return toast(res.error || '导入失败');
      closeModal('vlessModal');
      applyAuthoritativeState(res);
      toast(`导入完成：新增 ${res.added} 个，跳过 ${res.skipped} 个`);
    });

    $('btnSaveVless').addEventListener('click', async () => {
      const payload = {
        id: $('vlId').value,
        kind: 'vless',
        name: $('vlName').value.trim(),
        tag: $('vlTag').value.trim(),
        host: $('vlHost').value.trim(),
        port: Number($('vlPort').value) || 443,
        uuid: $('vlUuid').value.trim(),
        network: $('vlNetwork').value,
        security: $('vlSecurity').value,
        sni: $('vlSni').value.trim(),
        wsHost: $('vlWsHost').value.trim(),
        wsPath: $('vlWsPath').value.trim() || '/',
        grpcServiceName: $('vlGrpc').value.trim(),
        flow: $('vlFlow').value.trim(),
        fp: $('vlFp').value.trim() || 'chrome',
        pbk: $('vlPbk').value.trim(),
        sid: $('vlSid').value.trim(),
      };
      const res = await apiCall('save_item', 'POST', payload);
      if (!res.ok) return toast(res.error || '保存失败');
      closeModal('vlessModal');
      applyAuthoritativeState(res);
      toast('VLESS 节点已保存');
    });

    // ------------------------------------------------------------------------
    // 订阅组管理（保存 / 一键更新同步 / 筛选 / 删除）
    // ------------------------------------------------------------------------
    function resetSubForm() {
      $('subEditId').value = '';
      $('subEditName').value = '';
      $('subEditUrl').value = '';
      $('btnCancelEditSub').classList.add('hidden');
    }

    function renderSubsList() {
      const subs = state.subscriptions || [];
      $('subsCount').textContent = subs.length;
      const box = $('subsList');
      if (subs.length === 0) {
        box.innerHTML = `<div class="empty-state" style="padding:28px">
          <p style="margin:0">还没有保存任何订阅组，可在上方填写名称和订阅链接并立即拉取节点。</p>
        </div>`;
        return;
      }
      box.innerHTML = subs.map((s) => {
        const count = state.items.filter((x) => x.subId === s.id).length;
        return `<div class="sub-row">
          <div class="sub-row-main">
            <div class="sub-row-title">
              <span>${esc(s.name)}</span>
              <span class="chip">${count} 节点</span>
              <span class="muted" style="font-weight:400">更新于 ${esc(formatDateTime(s.lastUpdatedAt))}</span>
            </div>
            <div class="sub-row-url" title="${esc(s.url || '')}">${esc(s.url || '')}</div>
          </div>
          <div class="sub-row-actions">
            <button class="btn btn-sm btn-primary" onclick="syncSingleSub('${esc(s.id)}', this)">更新订阅</button>
            <button class="btn btn-sm" onclick="filterBySub('${esc(s.id)}')">筛选查看</button>
            <button class="btn btn-sm" onclick="editSub('${esc(s.id)}')">编辑</button>
            <button class="btn btn-sm btn-danger" onclick="deleteSub('${esc(s.id)}')">删除</button>
          </div>
        </div>`;
      }).join('');
    }

    function openSubsModal() {
      resetSubForm();
      renderSubsList();
      openModal('subsModal');
    }
    $('btnSubs').addEventListener('click', openSubsModal);
    $('btnCancelEditSub').addEventListener('click', resetSubForm);

    async function saveSubForm(autoSync) {
      const id = $('subEditId').value.trim();
      const name = $('subEditName').value.trim();
      const url = $('subEditUrl').value.trim();
      if (!name || !/^https?:\/\//i.test(url)) {
        return toast('请填写订阅组名称和有效的 http(s):// 订阅链接');
      }
      const btn = autoSync ? $('btnSaveAndSyncSub') : $('btnSaveSubOnly');
      btn.disabled = true;
      try {
        const res = await apiCall('save_sub', 'POST', { id, name, url });
        if (!res.ok) return toast(res.error || '保存订阅组失败');
        applyAuthoritativeState(res);
        resetSubForm();
        if (autoSync && res.sub?.id) {
          await syncSingleSub(res.sub.id);
        } else {
          toast('订阅组已保存');
        }
      } finally {
        btn.disabled = false;
      }
    }
    $('btnSaveAndSyncSub').addEventListener('click', () => saveSubForm(true));
    $('btnSaveSubOnly').addEventListener('click', () => saveSubForm(false));

    window.editSub = function (subId) {
      const s = state.subscriptions.find((x) => x.id === subId);
      if (!s) return;
      $('subEditId').value = s.id;
      $('subEditName').value = s.name || '';
      $('subEditUrl').value = s.url || '';
      $('btnCancelEditSub').classList.remove('hidden');
      $('subEditName').focus();
    };

    window.syncSingleSub = async function (subId, btnEl = null) {
      const sub = state.subscriptions.find((x) => x.id === subId);
      if (!sub) return false;
      const oldText = btnEl ? btnEl.textContent : '';
      if (btnEl) { btnEl.disabled = true; btnEl.textContent = '拉取中...'; }
      try {
        const fetched = await apiCall('fetch_sub', 'POST', { subId });
        if (!fetched.ok) {
          toast(`「${sub.name}」拉取失败: ${fetched.error || '未知错误'}`);
          return false;
        }
        const { nodes } = parseImportContent(fetched.content || '');
        if (nodes.length === 0) {
          toast(`「${sub.name}」未解析出有效 VLESS 节点，已保留原节点`);
          return false;
        }
        const applied = await apiCall('apply_sub_nodes', 'POST', { subId, items: nodes });
        if (!applied.ok) {
          toast(`「${sub.name}」同步失败: ${applied.error || '未知错误'}`);
          return false;
        }
        applyAuthoritativeState(applied);
        toast(`「${sub.name}」同步完成：共 ${applied.total} 个（新增 ${applied.added}，保留 ${applied.kept}，移除 ${applied.removed}）`);
        return true;
      } finally {
        if (btnEl) { btnEl.disabled = false; btnEl.textContent = oldText; }
      }
    };

    $('btnSyncAllSubs').addEventListener('click', async () => {
      if (state.subscriptions.length === 0) return toast('暂无订阅组可更新');
      const btn = $('btnSyncAllSubs');
      btn.disabled = true;
      btn.textContent = '更新中...';
      let okCount = 0;
      try {
        for (const sub of [...state.subscriptions]) {
          const ok = await syncSingleSub(sub.id);
          if (ok) okCount++;
        }
        toast(`全部订阅更新结束：成功 ${okCount}/${state.subscriptions.length}`);
      } finally {
        btn.disabled = false;
        btn.textContent = '一键更新全部订阅';
      }
    });

    window.deleteSub = async function (subId) {
      const sub = state.subscriptions.find((x) => x.id === subId);
      if (!sub) return;
      const nodeCnt = state.items.filter((x) => x.subId === subId).length;
      const { confirmed, checked } = await showConfirm({
        title: '删除订阅组',
        message: `确认删除订阅组「${sub.name}」吗？`,
        confirmText: '确认删除',
        danger: true,
        checkboxLabel: `同时删除该订阅组下的 ${nodeCnt} 个节点（取消勾选则仅解绑并保留节点）`,
        checkboxDefault: true,
      });
      if (!confirmed) return;
      const res = await apiCall('delete_sub', 'POST', { id: subId, deleteNodes: checked });
      if (!res.ok) return toast(res.error || '删除订阅组失败');
      applyAuthoritativeState(res);
      toast(checked ? `已删除订阅组及 ${res.deletedNodes ?? 0} 个节点` : '已删除订阅组（节点已保留为未分组）');
    };

    // ------------------------------------------------------------------------
    // ipok.io 落地 IP 深度体检弹窗
    // ------------------------------------------------------------------------
    function statusPillHtml(status, label) {
      const s = String(status || '').toLowerCase();
      let cls = '';
      let txt = label || status || '未知';
      if (['available', 'ok', 'unlocked', 'yes'].includes(s)) {
        cls = 'chip-ok';
        if (!label) txt = '可用';
      } else if (['blocked', 'no', 'unavailable', 'denied', 'restricted'].includes(s)) {
        cls = 'chip-err';
        if (!label) txt = '受限';
      } else if (['partial', 'limited', 'originals'].includes(s)) {
        cls = 'chip-warn';
      }
      return `<span class="chip ${cls}">${esc(txt)}</span>`;
    }

    function renderIpDetail(data, cached = false) {
      const geo = data.geo || {};
      const risk = data.risk !== undefined && data.risk !== null ? Number(data.risk) : null;
      const riskColor = risk === null ? 'var(--text)' : (risk <= 20 ? 'var(--ok)' : (risk <= 50 ? 'var(--warn)' : 'var(--err)'));
      const purity = data.purityBand || {};
      const shared = data.sharedUsers || {};
      const seg = data.segment || {};
      const bl = data.blocklist || {};
      const rdap = data.rdap || {};
      const intel = data.intel || {};

      const locText = [geo.country, geo.region, geo.city].filter(Boolean).join(' · ') || '--';
      const blText = bl.listed ? `命中 ${bl.hits || 1} 项` : '未命中黑名单';
      const blColor = bl.listed ? 'var(--err)' : 'var(--ok)';

      let html = `
        <div class="ipok-hero">
          <div class="ipok-metric">
            <div class="ipok-metric-label">综合风险分</div>
            <div class="ipok-metric-val" style="color:${riskColor}">${risk !== null ? `${risk} / 100` : '--'}</div>
            <div class="ipok-metric-sub">${esc(purity.label || data.riskAssessment?.status || '综合评估')}${cached ? ' · 本地缓存' : ''}</div>
          </div>
          <div class="ipok-metric">
            <div class="ipok-metric-label">IP 属性 / 性质</div>
            <div class="ipok-metric-val" style="font-size:15px">${esc(data.ipType || data.usageType || '--')}</div>
            <div class="ipok-metric-sub">${esc([data.nativeType, data.usageType && data.usageType !== data.ipType ? data.usageType : ''].filter(Boolean).join(' · ') || '标准归类')}</div>
          </div>
          <div class="ipok-metric">
            <div class="ipok-metric-label">共享人数估算</div>
            <div class="ipok-metric-val" style="font-size:15px">${esc(shared.range || '--')}</div>
            <div class="ipok-metric-sub">${esc(shared.label || seg.label || '共享度评估')}</div>
          </div>
          <div class="ipok-metric">
            <div class="ipok-metric-label">黑名单 / 信号</div>
            <div class="ipok-metric-val" style="font-size:15px;color:${blColor}">${esc(blText)}</div>
            <div class="ipok-metric-sub">${esc((data.signals || []).join(', ') || '无异常信号')}</div>
          </div>
        </div>
      `;

      // 基础地理与网络画像
      const kvRows = [
        ['归属地', `${countryFlag(geo.countryCode)} ${locText}`],
        ['时区 / 坐标', [geo.timezone, (geo.lat != null && geo.lon != null) ? `${geo.lat}, ${geo.lon}` : ''].filter(Boolean).join(' · ') || '--'],
        ['ASN / 自治域', [geo.asn, geo.asName].filter(Boolean).join(' ') || '--'],
        ['ISP / 运营商', geo.isp || '--'],
        ['组织 / 公司', geo.org || intel.company?.name || '--'],
        ['网段 / CIDR', seg.subnet || rdap.cidr || intel.asn?.route || '--'],
        ['反向解析 (rDNS)', geo.reverse || '--'],
        ['Anycast / 机房', [geo.anycast, intel.datacenter?.datacenter].filter(Boolean).join(' · ') || '--'],
      ];
      html += `
        <div class="ipok-section">
          <div class="ipok-section-title">
            <span>地理与网络归属</span>
            ${rdap.rir ? `<span class="chip">${esc(rdap.rir)}</span>` : ''}
          </div>
          <div class="ipok-kv-grid">
            ${kvRows.map(([k, v]) => `<div class="ipok-kv"><span class="ipok-kv-k">${esc(k)}</span><span class="ipok-kv-v mono">${esc(v)}</span></div>`).join('')}
          </div>
        </div>
      `;

      // AI 服务可用性
      if (Array.isArray(data.services) && data.services.length > 0) {
        html += `
          <div class="ipok-section">
            <div class="ipok-section-title"><span>AI 服务解锁评估</span></div>
            <div class="ipok-pill-grid">
              ${data.services.map((sv) => `<div class="ipok-pill-card">
                <span style="font-weight:500">${esc(sv.name || sv.id || '')}</span>
                ${statusPillHtml(sv.status, sv.label)}
              </div>`).join('')}
            </div>
          </div>
        `;
      }

      // 流媒体可用性
      if (Array.isArray(data.media) && data.media.length > 0) {
        html += `
          <div class="ipok-section">
            <div class="ipok-section-title"><span>流媒体解锁评估</span></div>
            <div class="ipok-pill-grid">
              ${data.media.map((md) => `<div class="ipok-pill-card">
                <span style="font-weight:500">${esc(md.name || md.id || '')}${md.region ? ` <span class="muted">(${esc(md.region)})</span>` : ''}</span>
                ${statusPillHtml(md.status, md.label)}
              </div>`).join('')}
            </div>
          </div>
        `;
      }

      // 适用场景评分
      if (Array.isArray(data.scenarios) && data.scenarios.length > 0) {
        html += `
          <div class="ipok-section">
            <div class="ipok-section-title"><span>适用场景评分</span></div>
            <div class="ipok-pill-grid">
              ${data.scenarios.map((sc) => {
                const stars = Math.max(0, Math.min(5, Math.round(Number(sc.stars ?? sc.score ?? 0))));
                const starStr = '★'.repeat(stars) + '☆'.repeat(5 - stars);
                return `<div class="ipok-pill-card">
                  <span>${esc(sc.name || sc.label || sc.id || '')}</span>
                  <span class="mono" style="color:var(--warn)">${starStr}</span>
                </div>`;
              }).join('')}
            </div>
          </div>
        `;
      }

      // 多数据源风险明细
      if (Array.isArray(data.sources) && data.sources.length > 0) {
        html += `
          <div class="ipok-section">
            <div class="ipok-section-title">
              <span>多数据源风险明细 (${data.sources.length} 源)</span>
              ${data.upstream ? `<span class="chip">${esc(data.upstream)}</span>` : ''}
            </div>
            <div style="overflow-x:auto">
              <table class="ipok-src-table">
                <thead>
                  <tr>
                    <th>数据源</th>
                    <th>风险分</th>
                    <th>标记</th>
                    <th>状态</th>
                  </tr>
                </thead>
                <tbody>
                  ${data.sources.map((src) => {
                    const flags = src.flags && typeof src.flags === 'object'
                      ? Object.entries(src.flags).filter(([, v]) => v === true).map(([k]) => k)
                      : [];
                    const riskVal = src.risk !== undefined && src.risk !== null ? Number(src.risk) : null;
                    const rCls = riskVal === null ? '' : (riskVal <= 20 ? 'chip-ok' : (riskVal <= 50 ? 'chip-warn' : 'chip-err'));
                    return `<tr>
                      <td style="font-weight:500">${esc(src.source || '')}</td>
                      <td>${riskVal !== null ? `<span class="chip ${rCls}">${riskVal}</span>` : '<span class="muted">--</span>'}</td>
                      <td>${flags.length ? flags.map((f) => `<span class="chip" style="margin-right:4px">${esc(f)}</span>`).join('') : '<span class="muted">clean</span>'}</td>
                      <td>${src.ok ? '<span style="color:var(--ok)">正常</span>' : '<span style="color:var(--err)">异常</span>'}</td>
                    </tr>`;
                  }).join('')}
                </tbody>
              </table>
            </div>
          </div>
        `;
      }

      $('ipDetailBody').innerHTML = html;

      // 配额与来源提示
      const arb = data.quota?.arbitraryLookup;
      const quotaParts = ['数据来源：ipok.io'];
      if (data.upstream) quotaParts.push(`模式：${data.upstream}`);
      if (arb && arb.remaining !== undefined) {
        quotaParts.push(`今日新鲜配额剩余：${arb.remaining}/${arb.limit ?? '-'}`);
      }
      $('ipDetailQuota').textContent = quotaParts.join(' · ');
    }

    window.openIpDetail = async function (itemId, ip, force = false) {
      state.ipDetailCtx = { itemId, ip };
      $('ipDetailBadge').textContent = ip || '--';
      $('quickIpInput').value = ip || '';
      $('ipDetailQuota').textContent = '数据来源：ipok.io';
      $('ipDetailBody').innerHTML = `<div class="empty-state" style="padding:36px">
        <span class="spin" style="font-size:18px;color:var(--accent)">◌</span>
        <p style="margin:10px 0 0">正在查询 ${esc(ip)} 的风控与解锁详情...</p>
      </div>`;
      openModal('ipDetailModal');

      const btn = $('btnRefreshIpDetail');
      btn.disabled = true;
      try {
        const res = await apiCall('ip_detail', 'POST', { itemId, ip, force });
        if (!res.ok) {
          $('ipDetailBody').innerHTML = `<div class="empty-state" style="padding:32px">
            <h3 style="color:var(--err)">查询失败</h3>
            <p>${esc(res.error || '无法连接 IP 情报接口')}</p>
          </div>`;
          return;
        }
        if (res.summary && itemId) {
          const item = state.items.find((x) => x.id === itemId);
          if (item && item.lastResult) {
            item.lastResult.ipokSummary = res.summary;
            renderTable();
          }
        }
        renderIpDetail(res.data || {}, !!res.cached);
      } catch (e) {
        $('ipDetailBody').innerHTML = `<div class="empty-state" style="padding:32px">
          <h3 style="color:var(--err)">请求异常</h3>
          <p>${esc(e?.message || '网络错误')}</p>
        </div>`;
      } finally {
        btn.disabled = false;
      }
    };

    $('btnRefreshIpDetail').addEventListener('click', () => {
      const { itemId, ip } = state.ipDetailCtx;
      if (ip || itemId) openIpDetail(itemId, ip, true);
    });

    $('btnQuickIp').addEventListener('click', () => {
      state.ipDetailCtx = { itemId: '', ip: '' };
      $('ipDetailBadge').textContent = '任意 IP';
      $('quickIpInput').value = '';
      $('ipDetailQuota').textContent = '数据来源：ipok.io';
      $('ipDetailBody').innerHTML = `<div class="empty-state" style="padding:36px">
        <h3>手动查询公网 IP 体检报告</h3>
        <p>在右上角输入框填入任意 IPv4 / IPv6 地址并点击“查询”，即可查看综合风险分、AI 与流媒体解锁评估。</p>
      </div>`;
      openModal('ipDetailModal');
      setTimeout(() => $('quickIpInput').focus(), 50);
    });

    function runQuickIpLookup() {
      const ip = $('quickIpInput').value.trim();
      if (!ip) return toast('请输入要查询的 IP 地址');
      openIpDetail('', ip, false);
    }
    $('btnQuickIpGo').addEventListener('click', runQuickIpLookup);
    $('quickIpInput').addEventListener('keydown', (e) => { if (e.key === 'Enter') runQuickIpLookup(); });

    // ------------------------------------------------------------------------
    // 一键导出可用 VLESS 节点（vless:// 链接 / Base64 订阅 / Clash YAML）
    // ------------------------------------------------------------------------
    function buildVlessUri(it) {
      const hostFmt = (it.host || '').includes(':') && !(it.host || '').startsWith('[') ? `[${it.host}]` : (it.host || '');
      const params = new URLSearchParams();
      params.set('encryption', 'none');
      params.set('security', it.security || 'none');
      params.set('type', it.network || 'tcp');
      if (it.sni) params.set('sni', it.sni);
      if (it.fp && (it.security === 'tls' || it.security === 'reality')) params.set('fp', it.fp);
      if (it.flow) params.set('flow', it.flow);
      if (it.network === 'ws' || it.network === 'httpupgrade' || it.network === 'xhttp') {
        if (it.wsHost) params.set('host', it.wsHost);
        if (it.wsPath) params.set('path', it.wsPath);
      } else if (it.network === 'grpc' && it.grpcServiceName) {
        params.set('serviceName', it.grpcServiceName);
      }
      if (it.security === 'reality') {
        if (it.pbk) params.set('pbk', it.pbk);
        if (it.sid) params.set('sid', it.sid);
        if (it.spx) params.set('spx', it.spx);
      }
      if (it.allowInsecure) params.set('allowInsecure', '1');
      const frag = encodeURIComponent(it.name || `${it.host}:${it.port}`);
      return `vless://${encodeURIComponent(it.uuid || '')}@${hostFmt}:${it.port}?${params.toString()}#${frag}`;
    }

    function buildClashYaml(list) {
      const lines = ['proxies:'];
      for (const it of list) {
        const q = (v) => JSON.stringify(String(v ?? ''));
        lines.push(`  - name: ${q(it.name || `${it.host}:${it.port}`)}`);
        lines.push(`    type: vless`);
        lines.push(`    server: ${q(it.host)}`);
        lines.push(`    port: ${Number(it.port) || 443}`);
        lines.push(`    uuid: ${q(it.uuid)}`);
        lines.push(`    network: ${q(it.network || 'tcp')}`);
        lines.push(`    tls: ${it.security === 'tls' || it.security === 'reality' ? 'true' : 'false'}`);
        if (it.sni) lines.push(`    servername: ${q(it.sni)}`);
        if (it.flow) lines.push(`    flow: ${q(it.flow)}`);
        if (it.fp) lines.push(`    client-fingerprint: ${q(it.fp)}`);
        if (it.allowInsecure) lines.push(`    skip-cert-verify: true`);
        if (it.network === 'ws') {
          lines.push(`    ws-opts:`);
          lines.push(`      path: ${q(it.wsPath || '/')}`);
          if (it.wsHost) {
            lines.push(`      headers:`);
            lines.push(`        Host: ${q(it.wsHost)}`);
          }
        } else if (it.network === 'grpc' && it.grpcServiceName) {
          lines.push(`    grpc-opts:`);
          lines.push(`      grpc-service-name: ${q(it.grpcServiceName)}`);
        }
        if (it.security === 'reality') {
          lines.push(`    reality-opts:`);
          lines.push(`      public-key: ${q(it.pbk || '')}`);
          if (it.sid) lines.push(`      short-id: ${q(it.sid)}`);
        }
      }
      return lines.join('\n');
    }

    window.copyVlessUri = function (id) {
      const it = state.items.find((x) => x.id === id);
      if (!it || it.kind !== 'vless' || !it.uuid) return toast('无法生成该节点链接');
      copyText(buildVlessUri(it), `已复制「${it.name}」的 vless:// 链接`);
    };

    function refreshExportOutput() {
      const scope = $('exportScope').value;
      const fmt = $('exportFormat').value;
      let pool = [];
      if (scope === 'online') pool = state.items.filter((x) => x.kind === 'vless' && x.lastResult?.status === 'online');
      else if (scope === 'filtered') pool = getFilteredItems().filter((x) => x.kind === 'vless');
      else if (scope === 'selected') pool = state.items.filter((x) => x.kind === 'vless' && state.selectedIds.has(x.id));
      else pool = state.items.filter((x) => x.kind === 'vless');

      if ($('exportSortLatency').checked) {
        pool = [...pool].sort((a, b) => {
          const la = a.lastResult?.status === 'online' ? (a.lastResult.latencyMs || 99999) : 999999;
          const lb = b.lastResult?.status === 'online' ? (b.lastResult.latencyMs || 99999) : 999999;
          return la - lb;
        });
      }

      $('exportCountHint').textContent = `共 ${pool.length} 个可导出 VLESS 节点`;
      if (pool.length === 0) {
        $('exportOutput').value = '';
        return;
      }
      if (fmt === 'clash') {
        $('exportOutput').value = buildClashYaml(pool);
      } else {
        const raw = pool.map(buildVlessUri).join('\n');
        if (fmt === 'base64') {
          const bytes = new TextEncoder().encode(raw);
          let bin = '';
          for (const b of bytes) bin += String.fromCharCode(b);
          $('exportOutput').value = btoa(bin);
        } else {
          $('exportOutput').value = raw;
        }
      }
    }

    function openExportModal(defaultScope = 'online') {
      $('exportScope').value = defaultScope;
      refreshExportOutput();
      openModal('exportModal');
    }
    $('btnExportNodes').addEventListener('click', () => openExportModal('online'));
    $('exportScope').addEventListener('change', refreshExportOutput);
    $('exportFormat').addEventListener('change', refreshExportOutput);
    $('exportSortLatency').addEventListener('change', refreshExportOutput);

    $('btnCopyExport').addEventListener('click', () => {
      const val = $('exportOutput').value;
      if (!val) return toast('没有可复制的内容');
      copyText(val, '导出内容已复制到剪贴板');
    });

    $('btnDownloadExport').addEventListener('click', () => {
      const val = $('exportOutput').value;
      if (!val) return toast('没有可下载的内容');
      const fmt = $('exportFormat').value;
      const ext = fmt === 'clash' ? 'yaml' : 'txt';
      const blob = new Blob([val], { type: 'text/plain;charset=utf-8' });
      const a = document.createElement('a');
      a.href = URL.createObjectURL(blob);
      a.download = `netprobe-vless-${fmt}.${ext}`;
      a.click();
      URL.revokeObjectURL(a.href);
    });

    // ------------------------------------------------------------------------
    // 系统设置（4 标签页 · 全 KV 持久化 · 在线路由测试 · 全量备份恢复）
    // ------------------------------------------------------------------------
    function switchSettingsTab(tab) {
      ['network', 'appearance', 'access', 'admin'].forEach((k) => {
        $(`stab-${k}`).classList.toggle('hidden', k !== tab);
      });
      $('settingsTabs').querySelectorAll('.tab-btn').forEach((b) => {
        b.classList.toggle('active', b.dataset.stab === tab);
      });
    }
    $('settingsTabs').addEventListener('click', (e) => {
      const btn = e.target.closest('[data-stab]');
      if (btn) switchSettingsTab(btn.dataset.stab);
    });

    window.openSettingsModal = function (initialTab = 'network') {
      const s = state.settings;
      switchSettingsTab(initialTab);
      $('setSiteTitle').value = s.siteTitle || '';
      $('setSiteSub').value = s.siteSubtitle || '';
      $('setFooterText').value = s.footerText || '';
      $('setDefaultTheme').value = s.defaultTheme || 'system';
      $('setHideEngineBadge').checked = !!s.hideEngineBadge;
      $('setTimeout').value = s.timeoutSec || 8;
      $('setConcurrency').value = s.concurrency || 4;
      $('setExitProvider').value = s.exitCheckProvider || 'auto';
      $('setCustomExitUrl').value = s.customExitUrl || '';
      $('setIpokApiTpl').value = s.ipokApiTemplate || 'https://ipok.io/api/ip?ip={ip}';
      $('setPublicView').checked = !!s.publicView;
      $('setAllowGuestTest').checked = !!s.allowGuestTest;
      $('setMaskEntrance').checked = !!s.maskEntranceForGuest;
      $('setMaskExitIp').checked = !!s.maskExitIpForGuest;
      $('setAutoIpok').checked = !!s.autoIpokOnTest;
      $('setNewUser').value = '';
      $('setNewPass').value = '';

      const isCf = state.engine === 'cf-worker' || state.engine === 'cf-pages';
      $('phpEngineSettings').classList.toggle('hidden', isCf);
      $('phpRelayTokenWrap').classList.toggle('hidden', isCf);
      $('cfRouteSettings').classList.toggle('hidden', !isCf);
      $('cfDohWrap').classList.toggle('hidden', !isCf);
      $('cfCustomDohWrap').classList.toggle('hidden', !isCf);
      $('cfRelaySettings').classList.toggle('hidden', !isCf);
      $('cfRelayTokenWrap').classList.toggle('hidden', !isCf);

      if (isCf) {
        $('setOutboundRoute').value = s.outboundRoute || '';
        $('setForceProxy').checked = !!s.forceProxy;
        $('setDohProvider').value = s.dohProvider || 'auto';
        $('setCustomDohUrl').value = s.customDohUrl || '';
        $('setRelayUrl').value = s.relayUrl || '';
        $('setCfRelayToken').value = s.relayToken || '';
        const resolved = state.capabilities.routeResolvedSample || [];
        $('cfRoutePreview').textContent = state.capabilities.routeConfigured
          ? `ProxyIP 已生效（${state.capabilities.routeSource === 'kv' ? 'KV 后台配置' : '外部配置'} · ${(state.capabilities.routeMode || 'relay').toUpperCase()}）：${resolved.length ? resolved.join(', ') + (state.capabilities.routeTotalCount > resolved.length ? ` 等共 ${state.capabilities.routeTotalCount} 个候选` : '') : '已启用'}`
          : '未配置 ProxyIP / 出站路由（非 CF 普通服务器始终直连；需测试 CF 托管站点/节点时直接在此填入 ProxyIP 或 TXT 域名并保存即可，无需配置任何环境变量）';
      } else {
        $('setXrayPath').value = s.xrayPath || '';
        $('setRelayApiToken').value = s.relayApiToken || '';
      }
      openModal('settingsModal');
    };
    $('btnSettings').addEventListener('click', () => openSettingsModal('network'));

    $('btnTestRoute').addEventListener('click', async () => {
      const routeSpec = $('setOutboundRoute').value.trim();
      if (!routeSpec) return toast('请先输入要测试的 ProxyIP / TXT 域名或代理地址');
      const btn = $('btnTestRoute');
      btn.disabled = true;
      btn.textContent = '解析中...';
      try {
        const res = await apiCall('test_route', 'POST', {
          outboundRoute: routeSpec,
          dohProvider: $('setDohProvider').value,
          customDohUrl: $('setCustomDohUrl').value.trim(),
        });
        if (!res.ok) {
          $('cfRoutePreview').textContent = `解析失败：${res.error || '未知错误'}`;
          return toast(res.error || '解析失败');
        }
        const list = res.entries || [];
        $('cfRoutePreview').textContent = list.length > 0
          ? `ProxyIP 解析成功（模式：${String(res.mode || '').toUpperCase()} · 耗时 ${res.ms}ms · 共 ${list.length} 个候选）：${list.slice(0, 8).join(', ')}${list.length > 8 ? ` ...` : ''}`
          : '未解析到有效 ProxyIP / 出站节点，请检查格式或域名 TXT 记录';
      } finally {
        btn.disabled = false;
        btn.textContent = '测试解析';
      }
    });

    $('btnSaveSettings').addEventListener('click', async () => {
      const payload = {
        siteTitle: $('setSiteTitle').value.trim(),
        siteSubtitle: $('setSiteSub').value.trim(),
        footerText: $('setFooterText').value.trim(),
        defaultTheme: $('setDefaultTheme').value,
        hideEngineBadge: $('setHideEngineBadge').checked,
        timeoutSec: Number($('setTimeout').value) || 8,
        concurrency: Number($('setConcurrency').value) || 4,
        exitCheckProvider: $('setExitProvider').value,
        customExitUrl: $('setCustomExitUrl').value.trim(),
        ipokApiTemplate: $('setIpokApiTpl').value.trim(),
        publicView: $('setPublicView').checked,
        allowGuestTest: $('setAllowGuestTest').checked,
        maskEntranceForGuest: $('setMaskEntrance').checked,
        maskExitIpForGuest: $('setMaskExitIp').checked,
        autoIpokOnTest: $('setAutoIpok').checked,
        newUsername: $('setNewUser').value.trim(),
        newPassword: $('setNewPass').value,
      };
      if (state.engine === 'cf-worker' || state.engine === 'cf-pages') {
        payload.outboundRoute = $('setOutboundRoute').value.trim();
        payload.forceProxy = $('setForceProxy').checked;
        payload.dohProvider = $('setDohProvider').value;
        payload.customDohUrl = $('setCustomDohUrl').value.trim();
        payload.relayUrl = $('setRelayUrl').value.trim();
        payload.relayToken = $('setCfRelayToken').value.trim();
      } else {
        payload.xrayPath = $('setXrayPath').value.trim();
        payload.relayApiToken = $('setRelayApiToken').value.trim();
      }
      const res = await apiCall('save_settings', 'POST', payload);
      if (!res.ok) return toast(res.error || '保存设置失败');
      closeModal('settingsModal');
      toast('设置已保存到持久化存储');
      await loadInit();
    });

    // 全量备份导出 / 导入 / 清空测速结果
    $('btnExportBackup').addEventListener('click', async () => {
      const res = await apiCall('export_backup', 'GET');
      if (!res.ok || !res.backup) return toast(res.error || '导出备份失败');
      const d = new Date();
      const stamp = `${d.getFullYear()}${String(d.getMonth() + 1).padStart(2, '0')}${String(d.getDate()).padStart(2, '0')}`;
      const blob = new Blob([JSON.stringify(res.backup, null, 2)], { type: 'application/json;charset=utf-8' });
      const a = document.createElement('a');
      a.href = URL.createObjectURL(blob);
      a.download = `netprobe-backup-${stamp}.json`;
      a.click();
      URL.revokeObjectURL(a.href);
      toast('完整配置备份 JSON 已下载');
    });

    $('btnImportBackupReplace').addEventListener('click', () => {
      state.backupImportMode = 'replace';
      $('backupFileInput').value = '';
      $('backupFileInput').click();
    });
    $('btnImportBackupMerge').addEventListener('click', () => {
      state.backupImportMode = 'merge';
      $('backupFileInput').value = '';
      $('backupFileInput').click();
    });
    $('backupFileInput').addEventListener('change', async (e) => {
      const file = e.target.files?.[0];
      if (!file) return;
      try {
        const text = await file.text();
        const backup = JSON.parse(text);
        const mode = state.backupImportMode;
        const { confirmed } = await showConfirm({
          title: mode === 'replace' ? '覆盖导入备份' : '合并导入备份',
          message: mode === 'replace'
            ? `将用「${file.name}」覆盖当前全部设置、订阅组和节点列表，是否继续？`
            : `将把「${file.name}」中的设置、订阅组和未重复节点合并到当前面板，是否继续？`,
          confirmText: '确认导入',
          danger: mode === 'replace',
        });
        if (!confirmed) return;
        const res = await apiCall('import_backup', 'POST', { backup, mode });
        if (!res.ok) return toast(res.error || '导入备份失败');
        closeModal('settingsModal');
        toast('备份恢复成功');
        await loadInit();
      } catch {
        toast('无法解析所选 JSON 文件');
      }
    });

    $('btnClearResults').addEventListener('click', async () => {
      const { confirmed } = await showConfirm({
        title: '清空测速结果',
        message: '确认清空所有节点的历史延迟与落地 IP 记录吗？（节点与订阅组配置本身不会被删除）',
        confirmText: '确认清空',
        danger: true,
      });
      if (!confirmed) return;
      const res = await apiCall('clear_results', 'POST');
      if (!res.ok) return toast(res.error || '清空失败');
      applyAuthoritativeState(res);
      toast('已清空全部测速与历史记录');
    });

    // 键盘 Escape & 点击遮罩关闭弹窗
    document.addEventListener('keydown', (e) => {
      if (e.key !== 'Escape') return;
      if (!$('confirmModal').classList.contains('hidden')) {
        $('btnConfirmCancel').click();
        return;
      }
      ['exportModal', 'ipDetailModal', 'subsModal', 'settingsModal', 'vlessModal', 'serverModal', 'loginModal']
        .forEach((id) => closeModal(id));
    });
    document.querySelectorAll('.modal-backdrop').forEach((el) => {
      if (el.id === 'confirmModal') return;
      el.addEventListener('click', (e) => {
        if (e.target === el) closeModal(el.id);
      });
    });

    // 启动
    applyTheme('system');
    loadInit();
  </script>
</body>
</html>
