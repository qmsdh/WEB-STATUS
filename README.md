# NetProbe — 零环境变量 · 单文件服务器 & VLESS 节点连通性与真实落地 IP 检测面板

**NetProbe** 是一款面向个人与团队的**零依赖、单文件在线连通性与落地 IP（Exit IP）检测面板**。支持 **Cloudflare Pages（默认推荐）**、**Cloudflare Workers** 与 **单文件 PHP** 三种部署形态，打开网页即可一键批量测速、探测真实落地 IP、管理订阅组并对接 `ipok.io` 进行 IP 纯净度与流媒体/AI 解锁体检。

---

## ✨ 为什么选择 NetProbe（核心优势）

- **零环境变量，后台可视化全 KV 配置**
  - Cloudflare 端**无需配置任何环境变量或 Secret**，只需要绑定一个 `PROBE_KV` 命名空间即可上线。
  - 管理员账号密码、ProxyIP、DoH 上游、检测并发数、超时时间、落地 IP 接口、站点名称/主题/页脚全部持久化存储在 KV 中，登录后台随时修改、实时生效，彻底告别改个配置就要重新部署的烦恼。
- **单文件零依赖，真正做到 1 分钟部署**
  - 无需 Node.js 编译打包、无需数据库、无需常驻探针客户端，上传单个文件即可运行；打开面板点击 **「一键全部测试」**，前端并发池自动逐个完成检测。
- **一键导入 & 实测主流客户端与订阅链接**
  - 原生解析 **Clash / Clash Meta (Mihomo) YAML**（支持块级与行内格式）、**v2rayN / V2rayNG / Nekoray / Hiddify** 标准 `vless://`、**Shadowrocket（小火箭）** Base64 变体、**Base64 订阅文本**与**远程订阅链接 URL**。
  - 内置 **订阅组管理**，支持按订阅组筛选、单个或一键全部刷新订阅（刷新时自动保留未变动节点的历史测速与趋势记录）。
- **全面兼容各类 EdgeTunnel ProxyIP（后台直接填）**
  - 在后台 **「设置 -> 检测与 ProxyIP 路由」** 直接粘贴即可生效，完整兼容所有常见格式：
    - **DNS TXT 域名**（自动通过 DoH 查询 TXT 记录，并对无端口 IP 自动补全 `:443`，缓存并随机轮询）
    - **单地址 / 多地址池**（`1.2.3.4:443`、逗号或换行分隔池、`[IPv6]:443`）
    - **`.tp<端口>` 泛解析域名**（如 `xxx.tp8443.domain` 自动识别目标端口）
    - **正向代理**（`socks5://user:pass@ip:port`、`http://user:pass@ip:port`）
  - **智能分流 + 纯 JS TLS 1.3 自定义 SNI**：测试普通非 CF 服务器始终直连；仅当目标属于 Cloudflare 网络（内置 CF 官方 IPv4/IPv6 CIDR 与 `.workers.dev` / `.pages.dev` 识别）或直连被拦截时才走 ProxyIP，并通过内置纯 WebCrypto RFC 8446 TLS 1.3 客户端携带真实域名 SNI 发起握手；后台还提供 **「测试解析」** 按钮实时验证解析结果。
- **真实落地 IP 隧道实测 + `ipok.io` 深度体检**
  - 内置零依赖 **VLESS v0 客户端 + RFC 6455 WebSocket + Chunked HTTP 解析**，对 `VLESS + TCP / WS / HTTPUpgrade (TLS/None)` 节点直接穿过隧道查询落地 IP，100% 实测真实落地，绝不拿入口 IP 冒充。
  - 对接 **`ipok.io`** 查看综合风险分、纯净度评级、原生/广播/机房/家宽属性、共享人数估算、黑名单状态、**AI 服务（ChatGPT / Claude / Gemini）**与**流媒体（Netflix / YouTube / Spotify / TikTok）**解锁评估，并支持顶栏 **「查 IP」** 随时查询任意公网 IPv4/IPv6。
- **开箱即用的实用运维功能**
  - **一键导出节点**：按延迟排序将「仅在线 / 当前筛选 / 已勾选 / 全部 VLESS 节点」导出为 `vless://` 链接列表、Base64 订阅或 Clash / Mihomo YAML（支持复制与下载），列表行内也支持单节点一键复制。
  - **近 8 次检测趋势（Sparkline）**：每个节点自动展示最近 8 次在线状态、延迟柱状图与在线率 `%`。
  - **多维筛选与一键维护**：顶部展示**独立落地 IP 数**，支持按**国家/地区筛选**、按**风控分排序**、**一键清理离线节点**、**一键去重**、多选批量测试与批量删除（CF 端内置 `_rev` 修订缓存，彻底解决 KV 最终一致性导致的删除回滚问题）。
  - **一键完整备份与恢复**：后台支持导出完整 JSON（含全部节点、订阅组与系统配置），随时覆盖或合并恢复。
  - **权限隔离与隐私保护**：支持公开查看/游客一键测试开关、隐藏入口地址与落地 IP 后两段；未登录访客接口严格脱敏 `UUID`、`PublicKey`、`ShortId`、`ProxyIP`、订阅 URL 等全部敏感字段。

---

## 🚀 部署教程

> 默认推荐使用 **Cloudflare Pages**（绑定自定义域名方便、支持 GitHub 仓库自动部署或网页直接上传）；其次推荐 **Cloudflare Worker** 或 **单文件 PHP**。点击下方任意方式展开完整步骤：

<details>
<summary><strong>方式一：Cloudflare Pages 部署（默认推荐 ⭐ · 零环境变量）</strong></summary>

#### 方法 A：通过 GitHub 仓库一键连接部署（推荐）
1. Fork 本仓库到你自己的 GitHub 账号。
2. 登录 Cloudflare Dashboard，进入 **Workers & Pages -> KV**，创建一个 KV 命名空间（例如 `netprobe-kv`）。
3. 进入 **Workers & Pages -> 创建 -> Pages -> 连接到 Git**，选择你 Fork 后的仓库：
   - **构建命令（Build command）**：留空
   - **构建输出目录（Build output directory）**：填写 **`cf-pages`**
   - 点击 **保存并部署**。
4. 进入该 Pages 项目的 **设置（Settings） -> 绑定（Bindings） -> 添加 -> KV 命名空间**：
   - **变量名称（Variable name）**：必须填写 **`PROBE_KV`**（全大写）
   - **KV 命名空间**：选择刚才创建的 `netprobe-kv`
   - 保存后在 **部署（Deployments）** 中点击最近一次部署右侧的 **重试部署（Retry deployment）** 使 KV 绑定生效。
5. 打开你的 Pages 域名 -> 点击右上角 **「管理员登录」**（默认账号 `admin`，默认密码 `admin123`）：
   - 在 **「设置 -> 账号与备份」** 中立即修改管理员用户名和密码。
   - 在 **「设置 -> 检测与 ProxyIP 路由」** 中填入你的 ProxyIP（如 TXT 域名、`IP:端口` 等），点击 **「测试解析」** 验证后保存即可！

#### 方法 B：网页直接上传（Direct Upload，无需 Git）
1. 下载本仓库中的 [`cf-pages/_worker.js`](cf-pages/_worker.js) 放入一个空文件夹。
2. 进入 Cloudflare Dashboard -> **Workers & Pages -> 创建 -> Pages -> 上传资产（Direct Upload）**，拖入该文件夹并部署。
3. 在项目 **设置 -> 绑定** 中添加 KV 命名空间 **`PROBE_KV`**，重新部署一次即可使用。

#### 方法 C：Wrangler CLI 部署
```bash
cd cf-pages
# 修改 wrangler.toml 中的 kv_namespaces id 为你的 KV ID 后执行：
npx wrangler pages deploy . --project-name netprobe
```

</details>

<details>
<summary><strong>方式二：Cloudflare Worker 部署（零环境变量）</strong></summary>

> [`cf-worker/worker.js`](cf-worker/worker.js) 与 [`cf-pages/_worker.js`](cf-pages/_worker.js) 代码完全一致，可直接使用同一套 KV 数据。

#### 方法 A：Dashboard 网页粘贴源码（最快捷）
1. 进入 Cloudflare Dashboard -> **Workers & Pages -> KV**，创建一个 KV 命名空间（例如 `netprobe-kv`）。
2. 进入 **Workers & Pages -> 创建 -> 创建 Worker**，点击部署后进入 **编辑代码（Edit Code）**。
3. 将 [`cf-worker/worker.js`](cf-worker/worker.js) 的全部源码复制粘贴覆盖原代码，点击 **部署（Deploy）**。
4. 回到该 Worker 的 **设置 -> 绑定 -> 添加 -> KV 命名空间**：
   - **变量名称**：**`PROBE_KV`**
   - **KV 命名空间**：选择 `netprobe-kv`
5. 访问你的 Worker 域名（国内访问建议在 **设置 -> 域和路由** 中绑定自定义域名），使用默认账号 `admin` / `admin123` 登录后台，在 **「设置」** 中修改密码并填写 ProxyIP 即可。

#### 方法 B：Wrangler CLI 部署
```bash
cd cf-worker
# 修改 wrangler.toml 中的 kv_namespaces id 为你的 KV ID 后直接部署（无需配置任何 vars / secrets）：
npx wrangler deploy
```

</details>

<details>
<summary><strong>方式三：单文件 PHP 部署（虚拟主机 / VPS / 宝塔 / 1Panel）</strong></summary>

1. 将 [`php/index.php`](php/index.php) 上传到任意支持 **PHP 7.4+ / 8.x** 的 Web 目录（Nginx / Apache / Caddy / 宝塔 / 1Panel / 虚拟主机均可），确保当前目录具有写入权限。
2. 浏览器访问 `https://你的域名/index.php`。
3. 点击右上角 **「管理员登录」**，默认账号 `admin`、密码 `admin123`，首次登录后请立即在 **「设置 -> 账号与备份」** 修改密码。
4. 所有节点、订阅组与系统配置会自动保存在同目录的 `probe_data.php`（文件首行内置 `<?php http_response_code(403); exit; ?>` 防直链下载保护）。
5. **（可选增强）实测 VLESS + Reality / gRPC / Vision / XHTTP 真实落地 IP**：
   - 将对应系统架构的 `xray` 或 `sing-box` 单文件二进制放到 `index.php` 同目录（或 `/usr/local/bin/`）并赋予执行权限 `chmod +x xray`，面板会自动探测并在检测时按需拉起临时本地通道实测，测完立即回收进程。
   - **联动 CF Pages / Worker**：在 PHP 端 **「设置 -> 检测与 ProxyIP 路由」** 中设置「外部中继 API Token」，再在 CF Pages / Worker 端填入你的 `https://你的域名/index.php?api=test` 与同一 Token，即可让 CF 端自动把 Reality / gRPC 节点转发给 PHP 端实测真实落地 IP。

</details>

---

## 📦 项目目录结构

```text
.
├── cf-pages/
│   ├── _worker.js       # Cloudflare Pages Advanced Mode 单文件核心（推荐部署）
│   └── wrangler.toml    # Pages Wrangler 极简配置（仅绑定 PROBE_KV，零环境变量）
├── cf-worker/
│   ├── worker.js        # Cloudflare Worker 单文件核心（与 _worker.js 完全同步）
│   └── wrangler.toml    # Worker Wrangler 极简配置（仅绑定 PROBE_KV，零环境变量）
├── php/
│   └── index.php        # 单文件 PHP 完整实现（无外部依赖，内置防下载本地存储）
└── README.md
```

---

## 🛠️ 后台设置速览（全量持久化）

登录后点击顶部 **「设置」**，共 4 个标签页覆盖所有可自定义项：

| 标签页 | 可配置项 |
| --- | --- |
| **检测与 ProxyIP 路由** | 单节点超时（3-20s）、并发池大小（1-8）、落地 IP 探测源（`ip-api` / `ipify` / `cf-trace` / 自定义 HTTP URL）、`ipok.io` API 模板、自动体检开关、**ProxyIP / 出站路由**（带实时「测试解析」）、DoH 上游（自动 / Cloudflare / Google / 自定义）、外部 Reality/gRPC 中继 |
| **站点与外观** | 自定义站点标题、副标题、页脚文案、默认主题（跟随系统 / 浅色 / 深色）、隐藏引擎标识徽章 |
| **权限与隐私** | 允许未登录访客查看、允许游客一键测试、游客隐藏入口地址、游客隐藏落地 IP 后两段 |
| **账号与备份** | 直接修改管理员用户名与密码、清空全部测速与历史记录、一键导出/导入完整 JSON 备份（支持覆盖或合并模式） |

---

## 🔍 落地 IP 检测原理说明

| 节点 / 协议类型 | Cloudflare Pages / Worker | 单文件 PHP |
| --- | --- | --- |
| **普通服务器 (TCP / HTTP / HTTPS / IP URL)** | 直连检测；CF 托管站点自动智能分流走 ProxyIP + 纯 JS TLS 1.3 自定义 SNI | 原生 Socket / HTTP(S) 直连检测 |
| **VLESS + TCP / WS / HTTPUpgrade (TLS / None)** | 内置原生 VLESS v0 + WebSocket + TLS 1.3 客户端直连隧道，100% 实测真实落地 IP | 内置纯 PHP VLESS v0 + WebSocket 客户端直连隧道，100% 实测真实落地 IP |
| **VLESS + Reality / gRPC / Vision / XHTTP** | 支持在后台配置 PHP 中继自动转发实测；无中继时降级为端口握手并明确标注 `仅入口握手` | 放入 `xray` / `sing-box` 二进制即可自动实测真实落地 IP；否则标注 `仅入口握手` |

---

## 📄 开源与安全提示

- 首次部署后请务必在后台 **「设置 -> 账号与备份」** 中修改默认密码 `admin123`。
- 未登录访客仅可看到经过脱敏后的展示信息，所有节点凭证（`UUID`、`PublicKey`、`ShortId`）、订阅链接、ProxyIP 配置与备份接口均受管理员会话保护。
- 欢迎提交 Issue / PR 一起完善更多协议与实用工具。
