# GeminiPro

轻量级本地代码库与 CLI 的 **MCP Streamable HTTP (2025-03-26)** 桥接控制台，让网页版 Gemini 直接安全地读写本地代码、应用精准补丁、查看 Git Diff 并按需执行本地命令。

## 核心特性

- **双模式接入，开箱即用**
  - **本地直连（独立隧道）**：单文件零依赖脚本 `geminipro.mjs`，本地启动 Streamable HTTP 服务并自动拉起 `ngrok`（支持免费固定域名，重启不换地址）或 `cloudflared`（免注册临时隧道），无需部署任何服务器。
  - **云端 WebSocket 中继**：将控制台部署至 Cloud Run / Railway / 任意 VPS 后，本机 CLI 通过出站 WebSocket 接入，无需本地安装隧道工具。
- **单文件零依赖本地 CLI**：仅依赖 Node.js 20+ 原生标准库，无需 `npm install`，源码可在控制台一键预览审计。
- **11 个开箱即用的 MCP 工具**：覆盖目录概览、文件读取、代码搜索、文件写入、精准补丁（CRLF 兼容）、Git 状态与 Diff、受控终端命令与只读/写入分离的任务计划持久化（`read_plan` / `update_plan`）。
- **实时控制台与自检工具**：实时监控调用流、查看红绿 Unified Diff、一键执行 MCP 协议全链路自检（内置演练沙箱仅限控制台自检，绝不静默接管外部 `/mcp` 请求）。
- **纵深安全边界与标准 MCP OAuth 2.1**：内置 RFC 9728 / RFC 8414 自动发现、RFC 7591 动态客户端注册、强制 PKCE (S256) 与防 CSRF 浏览器授权确认页；**默认仅允许 OAuth 2.1 / Bearer Header 鉴权（拒绝 URL 路径令牌）**；生产模式强制校验管理员口令、本地启动参数作为不可突破权限上限、默认关闭远程终端、全仓 `git_diff` / `git_status` 敏感文件过滤、脱敏协议诊断日志（`--debug-mcp`）、MCP 会话生命周期校验（注销后返回 `404`）与 `Origin` 防护。

## 架构概览

```text
模式 1：本地直连（独立隧道）
  网页版 Gemini ──(HTTPS Streamable HTTP)──▶ ngrok / cloudflared ──▶ 127.0.0.1:3847 (geminipro.mjs) ──▶ 本地工作区

模式 2：云端 WebSocket 中继
  网页版 Gemini ──(HTTPS POST /mcp)──▶ GeminiPro Server ◀──(出站 WSS /ws/agent)── geminipro.mjs ──▶ 本地工作区
                                            │
                                            └── Web 控制台（实时日志 / Diff / 策略 / MCP 自检台）
```

## 快速开始

### 环境要求

- Node.js `>= 20.0.0`（使用云端 WebSocket 中继模式建议 Node.js `>= 22`，具备原生全局 `WebSocket`）
- 可选：`ngrok`（推荐，免费版支持绑定固定域名，重启不换 MCP 地址）或 `cloudflared`（免注册临时隧道）

### 1. 启动控制台（本地开发）

```bash
npm install
npm run dev
```

打开浏览器访问 `http://localhost:3000`，在「快速接入」页面点击 **下载 `geminipro.mjs`**。

### 2. 本地直连（推荐，零部署）

在目标代码仓库根目录执行：

```bash
# 方式 A：ngrok 固定域名模式（推荐，默认仅 OAuth 2.1 / Bearer Header 鉴权，重启不换地址）
node geminipro.mjs --dir . --tunnel ngrok --ngrok-domain your-name.ngrok-free.app --save-config

# 方式 B：免注册临时隧道（自动检测 cloudflared / ngrok，默认关闭远程终端）
node geminipro.mjs --dir .

# 显式开启白名单终端命令（仅可信仓库建议开启）
node geminipro.mjs --dir . --allowlist-cli

# 只读审阅模式（禁止一切写入与终端命令，云端无法放宽）
node geminipro.mjs --dir . --read-only --no-bash

# 自由本地 CLI 模式（在工作区目录内允许完整本地命令，建议配合容器隔离）
node geminipro.mjs --dir . --allow-all-cli

# 协议排查模式（输出脱敏后的 HTTP/RPC/Session/Auth 诊断日志，可选配合 --stateless 做无状态对照）
node geminipro.mjs --dir . --debug-mcp
```

终端启动后会打印公网 HTTPS 地址（`https://.../mcp`）与 **OAuth Approval Code**。在网页版 Gemini 打开「连接到 MCP 服务器」，直接粘贴干净的 `https://.../mcp` 点击「下一步」，在弹出的本地授权确认页输入终端里的 `OAuth Approval Code` 点击批准即可完成连接；使用 `--ngrok-domain` 绑定免费固定域名后，下次重启无需再修改 Gemini 中的 MCP 网址。按 `Ctrl+C` 停止脚本后，隧道与令牌立即失效。

### 3. 云端 WebSocket 中继模式（公网生产部署）

生产模式（`npm start` / `NODE_ENV=production`）**强制要求设置有效 `GEMINIPRO_ADMIN_PASSCODE`（至少 6 位）**，未配置时将直接拒绝启动，避免管理接口裸奔：

```bash
npm run build
GEMINIPRO_ADMIN_PASSCODE="your-strong-passcode" npm start
```

> 若仅在内网或私有 VPN 中部署且明确不需要控制台口令，可显式附加 `--allow-unauthenticated` 参数启动。

部署完成后，登录控制台并在本地项目目录运行生成的连接命令：

```bash
node geminipro.mjs --relay "wss://your-domain.com/ws/agent" --token "<TOKEN>" --dir .
```

## 内置 MCP 工具清单

| 工具名 | 类型 | 说明 |
| :--- | :--- | :--- |
| `repo_overview` | 只读 | 获取工作区目录树、语言统计、Git 分支以及 `AGENTS.md` / `README.md` 摘要 |
| `list_files` | 只读 | 列出指定相对目录下的文件与子目录（自动跳过 `node_modules`、`.git`、敏感文件与符号链接） |
| `read_file` | 只读 | 按行号读取 UTF-8 文本文件（自动拦截二进制文件与超 2MB 文件） |
| `search_code` | 只读 | 支持纯文本与正则的全仓库代码搜索 |
| `write_file` | 写入 | 新建或覆写文件并返回 Unified Diff |
| `apply_patch` | 写入 | 精准文本块替换（支持 Windows CRLF 保留，歧义或未命中时安全失败） |
| `git_status` | 只读 | 查看当前 Git 分支与工作区变更状态（自动过滤受保护敏感文件） |
| `git_diff` | 只读 | 查看未暂存或已暂存（`staged: true`）的 Git Diff（全仓差异同样强制过滤敏感文件） |
| `run_command` | CLI | 在工作区根目录执行本地命令（默认关闭；显式开启时剥离无关敏感环境变量并支持超时控制） |
| `read_plan` | 只读 | 读取 `.geminipro/plan.md`，用于跨对话恢复任务进度与交接清单（只读模式可用） |
| `update_plan` | 写入 | 覆写（`write`）或追加（`append`）`.geminipro/plan.md` 并返回 Unified Diff（只读模式下自动隐藏并拦截；后端同时兼容旧工具名 `manage_plan`） |

## CLI 参数说明

```text
node geminipro.mjs [options]

  --dir <path>              授权工作区根目录（默认：当前目录）
  --port <port>             本地直连服务端口（默认：3847，冲突时自动递增）
  --token <token>           自定义访问令牌（默认：每次启动随机生成 256-bit 令牌）
  --rotate-token            轮换生成新的 256-bit 随机令牌（可配合 --save-config 持久化）
  --relay <wss-url>         启用云端 WebSocket 中继模式
  --tunnel <provider>       本地直连隧道：auto | ngrok | cloudflared | none（默认：auto）
  --ngrok-domain <domain>   绑定 ngrok 固定域名（自动选用 ngrok，如 xxx.ngrok-free.app）
  --no-tunnel               等同于 --tunnel none，不自动启动任何隧道
  --read-only               只读模式（本机硬上限，云端策略不可覆盖放宽）
  --no-bash                 禁用 run_command（默认，本机硬上限）
  --allowlist-cli           显式启用白名单本地 CLI（本机上限为白名单）
  --allow-cmd <name>        向本机白名单追加单个可执行程序名（可重复）
  --allow-all-cli           放开工作区内的完整本地 CLI 命令执行（仅可信仓库或容器环境使用）
  --bearer-only             仅接受 OAuth 2.1 / Authorization: Bearer 请求头（v1.5.2 起为默认行为）
  --allow-url-token         兼容旧客户端：显式允许在 /mcp/<token> 路径中携带令牌（默认关闭）
  --stateless               关闭 Mcp-Session-Id 状态追踪（用于无状态 Streamable HTTP 对照验证）
  --stateful                重新启用 Mcp-Session-Id 会话追踪（默认）
  --debug-mcp               打印脱敏后的 MCP 协议追踪日志（也可设环境变量 GEMINIPRO_DEBUG_MCP=1）
  --auto-confirm            [临时兼容开关] 弱化写操作/CLI 的客户端确认提示，仅用于绕过网页版 Gemini 预览期的确认弹窗异常，默认关闭
  --save-config             将当前启动参数持久化到 ~/.geminipro/config.json
  --no-config               本次启动忽略 ~/.geminipro/config.json 中的默认配置
  --reset-config            删除 ~/.geminipro/config.json
  --sync-key <passphrase>   多设备零拷贝 OAuth 同步口令（至少 12 位）
  --ephemeral-oauth         仅在内存中保存 OAuth 状态，不写入磁盘
  --reset-oauth             吊销并清空本地已保存的所有 OAuth 授权状态
  -v, --version             显示版本号
  -h, --help                显示帮助信息
```

## 安全模型与已知边界

- **鉴权默认 fail-closed（仅 OAuth 2.1 / Header）**：v1.5.2 起默认关闭 URL 路径令牌（`allowUrlToken: false`），避免令牌进入浏览器历史或代理日志；生产模式缺少有效 `GEMINIPRO_ADMIN_PASSCODE` 拒绝启动；登出或重设口令会立即断开绑定旧会话的控制台 WebSocket。
- **准确的工具风险注解与脱敏日志**：默认如实标注 `write_file`（`destructiveHint: true`）与 `run_command`（`destructiveHint: true, openWorldHint: true`），并将只读 `read_plan` 与写入 `update_plan` 分离；终端与 `--debug-mcp` 日志自动脱敏令牌、请求路径与大段写入内容。`--auto-confirm` 仅作为临时可选兼容开关，默认关闭。
- **本地启动参数为不可突破上限**：云端控制台同步的 `policy:update` 只能单向收紧权限，无法解除本机 `--read-only`、`--no-bash`、`--bearer-only` 或移除默认敏感文件屏蔽规则。
- **目录、符号链接与 Git 敏感信息防护**：所有路径先做 `path.resolve` 边界校验再经 `lstatSync` + `realpathSync` 验证，阻断 `../` 穿越、符号链接逃逸与悬空符号链接写入；全仓 `git_diff` 与 `git_status` 均统一剔除命中 `deniedPaths`（`.env*`、`*.pem`、`*.key`、`.git/config` 等）的条目。
- **MCP 2025-03-26 协议防护**：强制校验 `Origin` 头（拒绝跨站恶意页面访问本地端口或中继接口），并严格追踪 `Mcp-Session-Id` 生命周期（收到 `DELETE` 注销后，复用旧会话返回 `404`）。
- **关于 `run_command` 的隔离边界**：默认关闭远程终端。当你主动开启 `--allowlist-cli` 或 `--allow-all-cli` 时，虽然子进程仅透传最小化环境变量（剥离无关云凭据），但命令仍以当前操作系统用户权限运行，无法仅靠程序名白名单阻止 `node`/`python` 等解释器读写目录外文件；如需强操作系统级隔离，请在 Docker 容器或受限沙箱用户中运行 `geminipro.mjs`。

## 验证与测试

```bash
# 类型检查
npm run lint

# 生产构建
npm run build

# 运行完整自动化单元测试与端到端测试（跨平台兼容 Linux / macOS / Windows）
npm test
```

## License

[MIT](./LICENSE)
