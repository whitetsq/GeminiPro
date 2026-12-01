# GeminiPro

轻量级本地代码库与 CLI 的 **MCP Streamable HTTP (2025-03-26)** 桥接控制台，让网页版 Gemini 直接安全地读写本地代码、应用精准补丁、查看 Git Diff 并执行受控终端命令。

## 核心特性

- **双模式接入，开箱即用**
  - **本地直连（独立隧道）**：单文件零依赖脚本 `geminipro.mjs`，本地启动 Streamable HTTP 服务并自动拉起 `cloudflared` 临时 HTTPS 隧道，无需部署任何服务器。
  - **云端 WebSocket 中继**：将控制台部署至 Cloud Run / Railway / 任意 VPS 后，本机 CLI 通过出站 WebSocket 接入，无需本地安装隧道工具。
- **单文件零依赖本地 CLI**：仅依赖 Node.js 20+ 原生标准库，无需 `npm install`，源码可在控制台一键预览审计。
- **10 个开箱即用的 MCP 工具**：覆盖目录概览、文件读取、代码搜索、文件写入、精准补丁（CRLF 兼容）、Git 状态与 Diff、受控终端命令与任务计划持久化。
- **实时控制台与自检工具**：实时监控调用流、查看红绿 Unified Diff、一键执行 MCP 协议全链路自检（含内置演练沙箱）。
- **多层纵深安全边界**：256-bit 加密随机令牌、支持仅 Header 鉴权（`--bearer-only`）、严格目录隔离与悬空符号链接拦截、敏感文件默认屏蔽、三档终端执行模式与一键令牌轮换。

## 架构概览

```text
模式 1：本地直连（独立隧道）
  网页版 Gemini ──(HTTPS Streamable HTTP)──▶ cloudflared ──▶ 127.0.0.1:3847 (geminipro.mjs) ──▶ 本地工作区

模式 2：云端 WebSocket 中继
  网页版 Gemini ──(HTTPS POST /mcp)──▶ GeminiPro Server ◀──(出站 WSS /ws/agent)── geminipro.mjs ──▶ 本地工作区
                                            │
                                            └── Web 控制台（实时日志 / Diff / 策略 / MCP 自检台）
```

## 快速开始

### 环境要求

- Node.js `>= 20.0.0`（使用云端 WebSocket 中继模式建议 Node.js `>= 22`，具备原生全局 `WebSocket`）
- 可选：`cloudflared`（仅「本地直连」自动拉起公网临时隧道时需要）

### 1. 启动控制台

```bash
npm install
npm run dev
```

打开浏览器访问 `http://localhost:3000`，在「快速接入」页面点击 **下载 `geminipro.mjs`**。

### 2. 本地直连（推荐，零部署）

在你的目标代码仓库根目录执行：

```bash
# 标准开发模式（默认：文件可读写 + 命令白名单 + 仅 Header 鉴权）
node geminipro.mjs --dir . --bearer-only

# 只读审阅模式（禁止一切写入与终端命令）
node geminipro.mjs --dir . --read-only --no-bash --bearer-only

# 自由本地 CLI 模式（在工作区目录内允许完整终端命令）
node geminipro.mjs --dir . --allow-all-cli --bearer-only
```

终端启动后会打印临时公网地址与一次性 256-bit Bearer 令牌。在网页版 Gemini 打开「连接到 MCP 服务器」，填入地址与请求头即可开始协作；按 `Ctrl+C` 停止脚本后，隧道与令牌立即失效。

### 3. 云端 WebSocket 中继模式

将本项目部署至公网 HTTPS 服务（如 Cloud Run / VPS）：

```bash
npm run build
GEMINIPRO_ADMIN_PASSCODE="your-strong-passcode" npm start
```

然后在本地项目目录运行控制台生成的命令：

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
| `git_status` | 只读 | 查看当前 Git 分支与工作区变更状态 |
| `git_diff` | 只读 | 查看未暂存或已暂存（`staged: true`）的 Git Diff |
| `run_command` | CLI | 在工作区根目录执行本地命令（支持关闭 / 白名单 / 自由 CLI 三档策略与超时控制） |
| `manage_plan` | 读写 | 读写 `.geminipro/plan.md`，用于跨长对话保留任务进度与交接清单 |

## CLI 参数说明

```text
node geminipro.mjs [options]

  --dir <path>         授权工作区根目录（默认：当前目录）
  --port <port>        本地直连服务端口（默认：3847，冲突时自动递增）
  --token <token>      自定义访问令牌（默认：每次启动随机生成 256-bit 令牌）
  --relay <wss-url>    启用云端 WebSocket 中继模式
  --no-tunnel          本地直连模式下不自动启动 cloudflared
  --read-only          只读模式（拦截 write_file / apply_patch / 计划写入）
  --no-bash            禁用 run_command
  --allow-all-cli      放开工作区内的完整本地 CLI 命令执行
  --bearer-only        仅接受 Authorization: Bearer <token>，拒绝 URL 路径令牌
  -v, --version        显示版本号
  -h, --help           显示帮助信息
```

## 安全机制

- **令牌与鉴权**：默认每次启动生成 256-bit 随机令牌并采用恒定时间比对（`timingSafeEqual`）；推荐使用 `Authorization: Bearer` 请求头（`--bearer-only`）避免令牌落入 URL 与代理日志。
- **目录与符号链接隔离**：所有文件操作先做 `path.resolve` 边界检查，再通过 `lstatSync` + `realpathSync` 验证，阻断 `../` 路径穿越、符号链接逃逸与悬空符号链接写入。
- **敏感文件默认屏蔽**：默认拦截 `.env`、`.env.*`、`*.pem`、`*.key`、`.git/config`、`id_rsa*`、`id_ed25519*`，可在控制台动态扩展。
- **命令执行保护**：默认白名单模式直接 `spawn(..., { shell: false })` 并拦截未加引号的 Shell 拼接符（`&&`、`|`、`;`、重定向与 `$(...)`），同时支持一键关闭终端或开启控制台口令锁。

## 验证与测试

```bash
# 类型检查
npm run lint

# 生产构建
npm run build

# 运行完整自动化单元测试与端到端测试（本地直连 + 云端中继 + 安全沙箱）
npm test
```

## License

[MIT](./LICENSE)
