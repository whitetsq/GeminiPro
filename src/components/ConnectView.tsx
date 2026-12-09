import { useState } from 'react';
import {
  Check,
  Code2,
  Copy,
  Download,
  ExternalLink,
  FolderGit2,
  Power,
  ShieldAlert,
  Terminal,
  X,
} from 'lucide-react';
import type { BridgeMode, BridgeStateSnapshot } from '../shared/types.ts';

interface ConnectViewProps {
  state: BridgeStateSnapshot;
  onCopyText: (label: string, text: string) => void;
  onDownloadCli: () => Promise<void>;
  onPreviewCli: () => Promise<string>;
  onDisconnectAgent: () => Promise<void>;
  onNavigate: (tab: 'connect' | 'monitor' | 'inspector' | 'policy') => void;
}

type CliProfile = 'readonly-default' | 'allow-write' | 'allowlist' | 'free-cli';
type LocalTunnelProvider = 'ngrok' | 'cloudflare';

export function ConnectView({
  state,
  onCopyText,
  onDownloadCli,
  onPreviewCli,
  onDisconnectAgent,
  onNavigate,
}: ConnectViewProps) {
  const [mode, setMode] = useState<BridgeMode>('local-direct');
  const [cliProfile, setCliProfile] = useState<CliProfile>('readonly-default');
  const [tunnelProvider, setTunnelProvider] = useState<LocalTunnelProvider>('ngrok');
  const [ngrokDomain, setNgrokDomain] = useState('');
  const [syncKey, setSyncKey] = useState('');
  const [authStyle, setAuthStyle] = useState<'header' | 'url'>('header');
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [downloading, setDownloading] = useState(false);
  const [sourcePreview, setSourcePreview] = useState<string | null>(null);
  const [loadingPreview, setLoadingPreview] = useState(false);
  const [disconnecting, setDisconnecting] = useState(false);

  const profileFlags =
    cliProfile === 'allow-write'
      ? ' --allow-write'
      : cliProfile === 'allowlist'
        ? ' --allow-write --allowlist-cli'
        : cliProfile === 'free-cli'
          ? ' --allow-write --allow-all-cli'
          : '';

  const urlTokenFlag = authStyle === 'url' ? ' --allow-url-token' : '';
  const cleanNgrokDomain = ngrokDomain
    .trim()
    .replace(/^https?:\/\//i, '')
    .replace(/\/+$/, '')
    .replace(/[^a-zA-Z0-9.-]/g, '');

  const tunnelFlags =
    tunnelProvider === 'ngrok'
      ? cleanNgrokDomain
        ? ` --tunnel ngrok --ngrok-domain ${cleanNgrokDomain}`
        : ' --tunnel ngrok'
      : ' --tunnel cloudflare';

  const cleanSyncKey = syncKey.trim().replace(/[\r\n"'`$\\]/g, '');
  const syncKeyFlag = mode === 'local-direct' && cleanSyncKey.length >= 12 ? ` --sync-key "${cleanSyncKey}"` : '';
  const saveConfigFlag = mode === 'local-direct' && (cleanNgrokDomain || cleanSyncKey.length >= 12) ? ' --save-config' : '';

  const startCommand =
    mode === 'local-direct'
      ? `node geminipro.mjs serve --dir .${tunnelFlags}${syncKeyFlag}${profileFlags}${urlTokenFlag}${saveConfigFlag}`
      : `node geminipro.mjs connect --relay "${state.wsAgentUrl}" --token "${state.token}" --dir .${profileFlags}`;

  const handleCopy = (id: string, label: string, text: string) => {
    onCopyText(label, text);
    setCopiedId(id);
    window.setTimeout(() => {
      setCopiedId((prev) => (prev === id ? null : prev));
    }, 1800);
  };

  const handleDownload = async () => {
    setDownloading(true);
    try {
      await onDownloadCli();
    } finally {
      setDownloading(false);
    }
  };

  const handleOpenPreview = async () => {
    setLoadingPreview(true);
    try {
      const code = await onPreviewCli();
      setSourcePreview(code);
    } finally {
      setLoadingPreview(false);
    }
  };

  const handleDisconnect = async () => {
    setDisconnecting(true);
    try {
      await onDisconnectAgent();
    } finally {
      setDisconnecting(false);
    }
  };

  const effectiveAuthStyle =
    !state.policy.allowUrlToken && mode === 'cloud-relay' ? 'header' : authStyle;

  const activeMcpEndpoint =
    effectiveAuthStyle === 'header' ? state.mcpUrlHeaderAuth : state.mcpUrlPathAuth;

  return (
    <div className="space-y-6">
      {/* Live Connected Local Workspace Banner (only when local CLI is connected via relay) */}
      {state.agent.connected && (
        <section className="rounded-xl border border-[#16A34A]/40 bg-[#111827] px-5 py-4 flex flex-wrap items-center justify-between gap-4">
          <div className="flex items-center gap-3.5 min-w-0">
            <div className="w-9 h-9 rounded-lg bg-[#16A34A]/15 text-[#22C55E] flex items-center justify-center shrink-0">
              <FolderGit2 className="w-5 h-5" />
            </div>
            <div className="min-w-0">
              <div className="flex items-center gap-2 text-sm font-medium text-white">
                <span className="w-2 h-2 rounded-full bg-[#22C55E] shrink-0" aria-hidden="true" />
                <span className="truncate">{state.agent.workspaceName || '本地项目已接入'}</span>
                <span className="text-[#64748B]" aria-hidden="true">·</span>
                <span className="font-mono text-xs text-[#94A3B8]">
                  {state.agent.gitBranch || 'unknown'}
                </span>
              </div>
              <div className="text-xs text-[#94A3B8] font-mono truncate mt-0.5">
                {state.agent.rootPath || '已通过云端中继在线'}
                {state.agent.platform ? ` · ${state.agent.platform}` : ''}
                {state.agent.nodeVersion ? ` · ${state.agent.nodeVersion}` : ''}
              </div>
            </div>
          </div>

          <div className="flex items-center gap-2.5 shrink-0">
            <button
              type="button"
              onClick={() => onNavigate('monitor')}
              className="px-3.5 py-2 rounded-lg border border-[#2D3A4F] bg-[#172033] hover:bg-[#1E293B] text-xs font-medium text-[#E6EDF3] transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              查看实时调用流
            </button>
            <button
              type="button"
              onClick={handleDisconnect}
              disabled={disconnecting}
              className="flex items-center gap-1.5 px-3.5 py-2 rounded-lg border border-[#DC2626]/40 bg-[#DC2626]/10 hover:bg-[#DC2626]/20 text-xs font-medium text-[#FCA5A5] transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              <Power className="w-3.5 h-3.5" />
              <span>{disconnecting ? '断开中...' : '断开本地代理'}</span>
            </button>
          </div>
        </section>
      )}

      {/* Mode & Startup Profile Bar */}
      <section className="rounded-xl border border-[#1F2937] bg-[#111827] p-6">
        <div className="flex flex-wrap items-start justify-between gap-6 pb-6 border-b border-[#1F2937]">
          <div className="max-w-xl">
            <h2 className="text-lg font-semibold text-white">GeminiPro v2.0 Local-first CLI 与远程协作</h2>
            <p className="text-sm text-[#94A3B8] mt-1.5 leading-6">
              零依赖单文件本地运行时：支持独立离线执行 <code className="text-[#CBD5E1]">init / doctor / analyze / task / diff / verify</code>，全局默认只读安全基线，并可按需开启本地 MCP 服务或可选云端中继。
            </p>
          </div>

          <div
            role="tablist"
            aria-label="连接通道切换"
            className="flex items-center gap-1 p-1 rounded-lg bg-[#0B0F17] border border-[#1F2937] shrink-0"
          >
            <button
              type="button"
              role="tab"
              aria-selected={mode === 'local-direct'}
              onClick={() => setMode('local-direct')}
              className={`px-3.5 py-2 rounded-md text-xs font-medium transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                mode === 'local-direct'
                  ? 'bg-[#172033] text-white border border-[#2D3A4F]'
                  : 'text-[#94A3B8] hover:text-white border border-transparent'
              }`}
            >
              本地直连（独立隧道）
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={mode === 'cloud-relay'}
              onClick={() => setMode('cloud-relay')}
              className={`px-3.5 py-2 rounded-md text-xs font-medium transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                mode === 'cloud-relay'
                  ? 'bg-[#172033] text-white border border-[#2D3A4F]'
                  : 'text-[#94A3B8] hover:text-white border border-transparent'
              }`}
            >
              云端 WebSocket 中继
            </button>
          </div>
        </div>

        {/* 3-Step Workflow */}
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-6 pt-6">
          {/* Step 1 */}
          <div className="flex flex-col justify-between gap-4 border-b lg:border-b-0 lg:border-r border-[#1F2937] pb-6 lg:pb-0 lg:pr-6">
            <div>
              <div className="text-xs text-[#94A3B8] font-mono tabular-nums mb-2">
                01 · 获取单文件 CLI
              </div>
              <h3 className="text-sm font-semibold text-white">下载 geminipro.mjs</h3>
              <p className="text-xs text-[#94A3B8] leading-5 mt-1.5">
                纯 Node.js 20+ 原生标准库实现，内置路径沙箱、精准补丁引擎、Git Diff 与 Streamable HTTP 服务，源码完全透明可审计。
              </p>
            </div>
            <div className="flex items-center gap-2.5">
              <button
                type="button"
                onClick={handleDownload}
                disabled={downloading}
                className="flex items-center gap-2 px-4 py-2 rounded-lg bg-[#3B82F6] hover:bg-[#2563EB] disabled:opacity-50 text-white text-xs font-medium transition-colors whitespace-nowrap shrink-0 cursor-pointer"
              >
                <Download className="w-3.5 h-3.5" />
                <span>{downloading ? '生成中...' : '下载 geminipro.mjs'}</span>
              </button>
              <button
                type="button"
                onClick={handleOpenPreview}
                disabled={loadingPreview}
                className="flex items-center gap-1.5 px-3 py-2 rounded-lg border border-[#2D3A4F] bg-[#172033] hover:bg-[#1E293B] text-xs font-medium text-[#CBD5E1] transition-colors whitespace-nowrap shrink-0 cursor-pointer"
              >
                <Code2 className="w-3.5 h-3.5" />
                <span>{loadingPreview ? '读取中...' : '审计源码'}</span>
              </button>
            </div>
          </div>

          {/* Step 2 */}
          <div className="flex flex-col justify-between gap-4 border-b lg:border-b-0 lg:border-r border-[#1F2937] pb-6 lg:pb-0 lg:pr-6">
            <div>
              <div className="text-xs text-[#94A3B8] font-mono tabular-nums mb-2">
                02 · 选择本地执行权限并启动
              </div>
              <h3 className="text-sm font-semibold text-white">在项目根目录运行命令</h3>
              <div className="flex flex-wrap items-center gap-1.5 mt-3">
                {(
                  [
                    { id: 'readonly-default', label: '默认只读审阅（安全基线）' },
                    { id: 'allow-write', label: '开启文件写入' },
                    { id: 'allowlist', label: '写入 + 白名单命令' },
                    { id: 'free-cli', label: '写入 + 自由 CLI' },
                  ] as const
                ).map((item) => (
                  <button
                    key={item.id}
                    type="button"
                    onClick={() => setCliProfile(item.id)}
                    className={`px-2.5 py-1 rounded-md text-xs transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                      cliProfile === item.id
                        ? 'bg-[#3B82F6]/20 text-[#93C5FD] border border-[#3B82F6]/50'
                        : 'bg-[#0B0F17] text-[#94A3B8] border border-[#1F2937] hover:text-white'
                    }`}
                  >
                    {item.label}
                  </button>
                ))}
              </div>

              {mode === 'local-direct' && (
                <div className="mt-3 space-y-2">
                  <div className="flex items-center gap-1.5">
                    <button
                      type="button"
                      onClick={() => setTunnelProvider('ngrok')}
                      className={`px-2.5 py-1 rounded-md text-xs transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                        tunnelProvider === 'ngrok'
                          ? 'bg-[#172033] text-white border border-[#2D3A4F]'
                          : 'bg-[#0B0F17] text-[#94A3B8] border border-[#1F2937] hover:text-white'
                      }`}
                    >
                      ngrok（支持固定域名）
                    </button>
                    <button
                      type="button"
                      onClick={() => setTunnelProvider('cloudflare')}
                      className={`px-2.5 py-1 rounded-md text-xs transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                        tunnelProvider === 'cloudflare'
                          ? 'bg-[#172033] text-white border border-[#2D3A4F]'
                          : 'bg-[#0B0F17] text-[#94A3B8] border border-[#1F2937] hover:text-white'
                      }`}
                    >
                      cloudflared（免注册）
                    </button>
                  </div>
                  {tunnelProvider === 'ngrok' && (
                    <div className="space-y-1.5">
                      <input
                        type="text"
                        value={ngrokDomain}
                        onChange={(e) => setNgrokDomain(e.target.value)}
                        placeholder="可选：填写 ngrok 固定域名（如 xxx.ngrok-free.dev）"
                        aria-label="ngrok 固定域名"
                        className="w-full px-2.5 py-1.5 rounded-md bg-[#0B0F17] border border-[#1F2937] focus:border-[#3B82F6] focus:outline-none text-xs font-mono text-[#E6EDF3] placeholder-[#64748B]"
                      />
                      <input
                        type="password"
                        value={syncKey}
                        onChange={(e) => setSyncKey(e.target.value)}
                        placeholder="可选：多设备共享口令（≥12位，多台电脑免拷文件共用授权）"
                        aria-label="多设备共享口令"
                        className="w-full px-2.5 py-1.5 rounded-md bg-[#0B0F17] border border-[#1F2937] focus:border-[#3B82F6] focus:outline-none text-xs font-mono text-[#E6EDF3] placeholder-[#64748B]"
                      />
                      {(cleanNgrokDomain || cleanSyncKey.length >= 12) && (
                        <p className="text-[11px] text-[#94A3B8]">
                          首次附带 <code className="text-[#CBD5E1]">--save-config</code> 保存后，以后只需运行{' '}
                          <code className="text-[#CBD5E1]">node geminipro.mjs --dir .</code>；多台电脑填同一口令即可免拷贝无缝切换。
                        </p>
                      )}
                    </div>
                  )}
                </div>
              )}
            </div>

            <div className="rounded-lg border border-[#1F2937] bg-[#0B0F17] p-3">
              <div className="flex items-start justify-between gap-2">
                <code className="text-xs text-[#E6EDF3] break-all leading-5">{startCommand}</code>
                <button
                  type="button"
                  onClick={() => handleCopy('start-cmd', '启动命令', startCommand)}
                  className="p-1.5 rounded-md hover:bg-[#172033] text-[#94A3B8] hover:text-white transition-colors shrink-0 cursor-pointer"
                  title="复制启动命令"
                >
                  {copiedId === 'start-cmd' ? (
                    <Check className="w-3.5 h-3.5 text-[#22C55E]" />
                  ) : (
                    <Copy className="w-3.5 h-3.5" />
                  )}
                </button>
              </div>
            </div>
          </div>

          {/* Step 3 */}
          <div className="flex flex-col justify-between gap-4">
            <div>
              <div className="text-xs text-[#94A3B8] font-mono tabular-nums mb-2">
                03 · 填入网页版 Gemini MCP
              </div>
              <h3 className="text-sm font-semibold text-white">打开「连接到 MCP 服务器」</h3>
              <p className="text-xs text-[#94A3B8] leading-5 mt-1.5">
                {mode === 'local-direct'
                  ? tunnelProvider === 'ngrok'
                    ? '启动后终端会拉起 ngrok 隧道并打印 https://.../mcp 与 OAuth Approval Code。将网址填入 Gemini 点「下一步」，在弹出的授权页输入授权码批准即可。'
                    : '启动后终端会拉起 cloudflared 隧道并打印 https://.../mcp 与 OAuth Approval Code。将网址填入 Gemini 点「下一步」，在授权页输入授权码批准即可。'
                  : '将本应用公开部署至 Cloud Run 后，把下方干净的 HTTPS /mcp 地址填入网页版 Gemini，按标准 OAuth 2.1 弹窗批准即可直连本机。'}
              </p>
            </div>

            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={() => onNavigate('inspector')}
                className="flex items-center gap-1.5 px-3.5 py-2 rounded-lg border border-[#2D3A4F] bg-[#172033] hover:bg-[#1E293B] text-xs font-medium text-[#E6EDF3] transition-colors whitespace-nowrap shrink-0 cursor-pointer"
              >
                <Terminal className="w-3.5 h-3.5 text-[#3B82F6]" />
                <span>先在自检台测通</span>
              </button>
              <button
                type="button"
                onClick={() => onNavigate('policy')}
                className="px-3 py-2 rounded-lg text-xs text-[#94A3B8] hover:text-white transition-colors whitespace-nowrap shrink-0 cursor-pointer"
              >
                调整安全策略
              </button>
            </div>
          </div>
        </div>
      </section>

      {/* Endpoint & Security Guidance Split */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-stretch">
        {/* Left: MCP Endpoint Details */}
        <section className="lg:col-span-7 rounded-xl border border-[#1F2937] bg-[#111827] p-6 flex flex-col justify-between gap-5">
          <div>
            <div className="flex flex-wrap items-center justify-between gap-3 mb-4">
              <div>
                <h3 className="text-sm font-semibold text-white">
                  {mode === 'local-direct' ? '本地直连认证方式说明' : '云端中继 MCP 接入地址'}
                </h3>
                <p className="text-xs text-[#94A3B8] mt-0.5">
                  标准 Streamable HTTP + OAuth 2.1 (RFC 9728 / PKCE S256 / 动态客户端注册)
                </p>
              </div>
              <div className="flex items-center gap-1 p-1 rounded-lg bg-[#0B0F17] border border-[#1F2937]">
                <button
                  type="button"
                  onClick={() => setAuthStyle('header')}
                  className={`px-2.5 py-1 rounded text-xs font-medium transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                    effectiveAuthStyle === 'header'
                      ? 'bg-[#172033] text-white'
                      : 'text-[#94A3B8] hover:text-white'
                  }`}
                >
                  OAuth 2.1（推荐）
                </button>
                <button
                  type="button"
                  onClick={() => setAuthStyle('url')}
                  disabled={!state.policy.allowUrlToken && mode === 'cloud-relay'}
                  className={`px-2.5 py-1 rounded text-xs font-medium transition-colors whitespace-nowrap shrink-0 cursor-pointer disabled:opacity-40 ${
                    effectiveAuthStyle === 'url'
                      ? 'bg-[#172033] text-white'
                      : 'text-[#94A3B8] hover:text-white'
                  }`}
                >
                  URL 路径令牌（兼容）
                </button>
              </div>
            </div>

            {mode === 'local-direct' ? (
              <div className="space-y-3 text-xs text-[#CBD5E1]">
                <div className="rounded-lg border border-[#1F2937] bg-[#0B0F17] p-3.5 space-y-2">
                  <div className="text-[#94A3B8]">
                    {effectiveAuthStyle === 'header'
                      ? '在网页版 Gemini 直接填入下方干净的 MCP 网址（无需展开「其他设置」），点「下一步」后在授权页输入终端打印的 OAuth Approval Code：'
                      : '仅适用于不支持 OAuth 的旧客户端（默认关闭 URL 令牌，已自动附加 --allow-url-token）：'}
                  </div>
                  {effectiveAuthStyle === 'header' ? (
                    <div className="font-mono space-y-1.5 text-[#E6EDF3]">
                      <div>
                        MCP 网址：
                        {tunnelProvider === 'ngrok'
                          ? `https://${cleanNgrokDomain || '<你的固定域名>.ngrok-free.app'}/mcp`
                          : 'https://<随机子域>.trycloudflare.com/mcp'}
                      </div>
                      <div className="text-[#93C5FD]">
                        授权确认：弹出 OAuth 2.1 授权页 → 输入终端 OAuth Approval Code → 点击批准
                      </div>
                    </div>
                  ) : (
                    <div className="font-mono text-[#E6EDF3]">
                      一步粘贴网址：
                      {tunnelProvider === 'ngrok'
                        ? `https://${cleanNgrokDomain || '<你的固定域名>.ngrok-free.app'}/mcp/<令牌>`
                        : 'https://<随机子域>.trycloudflare.com/mcp/<终端打印的随机令牌>'}
                    </div>
                  )}
                </div>
                {tunnelProvider === 'ngrok' ? (
                  <div className="text-[#94A3B8] leading-5">
                    首次使用 <code className="text-[#CBD5E1]">ngrok</code>：
                    macOS <code className="text-[#CBD5E1]">brew install ngrok/ngrok/ngrok</code> ·
                    Windows <code className="text-[#CBD5E1]">winget install ngrok.ngrok</code>，再执行一次{' '}
                    <code className="text-[#CBD5E1]">ngrok config add-authtoken &lt;TOKEN&gt;</code> 即可。
                  </div>
                ) : (
                  <div className="text-[#94A3B8] leading-5">
                    未安装 <code className="text-[#CBD5E1]">cloudflared</code>？一行即可安装：
                    macOS <code className="text-[#CBD5E1]">brew install cloudflared</code> ·
                    Windows <code className="text-[#CBD5E1]">winget install Cloudflare.cloudflared</code>。若已安装 ngrok，默认也会自动回退使用。
                  </div>
                )}
              </div>
            ) : (
              <div className="space-y-3">
                <div className="rounded-lg border border-[#1F2937] bg-[#0B0F17] p-3.5">
                  <div className="flex items-center justify-between gap-2 mb-1.5">
                    <span className="text-xs text-[#94A3B8]">
                      {effectiveAuthStyle === 'header'
                        ? 'MCP 服务器网址（配合 Bearer 请求头）'
                        : 'MCP 服务器网址（内含路径令牌）'}
                    </span>
                    <button
                      type="button"
                      onClick={() => handleCopy('mcp-url', 'MCP 网址', activeMcpEndpoint)}
                      className="flex items-center gap-1 text-xs text-[#60A5FA] hover:text-[#93C5FD] cursor-pointer"
                    >
                      {copiedId === 'mcp-url' ? <Check className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
                      <span>复制</span>
                    </button>
                  </div>
                  <code className="block text-xs text-[#E6EDF3] break-all">{activeMcpEndpoint}</code>
                </div>

                {effectiveAuthStyle === 'header' && (
                  <div className="rounded-lg border border-[#1F2937] bg-[#0B0F17] p-3.5">
                    <div className="flex items-center justify-between gap-2 mb-1.5">
                      <span className="text-xs text-[#94A3B8]">Authorization Header（展开「其他设置」填入）</span>
                      <button
                        type="button"
                        onClick={() => handleCopy('bearer', 'Bearer Header', `Bearer ${state.token}`)}
                        className="flex items-center gap-1 text-xs text-[#60A5FA] hover:text-[#93C5FD] cursor-pointer"
                      >
                        {copiedId === 'bearer' ? <Check className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
                        <span>复制</span>
                      </button>
                    </div>
                    <code className="block text-xs text-[#93C5FD] break-all">
                      Bearer {state.token}
                    </code>
                  </div>
                )}

                <div className="text-xs text-[#94A3B8] leading-5">
                  提示：预览链接通常带有平台登录保护，外部网页版 Gemini 无法直接访问预览域名；使用「云端 WebSocket 中继」时请先将本应用公开部署，或直接用左侧「本地直连」模式即刻接入。
                </div>
              </div>
            )}
          </div>

          <div className="pt-4 border-t border-[#1F2937] flex flex-wrap items-center justify-between gap-3 text-xs text-[#94A3B8]">
            <span>协议版本 2025-03-26 · 11 个核心文件/补丁/Git/CLI 工具</span>
            <a
              href="https://modelcontextprotocol.io/specification/2025-03-26/basic/transports"
              target="_blank"
              rel="noreferrer"
              className="inline-flex items-center gap-1 text-[#60A5FA] hover:text-[#93C5FD]"
            >
              <span>Streamable HTTP 规范</span>
              <ExternalLink className="w-3 h-3" />
            </a>
          </div>
        </section>

        {/* Right: Clear Security Safety Card */}
        <section className="lg:col-span-5 rounded-xl border border-[#1F2937] bg-[#111827] p-6 flex flex-col justify-between gap-4">
          <div>
            <div className="flex items-center gap-2 mb-3">
              <ShieldAlert className="w-4 h-4 text-[#D97706]" />
              <h3 className="text-sm font-semibold text-white">公网链接安全机制与使用建议</h3>
            </div>
            <ul className="space-y-3 text-xs text-[#CBD5E1] leading-5">
              <li>
                <span className="text-white font-medium">1. 默认仅 OAuth 2.1 / Header 鉴权：</span>
                默认拒绝 URL 路径令牌，避免令牌出现在浏览器历史或代理日志中；仅兼容旧客户端时显式传入 <code className="text-[#93C5FD]">--allow-url-token</code>。
              </li>
              <li>
                <span className="text-white font-medium">2. 用完即关，令牌即废：</span>
                本地直连模式每次启动都会重新生成 256-bit 随机令牌，且按 <code className="text-[#E6EDF3]">Ctrl+C</code> 关闭终端后临时隧道立刻销毁；云端模式也可在安全策略页一键重置令牌。
              </li>
              <li>
                <span className="text-white font-medium">3. 本地启动参数为权限上限：</span>
                默认关闭远程终端（需加 <code className="text-[#E6EDF3]">--allowlist-cli</code> 显式开启），云端策略只能收紧、绝不可突破本地 <code className="text-[#E6EDF3]">--read-only</code> / <code className="text-[#E6EDF3]">--no-bash</code> 上限；全仓 <code className="text-[#E6EDF3]">git_diff</code> 与文件读写均拦截 <code className="text-[#E6EDF3]">.env*</code> 与私钥。
              </li>
              <li>
                <span className="text-white font-medium">4. 终端执行边界提示：</span>
                开启 <code className="text-[#E6EDF3]">run_command</code> 后子进程虽已剥离无关敏感环境变量，但仍以当前系统用户运行；不可信仓库建议只用只读模式或配合容器隔离。
              </li>
            </ul>
          </div>

          <div className="pt-3 border-t border-[#1F2937] flex items-center justify-between text-xs">
            <span className="text-[#94A3B8]">当前云端策略</span>
            <span className="font-mono text-[#E6EDF3]">
              {state.policy.readOnly ? '只读' : '可写'} ·{' '}
              {state.policy.shellMode === 'disabled'
                ? '终端已关闭'
                : state.policy.shellMode === 'allowlist'
                  ? '命令白名单'
                  : '自由 CLI'}
            </span>
          </div>
        </section>
      </div>

      {/* Script Source Audit Modal */}
      {sourcePreview !== null && (
        <div
          className="fixed inset-0 z-50 bg-black/75 flex items-center justify-center p-4"
          role="dialog"
          aria-modal="true"
          aria-label="geminipro.mjs 源码审计"
        >
          <div className="w-full max-w-4xl max-h-[85vh] rounded-xl border border-[#2D3A4F] bg-[#111827] flex flex-col overflow-hidden">
            <div className="flex items-center justify-between px-5 py-3.5 border-b border-[#1F2937]">
              <div className="flex items-center gap-2 text-sm font-semibold text-white">
                <Code2 className="w-4 h-4 text-[#3B82F6]" />
                <span>geminipro.mjs（零依赖本地 CLI 完整源码）</span>
              </div>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={() => handleCopy('script-src', 'CLI 源码', sourcePreview)}
                  className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-[#2D3A4F] bg-[#172033] hover:bg-[#1E293B] text-xs text-[#E6EDF3] cursor-pointer"
                >
                  <Copy className="w-3.5 h-3.5" />
                  <span>复制全文</span>
                </button>
                <button
                  type="button"
                  onClick={() => setSourcePreview(null)}
                  className="p-1.5 rounded-lg hover:bg-[#172033] text-[#94A3B8] hover:text-white cursor-pointer"
                  aria-label="关闭弹窗"
                >
                  <X className="w-4 h-4" />
                </button>
              </div>
            </div>
            <pre className="flex-1 overflow-auto p-4 text-xs leading-5 font-mono text-[#CBD5E1] bg-[#0B0F17]">
              {sourcePreview}
            </pre>
          </div>
        </div>
      )}
    </div>
  );
}
