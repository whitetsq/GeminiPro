import { useState, type FormEvent } from 'react';
import {
  AlertTriangle,
  Copy,
  Eye,
  EyeOff,
  Plus,
  RefreshCw,
  Shield,
  X,
} from 'lucide-react';
import type { BridgeStateSnapshot, SecurityPolicy, ShellMode } from '../shared/types.ts';

interface PolicyViewProps {
  state: BridgeStateSnapshot;
  onUpdatePolicy: (patch: Partial<SecurityPolicy>) => Promise<void>;
  onRotateToken: () => Promise<void>;
  onCopyText: (label: string, text: string) => void;
}

export function PolicyView({
  state,
  onUpdatePolicy,
  onRotateToken,
  onCopyText,
}: PolicyViewProps) {
  const { policy } = state;
  const [newCmd, setNewCmd] = useState('');
  const [newDeny, setNewDeny] = useState('');
  const [revealToken, setRevealToken] = useState(false);
  const [showRotateConfirm, setShowRotateConfirm] = useState(false);
  const [rotating, setRotating] = useState(false);
  const [saving, setSaving] = useState(false);

  const applyPatch = async (patch: Partial<SecurityPolicy>) => {
    setSaving(true);
    try {
      await onUpdatePolicy(patch);
    } finally {
      setSaving(false);
    }
  };

  const handleAddCommand = async (e: FormEvent) => {
    e.preventDefault();
    const cleaned = newCmd.trim();
    if (!cleaned || !/^[a-zA-Z0-9._-]+$/.test(cleaned)) return;
    if (policy.allowedCommands.includes(cleaned)) {
      setNewCmd('');
      return;
    }
    await applyPatch({ allowedCommands: [...policy.allowedCommands, cleaned] });
    setNewCmd('');
  };

  const handleRemoveCommand = async (cmd: string) => {
    await applyPatch({
      allowedCommands: policy.allowedCommands.filter((c) => c !== cmd),
    });
  };

  const handleAddDeniedPath = async (e: FormEvent) => {
    e.preventDefault();
    const cleaned = newDeny.trim();
    if (!cleaned) return;
    if (policy.deniedPaths.includes(cleaned)) {
      setNewDeny('');
      return;
    }
    await applyPatch({ deniedPaths: [...policy.deniedPaths, cleaned] });
    setNewDeny('');
  };

  const handleRemoveDeniedPath = async (pattern: string) => {
    await applyPatch({
      deniedPaths: policy.deniedPaths.filter((p) => p !== pattern),
    });
  };

  const handleConfirmRotate = async () => {
    setRotating(true);
    try {
      await onRotateToken();
      setShowRotateConfirm(false);
    } finally {
      setRotating(false);
    }
  };

  const maskedToken = `${state.token.slice(0, 8)}••••••••••••••••••••••••${state.token.slice(-6)}`;

  return (
    <div className="space-y-6">
      {/* Quick Safety Presets */}
      <section className="rounded-xl border border-[#1F2937] bg-[#111827] p-6">
        <div className="flex flex-wrap items-center justify-between gap-4 pb-5 border-b border-[#1F2937]">
          <div>
            <h2 className="text-base font-semibold text-white">权限预设与实时策略</h2>
            <p className="text-xs text-[#94A3B8] mt-1">
              控制台开关会即时同步到在线的本地 CLI；但本机启动参数（如 <code className="text-[#CBD5E1]">--read-only</code>、<code className="text-[#CBD5E1]">--no-bash</code>）始终为硬上限，云端只能收紧不可突破。
            </p>
          </div>
          {saving && <span className="text-xs text-[#60A5FA]">正在同步策略...</span>}
        </div>

        <div className="grid grid-cols-1 md:grid-cols-3 gap-4 pt-5">
          <button
            type="button"
            onClick={() => applyPatch({ readOnly: true, shellMode: 'disabled' })}
            className={`text-left p-4 rounded-lg border transition-colors cursor-pointer ${
              policy.readOnly && policy.shellMode === 'disabled'
                ? 'border-[#3B82F6] bg-[#172033]'
                : 'border-[#1F2937] bg-[#0B0F17] hover:border-[#2D3A4F]'
            }`}
          >
            <div className="text-sm font-medium text-white">只读审阅模式</div>
            <p className="text-xs text-[#94A3B8] mt-1 leading-5">
              仅允许浏览目录、读文件、代码搜索与 Git Diff，禁止一切写入和终端命令。
            </p>
          </button>

          <button
            type="button"
            onClick={() => applyPatch({ readOnly: false, shellMode: 'disabled' })}
            className={`text-left p-4 rounded-lg border transition-colors cursor-pointer ${
              !policy.readOnly && policy.shellMode === 'disabled'
                ? 'border-[#3B82F6] bg-[#172033]'
                : 'border-[#1F2937] bg-[#0B0F17] hover:border-[#2D3A4F]'
            }`}
          >
            <div className="text-sm font-medium text-white">安全开发模式（默认）</div>
            <p className="text-xs text-[#94A3B8] mt-1 leading-5">
              允许精准代码补丁、文件读写与 Git Diff，默认关闭远程终端命令执行。
            </p>
          </button>

          <button
            type="button"
            onClick={() => applyPatch({ readOnly: false, shellMode: 'allowlist' })}
            className={`text-left p-4 rounded-lg border transition-colors cursor-pointer ${
              !policy.readOnly && policy.shellMode === 'allowlist'
                ? 'border-[#D97706] bg-[#172033]'
                : 'border-[#1F2937] bg-[#0B0F17] hover:border-[#2D3A4F]'
            }`}
          >
            <div className="text-sm font-medium text-white">开发 + 白名单命令</div>
            <p className="text-xs text-[#94A3B8] mt-1 leading-5">
              放行白名单可执行程序（需本地启动同时加 <code className="text-[#CBD5E1]">--allowlist-cli</code> 才生效）。
            </p>
          </button>
        </div>
      </section>

      {/* Core Controls Grid */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {/* Left: Switches & Shell Mode */}
        <section className="rounded-xl border border-[#1F2937] bg-[#111827] p-6 space-y-6">
          <h3 className="text-sm font-semibold text-white">核心执行边界</h3>

          {/* Read-only toggle */}
          <div className="flex items-start justify-between gap-4 pb-5 border-b border-[#1F2937]">
            <div>
              <div className="text-sm font-medium text-white">只读保护模式</div>
              <p className="text-xs text-[#94A3B8] mt-1 leading-5">
                开启后自动拦截 <code className="text-[#CBD5E1]">write_file</code>、<code className="text-[#CBD5E1]">apply_patch</code> 及计划写入操作。
              </p>
            </div>
            <button
              type="button"
              role="switch"
              aria-checked={policy.readOnly}
              onClick={() => applyPatch({ readOnly: !policy.readOnly })}
              className={`px-3.5 py-1.5 rounded-lg text-xs font-medium border transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                policy.readOnly
                  ? 'bg-[#D97706]/20 border-[#D97706]/50 text-[#FCD34D]'
                  : 'bg-[#0B0F17] border-[#2D3A4F] text-[#94A3B8] hover:text-white'
              }`}
            >
              {policy.readOnly ? '已开启只读' : '允许读写'}
            </button>
          </div>

          {/* URL-path token toggle */}
          <div className="flex items-start justify-between gap-4 pb-5 border-b border-[#1F2937]">
            <div>
              <div className="text-sm font-medium text-white">允许 URL 路径携带令牌 (/mcp/:token)</div>
              <p className="text-xs text-[#94A3B8] mt-1 leading-5">
                关闭后仅接受 <code className="text-[#93C5FD]">Authorization: Bearer</code> 请求头鉴权，彻底避免令牌出现在 URL 与代理访问日志中。
              </p>
            </div>
            <button
              type="button"
              role="switch"
              aria-checked={policy.allowUrlToken}
              onClick={() => applyPatch({ allowUrlToken: !policy.allowUrlToken })}
              className={`px-3.5 py-1.5 rounded-lg text-xs font-medium border transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                policy.allowUrlToken
                  ? 'bg-[#172033] border-[#2D3A4F] text-white'
                  : 'bg-[#16A34A]/15 border-[#16A34A]/40 text-[#86EFAC]'
              }`}
            >
              {policy.allowUrlToken ? '允许 URL + Header' : '仅 Header（更安全）'}
            </button>
          </div>

          {/* Shell execution 3-way control */}
          <div className="space-y-3 pb-5 border-b border-[#1F2937]">
            <div className="text-sm font-medium text-white">本地终端 CLI 执行模式 (run_command)</div>
            <div className="grid grid-cols-3 gap-1.5 p-1 rounded-lg bg-[#0B0F17] border border-[#1F2937]">
              {(
                [
                  { id: 'disabled', label: '关闭（默认安全）' },
                  { id: 'allowlist', label: '白名单程序' },
                  { id: 'unrestricted', label: '自由本地 CLI' },
                ] as Array<{ id: ShellMode; label: string }>
              ).map((opt) => (
                <button
                  key={opt.id}
                  type="button"
                  onClick={() => applyPatch({ shellMode: opt.id })}
                  className={`py-2 px-2 rounded-md text-xs font-medium transition-colors whitespace-nowrap cursor-pointer ${
                    policy.shellMode === opt.id
                      ? opt.id === 'unrestricted'
                        ? 'bg-[#D97706]/25 text-[#FCD34D] border border-[#D97706]/50'
                        : 'bg-[#172033] text-white border border-[#2D3A4F]'
                      : 'text-[#94A3B8] hover:text-white border border-transparent'
                  }`}
                >
                  {opt.label}
                </button>
              ))}
            </div>
            {policy.shellMode !== 'disabled' && (
              <div className="flex items-start gap-2 text-xs text-[#FCD34D] bg-[#D97706]/10 border border-[#D97706]/30 rounded-lg px-3 py-2.5 leading-5">
                <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" />
                <span>
                  {policy.shellMode === 'unrestricted'
                    ? '当前处于自由本地 CLI 模式：需本地启动时加 --allow-all-cli 生效。命令以当前系统用户权限运行，建议仅在可信个人仓库或容器内开启。'
                    : '白名单模式仍以当前系统用户权限运行（已剥离无关敏感环境变量），且 node/python/npm 等解释器可读写目录外文件；需本地启动加 --allowlist-cli 才生效。'}
                </span>
              </div>
            )}
          </div>

          {/* Command Timeout */}
          <div className="flex items-center justify-between gap-4">
            <div>
              <div className="text-sm font-medium text-white">单次命令执行超时上限</div>
              <p className="text-xs text-[#94A3B8] mt-0.5">防止阻塞进程长期挂起</p>
            </div>
            <div className="flex items-center gap-1 p-1 rounded-lg bg-[#0B0F17] border border-[#1F2937] font-mono tabular-nums">
              {[15_000, 30_000, 60_000, 120_000].map((ms) => (
                <button
                  key={ms}
                  type="button"
                  onClick={() => applyPatch({ maxCommandTimeoutMs: ms })}
                  className={`px-2.5 py-1 rounded text-xs cursor-pointer ${
                    policy.maxCommandTimeoutMs === ms
                      ? 'bg-[#172033] text-white'
                      : 'text-[#94A3B8] hover:text-white'
                  }`}
                >
                  {ms / 1000}s
                </button>
              ))}
            </div>
          </div>
        </section>

        {/* Right: Allowlist, Denied Paths & Token Rotation */}
        <section className="rounded-xl border border-[#1F2937] bg-[#111827] p-6 space-y-6">
          {/* Command Allowlist */}
          <div className="space-y-3 pb-5 border-b border-[#1F2937]">
            <div className="flex items-center justify-between">
              <h3 className="text-sm font-semibold text-white">白名单可执行程序</h3>
              <span className="text-xs text-[#94A3B8] font-mono tabular-nums">
                {policy.allowedCommands.length} 项
              </span>
            </div>
            <form onSubmit={handleAddCommand} className="flex items-center gap-2">
              <input
                type="text"
                value={newCmd}
                onChange={(e) => setNewCmd(e.target.value)}
                placeholder="新增程序名，如 docker / make / bun"
                className="flex-1 px-3 py-1.5 text-xs font-mono rounded-lg bg-[#0B0F17] border border-[#2D3A4F] text-white placeholder-[#64748B] focus:outline-none focus:border-[#3B82F6]"
              />
              <button
                type="submit"
                className="flex items-center gap-1 px-3 py-1.5 rounded-lg bg-[#172033] hover:bg-[#1E293B] border border-[#2D3A4F] text-xs text-white cursor-pointer whitespace-nowrap shrink-0"
              >
                <Plus className="w-3.5 h-3.5" />
                <span>添加</span>
              </button>
            </form>
            <div className="flex flex-wrap gap-1.5">
              {policy.allowedCommands.map((cmd) => (
                <button
                  key={cmd}
                  type="button"
                  onClick={() => handleRemoveCommand(cmd)}
                  title={`移除 ${cmd}`}
                  className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-md bg-[#0B0F17] border border-[#1F2937] hover:border-[#DC2626]/50 text-xs font-mono text-[#CBD5E1] hover:text-[#FCA5A5] transition-colors cursor-pointer"
                >
                  <span>{cmd}</span>
                  <X className="w-3 h-3 opacity-60" />
                </button>
              ))}
            </div>
          </div>

          {/* Denied Paths */}
          <div className="space-y-3 pb-5 border-b border-[#1F2937]">
            <div className="flex items-center justify-between">
              <h3 className="text-sm font-semibold text-white">敏感文件屏蔽规则</h3>
              <span className="text-xs text-[#94A3B8] font-mono tabular-nums">
                {policy.deniedPaths.length} 项
              </span>
            </div>
            <form onSubmit={handleAddDeniedPath} className="flex items-center gap-2">
              <input
                type="text"
                value={newDeny}
                onChange={(e) => setNewDeny(e.target.value)}
                placeholder="新增屏蔽模式，如 secrets/* 或 *.p12"
                className="flex-1 px-3 py-1.5 text-xs font-mono rounded-lg bg-[#0B0F17] border border-[#2D3A4F] text-white placeholder-[#64748B] focus:outline-none focus:border-[#3B82F6]"
              />
              <button
                type="submit"
                className="flex items-center gap-1 px-3 py-1.5 rounded-lg bg-[#172033] hover:bg-[#1E293B] border border-[#2D3A4F] text-xs text-white cursor-pointer whitespace-nowrap shrink-0"
              >
                <Plus className="w-3.5 h-3.5" />
                <span>添加</span>
              </button>
            </form>
            <div className="flex flex-wrap gap-1.5">
              {policy.deniedPaths.map((pattern) => (
                <button
                  key={pattern}
                  type="button"
                  onClick={() => handleRemoveDeniedPath(pattern)}
                  title={`移除规则 ${pattern}`}
                  className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-md bg-[#0B0F17] border border-[#1F2937] hover:border-[#DC2626]/50 text-xs font-mono text-[#CBD5E1] hover:text-[#FCA5A5] transition-colors cursor-pointer"
                >
                  <span>{pattern}</span>
                  <X className="w-3 h-3 opacity-60" />
                </button>
              ))}
            </div>
          </div>

          {/* Token Rotation */}
          <div className="space-y-3">
            <div className="flex items-center gap-2">
              <Shield className="w-4 h-4 text-[#3B82F6]" />
              <h3 className="text-sm font-semibold text-white">云端中继 MCP 访问令牌</h3>
            </div>
            <div className="rounded-lg border border-[#1F2937] bg-[#0B0F17] px-3.5 py-2.5 flex items-center justify-between gap-2">
              <code className="text-xs text-[#E6EDF3] truncate">
                {revealToken ? state.token : maskedToken}
              </code>
              <div className="flex items-center gap-1 shrink-0">
                <button
                  type="button"
                  onClick={() => setRevealToken((v) => !v)}
                  className="p-1.5 rounded hover:bg-[#172033] text-[#94A3B8] hover:text-white cursor-pointer"
                  title={revealToken ? '隐藏令牌' : '显示令牌'}
                >
                  {revealToken ? <EyeOff className="w-3.5 h-3.5" /> : <Eye className="w-3.5 h-3.5" />}
                </button>
                <button
                  type="button"
                  onClick={() => onCopyText('访问令牌', state.token)}
                  className="p-1.5 rounded hover:bg-[#172033] text-[#94A3B8] hover:text-white cursor-pointer"
                  title="复制令牌"
                >
                  <Copy className="w-3.5 h-3.5" />
                </button>
              </div>
            </div>
            <div className="flex items-center justify-between gap-3">
              <span className="text-xs text-[#94A3B8]">
                若怀疑令牌泄露，可立即重置使旧地址立刻失效。
              </span>
              <button
                type="button"
                onClick={() => setShowRotateConfirm(true)}
                className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-[#DC2626]/40 bg-[#DC2626]/10 hover:bg-[#DC2626]/20 text-xs font-medium text-[#FCA5A5] transition-colors whitespace-nowrap shrink-0 cursor-pointer"
              >
                <RefreshCw className="w-3.5 h-3.5" />
                <span>重置令牌</span>
              </button>
            </div>
          </div>
        </section>
      </div>

      {/* Custom Rotate Token Confirmation Modal */}
      {showRotateConfirm && (
        <div
          className="fixed inset-0 z-50 bg-black/75 flex items-center justify-center p-4"
          role="dialog"
          aria-modal="true"
          aria-label="确认重置访问令牌"
        >
          <div className="w-full max-w-md rounded-xl border border-[#2D3A4F] bg-[#111827] p-6 space-y-4">
            <h3 className="text-base font-semibold text-white">确认重置云端 MCP 访问令牌？</h3>
            <p className="text-xs text-[#CBD5E1] leading-6">
              重置后，当前所有已填入网页版 Gemini 的旧云端中继 URL 会立刻返回 401 失效，已通过云端中继连入的本地 CLI 也会自动断开，需要用新令牌重新启动连接。
            </p>
            <div className="flex items-center justify-end gap-2.5 pt-2">
              <button
                type="button"
                onClick={() => setShowRotateConfirm(false)}
                className="px-4 py-2 rounded-lg border border-[#2D3A4F] bg-[#172033] hover:bg-[#1E293B] text-xs font-medium text-[#CBD5E1] cursor-pointer"
              >
                取消
              </button>
              <button
                type="button"
                onClick={handleConfirmRotate}
                disabled={rotating}
                className="px-4 py-2 rounded-lg bg-[#DC2626] hover:bg-[#B91C1C] disabled:opacity-50 text-xs font-medium text-white cursor-pointer"
              >
                {rotating ? '重置中...' : '确认立即重置'}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
