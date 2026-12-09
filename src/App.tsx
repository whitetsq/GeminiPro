import { useCallback, useEffect, useRef, useState, type FormEvent } from 'react';
import {
  Activity,
  AlertTriangle,
  Copy,
  Download,
  Lock,
  PlugZap,
  RefreshCw,
  ShieldCheck,
  TerminalSquare,
  X,
} from 'lucide-react';
import type {
  AgentMetadata,
  BridgeStateSnapshot,
  ConsoleAuthStatus,
  InvocationLog,
  SecurityPolicy,
  WorkspaceLockStatus,
} from './shared/types.ts';
import {
  ApiError,
  clearBridgeLogs,
  disableConsoleLock,
  disconnectLocalAgent,
  downloadCliScriptFile,
  fetchAuthStatus,
  fetchBridgeState,
  fetchCliScriptSource,
  logoutConsole,
  rotateBridgeToken,
  runInspectorRpc,
  setupConsolePasscode,
  updateDemoSandbox,
  updateSecurityPolicy,
} from './client/api.ts';
import { ConsoleAuthGate } from './components/ConsoleAuthGate.tsx';
import { ConnectView } from './components/ConnectView.tsx';
import { MonitorView } from './components/MonitorView.tsx';
import { InspectorView } from './components/InspectorView.tsx';
import { PolicyView } from './components/PolicyView.tsx';

type NavTab = 'connect' | 'monitor' | 'inspector' | 'policy';

const TAB_META: Record<NavTab, { label: string; breadcrumb: string }> = {
  connect: { label: '快速接入', breadcrumb: 'Local-first CLI 与接入' },
  monitor: { label: '实时监控', breadcrumb: '脱敏审计与并发锁监控' },
  inspector: { label: 'MCP 自检台', breadcrumb: 'MCP 协议在线自检' },
  policy: { label: '安全策略', breadcrumb: '权限边界与令牌管理' },
};

export default function App() {
  const [sessionToken, setSessionToken] = useState<string | null>(null);
  const [authStatus, setAuthStatus] = useState<ConsoleAuthStatus | null>(null);
  const [authError, setAuthError] = useState<string | null>(null);

  const [activeTab, setActiveTab] = useState<NavTab>('connect');
  const [bridgeState, setBridgeState] = useState<BridgeStateSnapshot | null>(null);
  const [wsConnected, setWsConnected] = useState(false);
  const [apiBannerError, setApiBannerError] = useState<string | null>(null);
  const [reloadingState, setReloadingState] = useState(false);
  const [toast, setToast] = useState<string | null>(null);
  const toastTimerRef = useRef<number | null>(null);

  // Optional Lock Console modal state
  const [showLockModal, setShowLockModal] = useState(false);
  const [lockPasscode, setLockPasscode] = useState('');
  const [lockError, setLockError] = useState<string | null>(null);
  const [lockSaving, setLockSaving] = useState(false);

  const showToast = useCallback((message: string) => {
    setToast(message);
    if (toastTimerRef.current) {
      window.clearTimeout(toastTimerRef.current);
    }
    toastTimerRef.current = window.setTimeout(() => {
      setToast(null);
    }, 2800);
  }, []);

  const reportApiError = useCallback((err: unknown, fallback: string) => {
    if (err instanceof ApiError && err.code === 'ABORTED') return;
    const message = err instanceof Error ? err.message : fallback;
    setApiBannerError(message);
    showToast(message);
  }, [showToast]);

  // 1. Check console auth status on mount
  useEffect(() => {
    const controller = new AbortController();
    fetchAuthStatus(sessionToken, controller.signal)
      .then((status) => {
        setAuthError(null);
        setAuthStatus(status);
      })
      .catch((err) => {
        if (err instanceof ApiError && err.code === 'ABORTED') return;
        setAuthError(err instanceof Error ? err.message : '连接服务端失败');
      });
    return () => {
      controller.abort();
    };
  }, [sessionToken]);

  const canAccessDashboard = Boolean(authStatus && (authStatus.mode === 'open' || authStatus.authenticated));

  const reloadBridgeSnapshot = useCallback(async () => {
    setReloadingState(true);
    try {
      const snapshot = await fetchBridgeState(sessionToken);
      setBridgeState(snapshot);
      setApiBannerError(null);
    } catch (err) {
      reportApiError(err, '刷新桥接状态失败');
    } finally {
      setReloadingState(false);
    }
  }, [sessionToken, reportApiError]);

  // 2. Load authoritative state + subscribe to live /ws/console once allowed
  useEffect(() => {
    if (!canAccessDashboard) return;

    const controller = new AbortController();
    let disposed = false;
    let ws: WebSocket | null = null;
    let reconnectTimer: number | null = null;
    let delay = 1200;

    fetchBridgeState(sessionToken, controller.signal)
      .then((snapshot) => {
        if (!disposed) {
          setBridgeState(snapshot);
          setApiBannerError(null);
        }
      })
      .catch((err) => {
        if (disposed || (err instanceof ApiError && err.code === 'ABORTED')) return;
        setApiBannerError(err instanceof Error ? err.message : '读取桥接状态失败，请点击重试');
      });

    const connectWs = () => {
      if (disposed) return;
      const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
      const query = sessionToken ? `?session=${encodeURIComponent(sessionToken)}` : '';
      const wsUrl = `${proto}//${window.location.host}/ws/console${query}`;
      ws = new WebSocket(wsUrl);

      ws.addEventListener('open', () => {
        if (disposed) return;
        delay = 1200;
        setWsConnected(true);
      });

      ws.addEventListener('message', (event) => {
        if (disposed) return;
        let msg: Record<string, unknown>;
        try {
          msg = JSON.parse(String(event.data));
        } catch {
          return;
        }

        if (msg.type === 'state:init' && msg.snapshot) {
          setBridgeState(msg.snapshot as BridgeStateSnapshot);
          setApiBannerError(null);
          return;
        }

        setBridgeState((prev) => {
          if (!prev) return prev;
          switch (msg.type) {
            case 'agent:status':
              return { ...prev, agent: msg.agent as AgentMetadata };
            case 'policy:updated':
              return {
                ...prev,
                policy: msg.policy as SecurityPolicy,
                policyVersion:
                  typeof msg.policyVersion === 'number' ? msg.policyVersion : prev.policyVersion,
              };
            case 'lock:updated':
              return {
                ...prev,
                workspaceLock: msg.workspaceLock as WorkspaceLockStatus,
              };
            case 'sandbox:updated':
              return { ...prev, demoSandboxEnabled: Boolean(msg.demoSandboxEnabled) };
            case 'log:appended': {
              const incoming = msg.log as InvocationLog;
              if (prev.logs.some((l) => l.id === incoming.id)) return prev;
              return { ...prev, logs: [incoming, ...prev.logs].slice(0, 200) };
            }
            case 'logs:cleared':
              return { ...prev, logs: [] };
            case 'token:rotated':
              return {
                ...prev,
                token: String(msg.token),
                mcpUrlPathAuth: String(msg.mcpUrlPathAuth),
                mcpUrlHeaderAuth: String(msg.mcpUrlHeaderAuth),
                agent: (msg.agent as AgentMetadata) || prev.agent,
              };
            default:
              return prev;
          }
        });
      });

      ws.addEventListener('close', (ev) => {
        if (disposed) return;
        setWsConnected(false);
        if (ev.code === 4001) {
          setSessionToken(null);
          setBridgeState(null);
          fetchAuthStatus(null)
            .then((status) => {
              if (!disposed) setAuthStatus(status);
            })
            .catch(() => {});
          return;
        }
        reconnectTimer = window.setTimeout(connectWs, delay);
        delay = Math.min(12_000, Math.round(delay * 1.5));
      });
    };

    connectWs();

    return () => {
      disposed = true;
      controller.abort();
      if (reconnectTimer) window.clearTimeout(reconnectTimer);
      if (ws) ws.close();
    };
  }, [canAccessDashboard, sessionToken]);

  const handleCopyText = useCallback(
    (label: string, text: string) => {
      navigator.clipboard
        ?.writeText(text)
        .then(() => showToast(`已复制${label}`))
        .catch(() => showToast('复制失败，请手动选中复制'));
    },
    [showToast]
  );

  const handleDownloadCli = useCallback(async () => {
    try {
      await downloadCliScriptFile(sessionToken);
      setApiBannerError(null);
      showToast('已开始下载 geminipro.mjs');
    } catch (err) {
      reportApiError(err, '下载 CLI 失败');
    }
  }, [sessionToken, showToast, reportApiError]);

  const handlePreviewCli = useCallback(async () => {
    return fetchCliScriptSource(sessionToken);
  }, [sessionToken]);

  const handleDisconnectAgent = useCallback(async () => {
    try {
      await disconnectLocalAgent(sessionToken);
      setApiBannerError(null);
      showToast('已断开本地代理连接');
    } catch (err) {
      reportApiError(err, '断开本地代理失败');
    }
  }, [sessionToken, showToast, reportApiError]);

  const handleUpdatePolicy = useCallback(
    async (patch: Partial<SecurityPolicy>) => {
      try {
        const { policy, policyVersion } = await updateSecurityPolicy(sessionToken, patch);
        setBridgeState((prev) =>
          prev
            ? {
                ...prev,
                policy,
                policyVersion: policyVersion ?? prev.policyVersion,
              }
            : prev
        );
        setApiBannerError(null);
        showToast('安全策略已更新并同步');
      } catch (err) {
        reportApiError(err, '更新安全策略失败');
      }
    },
    [sessionToken, showToast, reportApiError]
  );

  const handleRotateToken = useCallback(async () => {
    try {
      const nextState = await rotateBridgeToken(sessionToken);
      setBridgeState(nextState);
      setApiBannerError(null);
      showToast('已生成新的访问令牌，旧链接已失效');
    } catch (err) {
      reportApiError(err, '重置访问令牌失败');
    }
  }, [sessionToken, showToast, reportApiError]);

  const handleClearLogs = useCallback(async () => {
    try {
      await clearBridgeLogs(sessionToken);
      setBridgeState((prev) => (prev ? { ...prev, logs: [] } : prev));
      setApiBannerError(null);
      showToast('已清空调用日志');
    } catch (err) {
      reportApiError(err, '清空日志失败');
    }
  }, [sessionToken, showToast, reportApiError]);

  const handleToggleSandbox = useCallback(
    async (enabled: boolean) => {
      try {
        const res = await updateDemoSandbox(sessionToken, { enabled });
        setBridgeState((prev) => (prev ? { ...prev, demoSandboxEnabled: res.demoSandboxEnabled } : prev));
        setApiBannerError(null);
        showToast(enabled ? '已开启内置演练沙箱' : '已关闭内置演练沙箱');
      } catch (err) {
        reportApiError(err, '更新沙箱开关失败');
      }
    },
    [sessionToken, showToast, reportApiError]
  );

  const handleResetSandbox = useCallback(async () => {
    try {
      await updateDemoSandbox(sessionToken, { reset: true });
      setApiBannerError(null);
      showToast('内置演练沙箱文件已重置');
    } catch (err) {
      reportApiError(err, '重置沙箱失败');
    }
  }, [sessionToken, showToast, reportApiError]);

  const handleLockButtonClick = async () => {
    if (authStatus?.mode === 'locked') {
      await logoutConsole(sessionToken).catch(() => {});
      setSessionToken(null);
      setBridgeState(null);
      setAuthStatus({ mode: 'locked', authenticated: false });
      return;
    }
    setLockPasscode('');
    setLockError(null);
    setShowLockModal(true);
  };

  const handleDisableLock = async () => {
    try {
      await disableConsoleLock(sessionToken);
      setSessionToken(null);
      setAuthStatus({ mode: 'open', authenticated: true });
      showToast('已关闭控制台口令锁');
    } catch (err) {
      reportApiError(err, '关闭口令保护失败');
    }
  };

  const handleSetPasscodeAndLock = async (e: FormEvent) => {
    e.preventDefault();
    setLockError(null);
    if (lockPasscode.trim().length < 6) {
      setLockError('口令至少需要 6 位字符。');
      return;
    }
    setLockSaving(true);
    try {
      const { sessionToken: newToken } = await setupConsolePasscode(sessionToken, lockPasscode.trim());
      setSessionToken(newToken);
      setAuthStatus({ mode: 'locked', authenticated: true });
      setShowLockModal(false);
      showToast('已启用控制台口令保护');
    } catch (err) {
      setLockError(err instanceof Error ? err.message : '设置失败');
    } finally {
      setLockSaving(false);
    }
  };

  if (authError) {
    return (
      <div className="min-h-screen bg-[#0B0F17] text-[#E6EDF3] flex items-center justify-center p-6">
        <div className="max-w-md border border-[#DC2626]/40 bg-[#111827] rounded-xl p-6 space-y-4 text-sm text-[#FCA5A5]">
          <div>{authError}</div>
          <button
            type="button"
            onClick={() => window.location.reload()}
            className="px-3.5 py-1.5 rounded-lg border border-[#2D3A4F] bg-[#172033] text-xs text-white hover:bg-[#1E293B] cursor-pointer"
          >
            重新加载
          </button>
        </div>
      </div>
    );
  }

  if (!authStatus) {
    return (
      <div className="min-h-screen bg-[#0B0F17] text-[#94A3B8] flex items-center justify-center text-sm">
        正在加载 GeminiPro 控制台...
      </div>
    );
  }

  if (!canAccessDashboard) {
    return (
      <ConsoleAuthGate
        onAuthenticated={(token) => {
          setSessionToken(token);
          setAuthStatus({ mode: 'locked', authenticated: true });
        }}
      />
    );
  }

  const navItems: Array<{ id: NavTab; icon: typeof PlugZap; count?: number }> = [
    { id: 'connect', icon: PlugZap },
    { id: 'monitor', icon: Activity, count: bridgeState?.logs.length },
    { id: 'inspector', icon: TerminalSquare },
    { id: 'policy', icon: ShieldCheck },
  ];

  const lockStatus = bridgeState?.workspaceLock;
  const lockBusy = Boolean(
    lockStatus && (lockStatus.mode === 'writing' || lockStatus.queuedWriters > 0)
  );

  return (
    <div className="min-h-screen bg-[#0B0F17] text-[#E6EDF3] flex flex-col md:flex-row">
      {/* Left Navigation Sidebar */}
      <aside className="w-full md:w-60 shrink-0 border-b md:border-b-0 md:border-r border-[#1F2937] bg-[#111827] flex flex-col justify-between">
        <div>
          <div className="h-14 px-5 flex items-center border-b border-[#1F2937]">
            <span className="text-base font-bold tracking-tight text-white whitespace-nowrap shrink-0">
              GeminiPro
            </span>
          </div>

          <nav className="p-3 flex md:flex-col gap-1 overflow-x-auto" aria-label="控制台导航">
            {navItems.map((item) => {
              const Icon = item.icon;
              const isActive = activeTab === item.id;
              return (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => setActiveTab(item.id)}
                  className={`flex items-center justify-between gap-2.5 px-3 py-2.5 rounded-lg text-xs font-medium transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                    isActive
                      ? 'bg-[#172033] text-white border border-[#2D3A4F]'
                      : 'text-[#94A3B8] hover:text-white hover:bg-[#151D2E] border border-transparent'
                  }`}
                >
                  <span className="flex items-center gap-2.5">
                    <Icon className={`w-4 h-4 ${isActive ? 'text-[#3B82F6]' : 'text-[#64748B]'}`} />
                    <span>{TAB_META[item.id].label}</span>
                  </span>
                  {typeof item.count === 'number' && item.count > 0 && (
                    <span className="font-mono tabular-nums text-[11px] text-[#94A3B8]">
                      {item.count}
                    </span>
                  )}
                </button>
              );
            })}
          </nav>
        </div>

        {/* Real Live Bridge & Workspace Lock Telemetry Block */}
        <div className="hidden md:block p-4 border-t border-[#1F2937] space-y-3">
          <div className="space-y-1.5 text-xs">
            <div className="flex items-center justify-between text-[#94A3B8]">
              <span>本地 CLI 桥接</span>
              <span className="flex items-center gap-1.5 font-medium">
                <span
                  className={`w-2 h-2 rounded-full ${
                    bridgeState?.agent.connected ? 'bg-[#22C55E]' : 'bg-[#475569]'
                  }`}
                  aria-hidden="true"
                />
                <span className={bridgeState?.agent.connected ? 'text-[#86EFAC]' : 'text-[#94A3B8]'}>
                  {bridgeState?.agent.connected ? '在线' : '等待连接'}
                </span>
              </span>
            </div>
            {bridgeState?.agent.connected && (
              <div className="font-mono text-[11px] text-[#CBD5E1] truncate">
                {bridgeState.agent.workspaceName} · {bridgeState.agent.gitBranch}
              </div>
            )}
            {lockStatus && (
              <div className="flex items-center justify-between text-[11px] font-mono tabular-nums">
                <span className="text-[#64748B]">工作区锁</span>
                <span className={lockBusy ? 'text-[#D97706]' : 'text-[#94A3B8]'}>
                  {lockStatus.mode === 'writing'
                    ? `写入中 · ${lockStatus.activeWriter?.toolName || 'write'}${
                        lockStatus.queuedWriters > 0 ? ` (排队 ${lockStatus.queuedWriters})` : ''
                      }`
                    : lockStatus.mode === 'reading'
                      ? `并发读 ${lockStatus.activeReaders}`
                      : '空闲'}
                </span>
              </div>
            )}
            <div className="flex items-center justify-between text-[11px] text-[#64748B]">
              <span>控制台实时流</span>
              <span className="font-mono">{wsConnected ? '已同步' : '重连中'}</span>
            </div>
          </div>

          <div className="space-y-1.5">
            <button
              type="button"
              onClick={handleLockButtonClick}
              className="w-full flex items-center justify-center gap-1.5 py-1.5 px-3 rounded-lg border border-[#1F2937] hover:border-[#2D3A4F] bg-[#0B0F17] text-xs text-[#94A3B8] hover:text-white transition-colors cursor-pointer"
            >
              <Lock className="w-3.5 h-3.5" />
              <span>{authStatus.mode === 'locked' ? '立即锁定控制台' : '设置口令锁（可选）'}</span>
            </button>
            {authStatus.mode === 'locked' && !authStatus.envLocked && (
              <button
                type="button"
                onClick={handleDisableLock}
                className="w-full py-1 px-3 rounded-lg text-[11px] text-[#64748B] hover:text-[#CBD5E1] transition-colors cursor-pointer"
              >
                取消口令保护
              </button>
            )}
          </div>
        </div>
      </aside>

      {/* Main Content Viewport */}
      <div className="flex-1 min-w-0 flex flex-col">
        {/* Top Bar Contract: Breadcrumb Left + 1-2 Primary Actions Right */}
        <header className="h-14 px-6 border-b border-[#1F2937] bg-[#0B0F17] flex items-center justify-between gap-6 shrink-0">
          <div className="flex items-center gap-2 text-xs text-[#94A3B8] min-w-0">
            <span className="whitespace-nowrap shrink-0">GeminiPro</span>
            <span aria-hidden="true">/</span>
            <span className="text-white font-medium truncate">{TAB_META[activeTab].breadcrumb}</span>
          </div>

          <div className="flex items-center gap-2.5 shrink-0">
            {bridgeState && (
              <button
                type="button"
                onClick={() =>
                  handleCopyText(
                    'MCP 网址',
                    bridgeState.policy.allowUrlToken
                      ? bridgeState.mcpUrlPathAuth
                      : bridgeState.mcpUrlHeaderAuth
                  )
                }
                className="flex items-center gap-1.5 px-3.5 py-1.5 rounded-lg border border-[#2D3A4F] bg-[#111827] hover:bg-[#172033] text-xs font-medium text-[#E6EDF3] transition-colors whitespace-nowrap shrink-0 cursor-pointer"
              >
                <Copy className="w-3.5 h-3.5 text-[#94A3B8]" />
                <span>复制 MCP 网址</span>
              </button>
            )}
            <button
              type="button"
              onClick={handleDownloadCli}
              className="flex items-center gap-1.5 px-3.5 py-1.5 rounded-lg bg-[#3B82F6] hover:bg-[#2563EB] text-xs font-medium text-white transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              <Download className="w-3.5 h-3.5" />
              <span>下载本地 CLI</span>
            </button>
          </div>
        </header>

        {/* Active Tab Body */}
        <main className="flex-1 overflow-y-auto p-6">
          <div className="max-w-6xl mx-auto space-y-4">
            {/* Recoverable API Error Banner */}
            {apiBannerError && (
              <div
                role="alert"
                className="rounded-lg border border-[#DC2626]/40 bg-[#DC2626]/10 px-4 py-2.5 flex items-center justify-between gap-3 text-xs text-[#FCA5A5]"
              >
                <div className="flex items-center gap-2 min-w-0">
                  <AlertTriangle className="w-4 h-4 text-[#EF4444] shrink-0" />
                  <span className="truncate">{apiBannerError}</span>
                </div>
                <div className="flex items-center gap-2 shrink-0">
                  <button
                    type="button"
                    onClick={reloadBridgeSnapshot}
                    disabled={reloadingState}
                    className="inline-flex items-center gap-1 px-2.5 py-1 rounded border border-[#DC2626]/40 bg-[#111827] hover:bg-[#172033] text-white transition-colors whitespace-nowrap cursor-pointer"
                  >
                    <RefreshCw className={`w-3 h-3 ${reloadingState ? 'animate-spin' : ''}`} />
                    <span>重试</span>
                  </button>
                  <button
                    type="button"
                    onClick={() => setApiBannerError(null)}
                    className="p-1 text-[#FCA5A5] hover:text-white cursor-pointer"
                    aria-label="关闭错误提示"
                  >
                    <X className="w-3.5 h-3.5" />
                  </button>
                </div>
              </div>
            )}

            {!bridgeState ? (
              <div className="rounded-xl border border-[#1F2937] bg-[#111827] p-8 space-y-3 animate-pulse">
                <div className="h-5 w-48 bg-[#1F2937] rounded" />
                <div className="h-4 w-96 bg-[#1F2937] rounded" />
                <div className="h-28 w-full bg-[#0B0F17] rounded-lg" />
              </div>
            ) : (
              <>
                {activeTab === 'connect' && (
                  <ConnectView
                    state={bridgeState}
                    onCopyText={handleCopyText}
                    onDownloadCli={handleDownloadCli}
                    onPreviewCli={handlePreviewCli}
                    onDisconnectAgent={handleDisconnectAgent}
                    onNavigate={setActiveTab}
                  />
                )}
                {activeTab === 'monitor' && (
                  <MonitorView
                    logs={bridgeState.logs}
                    workspaceLock={bridgeState.workspaceLock}
                    policyVersion={bridgeState.policyVersion}
                    onClearLogs={handleClearLogs}
                    onNavigateInspector={() => setActiveTab('inspector')}
                  />
                )}
                {activeTab === 'inspector' && (
                  <InspectorView
                    state={bridgeState}
                    onRunRpc={(rpc) => runInspectorRpc(sessionToken, rpc)}
                    onToggleSandbox={handleToggleSandbox}
                    onResetSandbox={handleResetSandbox}
                  />
                )}
                {activeTab === 'policy' && (
                  <PolicyView
                    state={bridgeState}
                    onUpdatePolicy={handleUpdatePolicy}
                    onRotateToken={handleRotateToken}
                    onCopyText={handleCopyText}
                  />
                )}
              </>
            )}
          </div>
        </main>
      </div>

      {/* Optional Set Console Passcode Modal */}
      {showLockModal && (
        <div
          className="fixed inset-0 z-50 bg-black/75 flex items-center justify-center p-4"
          role="dialog"
          aria-modal="true"
          aria-label="设置控制台口令锁"
        >
          <div className="w-full max-w-md rounded-xl border border-[#2D3A4F] bg-[#111827] p-6 space-y-4">
            <div className="flex items-center justify-between">
              <h3 className="text-base font-semibold text-white">设置控制台口令锁</h3>
              <button
                type="button"
                onClick={() => setShowLockModal(false)}
                className="p-1 rounded-lg hover:bg-[#172033] text-[#94A3B8] hover:text-white cursor-pointer"
                aria-label="关闭弹窗"
              >
                <X className="w-4 h-4" />
              </button>
            </div>
            <p className="text-xs text-[#94A3B8] leading-5">
              如果你准备公开分享或部署本应用，可在此设置一个至少 6 位的口令来保护控制台界面与访问令牌。
            </p>
            <form onSubmit={handleSetPasscodeAndLock} className="space-y-4">
              <input
                type="password"
                autoFocus
                value={lockPasscode}
                onChange={(e) => setLockPasscode(e.target.value)}
                placeholder="输入新口令（至少 6 位）"
                className="w-full px-3.5 py-2 text-sm rounded-lg bg-[#0B0F17] border border-[#2D3A4F] text-white placeholder-[#64748B] focus:outline-none focus:border-[#3B82F6]"
              />
              {lockError && (
                <div className="text-xs text-[#FCA5A5] bg-[#DC2626]/10 border border-[#DC2626]/30 rounded-lg px-3 py-2">
                  {lockError}
                </div>
              )}
              <div className="flex items-center justify-end gap-2">
                <button
                  type="button"
                  onClick={() => setShowLockModal(false)}
                  className="px-4 py-2 rounded-lg border border-[#2D3A4F] bg-[#172033] text-xs text-[#CBD5E1] cursor-pointer"
                >
                  取消
                </button>
                <button
                  type="submit"
                  disabled={lockSaving}
                  className="px-4 py-2 rounded-lg bg-[#3B82F6] hover:bg-[#2563EB] disabled:opacity-50 text-xs font-medium text-white cursor-pointer"
                >
                  {lockSaving ? '保存中...' : '启用口令保护'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* Subtle Toast Notification */}
      {toast && (
        <div
          role="status"
          aria-live="polite"
          className="fixed bottom-5 right-5 z-50 rounded-lg border border-[#2D3A4F] bg-[#172033] px-4 py-2.5 text-xs font-medium text-white shadow-lg"
        >
          {toast}
        </div>
      )}
    </div>
  );
}
