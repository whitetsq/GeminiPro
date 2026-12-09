import { useMemo, useState } from 'react';
import {
  Activity,
  AlertCircle,
  CheckCircle2,
  FileDiff,
  Lock,
  Search,
  ShieldAlert,
  ShieldBan,
  Terminal,
  Trash2,
} from 'lucide-react';
import type { InvocationLog, LogSensitivity, WorkspaceLockStatus } from '../shared/types.ts';
import { DiffViewer } from './DiffViewer.tsx';

interface MonitorViewProps {
  logs: InvocationLog[];
  workspaceLock?: WorkspaceLockStatus;
  policyVersion?: number;
  onClearLogs: () => Promise<void>;
  onNavigateInspector: () => void;
}

type LogFilter = 'all' | 'files' | 'patch' | 'git' | 'cli' | 'errors';
type SensitivityFilter = 'all' | 'sensitive';

function formatTime(iso: string): string {
  try {
    return new Date(iso).toLocaleTimeString('zh-CN', {
      hour12: false,
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit',
    });
  } catch {
    return iso;
  }
}

function getSensitivityMeta(sensitivity?: LogSensitivity): { label: string; colorClass: string } {
  if (sensitivity === 'restricted') {
    return { label: '受限摘要', colorClass: 'text-[#F59E0B]' };
  }
  if (sensitivity === 'redacted') {
    return { label: '已脱敏', colorClass: 'text-[#D97706]' };
  }
  return { label: '公开', colorClass: 'text-[#64748B]' };
}

function matchesFilter(log: InvocationLog, filter: LogFilter): boolean {
  if (filter === 'all') return true;
  if (filter === 'errors') return log.status === 'error' || log.status === 'blocked';
  const tool = log.toolName || '';
  if (filter === 'files') {
    return ['repo_overview', 'list_files', 'read_file', 'search_code', 'read_plan', 'manage_plan'].includes(tool);
  }
  if (filter === 'patch') {
    return tool === 'write_file' || tool === 'apply_patch' || tool === 'update_plan' || Boolean(log.diff);
  }
  if (filter === 'git') {
    return tool === 'git_status' || tool === 'git_diff';
  }
  if (filter === 'cli') {
    return tool === 'run_command' || Boolean(log.commandOutput);
  }
  return true;
}

export function MonitorView({
  logs,
  workspaceLock,
  policyVersion,
  onClearLogs,
  onNavigateInspector,
}: MonitorViewProps) {
  const [filter, setFilter] = useState<LogFilter>('all');
  const [sensitivityFilter, setSensitivityFilter] = useState<SensitivityFilter>('all');
  const [query, setQuery] = useState('');
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [clearing, setClearing] = useState(false);

  const sensitiveCount = useMemo(
    () => logs.filter((l) => l.sensitivity === 'redacted' || l.sensitivity === 'restricted').length,
    [logs]
  );

  const filteredLogs = useMemo(() => {
    const q = query.trim().toLowerCase();
    return logs.filter((log) => {
      if (!matchesFilter(log, filter)) return false;
      if (
        sensitivityFilter === 'sensitive' &&
        log.sensitivity !== 'redacted' &&
        log.sensitivity !== 'restricted'
      ) {
        return false;
      }
      if (!q) return true;
      const haystack = `${log.method} ${log.toolName || ''} ${log.resultPreview} ${JSON.stringify(log.arguments || {})}`.toLowerCase();
      return haystack.includes(q);
    });
  }, [logs, filter, sensitivityFilter, query]);

  const selectedLog = useMemo(() => {
    if (selectedId) {
      const found = filteredLogs.find((l) => l.id === selectedId);
      if (found) return found;
    }
    return filteredLogs[0] || null;
  }, [filteredLogs, selectedId]);

  const handleClear = async () => {
    setClearing(true);
    try {
      await onClearLogs();
      setSelectedId(null);
    } finally {
      setClearing(false);
    }
  };

  const showConcurrencyStrip = Boolean(
    workspaceLock &&
      (workspaceLock.mode !== 'idle' ||
        workspaceLock.queuedWriters > 0 ||
        workspaceLock.lastConflict !== null)
  );

  if (logs.length === 0) {
    return (
      <div className="space-y-4">
        {showConcurrencyStrip && workspaceLock && (
          <ConcurrencyStatusStrip workspaceLock={workspaceLock} />
        )}
        <section className="rounded-xl border border-[#1F2937] bg-[#111827] p-12 text-center">
          <div className="w-11 h-11 rounded-lg bg-[#172033] border border-[#2D3A4F] text-[#3B82F6] flex items-center justify-center mx-auto mb-4">
            <Activity className="w-5 h-5" />
          </div>
          <h2 className="text-base font-semibold text-white">尚无 MCP 工具调用记录</h2>
          <p className="text-sm text-[#94A3B8] max-w-md mx-auto mt-2 leading-6">
            当本地或远程客户端发起文件读取、补丁编辑、Git Diff 或 CLI 调用时，经过服务端统一脱敏的审计记录、耗时与代码 Diff 会实时显示在这里。
          </p>
          <div className="mt-6">
            <button
              type="button"
              onClick={onNavigateInspector}
              className="px-4 py-2 rounded-lg bg-[#3B82F6] hover:bg-[#2563EB] text-white text-xs font-medium transition-colors cursor-pointer"
            >
              前往 MCP 自检台发起首次测试
            </button>
          </div>
        </section>
      </div>
    );
  }

  return (
    <div className="space-y-4">
      {/* Live Workspace Concurrency / Lock / Conflict Strip (auto-collapsed when idle) */}
      {showConcurrencyStrip && workspaceLock && (
        <ConcurrencyStatusStrip workspaceLock={workspaceLock} />
      )}

      {/* Filter & Search Toolbar */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-2">
          <div className="flex flex-wrap items-center gap-1 p-1 rounded-lg bg-[#111827] border border-[#1F2937]">
            {(
              [
                { id: 'all', label: '全部' },
                { id: 'files', label: '文件与搜索' },
                { id: 'patch', label: '写入与 Diff' },
                { id: 'git', label: 'Git' },
                { id: 'cli', label: '终端 CLI' },
                { id: 'errors', label: '错误 / 拦截' },
              ] as const
            ).map((item) => (
              <button
                key={item.id}
                type="button"
                onClick={() => setFilter(item.id)}
                className={`px-3 py-1.5 rounded-md text-xs font-medium transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                  filter === item.id
                    ? 'bg-[#172033] text-white border border-[#2D3A4F]'
                    : 'text-[#94A3B8] hover:text-white border border-transparent'
                }`}
              >
                {item.label}
              </button>
            ))}
          </div>

          <div className="flex items-center gap-1 p-1 rounded-lg bg-[#111827] border border-[#1F2937]">
            <button
              type="button"
              onClick={() => setSensitivityFilter('all')}
              className={`px-2.5 py-1.5 rounded-md text-xs font-medium transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                sensitivityFilter === 'all'
                  ? 'bg-[#172033] text-white border border-[#2D3A4F]'
                  : 'text-[#94A3B8] hover:text-white border border-transparent'
              }`}
            >
              全部敏感度
            </button>
            <button
              type="button"
              onClick={() => setSensitivityFilter('sensitive')}
              className={`px-2.5 py-1.5 rounded-md text-xs font-medium transition-colors whitespace-nowrap shrink-0 cursor-pointer font-mono tabular-nums ${
                sensitivityFilter === 'sensitive'
                  ? 'bg-[#172033] text-[#F59E0B] border border-[#D97706]/40'
                  : 'text-[#94A3B8] hover:text-white border border-transparent'
              }`}
            >
              已脱敏与受限 ({sensitiveCount})
            </button>
          </div>
        </div>

        <div className="flex items-center gap-2.5">
          <div className="relative">
            <Search className="w-3.5 h-3.5 text-[#64748B] absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
            <input
              type="text"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="仅检索脱敏摘要、工具名与路径..."
              className="w-60 pl-8 pr-3 py-1.5 text-xs rounded-lg bg-[#111827] border border-[#1F2937] text-white placeholder-[#64748B] focus:outline-none focus:border-[#3B82F6]"
            />
          </div>
          <button
            type="button"
            onClick={handleClear}
            disabled={clearing}
            className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-[#1F2937] bg-[#111827] hover:bg-[#172033] text-xs text-[#94A3B8] hover:text-white transition-colors whitespace-nowrap shrink-0 cursor-pointer"
          >
            <Trash2 className="w-3.5 h-3.5" />
            <span>清空日志</span>
          </button>
        </div>
      </div>

      {/* Master-Detail Console */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5 items-start">
        {/* Left: Compact Invocation Table */}
        <section className="lg:col-span-5 rounded-xl border border-[#1F2937] bg-[#111827] overflow-hidden">
          <div className="px-4 py-2.5 border-b border-[#1F2937] flex items-center justify-between text-xs text-[#94A3B8]">
            <span>脱敏审计调用流</span>
            <span className="font-mono tabular-nums">
              {filteredLogs.length} 条{policyVersion ? ` · 策略 v${policyVersion}` : ''}
            </span>
          </div>

          <div className="divide-y divide-[#1F2937] max-h-[640px] overflow-y-auto">
            {filteredLogs.length === 0 ? (
              <div className="p-8 text-center text-xs text-[#64748B]">没有匹配当前筛选条件的日志</div>
            ) : (
              filteredLogs.map((log) => {
                const isSelected = selectedLog?.id === log.id;
                const statusColor =
                  log.status === 'ok'
                    ? 'text-[#22C55E]'
                    : log.status === 'blocked'
                      ? 'text-[#F59E0B]'
                      : 'text-[#EF4444]';
                const statusLabel =
                  log.status === 'ok' ? '成功' : log.status === 'blocked' ? '已拦截' : '失败';
                const sens = getSensitivityMeta(log.sensitivity);

                return (
                  <button
                    key={log.id}
                    type="button"
                    onClick={() => setSelectedId(log.id)}
                    className={`w-full text-left px-4 py-3 transition-colors cursor-pointer ${
                      isSelected ? 'bg-[#172033]' : 'hover:bg-[#151D2E]'
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <div className="flex items-center gap-2 min-w-0">
                        <span className="font-mono text-xs font-medium text-white truncate">
                          {log.toolName || log.method}
                        </span>
                        {log.diff && <FileDiff className="w-3.5 h-3.5 text-[#60A5FA] shrink-0" />}
                        {log.commandOutput && <Terminal className="w-3.5 h-3.5 text-[#94A3B8] shrink-0" />}
                      </div>
                      <span className="font-mono tabular-nums text-xs text-[#94A3B8] shrink-0">
                        {log.durationMs}ms
                      </span>
                    </div>

                    <div className="flex flex-wrap items-center gap-1.5 text-[11px] text-[#94A3B8] mt-1 font-mono tabular-nums">
                      <span>{formatTime(log.timestamp)}</span>
                      <span aria-hidden="true">·</span>
                      <span className={statusColor}>{statusLabel}</span>
                      <span aria-hidden="true">·</span>
                      <span className={sens.colorClass}>{sens.label}</span>
                      <span aria-hidden="true">·</span>
                      <span>
                        {log.target === 'local-agent'
                          ? '本机 CLI'
                          : log.target === 'demo-sandbox'
                            ? '演练沙箱'
                            : '协议网关'}
                      </span>
                    </div>

                    <p className="text-xs text-[#64748B] truncate mt-1">{log.resultPreview}</p>
                  </button>
                );
              })
            )}
          </div>
        </section>

        {/* Right: Detailed Payload, Diff & Terminal Inspector */}
        <section className="lg:col-span-7 rounded-xl border border-[#1F2937] bg-[#111827] p-5 space-y-5 min-h-[420px]">
          {!selectedLog ? (
            <div className="h-80 flex items-center justify-center text-xs text-[#64748B]">
              点击左侧任意一条记录查看脱敏入参、安全输出与代码变更 Diff
            </div>
          ) : (
            <>
              <div className="flex flex-wrap items-start justify-between gap-3 pb-4 border-b border-[#1F2937]">
                <div>
                  <div className="flex items-center gap-2">
                    {selectedLog.status === 'ok' ? (
                      <CheckCircle2 className="w-4 h-4 text-[#22C55E]" />
                    ) : selectedLog.status === 'blocked' ? (
                      <ShieldBan className="w-4 h-4 text-[#F59E0B]" />
                    ) : (
                      <AlertCircle className="w-4 h-4 text-[#EF4444]" />
                    )}
                    <h3 className="font-mono text-sm font-semibold text-white">
                      {selectedLog.toolName || selectedLog.method}
                    </h3>
                  </div>
                  <div className="flex flex-wrap items-center gap-2 text-xs text-[#94A3B8] mt-1 font-mono tabular-nums">
                    <span>{formatTime(selectedLog.timestamp)}</span>
                    <span aria-hidden="true">·</span>
                    <span>耗时 {selectedLog.durationMs}ms</span>
                    {selectedLog.policyVersion !== undefined && (
                      <>
                        <span aria-hidden="true">·</span>
                        <span>策略 v{selectedLog.policyVersion}</span>
                      </>
                    )}
                    <span aria-hidden="true">·</span>
                    <span className={getSensitivityMeta(selectedLog.sensitivity).colorClass}>
                      {getSensitivityMeta(selectedLog.sensitivity).label}
                      {selectedLog.redactedFields && selectedLog.redactedFields > 0
                        ? `（已遮蔽 ${selectedLog.redactedFields} 处）`
                        : ''}
                    </span>
                    <span aria-hidden="true">·</span>
                    <span>
                      目标{' '}
                      {selectedLog.target === 'local-agent'
                        ? '本机 CLI'
                        : selectedLog.target === 'demo-sandbox'
                          ? '内置沙箱'
                          : 'MCP 协议层'}
                    </span>
                  </div>
                </div>
              </div>

              {(selectedLog.sensitivity === 'redacted' ||
                selectedLog.sensitivity === 'restricted') && (
                <div className="rounded-lg border border-[#D97706]/35 bg-[#D97706]/10 px-4 py-2.5 flex items-start gap-2.5 text-xs text-[#FCD34D] leading-5">
                  <ShieldAlert className="w-4 h-4 text-[#D97706] shrink-0 mt-0.5" />
                  <span>
                    服务端统一脱敏边界已生效：密钥、令牌、敏感路径或大段写入正文已在落入审计日志与 WebSocket 广播前被自动遮蔽或转为结构化摘要，浏览器端不持有原文。
                  </span>
                </div>
              )}

              {selectedLog.errorMessage && (
                <div className="rounded-lg border border-[#DC2626]/35 bg-[#DC2626]/10 px-4 py-3 text-xs text-[#FCA5A5] font-mono whitespace-pre-wrap">
                  {selectedLog.errorMessage}
                </div>
              )}

              {selectedLog.diff && (
                <div className="space-y-2">
                  <div className="text-xs font-medium text-[#CBD5E1]">代码变更 Diff（已脱敏）</div>
                  <DiffViewer diff={selectedLog.diff} />
                </div>
              )}

              {selectedLog.commandOutput && (
                <div className="space-y-2">
                  <div className="flex items-center justify-between text-xs">
                    <span className="font-medium text-[#CBD5E1]">本地 CLI 执行输出</span>
                    <span className="font-mono tabular-nums text-[#94A3B8]">
                      Exit Code: {selectedLog.commandOutput.exitCode ?? 'null'}
                      {selectedLog.commandOutput.timedOut ? ' · 已超时中止' : ''}
                    </span>
                  </div>
                  <div className="rounded-lg border border-[#1F2937] bg-[#0B0F17] p-3.5 font-mono text-xs leading-5 overflow-x-auto max-h-72 overflow-y-auto space-y-2">
                    <div className="text-[#93C5FD]">$ {selectedLog.commandOutput.command}</div>
                    {selectedLog.commandOutput.stdout && (
                      <pre className="text-[#E6EDF3] whitespace-pre-wrap">
                        {selectedLog.commandOutput.stdout}
                      </pre>
                    )}
                    {selectedLog.commandOutput.stderr && (
                      <pre className="text-[#FCA5A5] whitespace-pre-wrap">
                        {selectedLog.commandOutput.stderr}
                      </pre>
                    )}
                  </div>
                </div>
              )}

              {selectedLog.arguments && Object.keys(selectedLog.arguments).length > 0 && (
                <div className="space-y-2">
                  <div className="text-xs font-medium text-[#CBD5E1]">调用参数安全摘要 (JSON)</div>
                  <pre className="rounded-lg border border-[#1F2937] bg-[#0B0F17] p-3.5 font-mono text-xs text-[#CBD5E1] overflow-x-auto max-h-52 overflow-y-auto">
                    {JSON.stringify(selectedLog.arguments, null, 2)}
                  </pre>
                </div>
              )}

              {selectedLog.fullResult !== undefined && (
                <div className="space-y-2">
                  <div className="text-xs font-medium text-[#CBD5E1]">返回内容（脱敏视图）</div>
                  <pre className="rounded-lg border border-[#1F2937] bg-[#0B0F17] p-3.5 font-mono text-xs text-[#CBD5E1] overflow-x-auto max-h-72 overflow-y-auto whitespace-pre-wrap">
                    {typeof selectedLog.fullResult === 'string'
                      ? selectedLog.fullResult
                      : JSON.stringify(selectedLog.fullResult, null, 2)}
                  </pre>
                </div>
              )}
            </>
          )}
        </section>
      </div>
    </div>
  );
}

function ConcurrencyStatusStrip({ workspaceLock }: { workspaceLock: WorkspaceLockStatus }) {
  const isWriting = workspaceLock.mode === 'writing' || workspaceLock.queuedWriters > 0;
  return (
    <section className="rounded-lg border border-[#1F2937] bg-[#111827] px-4 py-2.5 flex flex-wrap items-center justify-between gap-3 text-xs font-mono tabular-nums">
      <div className="flex flex-wrap items-center gap-3 text-[#CBD5E1]">
        <span className="inline-flex items-center gap-1.5 font-sans font-medium text-white">
          <Lock className={`w-3.5 h-3.5 ${isWriting ? 'text-[#D97706]' : 'text-[#3B82F6]'}`} />
          <span>工作区并发锁</span>
        </span>
        <span className="text-[#64748B]" aria-hidden="true">·</span>
        <span>
          模式:{' '}
          <span className={isWriting ? 'text-[#F59E0B]' : 'text-[#93C5FD]'}>
            {workspaceLock.mode === 'writing'
              ? `独占写 (${workspaceLock.activeWriter?.toolName || 'write'}${
                  workspaceLock.activeWriter?.targetPath
                    ? ` @ ${workspaceLock.activeWriter.targetPath}`
                    : ''
                })`
              : workspaceLock.mode === 'reading'
                ? '并发只读'
                : '空闲'}
          </span>
        </span>
        <span className="text-[#64748B]" aria-hidden="true">·</span>
        <span>活跃读 {workspaceLock.activeReaders}</span>
        <span className="text-[#64748B]" aria-hidden="true">·</span>
        <span>写队列等待 {workspaceLock.queuedWriters}</span>
      </div>

      {workspaceLock.lastConflict && (
        <div className="text-[#FCA5A5] truncate max-w-md">
          最近修订冲突 ({formatTime(workspaceLock.lastConflict.timestamp)}):{' '}
          {workspaceLock.lastConflict.path || workspaceLock.lastConflict.toolName}
        </div>
      )}
    </section>
  );
}
