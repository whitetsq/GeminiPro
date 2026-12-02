import { useState } from 'react';
import {
  CheckCircle2,
  Play,
  RotateCcw,
  TerminalSquare,
  XCircle,
  Zap,
} from 'lucide-react';
import type { BridgeStateSnapshot, InspectorResponse } from '../shared/types.ts';
import { MCP_TOOL_SPECS } from '../server/mcpTools.ts';

interface InspectorViewProps {
  state: BridgeStateSnapshot;
  onRunRpc: (rpcPayload: Record<string, unknown>) => Promise<InspectorResponse>;
  onToggleSandbox: (enabled: boolean) => Promise<void>;
  onResetSandbox: () => Promise<void>;
}

interface SelfCheckStep {
  label: string;
  method: string;
  ok: boolean;
  durationMs: number;
  summary: string;
}

export function InspectorView({
  state,
  onRunRpc,
  onToggleSandbox,
  onResetSandbox,
}: InspectorViewProps) {
  const [selectedTool, setSelectedTool] = useState(MCP_TOOL_SPECS[0].name);
  const [argsJson, setArgsJson] = useState(JSON.stringify(MCP_TOOL_SPECS[0].sampleArgs, null, 2));
  const [rawMode, setRawMode] = useState(false);
  const [rawRpcJson, setRawRpcJson] = useState(
    JSON.stringify(
      {
        jsonrpc: '2.0',
        id: 1,
        method: 'tools/call',
        params: {
          name: MCP_TOOL_SPECS[0].name,
          arguments: MCP_TOOL_SPECS[0].sampleArgs,
        },
      },
      null,
      2
    )
  );
  const [running, setRunning] = useState(false);
  const [checkingAll, setCheckingAll] = useState(false);
  const [selfCheckSteps, setSelfCheckSteps] = useState<SelfCheckStep[]>([]);
  const [lastResponse, setLastResponse] = useState<InspectorResponse | null>(null);
  const [parseError, setParseError] = useState<string | null>(null);

  const activeToolSpec = MCP_TOOL_SPECS.find((t) => t.name === selectedTool) || MCP_TOOL_SPECS[0];

  const handleSelectTool = (toolName: string) => {
    setSelectedTool(toolName);
    const spec = MCP_TOOL_SPECS.find((t) => t.name === toolName) || MCP_TOOL_SPECS[0];
    const prettyArgs = JSON.stringify(spec.sampleArgs, null, 2);
    setArgsJson(prettyArgs);
    setRawRpcJson(
      JSON.stringify(
        {
          jsonrpc: '2.0',
          id: Date.now() % 10000,
          method: 'tools/call',
          params: {
            name: spec.name,
            arguments: spec.sampleArgs,
          },
        },
        null,
        2
      )
    );
    setParseError(null);
  };

  const handleSendRequest = async () => {
    setParseError(null);
    let payload: Record<string, unknown>;
    try {
      if (rawMode) {
        payload = JSON.parse(rawRpcJson);
      } else {
        const parsedArgs = argsJson.trim() ? JSON.parse(argsJson) : {};
        payload = {
          jsonrpc: '2.0',
          id: Date.now() % 10000,
          method: 'tools/call',
          params: {
            name: selectedTool,
            arguments: parsedArgs,
          },
        };
      }
    } catch (err) {
      setParseError(err instanceof Error ? `JSON 格式错误：${err.message}` : 'JSON 格式无效');
      return;
    }

    setRunning(true);
    try {
      const response = await onRunRpc(payload);
      setLastResponse(response);
    } catch (err) {
      setParseError(err instanceof Error ? err.message : '请求失败');
    } finally {
      setRunning(false);
    }
  };

  const handleFullHandshakeTest = async () => {
    setCheckingAll(true);
    setSelfCheckSteps([]);
    setParseError(null);
    const results: SelfCheckStep[] = [];

    try {
      // 1. initialize
      const initRes = await onRunRpc({
        jsonrpc: '2.0',
        id: 1,
        method: 'initialize',
        params: {
          protocolVersion: '2025-03-26',
          capabilities: {},
          clientInfo: { name: 'GeminiPro Inspector', version: '1.0.0' },
        },
      });
      const sid = initRes.headers['Mcp-Session-Id'] || '(stateless)';
      results.push({
        label: '1. 协议握手 (initialize)',
        method: 'initialize',
        ok: initRes.httpStatus === 200,
        durationMs: initRes.durationMs,
        summary: `HTTP ${initRes.httpStatus} · Mcp-Session-Id: ${sid.slice(0, 12)}`,
      });
      setSelfCheckSteps([...results]);

      // 2. notifications/initialized
      const notifyRes = await onRunRpc({
        jsonrpc: '2.0',
        method: 'notifications/initialized',
      });
      results.push({
        label: '2. 就绪通知 (notifications/initialized)',
        method: 'notifications/initialized',
        ok: notifyRes.httpStatus === 202,
        durationMs: notifyRes.durationMs,
        summary: `HTTP ${notifyRes.httpStatus} Accepted`,
      });
      setSelfCheckSteps([...results]);

      // 3. tools/list
      const listRes = await onRunRpc({
        jsonrpc: '2.0',
        id: 2,
        method: 'tools/list',
      });
      const toolsCount = Array.isArray((listRes.body as { result?: { tools?: unknown[] } })?.result?.tools)
        ? ((listRes.body as { result: { tools: unknown[] } }).result.tools).length
        : 0;
      results.push({
        label: '3. 工具发现 (tools/list)',
        method: 'tools/list',
        ok: listRes.httpStatus === 200 && toolsCount > 0,
        durationMs: listRes.durationMs,
        summary: `返回 ${toolsCount} 个当前策略允许的工具`,
      });
      setSelfCheckSteps([...results]);

      // 4. repo_overview
      const overviewRes = await onRunRpc({
        jsonrpc: '2.0',
        id: 3,
        method: 'tools/call',
        params: { name: 'repo_overview', arguments: { maxDepth: 2 } },
      });
      const isToolErr = Boolean(
        (overviewRes.body as { result?: { isError?: boolean } })?.result?.isError
      );
      results.push({
        label: '4. 真实工具调用 (repo_overview)',
        method: 'tools/call',
        ok: overviewRes.httpStatus === 200 && !isToolErr,
        durationMs: overviewRes.durationMs,
        summary: isToolErr
          ? '调用返回错误（请确认已启动本地 CLI 或开启演练沙箱）'
          : state.agent.connected
            ? `已直连本机工作区 ${state.agent.workspaceName || ''}`
            : '内置演练沙箱响应正常',
      });
      setSelfCheckSteps([...results]);
      setLastResponse(overviewRes);
    } catch (err) {
      setParseError(err instanceof Error ? err.message : '自检过程中发生错误');
    } finally {
      setCheckingAll(false);
    }
  };

  const extractedText = (() => {
    const b = lastResponse?.body as { result?: { content?: Array<{ text?: string }> } } | undefined;
    return b?.result?.content?.[0]?.text ?? null;
  })();

  return (
    <div className="space-y-6">
      {/* Execution Target & One-Click Handshake Bar */}
      <section className="rounded-xl border border-[#1F2937] bg-[#111827] p-5 flex flex-wrap items-center justify-between gap-4">
        <div className="space-y-1">
          <div className="flex items-center gap-2 text-sm font-semibold text-white">
            <TerminalSquare className="w-4 h-4 text-[#3B82F6]" />
            <span>MCP Streamable HTTP 协议自检台</span>
          </div>
          <p className="text-xs text-[#94A3B8]">
            当前路由目标：
            <span className="text-[#E6EDF3] font-medium ml-1">
              {state.agent.connected
                ? `已连接本机工作区（${state.agent.workspaceName || 'local'}）`
                : state.demoSandboxEnabled
                  ? '内置演练沙箱（仅限本自检台调试，外部 /mcp 不会静默回退到沙箱）'
                  : '未连接本机 CLI（自检沙箱已关闭）'}
            </span>
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          {!state.agent.connected && (
            <>
              <button
                type="button"
                onClick={() => onToggleSandbox(!state.demoSandboxEnabled)}
                className="px-3 py-2 rounded-lg border border-[#2D3A4F] bg-[#172033] hover:bg-[#1E293B] text-xs text-[#CBD5E1] transition-colors whitespace-nowrap shrink-0 cursor-pointer"
              >
                {state.demoSandboxEnabled ? '关闭内置演练沙箱' : '开启内置演练沙箱'}
              </button>
              {state.demoSandboxEnabled && (
                <button
                  type="button"
                  onClick={onResetSandbox}
                  className="flex items-center gap-1.5 px-3 py-2 rounded-lg border border-[#1F2937] bg-[#0B0F17] hover:bg-[#172033] text-xs text-[#94A3B8] hover:text-white transition-colors whitespace-nowrap shrink-0 cursor-pointer"
                >
                  <RotateCcw className="w-3.5 h-3.5" />
                  <span>重置沙箱文件</span>
                </button>
              )}
            </>
          )}
          <button
            type="button"
            onClick={handleFullHandshakeTest}
            disabled={checkingAll}
            className="flex items-center gap-2 px-4 py-2 rounded-lg bg-[#3B82F6] hover:bg-[#2563EB] disabled:opacity-50 text-white text-xs font-medium transition-colors whitespace-nowrap shrink-0 cursor-pointer"
          >
            <Zap className="w-3.5 h-3.5" />
            <span>{checkingAll ? '正在执行全链路自检...' : '一键全链路协议自检'}</span>
          </button>
        </div>
      </section>

      {/* Handshake Checklist Results */}
      {selfCheckSteps.length > 0 && (
        <section className="rounded-xl border border-[#1F2937] bg-[#111827] divide-y divide-[#1F2937]">
          {selfCheckSteps.map((step) => (
            <div key={step.label} className="px-5 py-3 flex flex-wrap items-center justify-between gap-3 text-xs">
              <div className="flex items-center gap-2.5">
                {step.ok ? (
                  <CheckCircle2 className="w-4 h-4 text-[#22C55E] shrink-0" />
                ) : (
                  <XCircle className="w-4 h-4 text-[#EF4444] shrink-0" />
                )}
                <span className="font-medium text-white">{step.label}</span>
              </div>
              <div className="flex items-center gap-2 text-[#94A3B8] font-mono tabular-nums">
                <span>{step.summary}</span>
                <span aria-hidden="true">·</span>
                <span>{step.durationMs}ms</span>
              </div>
            </div>
          ))}
        </section>
      )}

      {/* Interactive Tool Playground */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5 items-start">
        {/* Left: Request Builder */}
        <section className="lg:col-span-5 rounded-xl border border-[#1F2937] bg-[#111827] p-5 space-y-4">
          <div className="flex items-center justify-between gap-2">
            <h3 className="text-sm font-semibold text-white">构造工具调用请求</h3>
            <div className="flex items-center gap-1 p-0.5 rounded-md bg-[#0B0F17] border border-[#1F2937]">
              <button
                type="button"
                onClick={() => setRawMode(false)}
                className={`px-2.5 py-1 rounded text-xs cursor-pointer ${
                  !rawMode ? 'bg-[#172033] text-white' : 'text-[#94A3B8] hover:text-white'
                }`}
              >
                按工具选择
              </button>
              <button
                type="button"
                onClick={() => {
                  try {
                    const parsedArgs = argsJson.trim() ? JSON.parse(argsJson) : {};
                    setRawRpcJson(
                      JSON.stringify(
                        {
                          jsonrpc: '2.0',
                          id: Date.now() % 10000,
                          method: 'tools/call',
                          params: { name: selectedTool, arguments: parsedArgs },
                        },
                        null,
                        2
                      )
                    );
                  } catch {
                    // keep previous raw JSON if argsJson is mid-edit
                  }
                  setRawMode(true);
                }}
                className={`px-2.5 py-1 rounded text-xs cursor-pointer ${
                  rawMode ? 'bg-[#172033] text-white' : 'text-[#94A3B8] hover:text-white'
                }`}
              >
                原始 JSON-RPC
              </button>
            </div>
          </div>

          {!rawMode ? (
            <>
              <div>
                <label htmlFor="tool-select" className="block text-xs text-[#94A3B8] mb-1.5">
                  选择 MCP 工具（共 {MCP_TOOL_SPECS.length} 个）
                </label>
                <select
                  id="tool-select"
                  value={selectedTool}
                  onChange={(e) => handleSelectTool(e.target.value)}
                  className="w-full px-3 py-2 text-xs font-mono rounded-lg bg-[#0B0F17] border border-[#2D3A4F] text-white focus:outline-none focus:border-[#3B82F6]"
                >
                  {MCP_TOOL_SPECS.map((tool) => (
                    <option key={tool.name} value={tool.name}>
                      {tool.name} ({tool.access})
                    </option>
                  ))}
                </select>
                <p className="text-xs text-[#94A3B8] mt-2 leading-5">{activeToolSpec.description}</p>
              </div>

              <div>
                <label htmlFor="tool-args-json" className="block text-xs text-[#94A3B8] mb-1.5">
                  arguments (JSON)
                </label>
                <textarea
                  id="tool-args-json"
                  rows={9}
                  value={argsJson}
                  onChange={(e) => setArgsJson(e.target.value)}
                  className="w-full p-3 text-xs font-mono leading-5 rounded-lg bg-[#0B0F17] border border-[#2D3A4F] text-[#E6EDF3] focus:outline-none focus:border-[#3B82F6]"
                />
              </div>
            </>
          ) : (
            <div>
              <label htmlFor="raw-rpc-json" className="block text-xs text-[#94A3B8] mb-1.5">
                POST /mcp 请求体 (JSON-RPC 2.0)
              </label>
              <textarea
                id="raw-rpc-json"
                rows={13}
                value={rawRpcJson}
                onChange={(e) => setRawRpcJson(e.target.value)}
                className="w-full p-3 text-xs font-mono leading-5 rounded-lg bg-[#0B0F17] border border-[#2D3A4F] text-[#E6EDF3] focus:outline-none focus:border-[#3B82F6]"
              />
            </div>
          )}

          {parseError && (
            <div className="text-xs text-[#FCA5A5] bg-[#DC2626]/10 border border-[#DC2626]/30 rounded-lg px-3 py-2">
              {parseError}
            </div>
          )}

          <button
            type="button"
            onClick={handleSendRequest}
            disabled={running}
            className="w-full flex items-center justify-center gap-2 py-2.5 px-4 rounded-lg bg-[#3B82F6] hover:bg-[#2563EB] disabled:opacity-50 text-white text-xs font-medium transition-colors cursor-pointer"
          >
            <Play className="w-3.5 h-3.5" />
            <span>{running ? '执行中...' : '发送 MCP 请求'}</span>
          </button>
        </section>

        {/* Right: Wire Response */}
        <section className="lg:col-span-7 rounded-xl border border-[#1F2937] bg-[#111827] p-5 space-y-4 min-h-[420px]">
          <div className="flex flex-wrap items-center justify-between gap-2 pb-3 border-b border-[#1F2937]">
            <h3 className="text-sm font-semibold text-white">响应报文</h3>
            {lastResponse && (
              <div className="flex items-center gap-2 text-xs font-mono tabular-nums text-[#94A3B8]">
                <span className={lastResponse.httpStatus < 400 ? 'text-[#22C55E]' : 'text-[#EF4444]'}>
                  HTTP {lastResponse.httpStatus}
                </span>
                <span aria-hidden="true">·</span>
                <span>{lastResponse.durationMs}ms</span>
                {lastResponse.headers['Mcp-Session-Id'] && (
                  <>
                    <span aria-hidden="true">·</span>
                    <span>Session {lastResponse.headers['Mcp-Session-Id'].slice(0, 8)}</span>
                  </>
                )}
              </div>
            )}
          </div>

          {!lastResponse ? (
            <div className="h-72 flex items-center justify-center text-xs text-[#64748B]">
              点击「一键全链路协议自检」或「发送 MCP 请求」查看真实 Streamable HTTP 响应
            </div>
          ) : (
            <div className="space-y-4">
              {extractedText !== null && (
                <div>
                  <div className="text-xs text-[#94A3B8] mb-1.5">工具返回文本内容</div>
                  <pre className="rounded-lg border border-[#1F2937] bg-[#0B0F17] p-3.5 font-mono text-xs leading-5 text-[#E6EDF3] overflow-x-auto max-h-72 overflow-y-auto whitespace-pre-wrap">
                    {extractedText}
                  </pre>
                </div>
              )}

              <div>
                <div className="text-xs text-[#94A3B8] mb-1.5">原始 JSON-RPC 响应体</div>
                <pre className="rounded-lg border border-[#1F2937] bg-[#0B0F17] p-3.5 font-mono text-xs leading-5 text-[#94A3B8] overflow-x-auto max-h-64 overflow-y-auto">
                  {JSON.stringify(lastResponse.body, null, 2)}
                </pre>
              </div>
            </div>
          )}
        </section>
      </div>
    </div>
  );
}
