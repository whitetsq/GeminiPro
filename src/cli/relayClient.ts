import path from 'node:path';
import type { SecurityPolicy } from '../shared/types.ts';
import {
  mergeTightenedPolicy,
  VersionedPolicyContext,
} from '../core/policy.ts';
import { GEMINIPRO_VERSION, RELAY_PROTOCOL_VERSION } from '../core/version.ts';
import { RevisionConflictError, WorkspaceLockCoordinator } from '../core/workspaceLock.ts';
import type { ResolvedRuntimeConfig } from './args.ts';
import { createLocalToolExecutor, getGitBranch } from './workspaceTools.ts';

function buildRelayWsUrl(rawRelay: string, token: string): string {
  const parsed = new URL(rawRelay);
  if (parsed.protocol === 'http:') parsed.protocol = 'ws:';
  if (parsed.protocol === 'https:') parsed.protocol = 'wss:';
  if (!parsed.pathname || parsed.pathname === '/') {
    parsed.pathname = '/ws/agent';
  }
  parsed.searchParams.set('token', token);
  return parsed.toString();
}

export async function startRelayClient(runtime: ResolvedRuntimeConfig): Promise<void> {
  const { workspaceRoot, relay, token, effectivePolicy, localCeiling } = runtime;
  if (!relay) {
    throw new Error('Relay URL is required. Usage: geminipro connect --relay wss://<host>/ws/agent --token <token>');
  }

  const WebSocketCtor = globalThis.WebSocket;
  if (!WebSocketCtor) {
    throw new Error('Global WebSocket is unavailable in this Node.js runtime. Upgrade to Node.js 20.11+ or 22+.');
  }

  const policyContext = new VersionedPolicyContext(effectivePolicy);
  let activeWs: WebSocket | null = null;
  let stopped = false;

  const sendJson = (payload: Record<string, unknown>) => {
    if (activeWs && activeWs.readyState === WebSocketCtor.OPEN) {
      activeWs.send(JSON.stringify(payload));
    }
  };

  const lockCoordinator = new WorkspaceLockCoordinator({
    onStatusChange: (status) => {
      sendJson({ type: 'lock:status', workspaceLock: status });
    },
  });

  const { executeTool } = createLocalToolExecutor({
    workspaceRoot,
    policyContext,
    lockCoordinator,
  });

  const branch = getGitBranch(workspaceRoot);
  const wsUrl = buildRelayWsUrl(relay, token);

  console.log('');
  console.log('==================================================================');
  console.log(`  GeminiPro Cloud Relay Client v${GEMINIPRO_VERSION}`);
  console.log(`  Workspace : ${workspaceRoot}`);
  console.log(`  Git Branch: ${branch}`);
  console.log(`  Local Cap : readOnly=${localCeiling.readOnly} | maxShell=${localCeiling.maxShellMode}`);
  console.log(`  Relay URL : ${relay}`);
  console.log('==================================================================');
  if (localCeiling.readOnly) {
    console.log('  Safety Note: Default Read-Only ceiling active. Re-run with --allow-write to permit remote edits.');
  }

  let reconnectDelayMs = 1500;

  const connectOnce = () => {
    if (stopped) return;
    const ws = new WebSocketCtor(wsUrl);
    activeWs = ws;

    ws.addEventListener('open', () => {
      reconnectDelayMs = 1500;
      console.log(`[Relay] Connected to ${relay} (protocol v${RELAY_PROTOCOL_VERSION}).`);
      sendJson({
        type: 'agent:hello',
        payload: {
          workspaceName: path.basename(workspaceRoot),
          rootPath: workspaceRoot,
          gitBranch: branch,
          platform: process.platform,
          nodeVersion: process.version,
          cliVersion: GEMINIPRO_VERSION,
          protocolVersion: RELAY_PROTOCOL_VERSION,
          capabilities: ['workspace-lock', 'revision-check', 'schema-validation', 'local-task-engine'],
          localShellMode: localCeiling.maxShellMode,
          localReadOnly: localCeiling.readOnly,
        },
      });
      sendJson({ type: 'lock:status', workspaceLock: lockCoordinator.getStatus() });
    });

    ws.addEventListener('message', async (event) => {
      let msg: Record<string, unknown>;
      try {
        msg = JSON.parse(String(event.data));
      } catch {
        return;
      }

      if (msg.type === 'server:hello') {
        const payload = (msg.payload && typeof msg.payload === 'object'
          ? msg.payload
          : msg) as Record<string, unknown>;
        console.log(
          `[Relay] Handshake acknowledged by server v${String(payload.serverVersion || 'unknown')} (protocol v${String(payload.protocolVersion || RELAY_PROTOCOL_VERSION)}).`
        );
        return;
      }

      if (msg.type === 'policy:update' && msg.policy && typeof msg.policy === 'object') {
        const tightened = mergeTightenedPolicy(
          localCeiling,
          msg.policy as Partial<SecurityPolicy>,
          policyContext.getPolicy()
        );
        const { version } = policyContext.update(tightened);
        console.log(
          `[Policy] Applied tightened remote policy (local v${version}): readOnly=${tightened.readOnly}, shellMode=${tightened.shellMode}`
        );
        return;
      }

      if (msg.type === 'tool:invoke') {
        const callId = typeof msg.callId === 'string' ? msg.callId : String(msg.requestId || '');
        const toolName = typeof msg.toolName === 'string' ? msg.toolName : String(msg.tool || '');
        const toolArgs = (
          msg.arguments && typeof msg.arguments === 'object'
            ? msg.arguments
            : msg.args && typeof msg.args === 'object'
              ? msg.args
              : {}
        ) as Record<string, unknown>;
        if (!callId || !toolName) return;

        const started = Date.now();
        try {
          const out = await executeTool(toolName, toolArgs);
          sendJson({
            type: 'tool:result',
            callId,
            ok: true,
            durationMs: Date.now() - started,
            result: {
              text: JSON.stringify(out.result, null, 2),
              diff: out.diff,
              commandOutput: toolName === 'run_command' ? out.result : undefined,
            },
          });
        } catch (err) {
          const message = err instanceof Error ? err.message : String(err);
          const errorCode = err instanceof RevisionConflictError ? err.code : undefined;
          sendJson({
            type: 'tool:result',
            callId,
            ok: false,
            durationMs: Date.now() - started,
            error: message,
            errorCode,
          });
        }
      }
    });

    ws.addEventListener('close', (ev) => {
      activeWs = null;
      const code = ev.code;
      const reason = ev.reason || '';
      console.log(`[Relay] Disconnected (code=${code}${reason ? `, reason=${reason}` : ''}).`);
      if (code === 4001 || code === 4002 || stopped) {
        console.log('[Relay] Session closed permanently by server. Exiting.');
        process.exit(0);
      }
      setTimeout(() => connectOnce(), reconnectDelayMs);
      reconnectDelayMs = Math.min(15_000, reconnectDelayMs * 2);
    });

    ws.addEventListener('error', () => {
      // close event handles reconnect
    });
  };

  connectOnce();

  const shutdown = () => {
    stopped = true;
    try {
      activeWs?.close(1000, 'Client shutdown');
    } catch {
      // ignore
    }
    process.exit(0);
  };

  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);
}
