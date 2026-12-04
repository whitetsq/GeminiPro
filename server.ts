import 'dotenv/config';
import crypto from 'node:crypto';
import http from 'node:http';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import express, { type Request, type Response, type NextFunction } from 'express';
import { WebSocketServer, WebSocket } from 'ws';
import type {
  AgentMetadata,
  BridgeStateSnapshot,
  ConsoleAuthStatus,
  InvocationLog,
  SecurityPolicy,
} from './src/shared/types.ts';
import {
  DEFAULT_SECURITY_POLICY,
  getActiveMcpTools,
  isToolBlockedByPolicy,
} from './src/server/mcpTools.ts';
import { DemoSandboxWorkspace } from './src/server/demoSandbox.ts';
import { generateLocalCliScript } from './src/server/cliGenerator.ts';
import { McpOAuthProvider } from './src/server/mcpOAuth.ts';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const PORT = Number(process.env.PORT || 3000);
const IS_PROD = process.env.NODE_ENV === 'production' || process.argv.includes('--prod');
const ALLOW_UNAUTHENTICATED = process.argv.includes('--allow-unauthenticated');
const REQUIRE_AUTH_IN_PROD = IS_PROD && !ALLOW_UNAUTHENTICATED;
const SHELL_RANK: Record<SecurityPolicy['shellMode'], number> = {
  disabled: 0,
  allowlist: 1,
  unrestricted: 2,
};

// -------------------- Timing-Safe Crypto & Console Passcode Guard --------------------
function timingSafeEqualString(a: string, b: string): boolean {
  const bufA = Buffer.from(a);
  const bufB = Buffer.from(b);
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

function hashPasscode(passcode: string, saltHex?: string): { hashHex: string; saltHex: string } {
  const salt = saltHex || crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(passcode, salt, 32).toString('hex');
  return { hashHex: derived, saltHex: salt };
}

class ConsoleAuthManager {
  private claimedHash: { hashHex: string; saltHex: string } | null = null;
  private envLocked = false;
  private readonly requireAuth: boolean;
  private validSessions = new Set<string>();
  private failedAttempts = new Map<string, { count: number; resetAt: number }>();

  constructor(requireAuth = false) {
    this.requireAuth = requireAuth;
    const envPass = (process.env.GEMINIPRO_ADMIN_PASSCODE || '').trim();
    if (envPass.length >= 6 && !/^MY_|^change-me/i.test(envPass)) {
      this.claimedHash = hashPasscode(envPass);
      this.envLocked = true;
    }
  }

  getMode(): ConsoleAuthStatus['mode'] {
    return this.claimedHash ? 'locked' : 'open';
  }

  isLocked(): boolean {
    return this.claimedHash !== null;
  }

  isEnvLocked(): boolean {
    return this.envLocked || this.requireAuth;
  }

  private addSession(token: string) {
    this.validSessions.add(token);
    if (this.validSessions.size > 50) {
      const oldest = this.validSessions.values().next().value;
      if (oldest) this.validSessions.delete(oldest);
    }
  }

  isRateLimited(ip: string): boolean {
    const entry = this.failedAttempts.get(ip);
    if (!entry) return false;
    if (Date.now() > entry.resetAt) {
      this.failedAttempts.delete(ip);
      return false;
    }
    return entry.count >= 12;
  }

  recordFailure(ip: string) {
    const now = Date.now();
    const entry = this.failedAttempts.get(ip);
    if (!entry || now > entry.resetAt) {
      this.failedAttempts.set(ip, { count: 1, resetAt: now + 5 * 60_000 });
    } else {
      entry.count += 1;
    }
    if (this.failedAttempts.size > 500) {
      for (const [k, v] of this.failedAttempts.entries()) {
        if (now > v.resetAt) this.failedAttempts.delete(k);
      }
    }
  }

  clearFailures(ip: string) {
    this.failedAttempts.delete(ip);
  }

  setPasscode(passcode: string): string {
    const trimmed = passcode.trim();
    if (trimmed.length < 6) {
      throw new Error('口令长度至少需要 6 位字符。');
    }
    this.claimedHash = hashPasscode(trimmed);
    // Preserve envLocked & requireAuth invariants across passcode rotations
    this.validSessions.clear();
    const sessionToken = crypto.randomBytes(32).toString('hex');
    this.addSession(sessionToken);
    return sessionToken;
  }

  verifyAndCreateSession(passcode: string, ip: string): string | null {
    if (this.isRateLimited(ip)) {
      return null;
    }
    if (!this.claimedHash) {
      const sessionToken = crypto.randomBytes(32).toString('hex');
      this.addSession(sessionToken);
      return sessionToken;
    }
    const trimmed = passcode.trim();
    const check = hashPasscode(trimmed, this.claimedHash.saltHex);
    const ok = timingSafeEqualString(check.hashHex, this.claimedHash.hashHex);

    if (!ok) {
      this.recordFailure(ip);
      return null;
    }
    this.clearFailures(ip);
    const sessionToken = crypto.randomBytes(32).toString('hex');
    this.addSession(sessionToken);
    return sessionToken;
  }

  verifyPasscodeOnly(passcode: string): boolean {
    if (!this.claimedHash) return false;
    const trimmed = passcode.trim();
    if (!trimmed) return false;
    const check = hashPasscode(trimmed, this.claimedHash.saltHex);
    return timingSafeEqualString(check.hashHex, this.claimedHash.hashHex);
  }

  verifyBearer(token: string | null | undefined): boolean {
    if (!this.claimedHash) return true;
    if (!token) return false;
    for (const valid of this.validSessions) {
      if (timingSafeEqualString(token, valid)) return true;
    }
    return false;
  }

  revokeSession(token: string | null | undefined) {
    if (!token) return;
    this.validSessions.delete(token);
  }

  disableLock() {
    if (this.requireAuth) {
      throw new Error('生产模式强制启用控制台口令保护，运行期间无法关闭。');
    }
    if (this.envLocked) {
      throw new Error('口令锁由环境变量 GEMINIPRO_ADMIN_PASSCODE 控制，无法在界面关闭。');
    }
    this.claimedHash = null;
    this.validSessions.clear();
  }
}

// -------------------- Authoritative Bridge Store --------------------
interface PendingRpcCall {
  resolve: (value: {
    ok: boolean;
    durationMs?: number;
    result?: { text: string; diff?: InvocationLog['diff']; commandOutput?: InvocationLog['commandOutput'] };
    error?: string;
  }) => void;
  reject: (err: Error) => void;
  timer: NodeJS.Timeout;
}

class BridgeStore {
  token = crypto.randomBytes(32).toString('hex');
  policy: SecurityPolicy = structuredClone(DEFAULT_SECURITY_POLICY);
  agent: AgentMetadata = { connected: false };
  agentSocket: WebSocket | null = null;
  consoleSockets = new Map<WebSocket, string | null>();
  logs: InvocationLog[] = [];
  demoSandboxEnabled = true;
  mcpSessions = new Set<string>();
  serverStartedAt = new Date().toISOString();
  pendingCalls = new Map<string, PendingRpcCall>();
  sandbox = new DemoSandboxWorkspace();

  getEffectivePolicy(): SecurityPolicy {
    if (!this.agent.connected) return this.policy;
    const localReadOnly = Boolean(this.agent.localReadOnly);
    const localShell = this.agent.localShellMode ?? this.policy.shellMode;
    const effectiveShell =
      SHELL_RANK[localShell] < SHELL_RANK[this.policy.shellMode]
        ? localShell
        : this.policy.shellMode;
    return {
      ...this.policy,
      readOnly: this.policy.readOnly || localReadOnly,
      shellMode: effectiveShell,
    };
  }

  trackMcpSession(sessionId: string) {
    this.mcpSessions.add(sessionId);
    if (this.mcpSessions.size > 200) {
      const oldest = this.mcpSessions.values().next().value;
      if (oldest) this.mcpSessions.delete(oldest);
    }
  }

  closeConsoleSockets(matchSession?: string | null) {
    for (const [sock, boundSession] of this.consoleSockets.entries()) {
      const shouldClose =
        matchSession === undefined ||
        (matchSession !== null && boundSession !== null && timingSafeEqualString(boundSession, matchSession));
      if (shouldClose) {
        try {
          sock.close(4001, 'Console session revoked');
        } catch {
          // ignore
        }
        this.consoleSockets.delete(sock);
      }
    }
  }

  appendLog(entry: InvocationLog) {
    this.logs.unshift(entry);
    if (this.logs.length > 200) {
      this.logs.length = 200;
    }
    this.broadcastConsole({ type: 'log:appended', log: entry });
  }

  clearLogs() {
    this.logs = [];
    this.broadcastConsole({ type: 'logs:cleared' });
  }

  rotateToken() {
    this.token = crypto.randomBytes(32).toString('hex');
    this.mcpSessions.clear();
    if (this.agentSocket) {
      try {
        this.agentSocket.close(4001, 'Token rotated');
      } catch {
        // ignore close error
      }
      this.agentSocket = null;
      this.agent = { connected: false };
    }
  }

  disconnectAgent(reason = 'Disconnected by console') {
    if (this.agentSocket) {
      try {
        this.agentSocket.close(4002, reason);
      } catch {
        // ignore
      }
      this.agentSocket = null;
    }
    this.agent = { connected: false };
    this.failAllPendingCalls('Local CLI agent disconnected.');
    this.broadcastConsole({ type: 'agent:status', agent: this.agent });
  }

  failAllPendingCalls(reason: string) {
    for (const [id, pending] of this.pendingCalls.entries()) {
      clearTimeout(pending.timer);
      pending.reject(new Error(reason));
      this.pendingCalls.delete(id);
    }
  }

  syncPolicyToAgent() {
    if (this.agentSocket && this.agentSocket.readyState === WebSocket.OPEN) {
      this.agentSocket.send(JSON.stringify({ type: 'policy:update', policy: this.policy }));
    }
  }

  broadcastConsole(payload: Record<string, unknown>) {
    const serialized = JSON.stringify(payload);
    for (const sock of this.consoleSockets.keys()) {
      if (sock.readyState === WebSocket.OPEN) {
        sock.send(serialized);
      }
    }
  }

  buildUrlsFromBase(baseUrl: string) {
    const cleanBase = baseUrl.replace(/\/+$/, '');
    const wsBase = cleanBase.replace(/^https:/i, 'wss:').replace(/^http:/i, 'ws:');
    return {
      publicBaseUrl: cleanBase,
      mcpUrlHeaderAuth: `${cleanBase}/mcp`,
      mcpUrlPathAuth: `${cleanBase}/mcp/${this.token}`,
      wsAgentUrl: `${wsBase}/ws/agent`,
    };
  }

  getSnapshot(baseUrl: string): BridgeStateSnapshot {
    const urls = this.buildUrlsFromBase(baseUrl);
    return {
      token: this.token,
      ...urls,
      agent: this.agent,
      policy: this.policy,
      logs: this.logs,
      demoSandboxEnabled: this.demoSandboxEnabled,
      activeMcpSessions: this.mcpSessions.size,
      serverStartedAt: this.serverStartedAt,
    };
  }

  invokeOnLocalAgent(
    toolName: string,
    args: Record<string, unknown>,
    timeoutMs: number
  ): Promise<{
    ok: boolean;
    durationMs?: number;
    result?: { text: string; diff?: InvocationLog['diff']; commandOutput?: InvocationLog['commandOutput'] };
    error?: string;
  }> {
    return new Promise((resolve, reject) => {
      if (!this.agentSocket || this.agentSocket.readyState !== WebSocket.OPEN) {
        return reject(new Error('No local GeminiPro CLI is currently connected.'));
      }
      const callId = crypto.randomUUID();
      const timer = setTimeout(() => {
        this.pendingCalls.delete(callId);
        reject(new Error(`Local CLI call "${toolName}" timed out after ${timeoutMs}ms.`));
      }, timeoutMs);

      this.pendingCalls.set(callId, { resolve, reject, timer });
      this.agentSocket.send(
        JSON.stringify({
          type: 'tool:invoke',
          callId,
          toolName,
          arguments: args,
        })
      );
    });
  }
}

const consoleAuth = new ConsoleAuthManager(REQUIRE_AUTH_IN_PROD);
const store = new BridgeStore();

function resolvePublicBaseUrl(req: Request): string {
  const forwardedProto = (req.headers['x-forwarded-proto'] as string | undefined)?.split(',')[0]?.trim();
  const proto = forwardedProto || req.protocol || 'http';
  const host = (req.headers['x-forwarded-host'] as string | undefined)?.split(',')[0]?.trim() || req.get('host');
  if (host) {
    return `${proto}://${host}`;
  }
  if (process.env.APP_URL && process.env.APP_URL !== 'MY_APP_URL') {
    return process.env.APP_URL;
  }
  return `http://localhost:${PORT}`;
}

function extractBearerToken(req: Request): string | null {
  const authHeader = req.headers.authorization;
  if (!authHeader || !authHeader.startsWith('Bearer ')) return null;
  return authHeader.slice(7).trim() || null;
}

function requireConsoleAuth(req: Request, res: Response, next: NextFunction) {
  const token = extractBearerToken(req);
  if (!consoleAuth.verifyBearer(token)) {
    res.status(401).json({ error: 'Console authentication required.' });
    return;
  }
  next();
}

// -------------------- MCP Streamable HTTP Core Handler --------------------
interface McpHandleResult {
  httpStatus: number;
  headers: Record<string, string>;
  body: unknown;
}

async function handleMcpJsonRpc(
  rpc: Record<string, unknown>,
  source: 'mcp-http' | 'inspector'
): Promise<McpHandleResult> {
  const started = Date.now();
  const id = rpc.id as string | number | null | undefined;
  const method = typeof rpc.method === 'string' ? rpc.method : '';
  const params = (rpc.params && typeof rpc.params === 'object' ? rpc.params : {}) as Record<string, unknown>;

  // Any JSON-RPC notification (method starting with notifications/ or missing id) returns 202 Accepted
  if (method.startsWith('notifications/') || id === undefined) {
    return {
      httpStatus: 202,
      headers: {},
      body: null,
    };
  }

  if (method === 'initialize') {
    const sessionId = crypto.randomUUID();
    store.trackMcpSession(sessionId);
    const protocolVersion =
      typeof params.protocolVersion === 'string' ? params.protocolVersion : '2025-03-26';
    const responseBody = {
      jsonrpc: '2.0',
      id,
      result: {
        protocolVersion,
        capabilities: {
          tools: { listChanged: false },
        },
        serverInfo: {
          name: 'GeminiPro MCP Bridge',
          version: '1.2.4',
        },
      },
    };
    store.appendLog({
      id: crypto.randomUUID(),
      timestamp: new Date().toISOString(),
      source,
      target: 'server',
      method: 'initialize',
      status: 'ok',
      durationMs: Date.now() - started,
      resultPreview: `Session ${sessionId.slice(0, 8)} initialized (${protocolVersion})`,
      fullResult: responseBody.result,
    });
    return {
      httpStatus: 200,
      headers: {
        'Content-Type': 'application/json',
        'Mcp-Session-Id': sessionId,
      },
      body: responseBody,
    };
  }

  if (method === 'ping') {
    return {
      httpStatus: 200,
      headers: { 'Content-Type': 'application/json' },
      body: { jsonrpc: '2.0', id, result: {} },
    };
  }

  if (method === 'resources/list') {
    return {
      httpStatus: 200,
      headers: { 'Content-Type': 'application/json' },
      body: { jsonrpc: '2.0', id, result: { resources: [] } },
    };
  }

  if (method === 'resources/templates/list') {
    return {
      httpStatus: 200,
      headers: { 'Content-Type': 'application/json' },
      body: { jsonrpc: '2.0', id, result: { resourceTemplates: [] } },
    };
  }

  if (method === 'prompts/list') {
    return {
      httpStatus: 200,
      headers: { 'Content-Type': 'application/json' },
      body: { jsonrpc: '2.0', id, result: { prompts: [] } },
    };
  }

  if (method === 'tools/list') {
    const tools = getActiveMcpTools(store.getEffectivePolicy());
    const responseBody = {
      jsonrpc: '2.0',
      id,
      result: { tools },
    };
    store.appendLog({
      id: crypto.randomUUID(),
      timestamp: new Date().toISOString(),
      source,
      target: 'server',
      method: 'tools/list',
      status: 'ok',
      durationMs: Date.now() - started,
      resultPreview: `Returned ${tools.length} active MCP tools`,
      fullResult: { toolNames: tools.map((t) => t.name) },
    });
    return {
      httpStatus: 200,
      headers: { 'Content-Type': 'application/json' },
      body: responseBody,
    };
  }

  if (method === 'tools/call') {
    const toolName = typeof params.name === 'string' ? params.name : '';
    const toolArgs = (
      params.arguments && typeof params.arguments === 'object' ? params.arguments : {}
    ) as Record<string, unknown>;

    const blockedReason = isToolBlockedByPolicy(toolName, toolArgs, store.getEffectivePolicy());
    if (blockedReason) {
      store.appendLog({
        id: crypto.randomUUID(),
        timestamp: new Date().toISOString(),
        source,
        target: store.agent.connected ? 'local-agent' : 'demo-sandbox',
        method: 'tools/call',
        toolName,
        arguments: toolArgs,
        status: 'blocked',
        durationMs: Date.now() - started,
        resultPreview: blockedReason,
        errorMessage: blockedReason,
      });
      return {
        httpStatus: 200,
        headers: { 'Content-Type': 'application/json' },
        body: {
          jsonrpc: '2.0',
          id,
          result: {
            content: [{ type: 'text', text: `Blocked by GeminiPro policy: ${blockedReason}` }],
            isError: true,
          },
        },
      };
    }

    // Route 1: Connected Real Local CLI Agent
    if (store.agent.connected && store.agentSocket?.readyState === WebSocket.OPEN) {
      try {
        const relayTimeout = Math.min(store.policy.maxCommandTimeoutMs + 10_000, 190_000);
        const reply = await store.invokeOnLocalAgent(toolName, toolArgs, relayTimeout);
        const durationMs = reply.durationMs ?? Date.now() - started;

        if (!reply.ok) {
          const errMsg = reply.error || 'Local CLI tool execution failed.';
          store.appendLog({
            id: crypto.randomUUID(),
            timestamp: new Date().toISOString(),
            source,
            target: 'local-agent',
            method: 'tools/call',
            toolName,
            arguments: toolArgs,
            status: 'error',
            durationMs,
            resultPreview: errMsg.slice(0, 180),
            errorMessage: errMsg,
          });
          return {
            httpStatus: 200,
            headers: { 'Content-Type': 'application/json' },
            body: {
              jsonrpc: '2.0',
              id,
              result: {
                content: [{ type: 'text', text: `Error: ${errMsg}` }],
                isError: true,
              },
            },
          };
        }

        const textOut = reply.result?.text ?? '';
        store.appendLog({
          id: crypto.randomUUID(),
          timestamp: new Date().toISOString(),
          source,
          target: 'local-agent',
          method: 'tools/call',
          toolName,
          arguments: toolArgs,
          status: 'ok',
          durationMs,
          resultPreview: textOut.split('\n').slice(0, 2).join(' ').slice(0, 180),
          fullResult: textOut,
          diff: reply.result?.diff,
          commandOutput: reply.result?.commandOutput,
        });

        return {
          httpStatus: 200,
          headers: { 'Content-Type': 'application/json' },
          body: {
            jsonrpc: '2.0',
            id,
            result: {
              content: [{ type: 'text', text: textOut }],
              isError: false,
            },
          },
        };
      } catch (err) {
        const errMsg = err instanceof Error ? err.message : 'Relay invocation failed.';
        store.appendLog({
          id: crypto.randomUUID(),
          timestamp: new Date().toISOString(),
          source,
          target: 'local-agent',
          method: 'tools/call',
          toolName,
          arguments: toolArgs,
          status: 'error',
          durationMs: Date.now() - started,
          resultPreview: errMsg.slice(0, 180),
          errorMessage: errMsg,
        });
        return {
          httpStatus: 200,
          headers: { 'Content-Type': 'application/json' },
          body: {
            jsonrpc: '2.0',
            id,
            result: {
              content: [{ type: 'text', text: `Relay error: ${errMsg}` }],
              isError: true,
            },
          },
        };
      }
    }

    // Route 2: Built-in Demo Sandbox is restricted strictly to the in-console Inspector.
    // External /mcp clients must NEVER silently fall back to the demo sandbox when the real CLI is offline.
    if (source === 'inspector' && store.demoSandboxEnabled) {
      try {
        const result = store.sandbox.executeTool(toolName, toolArgs, store.policy);
        const durationMs = Date.now() - started;
        store.appendLog({
          id: crypto.randomUUID(),
          timestamp: new Date().toISOString(),
          source,
          target: 'demo-sandbox',
          method: 'tools/call',
          toolName,
          arguments: toolArgs,
          status: 'ok',
          durationMs,
          resultPreview: result.text.split('\n').slice(0, 2).join(' ').slice(0, 180),
          fullResult: result.text,
          diff: result.diff,
          commandOutput: result.commandOutput,
        });
        return {
          httpStatus: 200,
          headers: { 'Content-Type': 'application/json' },
          body: {
            jsonrpc: '2.0',
            id,
            result: {
              content: [{ type: 'text', text: result.text }],
              isError: false,
            },
          },
        };
      } catch (err) {
        const errMsg = err instanceof Error ? err.message : 'Sandbox tool execution error.';
        store.appendLog({
          id: crypto.randomUUID(),
          timestamp: new Date().toISOString(),
          source,
          target: 'demo-sandbox',
          method: 'tools/call',
          toolName,
          arguments: toolArgs,
          status: 'error',
          durationMs: Date.now() - started,
          resultPreview: errMsg.slice(0, 180),
          errorMessage: errMsg,
        });
        return {
          httpStatus: 200,
          headers: { 'Content-Type': 'application/json' },
          body: {
            jsonrpc: '2.0',
            id,
            result: {
              content: [{ type: 'text', text: `Error: ${errMsg}` }],
              isError: true,
            },
          },
        };
      }
    }

    const offlineMsg =
      source === 'mcp-http'
        ? 'No local GeminiPro CLI is connected. Start `node geminipro.mjs --relay ...` on your computer before invoking tools.'
        : 'No local GeminiPro CLI is connected and Demo Sandbox is disabled. Start local CLI or enable Demo Sandbox in the Inspector.';
    store.appendLog({
      id: crypto.randomUUID(),
      timestamp: new Date().toISOString(),
      source,
      target: 'local-agent',
      method: 'tools/call',
      toolName,
      arguments: toolArgs,
      status: 'error',
      durationMs: Date.now() - started,
      resultPreview: offlineMsg,
      errorMessage: offlineMsg,
    });
    return {
      httpStatus: 200,
      headers: { 'Content-Type': 'application/json' },
      body: {
        jsonrpc: '2.0',
        id,
        result: {
          content: [{ type: 'text', text: offlineMsg }],
          isError: true,
        },
      },
    };
  }

  return {
    httpStatus: 200,
    headers: { 'Content-Type': 'application/json' },
    body: {
      jsonrpc: '2.0',
      id,
      error: {
        code: -32601,
        message: `Method not found: ${method}`,
      },
    },
  };
}

// -------------------- Express Application --------------------
async function startServer() {
  if (IS_PROD && !consoleAuth.isLocked() && !ALLOW_UNAUTHENTICATED) {
    console.error(
      '[GeminiPro] Refusing to start in production mode without GEMINIPRO_ADMIN_PASSCODE (min 6 chars).\n' +
        '  Set GEMINIPRO_ADMIN_PASSCODE="your-strong-passcode" before starting,\n' +
        '  or pass --allow-unauthenticated only on a private loopback/VPN network.'
    );
    process.exit(1);
  }
  if (IS_PROD && ALLOW_UNAUTHENTICATED && !consoleAuth.isLocked()) {
    console.warn(
      '[GeminiPro] WARNING: Running in production with --allow-unauthenticated. Do NOT expose this port publicly!'
    );
  }

  const app = express();
  app.disable('x-powered-by');
  app.set('trust proxy', 1);
  app.use((_req, res, next) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'no-referrer');
    next();
  });
  const extraAllowedOrigins = new Set(
    (process.env.GEMINIPRO_ALLOWED_ORIGINS || '')
      .split(',')
      .map((s) => s.trim().toLowerCase())
      .filter(Boolean)
  );

  function isAllowedMcpOrigin(req: Request): boolean {
    const originHeader = req.headers.origin;
    if (!originHeader) return true; // Non-browser server/CLI clients omit Origin
    let parsed: URL;
    try {
      parsed = new URL(originHeader);
    } catch {
      return false;
    }
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return false;
    const hostHeader = (
      (req.headers['x-forwarded-host'] as string | undefined)?.split(',')[0]?.trim() ||
      req.get('host') ||
      ''
    ).toLowerCase();
    if (hostHeader && parsed.host.toLowerCase() === hostHeader) return true;
    const h = parsed.hostname.toLowerCase();
    if (
      h === 'localhost' ||
      h === '127.0.0.1' ||
      h === '::1' ||
      h === '[::1]' ||
      h === 'gemini.google.com' ||
      h === 'aistudio.google.com'
    ) {
      return true;
    }
    return extraAllowedOrigins.has(parsed.origin.toLowerCase());
  }

  function applyMcpCorsHeaders(req: Request, res: Response) {
    if (req.headers.origin) {
      res.setHeader('Access-Control-Allow-Origin', req.headers.origin);
      res.setHeader('Vary', 'Origin');
      res.setHeader('Access-Control-Expose-Headers', 'Mcp-Session-Id, WWW-Authenticate');
    }
  }

  const oauthProvider = new McpOAuthProvider();

  app.use(express.json({ limit: '2mb' }));
  app.use(express.urlencoded({ extended: false, limit: '32kb' }));

  // Clean JSON syntax & payload error handling (applies MCP Origin/CORS checks before returning JSON-RPC errors)
  app.use((err: unknown, req: Request, res: Response, next: NextFunction) => {
    const status = err && typeof err === 'object' && 'status' in err ? (err as { status?: number }).status : undefined;
    if ((err instanceof SyntaxError && status === 400) || status === 413) {
      if (req.path === '/mcp' || req.path.startsWith('/mcp/')) {
        if (!isAllowedMcpOrigin(req)) {
          res.status(403).json({
            jsonrpc: '2.0',
            id: null,
            error: { code: -32003, message: 'Forbidden: Origin header is not permitted.' },
          });
          return;
        }
        applyMcpCorsHeaders(req, res);
        if (status === 413) {
          res.status(413).json({
            jsonrpc: '2.0',
            id: null,
            error: { code: -32600, message: 'Payload too large (max 2MB).' },
          });
          return;
        }
        res.status(400).json({
          jsonrpc: '2.0',
          id: null,
          error: { code: -32700, message: 'Parse error: invalid JSON payload.' },
        });
        return;
      }
      res.status(status === 413 ? 413 : 400).json({
        error: status === 413 ? 'Request body too large.' : 'Invalid JSON request body.',
      });
      return;
    }
    next(err);
  });

  // ---------- Health Check ----------
  app.get('/health', (_req, res) => {
    res.json({
      ok: true,
      service: 'geminipro',
      version: '1.5.1',
      uptimeSec: Math.floor(process.uptime()),
      agentConnected: store.agent.connected,
    });
  });

  // ---------- Public Auth Status & Login / First-Run Claim ----------
  app.get('/api/auth/status', (req, res) => {
    const token = extractBearerToken(req);
    const status: ConsoleAuthStatus = {
      mode: consoleAuth.getMode(),
      authenticated: consoleAuth.verifyBearer(token),
      envLocked: consoleAuth.isEnvLocked(),
    };
    res.json(status);
  });

  app.post('/api/auth/setup', requireConsoleAuth, (req, res) => {
    const passcode = typeof req.body?.passcode === 'string' ? req.body.passcode : '';
    try {
      const sessionToken = consoleAuth.setPasscode(passcode);
      store.closeConsoleSockets();
      res.json({ sessionToken, mode: consoleAuth.getMode() });
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : '设置口令失败' });
    }
  });

  app.post('/api/auth/login', (req, res) => {
    const ip = req.ip || 'unknown';
    if (consoleAuth.isRateLimited(ip)) {
      res.status(429).json({ error: '失败次数过多，请 5 分钟后再试。' });
      return;
    }
    const passcode = typeof req.body?.passcode === 'string' ? req.body.passcode : '';
    const sessionToken = consoleAuth.verifyAndCreateSession(passcode, ip);
    if (!sessionToken) {
      res.status(401).json({ error: '口令不正确，请重新输入。' });
      return;
    }
    res.json({ sessionToken, mode: consoleAuth.getMode() });
  });

  app.post('/api/auth/logout', (req, res) => {
    const token = extractBearerToken(req);
    consoleAuth.revokeSession(token);
    if (token) {
      store.closeConsoleSockets(token);
    }
    res.json({ ok: true });
  });

  app.post('/api/auth/disable-lock', requireConsoleAuth, (_req, res) => {
    try {
      consoleAuth.disableLock();
      res.json({ ok: true, mode: consoleAuth.getMode() });
    } catch (err) {
      res.status(403).json({ error: err instanceof Error ? err.message : '无法关闭口令锁' });
    }
  });

  // ---------- Protected Dashboard API Routes ----------
  app.get('/api/state', requireConsoleAuth, (req, res) => {
    res.json(store.getSnapshot(resolvePublicBaseUrl(req)));
  });

  app.post('/api/token/rotate', requireConsoleAuth, (req, res) => {
    store.rotateToken();
    oauthProvider.revokeAllTokens();
    const snapshot = store.getSnapshot(resolvePublicBaseUrl(req));
    store.broadcastConsole({
      type: 'token:rotated',
      token: snapshot.token,
      mcpUrlPathAuth: snapshot.mcpUrlPathAuth,
      mcpUrlHeaderAuth: snapshot.mcpUrlHeaderAuth,
      agent: snapshot.agent,
    });
    res.json(snapshot);
  });

  app.post('/api/agent/disconnect', requireConsoleAuth, (_req, res) => {
    store.disconnectAgent('Disconnected manually from GeminiPro Console');
    res.json({ ok: true, agent: store.agent });
  });

  app.patch('/api/policy', requireConsoleAuth, (req, res) => {
    const body = req.body as Partial<SecurityPolicy>;
    const nextPolicy: SecurityPolicy = {
      readOnly: typeof body.readOnly === 'boolean' ? body.readOnly : store.policy.readOnly,
      shellMode:
        body.shellMode === 'disabled' ||
        body.shellMode === 'allowlist' ||
        body.shellMode === 'unrestricted'
          ? body.shellMode
          : store.policy.shellMode,
      allowUrlToken:
        typeof body.allowUrlToken === 'boolean' ? body.allowUrlToken : store.policy.allowUrlToken,
      allowedCommands: Array.isArray(body.allowedCommands)
        ? body.allowedCommands
            .map((c) => String(c).trim())
            .filter((c) => /^[a-zA-Z0-9._-]+$/.test(c))
            .slice(0, 60)
        : store.policy.allowedCommands,
      deniedPaths: Array.isArray(body.deniedPaths)
        ? body.deniedPaths
            .map((p) => String(p).trim())
            .filter((p) => p.length > 0 && p.length <= 120)
            .slice(0, 60)
        : store.policy.deniedPaths,
      maxCommandTimeoutMs:
        typeof body.maxCommandTimeoutMs === 'number'
          ? Math.min(180_000, Math.max(5_000, Math.round(body.maxCommandTimeoutMs)))
          : store.policy.maxCommandTimeoutMs,
      maxOutputBytes:
        typeof body.maxOutputBytes === 'number'
          ? Math.min(262_144, Math.max(4_096, Math.round(body.maxOutputBytes)))
          : store.policy.maxOutputBytes,
    };

    store.policy = nextPolicy;
    store.syncPolicyToAgent();
    store.broadcastConsole({ type: 'policy:updated', policy: store.policy });
    res.json({ policy: store.policy });
  });

  app.patch('/api/sandbox', requireConsoleAuth, (req, res) => {
    if (typeof req.body?.enabled === 'boolean') {
      store.demoSandboxEnabled = req.body.enabled;
    }
    if (req.body?.reset === true) {
      store.sandbox.reset();
    }
    store.broadcastConsole({
      type: 'sandbox:updated',
      demoSandboxEnabled: store.demoSandboxEnabled,
    });
    res.json({ demoSandboxEnabled: store.demoSandboxEnabled });
  });

  app.delete('/api/logs', requireConsoleAuth, (_req, res) => {
    store.clearLogs();
    res.json({ ok: true });
  });

  app.get('/api/download/cli', requireConsoleAuth, (req, res) => {
    const urls = store.buildUrlsFromBase(resolvePublicBaseUrl(req));
    const script = generateLocalCliScript({
      defaultRelayUrl: urls.wsAgentUrl,
      defaultToken: store.token,
      policy: store.policy,
    });
    const inlinePreview = req.query.preview === '1';
    if (inlinePreview) {
      res.setHeader('Content-Type', 'text/plain; charset=utf-8');
      res.send(script);
      return;
    }
    res.setHeader('Content-Type', 'application/javascript; charset=utf-8');
    res.setHeader('Content-Disposition', 'attachment; filename="geminipro.mjs"');
    res.send(script);
  });

  app.post('/api/inspector/call', requireConsoleAuth, async (req, res) => {
    const started = Date.now();
    const rpc = req.body;
    if (!rpc || typeof rpc !== 'object' || typeof rpc.method !== 'string') {
      res.status(400).json({ error: 'Valid JSON-RPC 2.0 payload with method is required.' });
      return;
    }
    const result = await handleMcpJsonRpc(rpc as Record<string, unknown>, 'inspector');
    res.json({
      httpStatus: result.httpStatus,
      headers: result.headers,
      durationMs: Date.now() - started,
      body: result.body,
    });
  });

  // ---------- MCP OAuth 2.1 Authorization Server (RFC 9728 / RFC 8414 / RFC 7591 / PKCE S256) ----------
  const applyOAuthDiscoveryCors = (res: Response) => {
    res.setHeader('Access-Control-Allow-Origin', '*');
    res.setHeader('Access-Control-Allow-Methods', 'GET, OPTIONS');
    res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Accept, ngrok-skip-browser-warning');
    res.setHeader('Cache-Control', 'no-store');
  };

  const handleProtectedResourceMeta = (req: Request, res: Response) => {
    applyOAuthDiscoveryCors(res);
    res.json(oauthProvider.getProtectedResourceMetadata(resolvePublicBaseUrl(req)));
  };

  const handleAuthServerMeta = (req: Request, res: Response) => {
    applyOAuthDiscoveryCors(res);
    res.json(oauthProvider.getAuthorizationServerMetadata(resolvePublicBaseUrl(req)));
  };

  const handleDiscoveryOptions = (_req: Request, res: Response) => {
    applyOAuthDiscoveryCors(res);
    res.status(204).end();
  };

  app.options('/.well-known/oauth-protected-resource', handleDiscoveryOptions);
  app.options('/.well-known/oauth-protected-resource/mcp', handleDiscoveryOptions);
  app.options('/.well-known/oauth-authorization-server', handleDiscoveryOptions);
  app.options('/.well-known/openid-configuration', handleDiscoveryOptions);

  app.get('/.well-known/oauth-protected-resource', handleProtectedResourceMeta);
  app.get('/.well-known/oauth-protected-resource/mcp', handleProtectedResourceMeta);
  app.get('/.well-known/oauth-authorization-server', handleAuthServerMeta);
  app.get('/.well-known/openid-configuration', handleAuthServerMeta);

  const handleOAuthApiOptions = (req: Request, res: Response) => {
    if (!isAllowedMcpOrigin(req)) {
      res.status(403).end();
      return;
    }
    applyMcpCorsHeaders(req, res);
    res.setHeader('Access-Control-Allow-Methods', 'POST, OPTIONS');
    res.setHeader(
      'Access-Control-Allow-Headers',
      'Content-Type, Authorization, Accept, ngrok-skip-browser-warning'
    );
    res.status(204).end();
  };

  app.options('/oauth/register', handleOAuthApiOptions);
  app.options('/oauth/token', handleOAuthApiOptions);

  app.post('/oauth/register', (req, res) => {
    if (!isAllowedMcpOrigin(req)) {
      res.status(403).json({ error: 'invalid_request', error_description: 'Origin not permitted.' });
      return;
    }
    applyMcpCorsHeaders(req, res);
    const result = oauthProvider.registerClient(req.body);
    for (const [k, v] of Object.entries(result.headers)) res.setHeader(k, v);
    res.status(result.status).send(result.body);
  });

  const getOAuthConsentContext = () => ({
    serviceTitle: 'GeminiPro Cloud Relay',
    workspaceLabel: store.agent.connected
      ? `${store.agent.workspaceName} (${store.agent.gitBranch})`
      : '云端中继（等待本地 CLI 接入）',
    policySummary: `${store.policy.readOnly ? '只读' : '可写'} · ${
      store.policy.shellMode === 'disabled'
        ? '终端已关闭'
        : store.policy.shellMode === 'allowlist'
          ? '白名单命令'
          : '自由 CLI'
    }`,
    secretLabel: consoleAuth.isLocked() ? '管理员口令或 MCP 访问令牌' : 'MCP 访问令牌',
    secretHint: consoleAuth.isLocked()
      ? '输入控制台管理员口令，或控制台首页生成的 MCP 访问令牌以批准连接。'
      : '输入控制台首页显示的 MCP 访问令牌以批准连接。',
  });

  app.get('/oauth/authorize', (req, res) => {
    const query: Record<string, string | undefined> = {};
    for (const [k, v] of Object.entries(req.query)) {
      query[k] = typeof v === 'string' ? v : undefined;
    }
    const result = oauthProvider.handleAuthorizeGet(
      query,
      resolvePublicBaseUrl(req),
      getOAuthConsentContext()
    );
    for (const [k, v] of Object.entries(result.headers)) res.setHeader(k, v);
    res.status(result.status).send(result.body);
  });

  app.post('/oauth/authorize', (req, res) => {
    const bodyObj: Record<string, string | undefined> = {};
    if (req.body && typeof req.body === 'object') {
      for (const [k, v] of Object.entries(req.body as Record<string, unknown>)) {
        bodyObj[k] = typeof v === 'string' ? v : undefined;
      }
    }
    const result = oauthProvider.handleAuthorizePost(
      bodyObj,
      req.ip || 'unknown',
      (secret) =>
        timingSafeEqualString(secret, store.token) ||
        (consoleAuth.isLocked() && consoleAuth.verifyPasscodeOnly(secret)),
      getOAuthConsentContext()
    );
    for (const [k, v] of Object.entries(result.headers)) res.setHeader(k, v);
    res.status(result.status).send(result.body);
  });

  app.post('/oauth/token', (req, res) => {
    if (!isAllowedMcpOrigin(req)) {
      res.status(403).json({ error: 'invalid_request', error_description: 'Origin not permitted.' });
      return;
    }
    applyMcpCorsHeaders(req, res);
    const bodyObj: Record<string, string | undefined> = {};
    if (req.body && typeof req.body === 'object') {
      for (const [k, v] of Object.entries(req.body as Record<string, unknown>)) {
        bodyObj[k] = typeof v === 'string' ? v : undefined;
      }
    }
    const result = oauthProvider.handleTokenPost(
      bodyObj,
      typeof req.headers.authorization === 'string' ? req.headers.authorization : undefined,
      resolvePublicBaseUrl(req)
    );
    for (const [k, v] of Object.entries(result.headers)) res.setHeader(k, v);
    res.status(result.status).send(result.body);
  });

  // ---------- MCP Streamable HTTP Endpoints (For Gemini Web & External MCP Clients) ----------
  function verifyMcpRequestToken(req: Request, pathToken?: string): boolean {
    const bearer = extractBearerToken(req);
    if (bearer && (timingSafeEqualString(bearer, store.token) || oauthProvider.verifyAccessToken(bearer))) {
      return true;
    }
    if (store.policy.allowUrlToken && pathToken && timingSafeEqualString(pathToken, store.token)) {
      return true;
    }
    return false;
  }

  const handleMcpPost = async (req: Request, res: Response) => {
    if (!isAllowedMcpOrigin(req)) {
      res.status(403).json({
        jsonrpc: '2.0',
        id: null,
        error: { code: -32003, message: 'Forbidden: Origin header is not permitted.' },
      });
      return;
    }
    applyMcpCorsHeaders(req, res);

    const pathToken = typeof req.params.token === 'string' ? req.params.token : undefined;
    if (!verifyMcpRequestToken(req, pathToken)) {
      res.setHeader('WWW-Authenticate', oauthProvider.getWwwAuthenticateHeader(resolvePublicBaseUrl(req)));
      res.status(401).json({
        jsonrpc: '2.0',
        id: null,
        error: {
          code: -32001,
          message: store.policy.allowUrlToken
            ? 'Unauthorized: invalid or rotated MCP token. Complete OAuth 2.1 flow or send Authorization: Bearer <token>.'
            : 'Unauthorized: complete OAuth 2.1 flow or send Authorization: Bearer <token>.',
        },
      });
      return;
    }

    if (!req.body || typeof req.body !== 'object') {
      res.status(400).json({
        jsonrpc: '2.0',
        id: null,
        error: { code: -32700, message: 'Invalid JSON-RPC payload.' },
      });
      return;
    }

    // Streamable HTTP 2025-03-26: ANY request carrying an unknown/terminated Mcp-Session-Id MUST return 404
    const sessionHeader = typeof req.headers['mcp-session-id'] === 'string'
      ? req.headers['mcp-session-id'].trim()
      : '';

    if (sessionHeader && !store.mcpSessions.has(sessionHeader)) {
      res.status(404).json({
        jsonrpc: '2.0',
        id: null,
        error: {
          code: -32000,
          message: 'Session not found or terminated. Call initialize without Mcp-Session-Id to start a new session.',
        },
      });
      return;
    }

    const sendMcpPayload = (status: number, headers: Record<string, string>, body: unknown) => {
      applyMcpCorsHeaders(req, res);
      for (const [k, v] of Object.entries(headers)) {
        res.setHeader(k, v);
      }
      if (status === 202 || body === null) {
        res.status(status).end();
        return;
      }
      const accept = String(req.headers.accept || '');
      const wantsSseOnly =
        accept.includes('text/event-stream') &&
        !accept.includes('application/json') &&
        !accept.includes('*/*');
      if (wantsSseOnly) {
        res.setHeader('Content-Type', 'text/event-stream; charset=utf-8');
        res.setHeader('Cache-Control', 'no-cache');
        res.status(status).send(`event: message\ndata: ${JSON.stringify(body)}\n\n`);
        return;
      }
      res.status(status).json(body);
    };

    if (Array.isArray(req.body)) {
      if (req.body.length === 0) {
        res.status(400).json({
          jsonrpc: '2.0',
          id: null,
          error: { code: -32600, message: 'Empty JSON-RPC batch.' },
        });
        return;
      }
      if (req.body.length > 25) {
        res.status(400).json({
          jsonrpc: '2.0',
          id: null,
          error: { code: -32600, message: 'Batch size exceeds limit (max 25 requests).' },
        });
        return;
      }
      const results = await Promise.all(
        req.body.map((item) =>
          item && typeof item === 'object' && !Array.isArray(item)
            ? handleMcpJsonRpc(item as Record<string, unknown>, 'mcp-http')
            : Promise.resolve({
                httpStatus: 200,
                headers: {} as Record<string, string>,
                body: { jsonrpc: '2.0', id: null, error: { code: -32600, message: 'Invalid Request' } },
              })
        )
      );
      const mergedHeaders = Object.assign({}, ...results.map((r) => r.headers));
      const bodies = results.filter((r) => r.httpStatus !== 202 && r.body !== null).map((r) => r.body);
      if (bodies.length === 0) {
        sendMcpPayload(202, mergedHeaders, null);
        return;
      }
      sendMcpPayload(200, mergedHeaders, bodies);
      return;
    }

    const result = await handleMcpJsonRpc(req.body as Record<string, unknown>, 'mcp-http');
    sendMcpPayload(result.httpStatus, result.headers, result.body);
  };

  const handleMcpDelete = (req: Request, res: Response) => {
    if (!isAllowedMcpOrigin(req)) {
      res.status(403).json({ error: 'Forbidden: invalid Origin' });
      return;
    }
    applyMcpCorsHeaders(req, res);
    const pathToken = typeof req.params.token === 'string' ? req.params.token : undefined;
    const sid = typeof req.headers['mcp-session-id'] === 'string' ? req.headers['mcp-session-id'].trim() : '';
    const sessionCanSelfTerminate = Boolean(sid && store.mcpSessions.has(sid));
    if (!verifyMcpRequestToken(req, pathToken) && !sessionCanSelfTerminate) {
      res.setHeader('WWW-Authenticate', oauthProvider.getWwwAuthenticateHeader(resolvePublicBaseUrl(req)));
      res.status(401).json({ error: 'Unauthorized' });
      return;
    }
    if (!sid) {
      res.status(400).json({ error: 'Mcp-Session-Id header is required to terminate a session.' });
      return;
    }
    if (!sessionCanSelfTerminate) {
      res.status(404).json({ error: 'Session not found or already terminated.' });
      return;
    }
    store.mcpSessions.delete(sid);
    res.status(200).json({ ok: true });
  };

  const handleMcpGet = (req: Request, res: Response) => {
    if (!isAllowedMcpOrigin(req)) {
      res.status(403).json({ error: 'Forbidden: invalid Origin' });
      return;
    }
    applyMcpCorsHeaders(req, res);
    const pathToken = typeof req.params.token === 'string' ? req.params.token : undefined;
    if (!verifyMcpRequestToken(req, pathToken)) {
      res.setHeader('WWW-Authenticate', oauthProvider.getWwwAuthenticateHeader(resolvePublicBaseUrl(req)));
      res.status(401).json({ error: 'Unauthorized' });
      return;
    }
    const sid = typeof req.headers['mcp-session-id'] === 'string' ? req.headers['mcp-session-id'].trim() : '';
    if (sid && !store.mcpSessions.has(sid)) {
      res.status(404).json({ error: 'Session not found or terminated. Call initialize to start a new session.' });
      return;
    }
    const accept = String(req.headers.accept || '').toLowerCase();
    if (accept.includes('text/event-stream') || Boolean(sid)) {
      res.status(200);
      res.setHeader('Content-Type', 'text/event-stream; charset=utf-8');
      res.setHeader('Cache-Control', 'no-cache, no-transform');
      res.setHeader('Connection', 'keep-alive');
      res.setHeader('X-Accel-Buffering', 'no');
      if (sid) res.setHeader('Mcp-Session-Id', sid);
      res.flushHeaders?.();
      res.write(': ok\n\n');
      const heartbeat = setInterval(() => {
        if (res.writableEnded) {
          clearInterval(heartbeat);
          return;
        }
        try {
          res.write(': ping\n\n');
        } catch {
          clearInterval(heartbeat);
        }
      }, 15_000);
      heartbeat.unref();
      const cleanup = () => {
        clearInterval(heartbeat);
        if (!res.writableEnded) res.end();
      };
      req.on('close', cleanup);
      res.on('close', cleanup);
      return;
    }
    res.setHeader('Allow', 'GET, POST, DELETE, OPTIONS');
    res.status(405).json({
      error: 'Method Not Allowed. Send Accept: text/event-stream for GET SSE or use POST for JSON-RPC.',
    });
  };

  const handleMcpOptions = (req: Request, res: Response) => {
    if (!isAllowedMcpOrigin(req)) {
      res.status(403).end();
      return;
    }
    applyMcpCorsHeaders(req, res);
    res.setHeader('Access-Control-Allow-Methods', 'GET, POST, DELETE, OPTIONS');
    res.setHeader(
      'Access-Control-Allow-Headers',
      'Content-Type, Authorization, Mcp-Session-Id, Accept, ngrok-skip-browser-warning'
    );
    res.status(204).end();
  };

  app.options('/mcp', handleMcpOptions);
  app.options('/mcp/:token', handleMcpOptions);
  app.post('/mcp', handleMcpPost);
  app.post('/mcp/:token', handleMcpPost);
  app.delete('/mcp', handleMcpDelete);
  app.delete('/mcp/:token', handleMcpDelete);
  app.get('/mcp', handleMcpGet);
  app.get('/mcp/:token', handleMcpGet);

  // ---------- Vite Dev Middleware / Production Static Assets ----------
  if (!IS_PROD) {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(__dirname, 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  }

  // ---------- HTTP + WebSocket Server on Port 3000 ----------
  const httpServer = http.createServer(app);
  const wssAgent = new WebSocketServer({ noServer: true, maxPayload: 4 * 1024 * 1024 });
  const wssConsole = new WebSocketServer({ noServer: true, maxPayload: 512 * 1024 });

  httpServer.on('upgrade', (req, socket, head) => {
    const url = new URL(req.url || '/', `http://localhost:${PORT}`);

    if (url.pathname === '/ws/agent') {
      const token = url.searchParams.get('token') || '';
      if (!timingSafeEqualString(token, store.token)) {
        socket.write('HTTP/1.1 401 Unauthorized\r\n\r\n');
        socket.destroy();
        return;
      }
      wssAgent.handleUpgrade(req, socket, head, (ws) => {
        wssAgent.emit('connection', ws, req);
      });
      return;
    }

    if (url.pathname === '/ws/console') {
      const session = url.searchParams.get('session') || '';
      if (!consoleAuth.verifyBearer(session)) {
        socket.write('HTTP/1.1 401 Unauthorized\r\n\r\n');
        socket.destroy();
        return;
      }
      wssConsole.handleUpgrade(req, socket, head, (ws) => {
        wssConsole.emit('connection', ws, req);
      });
      return;
    }

    socket.destroy();
  });

  wssAgent.on('connection', (ws) => {
    if (store.agentSocket && store.agentSocket !== ws) {
      try {
        store.agentSocket.close(4000, 'Replaced by newer local CLI connection');
      } catch {
        // ignore
      }
    }
    store.agentSocket = ws;
    const agentId = crypto.randomUUID().slice(0, 8);
    store.agent = {
      connected: true,
      agentId,
      connectedAt: new Date().toISOString(),
      lastHeartbeat: new Date().toISOString(),
    };
    store.broadcastConsole({ type: 'agent:status', agent: store.agent });

    ws.on('message', (raw) => {
      let msg: Record<string, unknown>;
      try {
        msg = JSON.parse(String(raw));
      } catch {
        return;
      }

      if (msg.type === 'agent:hello' && msg.payload && typeof msg.payload === 'object') {
        const p = msg.payload as Record<string, unknown>;
        store.agent = {
          connected: true,
          agentId,
          workspaceName: String(p.workspaceName || 'local-workspace'),
          rootPath: String(p.rootPath || ''),
          gitBranch: String(p.gitBranch || 'unknown'),
          platform: String(p.platform || ''),
          nodeVersion: String(p.nodeVersion || ''),
          cliVersion: String(p.cliVersion || '1.0.0'),
          connectedAt: store.agent.connectedAt,
          lastHeartbeat: new Date().toISOString(),
          localShellMode:
            p.localShellMode === 'disabled' ||
            p.localShellMode === 'allowlist' ||
            p.localShellMode === 'unrestricted'
              ? p.localShellMode
              : 'disabled',
          localReadOnly: Boolean(p.localReadOnly),
        };
        store.syncPolicyToAgent();
        store.broadcastConsole({ type: 'agent:status', agent: store.agent });
        return;
      }

      if (msg.type === 'agent:heartbeat') {
        store.agent = {
          ...store.agent,
          lastHeartbeat: new Date().toISOString(),
          gitBranch: typeof msg.gitBranch === 'string' ? msg.gitBranch : store.agent.gitBranch,
        };
        store.broadcastConsole({ type: 'agent:status', agent: store.agent });
        return;
      }

      if (msg.type === 'tool:result' && typeof msg.callId === 'string') {
        const pending = store.pendingCalls.get(msg.callId);
        if (pending) {
          clearTimeout(pending.timer);
          store.pendingCalls.delete(msg.callId);
          pending.resolve({
            ok: Boolean(msg.ok),
            durationMs: typeof msg.durationMs === 'number' ? msg.durationMs : undefined,
            result: msg.result as PendingRpcCall['resolve'] extends (v: infer T) => void
              ? T extends { result?: infer R }
                ? R
                : never
              : never,
            error: typeof msg.error === 'string' ? msg.error : undefined,
          });
        }
      }
    });

    ws.on('close', () => {
      if (store.agentSocket === ws) {
        store.agentSocket = null;
        store.agent = { connected: false };
        store.failAllPendingCalls('Local CLI disconnected before returning a response.');
        store.broadcastConsole({ type: 'agent:status', agent: store.agent });
      }
    });
  });

  wssConsole.on('connection', (ws, req) => {
    const reqUrl = new URL(req.url || '/', `http://localhost:${PORT}`);
    const boundSession = reqUrl.searchParams.get('session') || null;
    store.consoleSockets.set(ws, boundSession);
    const forwardedProto = (req.headers['x-forwarded-proto'] as string | undefined)?.split(',')[0]?.trim();
    const proto = forwardedProto || 'http';
    const host = (req.headers['x-forwarded-host'] as string | undefined)?.split(',')[0]?.trim() || req.headers.host || `localhost:${PORT}`;
    ws.send(
      JSON.stringify({
        type: 'state:init',
        snapshot: store.getSnapshot(`${proto}://${host}`),
      })
    );

    ws.on('close', () => {
      store.consoleSockets.delete(ws);
    });
  });

  httpServer.listen(PORT, '0.0.0.0', () => {
    console.log(`[GeminiPro] Server listening on http://0.0.0.0:${PORT}`);
  });

  const shutdown = () => {
    store.failAllPendingCalls('Server shutting down.');
    wssAgent.close();
    wssConsole.close();
    httpServer.close(() => process.exit(0));
    setTimeout(() => process.exit(0), 2000).unref();
  };
  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);
}

startServer().catch((err) => {
  console.error('[GeminiPro] Fatal startup error:', err);
  process.exit(1);
});
