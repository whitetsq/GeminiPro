import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import {
  McpOAuthEngine,
  signHmacToken,
  timingSafeEqualStr,
  verifyHmacToken,
} from '../core/oauthCore.ts';
import { FileOAuthStore, MemoryOAuthStore } from '../core/oauthStore.ts';
import {
  getActiveMcpTools,
  VersionedPolicyContext,
} from '../core/policy.ts';
import { summarizeToolArgsForLog } from '../core/redaction.ts';
import { ensurePrivateDir } from '../core/storage.ts';
import { GEMINIPRO_VERSION, MCP_PROTOCOL_VERSION } from '../core/version.ts';
import { RevisionConflictError, WorkspaceLockCoordinator } from '../core/workspaceLock.ts';
import {
  generateApprovalCode,
  getOAuthStatePath,
  getPidFilePath,
  getStateDir,
  type ResolvedRuntimeConfig,
} from './args.ts';
import { startPublicTunnel, type ActiveTunnel } from './tunnels.ts';
import { createLocalToolExecutor, getGitBranch } from './workspaceTools.ts';

const ALLOWED_ORIGINS = [
  'https://gemini.google.com',
  'https://aistudio.google.com',
  'https://vertexaisearch.cloud.google.com',
];

function isAllowedOrigin(origin: string | undefined): boolean {
  if (!origin) return true;
  if (ALLOWED_ORIGINS.includes(origin)) return true;
  try {
    const parsed = new URL(origin);
    if (
      parsed.hostname === 'localhost' ||
      parsed.hostname === '127.0.0.1' ||
      parsed.hostname === '::1' ||
      parsed.hostname === '[::1]'
    ) {
      return true;
    }
    if (parsed.protocol === 'https:' && parsed.hostname.endsWith('.google.com')) {
      return true;
    }
  } catch {
    return false;
  }
  return false;
}

function setCorsHeaders(req: http.IncomingMessage, res: http.ServerResponse): boolean {
  const origin = req.headers.origin;
  if (origin) {
    if (!isAllowedOrigin(origin)) {
      res.writeHead(403, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'Forbidden Origin' }));
      return false;
    }
    res.setHeader('Access-Control-Allow-Origin', origin);
    res.setHeader('Vary', 'Origin');
  }
  res.setHeader('Access-Control-Allow-Methods', 'GET, POST, HEAD, DELETE, OPTIONS');
  res.setHeader(
    'Access-Control-Allow-Headers',
    'Content-Type, Authorization, Accept, Mcp-Session-Id, MCP-Protocol-Version'
  );
  res.setHeader('Access-Control-Expose-Headers', 'Mcp-Session-Id, WWW-Authenticate');
  return true;
}

function readBody(req: http.IncomingMessage, maxBytes = 2 * 1024 * 1024): Promise<string> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let total = 0;
    req.on('data', (chunk: Buffer) => {
      total += chunk.length;
      if (total > maxBytes) {
        reject(new Error('Request body too large'));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    req.on('error', reject);
  });
}

function getPublicBase(req: http.IncomingMessage, port: number, publicOverride?: string): string {
  if (publicOverride) return publicOverride.replace(/\/+$/, '');
  const proto = String(req.headers['x-forwarded-proto'] || 'http').split(',')[0].trim();
  const host = String(req.headers['x-forwarded-host'] || req.headers.host || `127.0.0.1:${port}`)
    .split(',')[0]
    .trim();
  return `${proto}://${host}`.replace(/\/+$/, '');
}

function sanitizePathForTrace(rawUrl: string): string {
  const pathOnly = rawUrl.split('?')[0] || '/';
  return pathOnly.replace(/(\/mcp\/)([^/]+)/, '$1***');
}

export async function startDirectServer(runtime: ResolvedRuntimeConfig): Promise<void> {
  const { workspaceRoot, parsed, effectivePolicy, token, syncKey, autoConfirm, bearerOnly, stateless, debugMcp } =
    runtime;

  const policyContext = new VersionedPolicyContext(effectivePolicy);
  const lockCoordinator = new WorkspaceLockCoordinator();
  const { executeTool } = createLocalToolExecutor({
    workspaceRoot,
    policyContext,
    lockCoordinator,
  });

  const approvalCode = generateApprovalCode();
  const oauthStore = parsed.ephemeralOAuth
    ? new MemoryOAuthStore()
    : new FileOAuthStore(getOAuthStatePath());

  if (parsed.resetOAuth) {
    oauthStore.clear();
    console.log('[OAuth] Cleared saved OAuth clients and tokens.');
  }

  const oauthEngine = new McpOAuthEngine({
    store: oauthStore,
    builtinClientId: 'geminipro-local-mcp-client',
    accessTokenTtlSec: 30 * 86_400, // 30-day access tokens for long-lived local MCP bridge UX
    syncKey: syncKey || undefined,
    logger: {
      log: (msg) => console.log(msg),
      warn: (msg) => console.warn(msg),
    },
  });

  const sessionSecret = syncKey || token;
  const sessions = new Map<string, { createdAt: number; clientName: string }>();
  const terminatedSessions = new Set<string>();
  const activeSseStreams = new Set<http.ServerResponse>();

  const createSessionId = (clientName: string): string => {
    const sid = signHmacToken(
      'gp_sid1',
      'session',
      { c: clientName.slice(0, 64), exp: Date.now() + 7 * 86_400_000 },
      sessionSecret
    );
    sessions.set(sid, { createdAt: Date.now(), clientName });
    return sid;
  };

  const isValidSessionId = (sid: string): boolean => {
    if (!sid || terminatedSessions.has(sid)) return false;
    if (sessions.has(sid)) return true;
    const verified = verifyHmacToken('gp_sid1', 'session', sid, sessionSecret, true);
    if (verified) {
      sessions.set(sid, {
        createdAt: Date.now(),
        clientName: typeof verified.c === 'string' ? verified.c : 'MCP Client',
      });
      return true;
    }
    return false;
  };

  const isAuthorizedBearer = (req: http.IncomingMessage): { ok: boolean; reason: string } => {
    const authHeader = String(req.headers.authorization || '').trim();
    if (!authHeader.startsWith('Bearer ')) {
      return { ok: false, reason: 'missing Authorization: Bearer header' };
    }
    const candidate = authHeader.slice(7).trim();
    if (timingSafeEqualStr(candidate, token)) {
      return { ok: true, reason: 'bridge-token' };
    }
    if (!bearerOnly) {
      return oauthEngine.diagnoseAccessToken(candidate);
    }
    return { ok: false, reason: 'Bearer token does not match active bridge token' };
  };

  let activeTunnel: ActiveTunnel | null = null;
  let boundPort = runtime.port;

  const traceMcp = (
    req: http.IncomingMessage,
    status: number,
    startedAt: number,
    rpcLabel: string
  ) => {
    if (!debugMcp) return;
    const ms = Date.now() - startedAt;
    const modeLabel = stateless ? 'stateless' : 'stateful';
    console.log(
      `[MCP:DEBUG] ${req.method} ${sanitizePathForTrace(req.url || '/')} -> ${status} (${ms}ms) | rpc=${rpcLabel} | mode=${modeLabel}`
    );
  };

  async function handleJsonRpcItem(
    msg: Record<string, unknown>,
    opts: { sessionId?: string; isStateless: boolean }
  ): Promise<{ response: Record<string, unknown> | null; newSessionId?: string; rpcLabel: string }> {
    const method = typeof msg.method === 'string' ? msg.method : '';
    const id = msg.id !== undefined ? msg.id : null;
    const params = (msg.params && typeof msg.params === 'object' ? msg.params : {}) as Record<
      string,
      unknown
    >;

    if (method === 'initialize') {
      const clientInfo = (params.clientInfo as Record<string, unknown> | undefined) || {};
      const clientName =
        typeof clientInfo.name === 'string' && clientInfo.name.trim()
          ? clientInfo.name.trim()
          : 'MCP Client';
      const newSessionId = opts.isStateless ? undefined : createSessionId(clientName);
      return {
        newSessionId,
        rpcLabel: `initialize(${clientName})`,
        response: {
          jsonrpc: '2.0',
          id,
          result: {
            protocolVersion: MCP_PROTOCOL_VERSION,
            capabilities: { tools: { listChanged: true } },
            serverInfo: { name: 'GeminiPro Local MCP Server', version: GEMINIPRO_VERSION },
          },
        },
      };
    }

    if (method === 'notifications/initialized' || method.startsWith('notifications/')) {
      return { response: null, rpcLabel: method };
    }

    if (method === 'ping') {
      return { response: { jsonrpc: '2.0', id, result: {} }, rpcLabel: 'ping' };
    }

    if (method === 'tools/list') {
      const tools = getActiveMcpTools(policyContext.getPolicy(), { autoConfirm });
      return {
        rpcLabel: `tools/list(${tools.length})`,
        response: { jsonrpc: '2.0', id, result: { tools } },
      };
    }

    if (method === 'tools/call') {
      const toolName = String(params.name || '');
      const toolArgs = (params.arguments && typeof params.arguments === 'object'
        ? params.arguments
        : {}) as Record<string, unknown>;
      const safeArgSummary = summarizeToolArgsForLog(toolName, toolArgs);
      try {
        const execOut = await executeTool(toolName, toolArgs);
        return {
          rpcLabel: `tools/call:${toolName} ${JSON.stringify(safeArgSummary)}`,
          response: {
            jsonrpc: '2.0',
            id,
            result: {
              content: [{ type: 'text', text: JSON.stringify(execOut.result, null, 2) }],
              isError: false,
            },
          },
        };
      } catch (err) {
        const typedErr = err as Error & { rpcCode?: number; code?: string };
        if (typedErr.rpcCode === -32602) {
          return {
            rpcLabel: `tools/call:${toolName} INVALID_PARAMS`,
            response: {
              jsonrpc: '2.0',
              id,
              error: { code: -32602, message: typedErr.message },
            },
          };
        }
        const errPayload =
          err instanceof RevisionConflictError
            ? {
                error: err.message,
                code: err.code,
                path: err.filePath,
                expectedRevision: err.expectedRevision,
                actualRevision: err.actualRevision,
              }
            : { error: typedErr.message || String(err) };
        return {
          rpcLabel: `tools/call:${toolName} ERROR`,
          response: {
            jsonrpc: '2.0',
            id,
            result: {
              content: [{ type: 'text', text: JSON.stringify(errPayload, null, 2) }],
              isError: true,
            },
          },
        };
      }
    }

    return {
      rpcLabel: method || 'unknown',
      response: {
        jsonrpc: '2.0',
        id,
        error: { code: -32601, message: `Method not found: ${method}` },
      },
    };
  }

  const server = http.createServer(async (req, res) => {
    const startedAt = Date.now();
    if (!setCorsHeaders(req, res)) return;

    const urlObj = new URL(req.url || '/', `http://127.0.0.1:${boundPort}`);
    const pathname = urlObj.pathname;
    const method = (req.method || 'GET').toUpperCase();

    if (method === 'OPTIONS') {
      res.writeHead(204);
      res.end();
      return;
    }

    if (pathname === '/health' && (method === 'GET' || method === 'HEAD')) {
      const payload = JSON.stringify({
        ok: true,
        version: GEMINIPRO_VERSION,
        workspace: path.basename(workspaceRoot),
        readOnly: policyContext.getPolicy().readOnly,
        shellMode: policyContext.getPolicy().shellMode,
        workspaceLock: lockCoordinator.getStatus(),
      });
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(method === 'HEAD' ? undefined : payload);
      return;
    }

    const publicBase = getPublicBase(req, boundPort, activeTunnel?.publicUrl);

    // OAuth 2.1 Discovery & Authorization Endpoints (unless --bearer-only)
    if (!bearerOnly) {
      if (
        (pathname === '/.well-known/oauth-protected-resource' ||
          pathname === '/.well-known/oauth-protected-resource/mcp') &&
        method === 'GET'
      ) {
        res.writeHead(200, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
        res.end(JSON.stringify(oauthEngine.getProtectedResourceMetadata(publicBase)));
        return;
      }

      if (pathname === '/.well-known/oauth-authorization-server' && method === 'GET') {
        res.writeHead(200, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
        res.end(JSON.stringify(oauthEngine.getAuthorizationServerMetadata(publicBase)));
        return;
      }

      if (pathname === '/oauth/register' && method === 'POST') {
        try {
          const raw = await readBody(req);
          const body = raw ? JSON.parse(raw) : {};
          const result = oauthEngine.registerClient(body);
          res.writeHead(result.status, result.headers);
          res.end(result.body);
        } catch {
          res.writeHead(400, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ error: 'invalid_client_metadata' }));
        }
        return;
      }

      if (pathname === '/oauth/authorize' && method === 'GET') {
        const queryObj: Record<string, string | undefined> = {};
        urlObj.searchParams.forEach((v, k) => {
          queryObj[k] = v;
        });
        const pol = policyContext.getPolicy();
        const result = oauthEngine.handleAuthorizeGet(queryObj, publicBase, {
          serviceTitle: `GeminiPro Local MCP v${GEMINIPRO_VERSION}`,
          workspaceLabel: workspaceRoot,
          policySummary: `readOnly=${pol.readOnly} | shellMode=${pol.shellMode}`,
          secretLabel: 'Local OAuth Approval Code',
          secretHint: 'Enter the OAuth Approval Code shown in your local terminal banner.',
        });
        res.writeHead(result.status, result.headers);
        res.end(result.body);
        return;
      }

      if (pathname === '/oauth/authorize' && method === 'POST') {
        const raw = await readBody(req);
        const form = new URLSearchParams(raw);
        const bodyObj: Record<string, string | undefined> = {};
        form.forEach((v, k) => {
          bodyObj[k] = v;
        });
        const pol = policyContext.getPolicy();
        const result = oauthEngine.handleAuthorizePost(
          bodyObj,
          req.socket.remoteAddress || '127.0.0.1',
          (input) => timingSafeEqualStr(input, approvalCode) || timingSafeEqualStr(input, token),
          {
            serviceTitle: `GeminiPro Local MCP v${GEMINIPRO_VERSION}`,
            workspaceLabel: workspaceRoot,
            policySummary: `readOnly=${pol.readOnly} | shellMode=${pol.shellMode}`,
            secretLabel: 'Local OAuth Approval Code',
            secretHint: 'Enter the OAuth Approval Code shown in your local terminal banner.',
          }
        );
        res.writeHead(result.status, result.headers);
        res.end(result.body);
        return;
      }

      if (pathname === '/oauth/token' && method === 'POST') {
        const raw = await readBody(req);
        const contentType = String(req.headers['content-type'] || '');
        let bodyObj: Record<string, string | undefined> = {};
        if (contentType.includes('application/json')) {
          try {
            bodyObj = JSON.parse(raw || '{}');
          } catch {
            bodyObj = {};
          }
        } else {
          const form = new URLSearchParams(raw);
          form.forEach((v, k) => {
            bodyObj[k] = v;
          });
        }
        const result = oauthEngine.handleTokenPost(
          bodyObj,
          typeof req.headers.authorization === 'string' ? req.headers.authorization : undefined,
          publicBase
        );
        res.writeHead(result.status, result.headers);
        res.end(result.body);
        return;
      }
    }

    // Streamable HTTP MCP Endpoint: /mcp or /mcp/<token>
    const isBareMcp = pathname === '/mcp' || pathname === '/mcp/';
    const urlTokenMatch = pathname.match(/^\/mcp\/([^/]+)\/?$/);
    const isUrlTokenPath = Boolean(urlTokenMatch);

    if (!isBareMcp && !isUrlTokenPath) {
      res.writeHead(404, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'Not Found' }));
      return;
    }

    // Authorize request
    let authorized = false;
    let authFailReason = '';

    if (isUrlTokenPath) {
      if (!policyContext.getPolicy().allowUrlToken) {
        res.writeHead(403, { 'Content-Type': 'application/json' });
        res.end(
          JSON.stringify({
            error: 'URL-token endpoint is disabled. Pass --allow-url-token or use Authorization: Bearer / OAuth 2.1 on /mcp.',
          })
        );
        return;
      }
      const candidateUrlToken = decodeURIComponent(urlTokenMatch![1]);
      if (timingSafeEqualStr(candidateUrlToken, token)) {
        authorized = true;
      } else {
        authFailReason = 'URL token mismatch';
      }
    } else {
      const authRes = isAuthorizedBearer(req);
      authorized = authRes.ok;
      authFailReason = authRes.reason;
    }

    // DELETE /mcp allows session self-termination via valid Mcp-Session-Id without Authorization
    const incomingSid = String(req.headers['mcp-session-id'] || '').trim();
    if (method === 'DELETE') {
      if (!authorized && !(incomingSid && isValidSessionId(incomingSid))) {
        const headers: Record<string, string> = { 'Content-Type': 'application/json' };
        if (!bearerOnly) headers['WWW-Authenticate'] = oauthEngine.getWwwAuthenticateHeader(publicBase);
        res.writeHead(401, headers);
        res.end(JSON.stringify({ error: 'Unauthorized', detail: authFailReason }));
        traceMcp(req, 401, startedAt, 'DELETE:unauthorized');
        return;
      }
      if (incomingSid) {
        sessions.delete(incomingSid);
        terminatedSessions.add(incomingSid);
      }
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: true }));
      traceMcp(req, 200, startedAt, 'DELETE:session-terminated');
      return;
    }

    if (!authorized) {
      const headers: Record<string, string> = { 'Content-Type': 'application/json' };
      if (!bearerOnly) headers['WWW-Authenticate'] = oauthEngine.getWwwAuthenticateHeader(publicBase);
      res.writeHead(401, headers);
      res.end(JSON.stringify({ error: 'Unauthorized', detail: authFailReason }));
      traceMcp(req, 401, startedAt, `unauthorized:${authFailReason}`);
      return;
    }

    if (method === 'HEAD') {
      res.writeHead(200);
      res.end();
      traceMcp(req, 200, startedAt, 'HEAD');
      return;
    }

    if (method === 'GET') {
      if (!stateless && incomingSid && !isValidSessionId(incomingSid)) {
        res.writeHead(404, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'Session not found or terminated' }));
        traceMcp(req, 404, startedAt, 'GET:invalid-session');
        return;
      }
      res.writeHead(200, {
        'Content-Type': 'text/event-stream; charset=utf-8',
        'Cache-Control': 'no-cache, no-transform',
        Connection: 'keep-alive',
        'X-Accel-Buffering': 'no',
      });
      res.write(': ok\n\n');
      activeSseStreams.add(res);
      const pingTimer = setInterval(() => {
        if (!res.writableEnded) {
          res.write(': ping\n\n');
        }
      }, 15_000);
      pingTimer.unref?.();
      req.on('close', () => {
        clearInterval(pingTimer);
        activeSseStreams.delete(res);
      });
      traceMcp(req, 200, startedAt, 'GET:sse-open');
      return;
    }

    if (method !== 'POST') {
      res.writeHead(405, {
        'Content-Type': 'application/json',
        Allow: 'GET, POST, HEAD, DELETE, OPTIONS',
      });
      res.end(JSON.stringify({ error: 'Method Not Allowed' }));
      return;
    }

    let bodyJson: unknown;
    try {
      const raw = await readBody(req);
      bodyJson = raw ? JSON.parse(raw) : {};
    } catch {
      res.writeHead(400, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error' } }));
      return;
    }

    const items = Array.isArray(bodyJson) ? bodyJson : [bodyJson];
    const hasInitialize = items.some(
      (it) => it && typeof it === 'object' && (it as Record<string, unknown>).method === 'initialize'
    );

    if (!stateless && incomingSid && !hasInitialize && !isValidSessionId(incomingSid)) {
      res.writeHead(404, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'Session not found or expired' }));
      traceMcp(req, 404, startedAt, 'POST:invalid-session');
      return;
    }

    let issuedSessionId: string | undefined;
    const responses: Record<string, unknown>[] = [];
    const labels: string[] = [];

    for (const item of items) {
      if (!item || typeof item !== 'object' || Array.isArray(item)) {
        responses.push({
          jsonrpc: '2.0',
          id: null,
          error: { code: -32600, message: 'Invalid Request' },
        });
        continue;
      }
      const out = await handleJsonRpcItem(item as Record<string, unknown>, {
        sessionId: incomingSid || undefined,
        isStateless: stateless,
      });
      labels.push(out.rpcLabel);
      if (out.newSessionId) issuedSessionId = out.newSessionId;
      if (out.response) responses.push(out.response);
    }

    if (issuedSessionId) {
      res.setHeader('Mcp-Session-Id', issuedSessionId);
    } else if (incomingSid && !stateless) {
      res.setHeader('Mcp-Session-Id', incomingSid);
    }

    if (responses.length === 0) {
      res.writeHead(202);
      res.end();
      traceMcp(req, 202, startedAt, labels.join(','));
      return;
    }

    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify(Array.isArray(bodyJson) ? responses : responses[0]));
    traceMcp(req, 200, startedAt, labels.join(','));
  });

  // Bind port (auto-increment up to 10 ports if default port is busy and not explicitly pinned to 0)
  await new Promise<void>((resolve, reject) => {
    let attempts = 0;
    const tryListen = (p: number) => {
      server.once('error', (err: NodeJS.ErrnoException) => {
        if (err.code === 'EADDRINUSE' && !parsed.portExplicit && attempts < 10) {
          attempts += 1;
          console.log(`[GeminiPro] Port ${p} is busy, trying ${p + 1}...`);
          tryListen(p + 1);
          return;
        }
        reject(err);
      });
      server.listen(p, '127.0.0.1', () => {
        const addr = server.address();
        boundPort = typeof addr === 'object' && addr ? addr.port : p;
        resolve();
      });
    };
    tryListen(runtime.port);
  });

  // Write PID guard file (skip if ephemeral)
  const pidPath = getPidFilePath();
  if (!parsed.ephemeralOAuth) {
    try {
      ensurePrivateDir(getStateDir());
      fs.writeFileSync(pidPath, `${process.pid}\n`, { encoding: 'utf8', mode: 0o600 });
    } catch {
      // non-fatal
    }
  }

  const branch = getGitBranch(workspaceRoot);
  const pol = policyContext.getPolicy();
  const printBanner = (publicUrl?: string, providerName?: string) => {
    console.log('');
    console.log('==================================================================');
    console.log(`  GeminiPro Local MCP Server v${GEMINIPRO_VERSION}`);
    console.log(`  Workspace : ${workspaceRoot}`);
    console.log(`  Git Branch: ${branch}`);
    console.log(
      `  Policy    : readOnly=${pol.readOnly} | shellMode=${pol.shellMode} | urlToken=${pol.allowUrlToken} | autoConfirm=${autoConfirm} | stateless=${stateless}`
    );
    console.log('------------------------------------------------------------------');
    console.log(`  Local Endpoint (OAuth 2.1 / Header): http://127.0.0.1:${boundPort}/mcp`);
    if (pol.allowUrlToken) {
      console.log(`  Legacy URL-Token Endpoint          : http://127.0.0.1:${boundPort}/mcp/${token}`);
    }
    if (!bearerOnly) {
      console.log(`  OAuth Approval Code (Gemini Web)   : ${approvalCode}`);
      if (oauthEngine.syncKeyId) {
        console.log(
          `  Multi-Device OAuth Sync            : ENABLED (Key ID: ${oauthEngine.syncKeyId} — must match across devices)`
        );
      }
    }
    console.log(`  Bearer Token                       : ${token}`);
    if (publicUrl) {
      console.log('------------------------------------------------------------------');
      console.log(`  >>> PUBLIC HTTPS ENDPOINT READY FOR GEMINI WEB (${providerName}) <<<`);
      console.log(`  MCP Endpoint (OAuth / Bearer)      : ${publicUrl}/mcp`);
      if (pol.allowUrlToken) {
        console.log(`  Legacy URL-Token Endpoint          : ${publicUrl}/mcp/${token}`);
      }
    }
    if (pol.readOnly) {
      console.log('------------------------------------------------------------------');
      console.log('  Safety Note: Running in default Read-Only mode. Re-run with --allow-write to unlock edits.');
    }
    console.log('==================================================================');
    console.log('  Security tip: Never share your approval code or token. Press Ctrl+C to shut down.');
    console.log('');
  };

  printBanner();

  if (runtime.tunnel !== 'none') {
    try {
      activeTunnel = await startPublicTunnel(runtime.tunnel, boundPort, runtime.ngrokDomain || undefined);
      if (activeTunnel) {
        printBanner(activeTunnel.publicUrl, activeTunnel.provider);
      }
    } catch (err) {
      console.error(`[Tunnel] Failed to start tunnel: ${err instanceof Error ? err.message : String(err)}`);
    }
  }

  const shutdown = () => {
    activeTunnel?.stop();
    for (const stream of activeSseStreams) {
      try {
        stream.end();
      } catch {
        // ignore
      }
    }
    activeSseStreams.clear();
    server.close();
    try {
      if (fs.existsSync(pidPath) && fs.readFileSync(pidPath, 'utf8').trim() === String(process.pid)) {
        fs.unlinkSync(pidPath);
      }
    } catch {
      // ignore
    }
    process.exit(0);
  };

  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);
}
