import crypto from 'node:crypto';
import {
  MemoryOAuthStore,
  type AccessTokenRecord,
  type OAuthClientRecord,
  type OAuthStore,
  type RefreshTokenRecord,
} from './oauthStore.ts';

export type { OAuthClientRecord, AccessTokenRecord, RefreshTokenRecord, OAuthStore } from './oauthStore.ts';

interface PendingConsentRecord {
  csrfToken: string;
  clientId: string;
  clientName: string;
  redirectUri: string;
  codeChallenge: string;
  state: string;
  scope: string;
  resource: string;
  expiresAt: number;
}

interface AuthCodeRecord {
  code: string;
  clientId: string;
  redirectUri: string;
  codeChallenge: string;
  scope: string;
  resource: string;
  expiresAt: number;
}

export interface HttpHandlerResult {
  status: number;
  headers: Record<string, string>;
  body: string;
}

export interface OAuthConsentContext {
  serviceTitle: string;
  workspaceLabel: string;
  policySummary: string;
  secretLabel: string;
  secretHint: string;
  introText?: string;
  placeholder?: string;
}

export interface McpOAuthEngineOptions {
  store?: OAuthStore;
  builtinClientId?: string;
  accessTokenTtlSec?: number;
  refreshTokenTtlMs?: number;
  syncKey?: string;
  logger?: {
    log?: (msg: string) => void;
    warn?: (msg: string) => void;
  };
}

export const SUPPORTED_OAUTH_SCOPES = [
  'mcp:tools',
  'mcp:read',
  'mcp:write',
  'offline_access',
] as const;

const SUPPORTED_SCOPE_SET = new Set<string>(SUPPORTED_OAUTH_SCOPES);

const DEFAULT_ACCESS_TOKEN_TTL_SEC = 3600;
const DEFAULT_REFRESH_TOKEN_TTL_MS = 30 * 24 * 60 * 60 * 1000;
const AUTH_CODE_TTL_MS = 5 * 60 * 1000;
const CONSENT_TTL_MS = 15 * 60 * 1000;

export function timingSafeEqualStr(a: string, b: string): boolean {
  const bufA = Buffer.from(String(a || ''));
  const bufB = Buffer.from(String(b || ''));
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

function escapeHtml(raw: string): string {
  return String(raw)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function sha256Base64Url(input: string): string {
  return crypto.createHash('sha256').update(input, 'utf8').digest('base64url');
}

function normalizeUrlNoTrailingSlash(raw: string): string {
  return raw.trim().replace(/\/+$/, '');
}

export function isAllowedOAuthRedirectUri(raw: string, strictGoogleOrLoopbackOnly = false): boolean {
  if (typeof raw !== 'string' || raw.length === 0 || raw.length > 2048) return false;
  let parsed: URL;
  try {
    parsed = new URL(raw);
  } catch {
    return false;
  }
  if (parsed.hash) return false; // OAuth 2.1 forbids fragments in redirect_uri
  if (parsed.username || parsed.password) return false;

  const host = parsed.hostname.toLowerCase();
  const isLoopback = host === 'localhost' || host === '127.0.0.1' || host === '::1' || host === '[::1]';

  if (parsed.protocol === 'http:') {
    return isLoopback;
  }
  if (parsed.protocol !== 'https:') {
    return false;
  }

  if (strictGoogleOrLoopbackOnly) {
    return (
      isLoopback ||
      host === 'gemini.google.com' ||
      host === 'aistudio.google.com' ||
      host === 'vertexaisearch.cloud.google.com' ||
      host.endsWith('.google.com') ||
      host.endsWith('.googleusercontent.com')
    );
  }
  return true;
}

export function isValidResourceIndicator(resource: string, publicBase: string): boolean {
  if (!resource) return true;
  let parsedRes: URL;
  let parsedBase: URL;
  try {
    parsedRes = new URL(resource);
    parsedBase = new URL(publicBase);
  } catch {
    return false;
  }
  if (parsedRes.origin.toLowerCase() !== parsedBase.origin.toLowerCase()) {
    return false;
  }
  const cleanPath = parsedRes.pathname.replace(/\/+$/, '');
  return cleanPath === '' || cleanPath === '/mcp';
}

export function validateOAuthScope(
  raw: unknown
): { ok: true; scope: string } | { ok: false; invalidScopes: string[] } {
  if (raw === undefined || raw === null || (typeof raw === 'string' && raw.trim() === '')) {
    return { ok: true, scope: 'mcp:tools' };
  }
  if (typeof raw !== 'string') {
    return { ok: false, invalidScopes: [String(raw)] };
  }
  const tokens = raw.trim().split(/\s+/).filter(Boolean);
  if (tokens.length === 0) {
    return { ok: true, scope: 'mcp:tools' };
  }
  if (tokens.length > 12) {
    return { ok: false, invalidScopes: tokens.slice(12) };
  }
  const invalidScopes = tokens.filter((t) => !SUPPORTED_SCOPE_SET.has(t));
  if (invalidScopes.length > 0) {
    return { ok: false, invalidScopes };
  }
  return { ok: true, scope: Array.from(new Set(tokens)).join(' ') };
}

function buildSecurityHtmlHeaders(): Record<string, string> {
  return {
    'Content-Type': 'text/html; charset=utf-8',
    'Cache-Control': 'no-store',
    Pragma: 'no-cache',
    'X-Frame-Options': 'DENY',
    'X-Content-Type-Options': 'nosniff',
    'Referrer-Policy': 'no-referrer',
    // Omit form-action so Chromium allows cross-origin 302 OAuth callback redirects after form POST
    'Content-Security-Policy': "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'",
  };
}

function renderErrorPage(title: string, detail: string): HttpHandlerResult {
  const html = `<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>${escapeHtml(title)} - GeminiPro</title>
<style>
  body { margin:0; min-height:100vh; display:flex; align-items:center; justify-content:center; background:#0B0F17; color:#E6EDF3; font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif; padding:24px; }
  .card { width:100%; max-width:440px; background:#111827; border:1px solid #2D3A4F; border-radius:12px; padding:24px; }
  h1 { margin:0 0 10px; font-size:18px; color:#FCA5A5; }
  p { margin:0; font-size:13px; line-height:1.6; color:#94A3B8; word-break:break-word; }
</style>
</head>
<body>
  <div class="card">
    <h1>${escapeHtml(title)}</h1>
    <p>${escapeHtml(detail)}</p>
  </div>
</body>
</html>`;
  return { status: 400, headers: buildSecurityHtmlHeaders(), body: html };
}

export function deriveOAuthSigningKey(purpose: string, secret: string): Buffer {
  return crypto.createHmac('sha256', secret).update(`geminipro-oauth-v1:${purpose}`, 'utf8').digest();
}

export function signHmacToken(prefix: string, purpose: string, payloadObj: Record<string, unknown>, secret: string): string {
  const encoded = Buffer.from(JSON.stringify(payloadObj), 'utf8').toString('base64url');
  const sig = crypto
    .createHmac('sha256', deriveOAuthSigningKey(purpose, secret))
    .update(`${prefix}.${encoded}`, 'utf8')
    .digest('base64url');
  return `${prefix}.${encoded}.${sig}`;
}

export function verifyHmacToken(
  token: string,
  prefix: string,
  purpose: string,
  secret: string,
  requireExp = true
): Record<string, unknown> | null {
  if (!secret || typeof token !== 'string') return null;
  const parts = token.split('.');
  if (parts.length !== 3 || parts[0] !== prefix || !parts[1] || !parts[2]) return null;
  const expectedSig = crypto
    .createHmac('sha256', deriveOAuthSigningKey(purpose, secret))
    .update(`${prefix}.${parts[1]}`, 'utf8')
    .digest('base64url');
  if (!timingSafeEqualStr(parts[2], expectedSig)) return null;
  try {
    const payload = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8'));
    if (!payload || typeof payload !== 'object' || Array.isArray(payload)) return null;
    if (requireExp && (typeof payload.exp !== 'number' || payload.exp <= Date.now())) return null;
    return payload as Record<string, unknown>;
  } catch {
    return null;
  }
}

export class McpOAuthEngine {
  private readonly store: OAuthStore;
  private readonly accessTokenTtlSec: number;
  private readonly refreshTokenTtlMs: number;
  private readonly syncKey: string;
  readonly syncKeyId: string;
  readonly builtinClientId: string;

  private clients = new Map<string, OAuthClientRecord>();
  private pendingConsents = new Map<string, PendingConsentRecord>();
  private authCodes = new Map<string, AuthCodeRecord>();
  private accessTokens = new Map<string, AccessTokenRecord>();
  private refreshTokens = new Map<string, RefreshTokenRecord>();
  private revokedRefreshJtis = new Map<string, number>();
  private failedApprovals = new Map<string, { count: number; resetAt: number }>();

  constructor(options?: McpOAuthEngineOptions) {
    this.store = options?.store ?? new MemoryOAuthStore();
    this.builtinClientId = options?.builtinClientId || 'geminipro-mcp-client';
    this.accessTokenTtlSec = options?.accessTokenTtlSec ?? DEFAULT_ACCESS_TOKEN_TTL_SEC;
    this.refreshTokenTtlMs = options?.refreshTokenTtlMs ?? DEFAULT_REFRESH_TOKEN_TTL_MS;
    this.syncKey = options?.syncKey || '';
    this.syncKeyId = this.syncKey
      ? crypto
          .createHash('sha256')
          .update(`geminipro-sync-id-v1:${this.syncKey}`, 'utf8')
          .digest('hex')
          .slice(0, 8)
      : '';

    this.seedBuiltinClient();
    this.restoreFromStore(options?.logger);
  }

  private seedBuiltinClient() {
    this.clients.set(this.builtinClientId, {
      clientId: this.builtinClientId,
      clientName: 'Gemini MCP Client',
      redirectUris: [],
      tokenEndpointAuthMethod: 'none',
      isStaticBuiltin: true,
      createdAt: Date.now(),
    });
  }

  private deriveClientSecret(clientId: string): string {
    return `gp_sec1_${crypto
      .createHmac('sha256', deriveOAuthSigningKey('client-secret', this.syncKey))
      .update(clientId, 'utf8')
      .digest('base64url')}`;
  }

  private restoreFromStore(logger?: McpOAuthEngineOptions['logger']) {
    const loaded = this.store.load();
    if (loaded.recoveredFromCorruption) {
      logger?.warn?.(
        `[OAuth] Detected corrupted state file; backed up to ${loaded.backupPath || 'backup'} and started fresh.`
      );
      return;
    }
    const persisted = loaded.snapshot;
    if (!persisted) return;

    const now = Date.now();
    let droppedExpired = 0;

    for (const c of persisted.clients) {
      if (c && typeof c.clientId === 'string' && Array.isArray(c.redirectUris) && !c.isStaticBuiltin) {
        this.clients.set(c.clientId, c);
      }
    }
    for (const t of persisted.accessTokens) {
      if (t && typeof t.token === 'string' && typeof t.expiresAt === 'number' && t.expiresAt > now) {
        this.accessTokens.set(t.token, t);
      } else {
        droppedExpired += 1;
      }
    }
    for (const r of persisted.refreshTokens) {
      if (r && typeof r.token === 'string' && typeof r.expiresAt === 'number' && r.expiresAt > now) {
        this.refreshTokens.set(r.token, r);
      } else {
        droppedExpired += 1;
      }
    }
    for (const entry of persisted.revokedJtis) {
      if (Array.isArray(entry) && typeof entry[0] === 'string' && typeof entry[1] === 'number' && entry[1] > now) {
        this.revokedRefreshJtis.set(entry[0], entry[1]);
      } else {
        droppedExpired += 1;
      }
    }

    const prunedStale = this.pruneExpired();
    if (droppedExpired > 0 || prunedStale > 0) {
      this.persistState(logger);
    }

    const activeClients = Math.max(0, this.clients.size - 1);
    const activeTokens = this.accessTokens.size;
    if ((activeClients > 0 || activeTokens > 0) && this.store.location) {
      logger?.log?.(
        `[OAuth] Restored ${activeClients} authorized client(s) & ${activeTokens} active token(s) from ${this.store.location} (no re-login needed).`
      );
    }
  }

  private persistState(logger?: McpOAuthEngineOptions['logger']) {
    this.pruneExpired();
    try {
      const clients: OAuthClientRecord[] = [];
      for (const rec of this.clients.values()) {
        if (!rec.isStaticBuiltin) clients.push(rec);
      }
      this.store.save({
        version: 2,
        clients,
        accessTokens: Array.from(this.accessTokens.values()),
        refreshTokens: Array.from(this.refreshTokens.values()),
        revokedJtis: Array.from(this.revokedRefreshJtis.entries()),
      });
    } catch (err) {
      logger?.warn?.(`[OAuth] Could not persist OAuth state: ${err instanceof Error ? err.message : String(err)}`);
    }
  }

  private resolveClient(clientId: string): OAuthClientRecord | null {
    const direct = this.clients.get(clientId);
    if (direct) return direct;

    if (this.syncKey && typeof clientId === 'string' && clientId.startsWith('gp_cli1.')) {
      const p = verifyHmacToken(clientId, 'gp_cli1', 'client', this.syncKey, false);
      const validMethod = p && (p.m === 'none' || p.m === 'client_secret_post' || p.m === 'client_secret_basic');
      if (p && typeof p.n === 'string' && Array.isArray(p.r) && validMethod) {
        const reconstructed: OAuthClientRecord = {
          clientId,
          clientSecret: p.m === 'none' ? undefined : this.deriveClientSecret(clientId),
          clientName: p.n.slice(0, 120),
          redirectUris: p.r.filter((u): u is string => typeof u === 'string'),
          tokenEndpointAuthMethod: p.m as OAuthClientRecord['tokenEndpointAuthMethod'],
          createdAt: typeof p.iat === 'number' ? p.iat : Date.now(),
        };
        this.clients.set(clientId, reconstructed);
        return reconstructed;
      }
    }
    return null;
  }

  private pruneExpired(): number {
    const now = Date.now();
    let pruned = 0;
    for (const [k, v] of this.pendingConsents) {
      if (v.expiresAt <= now) {
        this.pendingConsents.delete(k);
        pruned += 1;
      }
    }
    for (const [k, v] of this.authCodes) {
      if (v.expiresAt <= now) {
        this.authCodes.delete(k);
        pruned += 1;
      }
    }
    for (const [k, v] of this.accessTokens) {
      if (v.expiresAt <= now) {
        this.accessTokens.delete(k);
        pruned += 1;
      }
    }
    for (const [k, v] of this.refreshTokens) {
      if (v.expiresAt <= now) {
        this.refreshTokens.delete(k);
        pruned += 1;
      }
    }
    for (const [k, exp] of this.revokedRefreshJtis) {
      if (exp <= now) {
        this.revokedRefreshJtis.delete(k);
        pruned += 1;
      }
    }

    // Prune stale dynamic clients older than 1h that have no active tokens/codes/consents
    const referencedClients = new Set<string>();
    for (const v of this.pendingConsents.values()) referencedClients.add(v.clientId);
    for (const v of this.authCodes.values()) referencedClients.add(v.clientId);
    for (const v of this.accessTokens.values()) referencedClients.add(v.clientId);
    for (const v of this.refreshTokens.values()) referencedClients.add(v.clientId);
    const staleCutoff = now - 60 * 60_000;
    for (const [clientId, rec] of this.clients) {
      if (rec.isStaticBuiltin || referencedClients.has(clientId)) continue;
      if (typeof rec.createdAt === 'number' && rec.createdAt <= staleCutoff) {
        this.clients.delete(clientId);
        pruned += 1;
      }
    }
    return pruned;
  }

  private isApprovalRateLimited(ip: string): boolean {
    const entry = this.failedApprovals.get(ip);
    if (!entry) return false;
    if (Date.now() > entry.resetAt) {
      this.failedApprovals.delete(ip);
      return false;
    }
    return entry.count >= 10;
  }

  private recordApprovalFailure(ip: string) {
    const now = Date.now();
    const entry = this.failedApprovals.get(ip);
    if (!entry || now > entry.resetAt) {
      this.failedApprovals.set(ip, { count: 1, resetAt: now + 5 * 60_000 });
    } else {
      entry.count += 1;
    }
  }

  private clearApprovalFailures(ip: string) {
    this.failedApprovals.delete(ip);
  }

  getWwwAuthenticateHeader(publicBase: string): string {
    const cleanBase = normalizeUrlNoTrailingSlash(publicBase);
    return `Bearer realm="GeminiPro MCP", resource_metadata="${cleanBase}/.well-known/oauth-protected-resource"`;
  }

  getProtectedResourceMetadata(publicBase: string) {
    const cleanBase = normalizeUrlNoTrailingSlash(publicBase);
    return {
      resource: `${cleanBase}/mcp`,
      authorization_servers: [cleanBase],
      bearer_methods_supported: ['header'],
      scopes_supported: [...SUPPORTED_OAUTH_SCOPES],
    };
  }

  getAuthorizationServerMetadata(publicBase: string) {
    const cleanBase = normalizeUrlNoTrailingSlash(publicBase);
    return {
      issuer: cleanBase,
      authorization_endpoint: `${cleanBase}/oauth/authorize`,
      token_endpoint: `${cleanBase}/oauth/token`,
      registration_endpoint: `${cleanBase}/oauth/register`,
      response_types_supported: ['code'],
      response_modes_supported: ['query'],
      grant_types_supported: ['authorization_code', 'refresh_token'],
      token_endpoint_auth_methods_supported: ['none', 'client_secret_post', 'client_secret_basic'],
      code_challenge_methods_supported: ['S256'],
      scopes_supported: [...SUPPORTED_OAUTH_SCOPES],
    };
  }

  registerClient(body: unknown): HttpHandlerResult {
    this.pruneExpired();
    if (!body || typeof body !== 'object' || Array.isArray(body)) {
      return {
        status: 400,
        headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' },
        body: JSON.stringify({ error: 'invalid_client_metadata', error_description: 'JSON object body required.' }),
      };
    }

    const input = body as Record<string, unknown>;
    const rawUris = input.redirect_uris;
    if (!Array.isArray(rawUris) || rawUris.length === 0 || rawUris.length > 10) {
      return {
        status: 400,
        headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' },
        body: JSON.stringify({
          error: 'invalid_redirect_uri',
          error_description: 'redirect_uris must be a non-empty array (1-10 valid HTTPS or loopback URIs).',
        }),
      };
    }

    const redirectUris: string[] = [];
    for (const uri of rawUris) {
      if (typeof uri !== 'string' || !isAllowedOAuthRedirectUri(uri, false)) {
        return {
          status: 400,
          headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' },
          body: JSON.stringify({
            error: 'invalid_redirect_uri',
            error_description:
              'Every redirect_uri must be a valid HTTPS URL (or loopback http://localhost / 127.0.0.1) without fragments.',
          }),
        };
      }
      redirectUris.push(uri);
    }

    const rawAuthMethod =
      typeof input.token_endpoint_auth_method === 'string'
        ? input.token_endpoint_auth_method.trim()
        : 'none';
    const tokenEndpointAuthMethod: OAuthClientRecord['tokenEndpointAuthMethod'] =
      rawAuthMethod === 'client_secret_post' || rawAuthMethod === 'client_secret_basic'
        ? rawAuthMethod
        : 'none';

    const clientName =
      typeof input.client_name === 'string' && input.client_name.trim()
        ? input.client_name.trim().slice(0, 120)
        : 'MCP Client';

    if (this.clients.size >= 100) {
      for (const [id, rec] of this.clients) {
        if (!rec.isStaticBuiltin) {
          this.clients.delete(id);
          break;
        }
      }
    }

    let clientId = `gp_cli_${crypto.randomBytes(16).toString('hex')}`;
    let clientSecret =
      tokenEndpointAuthMethod === 'none' ? undefined : `gp_sec_${crypto.randomBytes(24).toString('hex')}`;

    if (this.syncKey) {
      const signedClient = signHmacToken(
        'gp_cli1',
        'client',
        {
          n: clientName,
          r: redirectUris,
          m: tokenEndpointAuthMethod,
          iat: Date.now(),
        },
        this.syncKey
      );
      if (signedClient.length <= 1024) {
        clientId = signedClient;
        if (tokenEndpointAuthMethod !== 'none') {
          clientSecret = this.deriveClientSecret(clientId);
        }
      }
    }

    const createdAtSec = Math.floor(Date.now() / 1000);
    this.clients.set(clientId, {
      clientId,
      clientSecret,
      clientName,
      redirectUris,
      tokenEndpointAuthMethod,
      createdAt: Date.now(),
    });
    this.persistState();

    const responsePayload: Record<string, unknown> = {
      client_id: clientId,
      client_id_issued_at: createdAtSec,
      client_name: clientName,
      redirect_uris: redirectUris,
      grant_types: ['authorization_code', 'refresh_token'],
      response_types: ['code'],
      token_endpoint_auth_method: tokenEndpointAuthMethod,
    };
    if (clientSecret) {
      responsePayload.client_secret = clientSecret;
      responsePayload.client_secret_expires_at = 0;
    }

    return {
      status: 201,
      headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' },
      body: JSON.stringify(responsePayload),
    };
  }

  private validateClientAndRedirect(
    clientId: string,
    redirectUri: string
  ): { ok: true; client: OAuthClientRecord } | { ok: false; error: string } {
    const client = this.resolveClient(clientId);
    if (!client) {
      return { ok: false, error: 'Unknown client_id. Register via /oauth/register first.' };
    }
    if (client.isStaticBuiltin) {
      if (!isAllowedOAuthRedirectUri(redirectUri, true)) {
        return { ok: false, error: 'redirect_uri is not permitted for the built-in MCP client.' };
      }
      return { ok: true, client };
    }
    if (!client.redirectUris.includes(redirectUri)) {
      return { ok: false, error: 'redirect_uri does not match any URI registered for this client.' };
    }
    return { ok: true, client };
  }

  private renderConsentHtml(
    record: PendingConsentRecord,
    context: OAuthConsentContext & { errorMessage?: string }
  ): HttpHandlerResult {
    let redirectHost = record.redirectUri;
    try {
      redirectHost = new URL(record.redirectUri).origin;
    } catch {
      // keep raw
    }

    const errorHtml = context.errorMessage
      ? `<div class="err">${escapeHtml(context.errorMessage)}</div>`
      : '';
    const intro =
      context.introText ||
      '外部客户端正在请求访问你的工作区。请确认回调来源无误后输入授权码批准连接。';
    const placeholder = context.placeholder || '输入授权码或访问令牌';

    const html = `<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>授权 MCP 连接 - GeminiPro</title>
<style>
  * { box-sizing:border-box; }
  body { margin:0; min-height:100vh; display:flex; align-items:center; justify-content:center; background:#0B0F17; color:#E6EDF3; font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif; padding:20px; }
  .card { width:100%; max-width:460px; background:#111827; border:1px solid #2D3A4F; border-radius:14px; padding:26px; box-shadow:0 18px 42px rgba(0,0,0,0.45); }
  .eyebrow { font-size:12px; color:#60A5FA; font-weight:600; margin-bottom:6px; letter-spacing:0.02em; }
  h1 { margin:0 0 8px; font-size:19px; color:#FFFFFF; }
  .sub { margin:0 0 18px; font-size:13px; line-height:1.55; color:#94A3B8; }
  .meta { background:#0B0F17; border:1px solid #1F2937; border-radius:10px; padding:12px 14px; margin-bottom:18px; font-size:12px; }
  .row { display:flex; justify-content:space-between; gap:12px; padding:5px 0; border-bottom:1px solid #1F2937; }
  .row:last-child { border-bottom:none; }
  .k { color:#94A3B8; white-space:nowrap; }
  .v { color:#E6EDF3; font-family:ui-monospace,SFMono-Regular,Menlo,monospace; text-align:right; word-break:break-all; }
  label { display:block; font-size:12px; font-weight:600; color:#CBD5E1; margin-bottom:6px; }
  input[type="password"] { width:100%; padding:10px 12px; border-radius:8px; border:1px solid #2D3A4F; background:#0B0F17; color:#FFFFFF; font-size:13px; font-family:ui-monospace,SFMono-Regular,Menlo,monospace; outline:none; }
  input[type="password"]:focus { border-color:#3B82F6; }
  .hint { font-size:11px; color:#94A3B8; margin-top:6px; line-height:1.5; }
  .err { margin:0 0 14px; padding:10px 12px; border-radius:8px; background:rgba(220,38,38,0.12); border:1px solid rgba(220,38,38,0.35); color:#FCA5A5; font-size:12px; }
  .actions { display:flex; gap:10px; margin-top:18px; }
  button { flex:1; padding:10px 14px; border-radius:8px; font-size:13px; font-weight:600; cursor:pointer; border:1px solid transparent; }
  .btn-primary { background:#3B82F6; color:#FFFFFF; }
  .btn-primary:hover { background:#2563EB; }
  .btn-secondary { background:#172033; color:#CBD5E1; border-color:#2D3A4F; }
  .btn-secondary:hover { background:#1E293B; }
</style>
</head>
<body>
  <div class="card">
    <div class="eyebrow">${escapeHtml(context.serviceTitle)} · OAuth 2.1</div>
    <h1>批准 MCP 客户端访问</h1>
    <p class="sub">${escapeHtml(intro)}</p>
    <div class="meta">
      <div class="row"><span class="k">请求客户端</span><span class="v">${escapeHtml(record.clientName)}</span></div>
      <div class="row"><span class="k">回调来源</span><span class="v">${escapeHtml(redirectHost)}</span></div>
      <div class="row"><span class="k">授权范围</span><span class="v">${escapeHtml(record.scope)}</span></div>
      <div class="row"><span class="k">目标工作区</span><span class="v">${escapeHtml(context.workspaceLabel)}</span></div>
      <div class="row"><span class="k">当前权限</span><span class="v">${escapeHtml(context.policySummary)}</span></div>
    </div>
    ${errorHtml}
    <form method="POST" action="/oauth/authorize" autocomplete="off">
      <input type="hidden" name="csrf_token" value="${escapeHtml(record.csrfToken)}">
      <label for="approval_secret">${escapeHtml(context.secretLabel)}</label>
      <input id="approval_secret" name="approval_secret" type="password" required autofocus placeholder="${escapeHtml(placeholder)}">
      <div class="hint">${escapeHtml(context.secretHint)}</div>
      <div class="actions">
        <button type="submit" name="decision" value="deny" class="btn-secondary" formnovalidate>拒绝</button>
        <button type="submit" name="decision" value="approve" class="btn-primary">批准连接</button>
      </div>
    </form>
  </div>
</body>
</html>`;
    return { status: 200, headers: buildSecurityHtmlHeaders(), body: html };
  }

  handleAuthorizeGet(
    query: Record<string, string | undefined>,
    publicBase: string,
    context: OAuthConsentContext
  ): HttpHandlerResult {
    this.pruneExpired();

    const clientId = String(query.client_id || '').trim();
    const redirectUri = String(query.redirect_uri || '').trim();
    const responseType = String(query.response_type || '').trim();
    const codeChallenge = String(query.code_challenge || '').trim();
    const codeChallengeMethod = String(query.code_challenge_method || '').trim();
    const state = String(query.state || '').trim();
    const resource = String(query.resource || '').trim();

    // Validate client_id and redirect_uri FIRST (never redirect to unvalidated URI)
    const validated = this.validateClientAndRedirect(clientId, redirectUri);
    if ('error' in validated) {
      return renderErrorPage('无效的 OAuth 客户端请求', validated.error);
    }

    const redirectError = (errorCode: string, description: string): HttpHandlerResult => {
      const target = new URL(redirectUri);
      target.searchParams.set('error', errorCode);
      target.searchParams.set('error_description', description);
      if (state) target.searchParams.set('state', state);
      return {
        status: 302,
        headers: { Location: target.toString(), 'Cache-Control': 'no-store' },
        body: '',
      };
    };

    if (responseType !== 'code') {
      return redirectError('unsupported_response_type', 'Only response_type=code is supported.');
    }
    if (
      !codeChallenge ||
      codeChallenge.length < 32 ||
      codeChallenge.length > 128 ||
      codeChallengeMethod !== 'S256'
    ) {
      return redirectError('invalid_request', 'OAuth 2.1 requires PKCE with code_challenge_method=S256.');
    }
    if (!isValidResourceIndicator(resource, publicBase)) {
      return redirectError('invalid_target', 'Resource indicator does not match this MCP server.');
    }

    const scopeCheck = validateOAuthScope(query.scope);
    if ('invalidScopes' in scopeCheck) {
      return redirectError(
        'invalid_scope',
        `Unsupported scope(s): ${scopeCheck.invalidScopes.join(', ')}. Supported: ${SUPPORTED_OAUTH_SCOPES.join(', ')}.`
      );
    }

    if (this.pendingConsents.size >= 100) {
      const oldest = this.pendingConsents.keys().next().value;
      if (oldest) this.pendingConsents.delete(oldest);
    }

    const csrfToken = crypto.randomBytes(24).toString('base64url');
    const record: PendingConsentRecord = {
      csrfToken,
      clientId,
      clientName: validated.client.clientName,
      redirectUri,
      codeChallenge,
      state,
      scope: scopeCheck.scope,
      resource,
      expiresAt: Date.now() + CONSENT_TTL_MS,
    };
    this.pendingConsents.set(csrfToken, record);

    return this.renderConsentHtml(record, context);
  }

  handleAuthorizePost(
    body: Record<string, string | undefined>,
    ip: string,
    verifyApprovalSecret: (secret: string) => boolean,
    context: OAuthConsentContext
  ): HttpHandlerResult {
    this.pruneExpired();

    const csrfToken = String(body.csrf_token || '').trim();
    const decision = String(body.decision || '').trim();
    const approvalSecret = String(body.approval_secret || '').trim();

    const record = this.pendingConsents.get(csrfToken);
    if (!record || record.expiresAt <= Date.now()) {
      this.pendingConsents.delete(csrfToken);
      return renderErrorPage('授权会话已过期', '请回到 Gemini 重新点击连接以发起新的授权请求。');
    }

    if (decision === 'deny') {
      this.pendingConsents.delete(csrfToken);
      const target = new URL(record.redirectUri);
      target.searchParams.set('error', 'access_denied');
      target.searchParams.set('error_description', 'User denied the authorization request.');
      if (record.state) target.searchParams.set('state', record.state);
      return {
        status: 302,
        headers: { Location: target.toString(), 'Cache-Control': 'no-store' },
        body: '',
      };
    }

    if (this.isApprovalRateLimited(ip)) {
      return this.renderConsentHtml(record, {
        ...context,
        errorMessage: '授权码错误次数过多，请 5 分钟后再试。',
      });
    }

    if (!approvalSecret || !verifyApprovalSecret(approvalSecret)) {
      this.recordApprovalFailure(ip);
      return this.renderConsentHtml(record, {
        ...context,
        errorMessage: '授权码或令牌不正确，请核对后再试。',
      });
    }

    this.clearApprovalFailures(ip);
    this.pendingConsents.delete(csrfToken);

    const code = `gp_code_${crypto.randomBytes(24).toString('base64url')}`;
    this.authCodes.set(code, {
      code,
      clientId: record.clientId,
      redirectUri: record.redirectUri,
      codeChallenge: record.codeChallenge,
      scope: record.scope,
      resource: record.resource,
      expiresAt: Date.now() + AUTH_CODE_TTL_MS,
    });

    const target = new URL(record.redirectUri);
    target.searchParams.set('code', code);
    if (record.state) target.searchParams.set('state', record.state);

    return {
      status: 302,
      headers: { Location: target.toString(), 'Cache-Control': 'no-store' },
      body: '',
    };
  }

  handleTokenPost(
    body: Record<string, string | undefined>,
    authorizationHeader: string | undefined,
    publicBase: string
  ): HttpHandlerResult {
    this.pruneExpired();

    const jsonErr = (status: number, error: string, description: string): HttpHandlerResult => ({
      status,
      headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store', Pragma: 'no-cache' },
      body: JSON.stringify({ error, error_description: description }),
    });

    let clientId = String(body.client_id || '').trim();
    let clientSecret = String(body.client_secret || '').trim();

    if (authorizationHeader && authorizationHeader.startsWith('Basic ')) {
      try {
        const decoded = Buffer.from(authorizationHeader.slice(6).trim(), 'base64').toString('utf8');
        const colonIdx = decoded.indexOf(':');
        if (colonIdx !== -1) {
          clientId = decodeURIComponent(decoded.slice(0, colonIdx));
          clientSecret = decodeURIComponent(decoded.slice(colonIdx + 1));
        }
      } catch {
        return jsonErr(401, 'invalid_client', 'Malformed HTTP Basic credentials.');
      }
    }

    const grantType = String(body.grant_type || '').trim();
    const resource = String(body.resource || '').trim();
    if (!isValidResourceIndicator(resource, publicBase)) {
      return jsonErr(400, 'invalid_target', 'Resource indicator does not match this MCP server.');
    }

    if (grantType === 'authorization_code') {
      const code = String(body.code || '').trim();
      const codeVerifier = String(body.code_verifier || '').trim();
      const redirectUri = String(body.redirect_uri || '').trim();

      if (!code || !codeVerifier) {
        return jsonErr(400, 'invalid_request', 'code and PKCE code_verifier are required.');
      }

      const authCode = this.authCodes.get(code);
      // Single-use: consume immediately to prevent replay even on failed verification
      this.authCodes.delete(code);

      if (!authCode || authCode.expiresAt <= Date.now()) {
        return jsonErr(400, 'invalid_grant', 'Authorization code is invalid or expired.');
      }

      if (!clientId || clientId !== authCode.clientId) {
        return jsonErr(400, 'invalid_grant', 'client_id is required and must match the authorization request.');
      }

      const client = this.resolveClient(authCode.clientId);
      if (!client) {
        return jsonErr(401, 'invalid_client', 'Client is no longer registered.');
      }
      if (client.clientSecret && (!clientSecret || !timingSafeEqualStr(clientSecret, client.clientSecret))) {
        return jsonErr(401, 'invalid_client', 'Invalid client_secret.');
      }

      // Strict RFC 6749 §4.1.3 / OAuth 2.1: redirect_uri MUST be present and identical when bound at /authorize
      if (authCode.redirectUri && (!redirectUri || redirectUri !== authCode.redirectUri)) {
        return jsonErr(400, 'invalid_grant', 'redirect_uri is required and must match the authorization request.');
      }

      if (
        authCode.resource &&
        resource &&
        normalizeUrlNoTrailingSlash(authCode.resource) !== normalizeUrlNoTrailingSlash(resource)
      ) {
        return jsonErr(400, 'invalid_target', 'resource mismatch with authorization request.');
      }

      const computedChallenge = sha256Base64Url(codeVerifier);
      if (!timingSafeEqualStr(computedChallenge, authCode.codeChallenge)) {
        return jsonErr(400, 'invalid_grant', 'PKCE code_verifier verification failed.');
      }

      return this.issueTokenPair(authCode.clientId, authCode.scope, authCode.resource || resource);
    }

    if (grantType === 'refresh_token') {
      const refreshToken = String(body.refresh_token || '').trim();
      if (!refreshToken) {
        return jsonErr(400, 'invalid_request', 'refresh_token is required.');
      }

      let record = this.refreshTokens.get(refreshToken);
      if (record) {
        this.refreshTokens.delete(refreshToken);
        if (record.jti) {
          this.revokedRefreshJtis.set(record.jti, record.expiresAt);
        }
      } else if (this.syncKey && refreshToken.startsWith('gp_rt1.')) {
        const p = verifyHmacToken(refreshToken, 'gp_rt1', 'refresh', this.syncKey, true);
        if (
          p &&
          typeof p.cid === 'string' &&
          typeof p.jti === 'string' &&
          typeof p.exp === 'number' &&
          !this.revokedRefreshJtis.has(p.jti)
        ) {
          this.revokedRefreshJtis.set(p.jti, p.exp);
          if (this.revokedRefreshJtis.size > 1000) {
            const oldest = this.revokedRefreshJtis.keys().next().value;
            if (oldest) this.revokedRefreshJtis.delete(oldest);
          }
          record = {
            token: refreshToken,
            clientId: p.cid,
            scope: typeof p.scp === 'string' ? p.scp : 'mcp:tools',
            resource: typeof p.res === 'string' ? p.res : '',
            jti: p.jti,
            expiresAt: p.exp,
          };
        }
      }

      if (!record || record.expiresAt <= Date.now()) {
        return jsonErr(400, 'invalid_grant', 'Refresh token is invalid or expired.');
      }

      const effectiveClientId = clientId || record.clientId;
      if (effectiveClientId !== record.clientId) {
        return jsonErr(400, 'invalid_grant', 'client_id mismatch.');
      }

      const client = this.resolveClient(record.clientId);
      if (client?.clientSecret && (!clientSecret || !timingSafeEqualStr(clientSecret, client.clientSecret))) {
        return jsonErr(401, 'invalid_client', 'Invalid client_secret.');
      }

      return this.issueTokenPair(record.clientId, record.scope, record.resource || resource);
    }

    return jsonErr(400, 'unsupported_grant_type', 'Supported grant_types: authorization_code, refresh_token.');
  }

  private issueTokenPair(clientId: string, scope: string, resource: string): HttpHandlerResult {
    if (this.accessTokens.size >= 200) {
      const oldest = this.accessTokens.keys().next().value;
      if (oldest) this.accessTokens.delete(oldest);
    }
    if (this.refreshTokens.size >= 200) {
      const oldest = this.refreshTokens.keys().next().value;
      if (oldest) this.refreshTokens.delete(oldest);
    }

    const now = Date.now();
    const accessExp = now + this.accessTokenTtlSec * 1000;
    const refreshExp = now + this.refreshTokenTtlMs;
    const refreshJti = crypto.randomBytes(12).toString('base64url');

    const accessToken = this.syncKey
      ? signHmacToken(
          'gp_at1',
          'access',
          { cid: clientId, scp: scope, res: resource || '', iat: now, exp: accessExp },
          this.syncKey
        )
      : `gp_at_${crypto.randomBytes(32).toString('hex')}`;

    const refreshToken = this.syncKey
      ? signHmacToken(
          'gp_rt1',
          'refresh',
          { cid: clientId, scp: scope, res: resource || '', jti: refreshJti, iat: now, exp: refreshExp },
          this.syncKey
        )
      : `gp_rt_${crypto.randomBytes(32).toString('hex')}`;

    this.accessTokens.set(accessToken, {
      token: accessToken,
      clientId,
      scope,
      resource,
      expiresAt: accessExp,
    });
    this.refreshTokens.set(refreshToken, {
      token: refreshToken,
      clientId,
      scope,
      resource,
      jti: refreshJti,
      expiresAt: refreshExp,
    });
    this.persistState();

    return {
      status: 200,
      headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store', Pragma: 'no-cache' },
      body: JSON.stringify({
        access_token: accessToken,
        token_type: 'Bearer',
        expires_in: this.accessTokenTtlSec,
        refresh_token: refreshToken,
        scope,
      }),
    };
  }

  diagnoseAccessToken(candidate: string): { ok: boolean; reason: string } {
    if (!candidate) return { ok: false, reason: 'empty token' };
    if (candidate.startsWith('gp_at1.')) {
      if (!this.syncKey) {
        return {
          ok: false,
          reason: 'received multi-device token (gp_at1.*) but --sync-key is NOT enabled on this computer',
        };
      }
      const parts = candidate.split('.');
      if (parts.length !== 3 || !parts[1] || !parts[2]) {
        return { ok: false, reason: 'malformed multi-device token (gp_at1.*)' };
      }
      const expectedSig = crypto
        .createHmac('sha256', deriveOAuthSigningKey('access', this.syncKey))
        .update(`gp_at1.${parts[1]}`, 'utf8')
        .digest('base64url');
      if (!timingSafeEqualStr(parts[2], expectedSig)) {
        return {
          ok: false,
          reason: `multi-device token signature mismatch (this computer Key ID is ${this.syncKeyId}; check --sync-key matches the machine that authorized Gemini)`,
        };
      }
      try {
        const payload = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8'));
        if (!payload || typeof payload !== 'object' || typeof payload.exp !== 'number') {
          return { ok: false, reason: 'invalid multi-device token payload' };
        }
        if (payload.exp <= Date.now()) {
          return { ok: false, reason: 'multi-device access token expired (re-authorize in Gemini Web)' };
        }
        return { ok: true, reason: 'ok' };
      } catch {
        return { ok: false, reason: 'corrupted multi-device token payload' };
      }
    }

    if (candidate.startsWith('gp_at_')) {
      this.pruneExpired();
      const rec = this.accessTokens.get(candidate);
      if (rec && rec.expiresAt > Date.now()) {
        return { ok: true, reason: 'ok' };
      }
      return {
        ok: false,
        reason: this.syncKey
          ? 'received legacy single-device token (gp_at_*) not in local oauth-state.json; remove & re-add GeminiPro Local Bridge in Gemini Web once so it switches to --sync-key tokens'
          : 'local access token (gp_at_*) not found or expired in oauth-state.json (re-authorize in Gemini Web or enable --sync-key across devices)',
      };
    }

    return { ok: false, reason: 'unrecognized Bearer token (does not match current session token or OAuth token)' };
  }

  verifyAccessToken(bearerToken: string): boolean {
    return this.diagnoseAccessToken(bearerToken).ok;
  }

  revokeAllTokens() {
    this.pendingConsents.clear();
    this.authCodes.clear();
    this.accessTokens.clear();
    this.refreshTokens.clear();
    this.revokedRefreshJtis.clear();
    this.persistState();
  }

  resetAllState() {
    this.clients.clear();
    this.seedBuiltinClient();
    this.pendingConsents.clear();
    this.authCodes.clear();
    this.accessTokens.clear();
    this.refreshTokens.clear();
    this.revokedRefreshJtis.clear();
    this.store.clear();
  }
}
