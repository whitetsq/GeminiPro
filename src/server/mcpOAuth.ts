import crypto from 'node:crypto';

export interface OAuthClientRecord {
  clientId: string;
  clientSecret?: string;
  clientName: string;
  redirectUris: string[];
  tokenEndpointAuthMethod: 'none' | 'client_secret_post' | 'client_secret_basic';
  isStaticBuiltin?: boolean;
  createdAt: number;
}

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

interface AccessTokenRecord {
  token: string;
  clientId: string;
  scope: string;
  resource: string;
  expiresAt: number;
}

interface RefreshTokenRecord {
  token: string;
  clientId: string;
  scope: string;
  resource: string;
  expiresAt: number;
}

export interface HttpHandlerResult {
  status: number;
  headers: Record<string, string>;
  body: string;
}

const ACCESS_TOKEN_TTL_SEC = 3600;
const REFRESH_TOKEN_TTL_MS = 30 * 24 * 60 * 60 * 1000;
const AUTH_CODE_TTL_MS = 5 * 60 * 1000;
const CONSENT_TTL_MS = 15 * 60 * 1000;

function timingSafeEqualStr(a: string, b: string): boolean {
  const bufA = Buffer.from(a);
  const bufB = Buffer.from(b);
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

function isValidResourceIndicator(resource: string, publicBase: string): boolean {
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

function sanitizeScope(raw: unknown): string {
  if (typeof raw !== 'string') return 'mcp:tools';
  const tokens = raw
    .trim()
    .split(/\s+/)
    .filter((t) => /^[a-zA-Z0-9:_./-]{1,64}$/.test(t))
    .slice(0, 12);
  return tokens.length > 0 ? tokens.join(' ') : 'mcp:tools';
}

function buildSecurityHtmlHeaders(): Record<string, string> {
  return {
    'Content-Type': 'text/html; charset=utf-8',
    'Cache-Control': 'no-store',
    Pragma: 'no-cache',
    'X-Frame-Options': 'DENY',
    'X-Content-Type-Options': 'nosniff',
    'Referrer-Policy': 'no-referrer',
    // Note: omit form-action so Chromium allows the cross-origin 302 OAuth callback redirect after form POST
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

export class McpOAuthProvider {
  private clients = new Map<string, OAuthClientRecord>();
  private pendingConsents = new Map<string, PendingConsentRecord>();
  private authCodes = new Map<string, AuthCodeRecord>();
  private accessTokens = new Map<string, AccessTokenRecord>();
  private refreshTokens = new Map<string, RefreshTokenRecord>();
  private failedApprovals = new Map<string, { count: number; resetAt: number }>();

  readonly builtinClientId: string;

  constructor(options?: { builtinClientId?: string }) {
    this.builtinClientId = options?.builtinClientId || 'geminipro-mcp-client';
    this.clients.set(this.builtinClientId, {
      clientId: this.builtinClientId,
      clientName: 'Gemini MCP Client',
      redirectUris: [],
      tokenEndpointAuthMethod: 'none',
      isStaticBuiltin: true,
      createdAt: Date.now(),
    });
  }

  private pruneExpired() {
    const now = Date.now();
    for (const [k, v] of this.pendingConsents) {
      if (v.expiresAt <= now) this.pendingConsents.delete(k);
    }
    for (const [k, v] of this.authCodes) {
      if (v.expiresAt <= now) this.authCodes.delete(k);
    }
    for (const [k, v] of this.accessTokens) {
      if (v.expiresAt <= now) this.accessTokens.delete(k);
    }
    for (const [k, v] of this.refreshTokens) {
      if (v.expiresAt <= now) this.refreshTokens.delete(k);
    }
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
      scopes_supported: ['mcp:tools'],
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
      scopes_supported: ['mcp:tools'],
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
            error_description: 'Every redirect_uri must be a valid HTTPS URL (or loopback http://localhost / 127.0.0.1) without fragments.',
          }),
        };
      }
      redirectUris.push(uri);
    }

    const rawAuthMethod = typeof input.token_endpoint_auth_method === 'string'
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

    // Cap dynamic registrations to prevent memory exhaustion
    if (this.clients.size >= 100) {
      for (const [id, rec] of this.clients) {
        if (!rec.isStaticBuiltin) {
          this.clients.delete(id);
          break;
        }
      }
    }

    const clientId = `gp_cli_${crypto.randomBytes(16).toString('hex')}`;
    const clientSecret =
      tokenEndpointAuthMethod === 'none' ? undefined : `gp_sec_${crypto.randomBytes(24).toString('hex')}`;
    const createdAt = Math.floor(Date.now() / 1000);

    this.clients.set(clientId, {
      clientId,
      clientSecret,
      clientName,
      redirectUris,
      tokenEndpointAuthMethod,
      createdAt: Date.now(),
    });

    const responsePayload: Record<string, unknown> = {
      client_id: clientId,
      client_id_issued_at: createdAt,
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

  private validateClientAndRedirect(clientId: string, redirectUri: string): { ok: true; client: OAuthClientRecord } | { ok: false; error: string } {
    const client = this.clients.get(clientId);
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
    context: {
      serviceTitle: string;
      workspaceLabel: string;
      policySummary: string;
      secretLabel: string;
      secretHint: string;
      errorMessage?: string;
    }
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
    <p class="sub">外部客户端正在请求访问你的工作区。请确认回调来源无误后输入授权码批准连接。</p>
    <div class="meta">
      <div class="row"><span class="k">请求客户端</span><span class="v">${escapeHtml(record.clientName)}</span></div>
      <div class="row"><span class="k">回调来源</span><span class="v">${escapeHtml(redirectHost)}</span></div>
      <div class="row"><span class="k">目标工作区</span><span class="v">${escapeHtml(context.workspaceLabel)}</span></div>
      <div class="row"><span class="k">当前权限</span><span class="v">${escapeHtml(context.policySummary)}</span></div>
    </div>
    ${errorHtml}
    <form method="POST" action="/oauth/authorize" autocomplete="off">
      <input type="hidden" name="csrf_token" value="${escapeHtml(record.csrfToken)}">
      <label for="approval_secret">${escapeHtml(context.secretLabel)}</label>
      <input id="approval_secret" name="approval_secret" type="password" required autofocus placeholder="输入授权码或访问令牌">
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
    context: {
      serviceTitle: string;
      workspaceLabel: string;
      policySummary: string;
      secretLabel: string;
      secretHint: string;
    }
  ): HttpHandlerResult {
    this.pruneExpired();

    const clientId = String(query.client_id || '').trim();
    const redirectUri = String(query.redirect_uri || '').trim();
    const responseType = String(query.response_type || '').trim();
    const codeChallenge = String(query.code_challenge || '').trim();
    const codeChallengeMethod = String(query.code_challenge_method || '').trim();
    const state = String(query.state || '').trim();
    const scope = sanitizeScope(query.scope);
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
    if (!codeChallenge || codeChallenge.length < 32 || codeChallenge.length > 128 || codeChallengeMethod !== 'S256') {
      return redirectError('invalid_request', 'OAuth 2.1 requires PKCE with code_challenge_method=S256.');
    }
    if (!isValidResourceIndicator(resource, publicBase)) {
      return redirectError('invalid_target', 'Resource indicator does not match this MCP server.');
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
      scope,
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
    context: {
      serviceTitle: string;
      workspaceLabel: string;
      policySummary: string;
      secretLabel: string;
      secretHint: string;
    }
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

      const client = this.clients.get(authCode.clientId);
      if (!client) {
        return jsonErr(401, 'invalid_client', 'Client is no longer registered.');
      }
      if (client.clientSecret && (!clientSecret || !timingSafeEqualStr(clientSecret, client.clientSecret))) {
        return jsonErr(401, 'invalid_client', 'Invalid client_secret.');
      }

      if (redirectUri && redirectUri !== authCode.redirectUri) {
        return jsonErr(400, 'invalid_grant', 'redirect_uri mismatch.');
      }

      if (authCode.resource && resource && normalizeUrlNoTrailingSlash(authCode.resource) !== normalizeUrlNoTrailingSlash(resource)) {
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

      const record = this.refreshTokens.get(refreshToken);
      this.refreshTokens.delete(refreshToken); // Rotate refresh token on every use
      if (!record || record.expiresAt <= Date.now()) {
        return jsonErr(400, 'invalid_grant', 'Refresh token is invalid or expired.');
      }

      const effectiveClientId = clientId || record.clientId;
      if (effectiveClientId !== record.clientId) {
        return jsonErr(400, 'invalid_grant', 'client_id mismatch.');
      }

      const client = this.clients.get(record.clientId);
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

    const accessToken = `gp_at_${crypto.randomBytes(32).toString('hex')}`;
    const refreshToken = `gp_rt_${crypto.randomBytes(32).toString('hex')}`;
    const now = Date.now();

    this.accessTokens.set(accessToken, {
      token: accessToken,
      clientId,
      scope,
      resource,
      expiresAt: now + ACCESS_TOKEN_TTL_SEC * 1000,
    });
    this.refreshTokens.set(refreshToken, {
      token: refreshToken,
      clientId,
      scope,
      resource,
      expiresAt: now + REFRESH_TOKEN_TTL_MS,
    });

    return {
      status: 200,
      headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store', Pragma: 'no-cache' },
      body: JSON.stringify({
        access_token: accessToken,
        token_type: 'Bearer',
        expires_in: ACCESS_TOKEN_TTL_SEC,
        refresh_token: refreshToken,
        scope,
      }),
    };
  }

  verifyAccessToken(bearerToken: string): boolean {
    if (!bearerToken || !bearerToken.startsWith('gp_at_')) return false;
    this.pruneExpired();
    const record = this.accessTokens.get(bearerToken);
    if (!record) return false;
    return record.expiresAt > Date.now();
  }

  revokeAllTokens() {
    this.pendingConsents.clear();
    this.authCodes.clear();
    this.accessTokens.clear();
    this.refreshTokens.clear();
  }
}
