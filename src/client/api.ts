import type {
  BridgeStateSnapshot,
  ConsoleAuthStatus,
  InspectorResponse,
  SecurityPolicy,
} from '../shared/types.ts';

export type ApiErrorCode =
  | 'TIMEOUT'
  | 'ABORTED'
  | 'NETWORK'
  | 'AUTH_EXPIRED'
  | 'CONFLICT'
  | 'HTTP_ERROR';

export class ApiError extends Error {
  readonly code: ApiErrorCode;
  readonly status?: number;
  readonly retryable: boolean;

  constructor(
    message: string,
    options: { code: ApiErrorCode; status?: number; retryable?: boolean }
  ) {
    super(message);
    this.name = 'ApiError';
    this.code = options.code;
    this.status = options.status;
    this.retryable =
      options.retryable ??
      (options.code === 'TIMEOUT' ||
        options.code === 'NETWORK' ||
        (typeof options.status === 'number' && options.status >= 500));
  }
}

const DEFAULT_TIMEOUT_MS = 15_000;
const INSPECTOR_TIMEOUT_MS = 65_000;

function authHeaders(
  sessionToken: string | null,
  extra?: Record<string, string>
): Record<string, string> {
  const headers: Record<string, string> = { ...(extra || {}) };
  if (sessionToken) headers.Authorization = `Bearer ${sessionToken}`;
  return headers;
}

async function apiFetch(
  url: string,
  init: RequestInit & { timeoutMs?: number; fallbackError: string }
): Promise<Response> {
  const { timeoutMs = DEFAULT_TIMEOUT_MS, fallbackError, signal: externalSignal, ...fetchInit } = init;
  const controller = new AbortController();
  let timedOut = false;

  const onExternalAbort = () => controller.abort();
  if (externalSignal) {
    if (externalSignal.aborted) {
      throw new ApiError('请求已取消', { code: 'ABORTED', retryable: false });
    }
    externalSignal.addEventListener('abort', onExternalAbort, { once: true });
  }

  const timer = window.setTimeout(() => {
    timedOut = true;
    controller.abort();
  }, timeoutMs);

  try {
    const res = await fetch(url, { ...fetchInit, signal: controller.signal });
    if (!res.ok) {
      let detail = '';
      try {
        const contentType = res.headers.get('content-type') || '';
        if (contentType.includes('application/json')) {
          const body = (await res.json()) as { error?: string; message?: string };
          detail = body.error || body.message || '';
        }
      } catch {
        // ignore JSON parse failure on error body
      }

      if (res.status === 401 || res.status === 403) {
        throw new ApiError(detail || '控制台会话已过期或未授权，请重新验证', {
          code: 'AUTH_EXPIRED',
          status: res.status,
          retryable: false,
        });
      }
      if (res.status === 409) {
        throw new ApiError(detail || '检测到并发版本冲突，请刷新后重试', {
          code: 'CONFLICT',
          status: res.status,
          retryable: true,
        });
      }
      throw new ApiError(detail || `${fallbackError} (HTTP ${res.status})`, {
        code: 'HTTP_ERROR',
        status: res.status,
        retryable: res.status >= 500 || res.status === 429,
      });
    }
    return res;
  } catch (err) {
    if (err instanceof ApiError) throw err;
    if (err instanceof DOMException && err.name === 'AbortError') {
      if (timedOut) {
        throw new ApiError(`请求超时（超过 ${Math.round(timeoutMs / 1000)} 秒），请检查服务端连接后重试`, {
          code: 'TIMEOUT',
          retryable: true,
        });
      }
      throw new ApiError('请求已取消', { code: 'ABORTED', retryable: false });
    }
    throw new ApiError(
      err instanceof Error ? `${fallbackError}：${err.message}` : fallbackError,
      { code: 'NETWORK', retryable: true }
    );
  } finally {
    window.clearTimeout(timer);
    if (externalSignal) {
      externalSignal.removeEventListener('abort', onExternalAbort);
    }
  }
}

export async function fetchAuthStatus(
  sessionToken: string | null,
  signal?: AbortSignal
): Promise<ConsoleAuthStatus> {
  const res = await apiFetch('/api/auth/status', {
    headers: authHeaders(sessionToken),
    signal,
    fallbackError: '无法读取控制台认证状态',
  });
  return res.json();
}

export async function setupConsolePasscode(
  sessionToken: string | null,
  passcode: string
): Promise<{ sessionToken: string }> {
  const res = await apiFetch('/api/auth/setup', {
    method: 'POST',
    headers: authHeaders(sessionToken, { 'Content-Type': 'application/json' }),
    body: JSON.stringify({ passcode }),
    fallbackError: '设置口令失败',
  });
  return res.json();
}

export async function loginConsolePasscode(passcode: string): Promise<{ sessionToken: string }> {
  const res = await apiFetch('/api/auth/login', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ passcode }),
    fallbackError: '口令验证失败',
  });
  return res.json();
}

export async function logoutConsole(sessionToken: string | null): Promise<void> {
  await apiFetch('/api/auth/logout', {
    method: 'POST',
    headers: authHeaders(sessionToken),
    fallbackError: '登出失败',
  });
}

export async function disableConsoleLock(sessionToken: string | null): Promise<void> {
  await apiFetch('/api/auth/disable-lock', {
    method: 'POST',
    headers: authHeaders(sessionToken),
    fallbackError: '关闭口令锁失败',
  });
}

export async function fetchBridgeState(
  sessionToken: string | null,
  signal?: AbortSignal
): Promise<BridgeStateSnapshot> {
  const res = await apiFetch('/api/state', {
    headers: authHeaders(sessionToken),
    signal,
    fallbackError: '获取桥接状态失败',
  });
  return res.json();
}

export async function rotateBridgeToken(sessionToken: string | null): Promise<BridgeStateSnapshot> {
  const res = await apiFetch('/api/token/rotate', {
    method: 'POST',
    headers: authHeaders(sessionToken),
    fallbackError: '重置令牌失败',
  });
  return res.json();
}

export async function disconnectLocalAgent(sessionToken: string | null): Promise<void> {
  await apiFetch('/api/agent/disconnect', {
    method: 'POST',
    headers: authHeaders(sessionToken),
    fallbackError: '断开本地连接失败',
  });
}

export async function updateSecurityPolicy(
  sessionToken: string | null,
  patch: Partial<SecurityPolicy>
): Promise<{ policy: SecurityPolicy; policyVersion?: number }> {
  const res = await apiFetch('/api/policy', {
    method: 'PATCH',
    headers: authHeaders(sessionToken, { 'Content-Type': 'application/json' }),
    body: JSON.stringify(patch),
    fallbackError: '更新安全策略失败',
  });
  return res.json();
}

export async function updateDemoSandbox(
  sessionToken: string | null,
  payload: { enabled?: boolean; reset?: boolean }
): Promise<{ demoSandboxEnabled: boolean }> {
  const res = await apiFetch('/api/sandbox', {
    method: 'PATCH',
    headers: authHeaders(sessionToken, { 'Content-Type': 'application/json' }),
    body: JSON.stringify(payload),
    fallbackError: '更新沙箱设置失败',
  });
  return res.json();
}

export async function clearBridgeLogs(sessionToken: string | null): Promise<void> {
  await apiFetch('/api/logs', {
    method: 'DELETE',
    headers: authHeaders(sessionToken),
    fallbackError: '清空日志失败',
  });
}

export async function fetchCliScriptSource(sessionToken: string | null): Promise<string> {
  const res = await apiFetch('/api/download/cli?preview=1', {
    headers: authHeaders(sessionToken),
    timeoutMs: 30_000,
    fallbackError: '读取 CLI 脚本源码失败',
  });
  return res.text();
}

export async function downloadCliScriptFile(sessionToken: string | null): Promise<void> {
  const source = await fetchCliScriptSource(sessionToken);
  const blob = new Blob([source], { type: 'application/javascript;charset=utf-8' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = 'geminipro.mjs';
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}

export async function runInspectorRpc(
  sessionToken: string | null,
  rpcPayload: Record<string, unknown>,
  signal?: AbortSignal
): Promise<InspectorResponse> {
  const res = await apiFetch('/api/inspector/call', {
    method: 'POST',
    headers: authHeaders(sessionToken, { 'Content-Type': 'application/json' }),
    body: JSON.stringify(rpcPayload),
    timeoutMs: INSPECTOR_TIMEOUT_MS,
    signal,
    fallbackError: 'MCP 调试请求失败',
  });
  return res.json();
}
