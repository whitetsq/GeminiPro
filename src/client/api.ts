import type {
  BridgeStateSnapshot,
  ConsoleAuthStatus,
  InspectorResponse,
  SecurityPolicy,
} from '../shared/types.ts';

function authHeaders(sessionToken: string | null, extra?: Record<string, string>): Record<string, string> {
  const headers: Record<string, string> = { ...(extra || {}) };
  if (sessionToken) headers.Authorization = `Bearer ${sessionToken}`;
  return headers;
}

export async function fetchAuthStatus(sessionToken: string | null): Promise<ConsoleAuthStatus> {
  const res = await fetch('/api/auth/status', { headers: authHeaders(sessionToken) });
  if (!res.ok) throw new Error('无法读取控制台认证状态');
  return res.json();
}

export async function setupConsolePasscode(
  sessionToken: string | null,
  passcode: string
): Promise<{ sessionToken: string }> {
  const res = await fetch('/api/auth/setup', {
    method: 'POST',
    headers: authHeaders(sessionToken, { 'Content-Type': 'application/json' }),
    body: JSON.stringify({ passcode }),
  });
  const data = await res.json();
  if (!res.ok) throw new Error(data.error || '设置口令失败');
  return data;
}

export async function loginConsolePasscode(passcode: string): Promise<{ sessionToken: string }> {
  const res = await fetch('/api/auth/login', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ passcode }),
  });
  const data = await res.json();
  if (!res.ok) throw new Error(data.error || '口令验证失败');
  return data;
}

export async function logoutConsole(sessionToken: string | null): Promise<void> {
  await fetch('/api/auth/logout', {
    method: 'POST',
    headers: authHeaders(sessionToken),
  });
}

export async function disableConsoleLock(sessionToken: string | null): Promise<void> {
  const res = await fetch('/api/auth/disable-lock', {
    method: 'POST',
    headers: authHeaders(sessionToken),
  });
  if (!res.ok) throw new Error('关闭口令锁失败');
}

export async function fetchBridgeState(sessionToken: string | null): Promise<BridgeStateSnapshot> {
  const res = await fetch('/api/state', {
    headers: authHeaders(sessionToken),
  });
  if (!res.ok) throw new Error('获取桥接状态失败');
  return res.json();
}

export async function rotateBridgeToken(sessionToken: string | null): Promise<BridgeStateSnapshot> {
  const res = await fetch('/api/token/rotate', {
    method: 'POST',
    headers: authHeaders(sessionToken),
  });
  if (!res.ok) throw new Error('重置令牌失败');
  return res.json();
}

export async function disconnectLocalAgent(sessionToken: string | null): Promise<void> {
  const res = await fetch('/api/agent/disconnect', {
    method: 'POST',
    headers: authHeaders(sessionToken),
  });
  if (!res.ok) throw new Error('断开本地连接失败');
}

export async function updateSecurityPolicy(
  sessionToken: string | null,
  patch: Partial<SecurityPolicy>
): Promise<{ policy: SecurityPolicy }> {
  const res = await fetch('/api/policy', {
    method: 'PATCH',
    headers: authHeaders(sessionToken, { 'Content-Type': 'application/json' }),
    body: JSON.stringify(patch),
  });
  if (!res.ok) throw new Error('更新安全策略失败');
  return res.json();
}

export async function updateDemoSandbox(
  sessionToken: string | null,
  payload: { enabled?: boolean; reset?: boolean }
): Promise<{ demoSandboxEnabled: boolean }> {
  const res = await fetch('/api/sandbox', {
    method: 'PATCH',
    headers: authHeaders(sessionToken, { 'Content-Type': 'application/json' }),
    body: JSON.stringify(payload),
  });
  if (!res.ok) throw new Error('更新沙箱设置失败');
  return res.json();
}

export async function clearBridgeLogs(sessionToken: string | null): Promise<void> {
  const res = await fetch('/api/logs', {
    method: 'DELETE',
    headers: authHeaders(sessionToken),
  });
  if (!res.ok) throw new Error('清空日志失败');
}

export async function fetchCliScriptSource(sessionToken: string | null): Promise<string> {
  const res = await fetch('/api/download/cli?preview=1', {
    headers: authHeaders(sessionToken),
  });
  if (!res.ok) throw new Error('读取 CLI 脚本源码失败');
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
  rpcPayload: Record<string, unknown>
): Promise<InspectorResponse> {
  const res = await fetch('/api/inspector/call', {
    method: 'POST',
    headers: authHeaders(sessionToken, { 'Content-Type': 'application/json' }),
    body: JSON.stringify(rpcPayload),
  });
  const data = await res.json();
  if (!res.ok) throw new Error(data.error || 'MCP 调试请求失败');
  return data;
}
