import { describe, it, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import net from 'node:net';
import { spawn, execFileSync, type ChildProcess } from 'node:child_process';
import { WebSocket } from 'ws';
import { applyPatchEdits, computeUnifiedDiff } from '../src/server/diffUtil.ts';
import { DEFAULT_SECURITY_POLICY, getActiveMcpTools, isToolBlockedByPolicy } from '../src/server/mcpTools.ts';
import { DemoSandboxWorkspace } from '../src/server/demoSandbox.ts';
import { generateLocalCliScript } from '../src/server/cliGenerator.ts';

function getFreePort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.listen(0, '127.0.0.1', () => {
      const addr = srv.address();
      if (!addr || typeof addr === 'string') {
        srv.close(() => reject(new Error('Unable to acquire ephemeral port')));
        return;
      }
      const { port } = addr;
      srv.close(() => resolve(port));
    });
    srv.on('error', reject);
  });
}

function spawnTsxServer(extraArgs: string[], envOverrides: Record<string, string | undefined>): ChildProcess {
  // Launch tsx CLI directly via process.execPath for Windows/macOS/Linux compatibility
  const tsxCli = path.resolve(process.cwd(), 'node_modules', 'tsx', 'dist', 'cli.mjs');
  const env: NodeJS.ProcessEnv = { ...process.env };
  for (const [k, v] of Object.entries(envOverrides)) {
    if (v === undefined) {
      delete env[k];
    } else {
      env[k] = v;
    }
  }
  return spawn(process.execPath, [tsxCli, 'server.ts', ...extraArgs], {
    cwd: process.cwd(),
    env,
    stdio: ['ignore', 'pipe', 'pipe'],
  });
}

async function waitForHttpOk(url: string, timeoutMs = 15_000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      const res = await fetch(url);
      if (res.ok) return;
    } catch {
      // retry until ready
    }
    await new Promise((r) => setTimeout(r, 120));
  }
  throw new Error(`Timed out waiting for ${url}`);
}

async function waitForCondition(fn: () => Promise<boolean>, timeoutMs = 10_000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (await fn()) return;
    await new Promise((r) => setTimeout(r, 120));
  }
  throw new Error('Timed out waiting for condition');
}

function waitForExit(child: ChildProcess, timeoutMs = 5_000): Promise<number | null> {
  return new Promise((resolve, reject) => {
    if (child.exitCode !== null) {
      resolve(child.exitCode);
      return;
    }
    const timer = setTimeout(() => reject(new Error('Timed out waiting for process exit')), timeoutMs);
    child.once('exit', (code) => {
      clearTimeout(timer);
      resolve(code);
    });
  });
}

function stopChild(child: ChildProcess | null): Promise<void> {
  return new Promise((resolve) => {
    if (!child || child.exitCode !== null || child.killed) {
      resolve();
      return;
    }
    const timer = setTimeout(() => {
      try {
        child.kill('SIGKILL');
      } catch {
        // ignore
      }
      resolve();
    }, 2500);
    child.once('exit', () => {
      clearTimeout(timer);
      resolve();
    });
    child.kill('SIGTERM');
  });
}

function openWs(url: string): Promise<WebSocket> {
  return new Promise((resolve, reject) => {
    const ws = new WebSocket(url);
    const timer = setTimeout(() => {
      ws.terminate();
      reject(new Error(`WebSocket open timed out: ${url}`));
    }, 5_000);
    ws.once('open', () => {
      clearTimeout(timer);
      resolve(ws);
    });
    ws.once('error', (err) => {
      clearTimeout(timer);
      reject(err);
    });
  });
}

function waitForWsClose(ws: WebSocket, timeoutMs = 5_000): Promise<number> {
  return new Promise((resolve, reject) => {
    if (ws.readyState === WebSocket.CLOSED) {
      resolve(1000);
      return;
    }
    const timer = setTimeout(() => reject(new Error('Timed out waiting for WebSocket close')), timeoutMs);
    ws.once('close', (code) => {
      clearTimeout(timer);
      resolve(code);
    });
  });
}

describe('Unit: diffUtil (patch & unified diff)', () => {
  it('applies exact patch edits and preserves CRLF line endings', () => {
    const crlfSource = 'line1 = 1\r\nTIMEOUT = 15\r\nline3 = 3\r\n';
    const { content, appliedCount } = applyPatchEdits(crlfSource, [
      { oldText: 'TIMEOUT = 15\nline3 = 3', newText: 'TIMEOUT = 30\nline3 = 3' },
    ]);
    assert.equal(appliedCount, 1);
    assert.equal(content, 'line1 = 1\r\nTIMEOUT = 30\r\nline3 = 3\r\n');

    const diff = computeUnifiedDiff('src/config.py', crlfSource, content, 'patch');
    assert.equal(diff.additions, 1);
    assert.equal(diff.deletions, 1);
    assert.match(diff.unifiedDiff, /-TIMEOUT = 15/);
    assert.match(diff.unifiedDiff, /\+TIMEOUT = 30/);
  });

  it('rejects ambiguous matches unless replaceAll is true', () => {
    const src = 'foo\nbar\nfoo\n';
    assert.throws(() => applyPatchEdits(src, [{ oldText: 'foo', newText: 'baz' }]), /ambiguous/i);
    const { content, appliedCount } = applyPatchEdits(src, [
      { oldText: 'foo', newText: 'baz', replaceAll: true },
    ]);
    assert.equal(appliedCount, 2);
    assert.equal(content, 'baz\nbar\nbaz\n');
  });

  it('rejects missing oldText without mutating input', () => {
    assert.throws(
      () => applyPatchEdits('hello world', [{ oldText: 'not-there', newText: 'x' }]),
      /not found/i
    );
  });
});

describe('Unit: mcpTools policy enforcement', () => {
  it('defaults to safe-by-default shellMode=disabled and enforces readOnly', () => {
    assert.equal(DEFAULT_SECURITY_POLICY.shellMode, 'disabled');
    const defaultVisible = getActiveMcpTools(DEFAULT_SECURITY_POLICY).map((t) => t.name);
    assert.ok(!defaultVisible.includes('run_command'));
    assert.ok(isToolBlockedByPolicy('run_command', { command: 'ls' }, DEFAULT_SECURITY_POLICY));

    const readOnlyPolicy = { ...DEFAULT_SECURITY_POLICY, readOnly: true, shellMode: 'disabled' as const };
    const visible = getActiveMcpTools(readOnlyPolicy).map((t) => t.name);
    assert.ok(!visible.includes('write_file'));
    assert.ok(!visible.includes('apply_patch'));
    assert.ok(!visible.includes('run_command'));
    assert.ok(visible.includes('read_file'));
    assert.ok(visible.includes('manage_plan'));

    assert.ok(isToolBlockedByPolicy('write_file', { path: 'a.txt', content: 'x' }, readOnlyPolicy));
    assert.ok(isToolBlockedByPolicy('apply_patch', { path: 'a.txt', edits: [] }, readOnlyPolicy));
    assert.ok(isToolBlockedByPolicy('run_command', { command: 'ls' }, readOnlyPolicy));
    assert.ok(isToolBlockedByPolicy('manage_plan', { action: 'write', content: 'x' }, readOnlyPolicy));
    assert.equal(isToolBlockedByPolicy('manage_plan', { action: 'read' }, readOnlyPolicy), null);
  });
});

describe('Unit: DemoSandboxWorkspace', () => {
  it('enforces path traversal, denied files, default disabled shell, allowlist mode, and resets cleanly', () => {
    const sb = new DemoSandboxWorkspace();
    const allowlistPolicy = { ...DEFAULT_SECURITY_POLICY, shellMode: 'allowlist' as const };

    assert.throws(
      () => sb.executeTool('read_file', { path: '../secret.txt' }, DEFAULT_SECURITY_POLICY),
      /traversal/i
    );
    assert.throws(
      () => sb.executeTool('write_file', { path: '.env.local', content: 'KEY=1' }, DEFAULT_SECURITY_POLICY),
      /protected/i
    );
    assert.throws(
      () => sb.executeTool('git_diff', { path: '.env' }, DEFAULT_SECURITY_POLICY),
      /protected/i
    );
    // Default policy disables shell
    assert.throws(
      () => sb.executeTool('run_command', { command: 'git status' }, DEFAULT_SECURITY_POLICY),
      /disabled/i
    );
    // Quoted arrow allowed in allowlist mode
    const quotedRes = sb.executeTool(
      'run_command',
      { command: 'git log --format="%h -> %s"' },
      allowlistPolicy
    );
    assert.equal(quotedRes.commandOutput?.exitCode, 0);
    // Unquoted shell chaining must be blocked
    assert.throws(
      () => sb.executeTool('run_command', { command: 'git status && rm -rf .' }, allowlistPolicy),
      /blocked/i
    );
    // Patch + git_diff + reset
    sb.executeTool(
      'apply_patch',
      { path: 'src/app.py', edits: [{ oldText: 'TIMEOUT_SECONDS = 15', newText: 'TIMEOUT_SECONDS = 45' }] },
      DEFAULT_SECURITY_POLICY
    );
    const diffOut = sb.executeTool('git_diff', {}, DEFAULT_SECURITY_POLICY);
    assert.match(diffOut.text, /\+TIMEOUT_SECONDS = 45/);
    sb.reset();
    const afterReset = sb.executeTool('git_diff', {}, DEFAULT_SECURITY_POLICY);
    assert.match(afterReset.text, /no diffs/i);
  });
});

describe('Integration: Standalone geminipro.mjs Local Direct Mode & Security Sandbox', () => {
  let tmpRoot = '';
  let workspaceDir = '';
  let outsideDir = '';
  let cliPath = '';
  let cliProc: ChildProcess | null = null;
  let directPort = 0;
  let symlinksSupported = true;
  const fixedToken = 'a'.repeat(64);

  before(async () => {
    tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'geminipro-e2e-'));
    workspaceDir = path.join(tmpRoot, 'workspace');
    outsideDir = path.join(tmpRoot, 'outside');
    fs.mkdirSync(workspaceDir, { recursive: true });
    fs.mkdirSync(outsideDir, { recursive: true });

    fs.writeFileSync(path.join(workspaceDir, 'README.md'), '# Test Repo\n', 'utf8');
    fs.writeFileSync(path.join(workspaceDir, 'crlf.txt'), 'alpha=1\r\nbeta=2\r\n', 'utf8');
    fs.writeFileSync(path.join(workspaceDir, '[literal].txt'), 'literal=1\n', 'utf8');
    fs.writeFileSync(path.join(workspaceDir, '.env'), 'SECRET=oldsecret\n', 'utf8');
    fs.mkdirSync(path.join(workspaceDir, '中文 目录'), { recursive: true });
    fs.writeFileSync(path.join(workspaceDir, '中文 目录', '.env.local'), 'UNICODE_SECRET=initial\n', 'utf8');
    fs.writeFileSync(path.join(workspaceDir, '中文 目录', 'note.txt'), 'note=old\n', 'utf8');
    fs.writeFileSync(path.join(workspaceDir, '.env.staged'), 'STAGED_RENAME_SECRET=must_stay_hidden\n', 'utf8');
    fs.writeFileSync(path.join(workspaceDir, 'binary.bin'), Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x00, 0x01]));
    fs.writeFileSync(path.join(outsideDir, 'outside.txt'), 'DO_NOT_READ', 'utf8');

    // Directory junction works even without elevated privileges on Windows
    try {
      fs.symlinkSync(
        outsideDir,
        path.join(workspaceDir, 'escape-dir'),
        process.platform === 'win32' ? 'junction' : 'dir'
      );
    } catch {
      // ignore if filesystem disallows junctions
    }

    // File symlink creation may require elevated privileges on Windows; gracefully guard EPERM/EACCES
    try {
      fs.symlinkSync(path.join(outsideDir, 'outside.txt'), path.join(workspaceDir, 'escape-read.txt'));
      fs.symlinkSync(path.join(outsideDir, 'pwned.txt'), path.join(workspaceDir, 'dangling-write.txt'));
    } catch (err) {
      const code = (err as NodeJS.ErrnoException).code;
      if (code === 'EPERM' || code === 'EACCES') {
        symlinksSupported = false;
      } else {
        throw err;
      }
    }

    // Initialize a real git repo — intentionally track .env, Unicode-path .env.local, literal glob-char file, and a renamed sensitive file
    execFileSync('git', ['init', '-q'], { cwd: workspaceDir });
    execFileSync('git', ['config', 'user.email', 'test@geminipro.local'], { cwd: workspaceDir });
    execFileSync('git', ['config', 'user.name', 'GeminiPro Test'], { cwd: workspaceDir });
    execFileSync(
      'git',
      ['add', 'README.md', 'crlf.txt', '[literal].txt', '.env', '中文 目录/.env.local', '中文 目录/note.txt', '.env.staged'],
      { cwd: workspaceDir }
    );
    execFileSync('git', ['commit', '-q', '-m', 'init'], { cwd: workspaceDir });
    // Modify .env, Unicode/space-path .env.local + note.txt, and [literal].txt
    fs.writeFileSync(path.join(workspaceDir, '.env'), 'SECRET=topsecret_must_never_leak\n', 'utf8');
    fs.writeFileSync(
      path.join(workspaceDir, '中文 目录', '.env.local'),
      'UNICODE_SECRET=quoted_unicode_secret_must_never_leak\n',
      'utf8'
    );
    fs.writeFileSync(path.join(workspaceDir, '中文 目录', 'note.txt'), 'note=updated_safe\n', 'utf8');
    fs.writeFileSync(path.join(workspaceDir, '[literal].txt'), 'literal=2\n', 'utf8');
    // Stage a safe file AND a rename from root .env.staged INTO a subdirectory to verify scoped diffcore-rename redaction
    fs.writeFileSync(path.join(workspaceDir, '中文 目录', 'staged-safe.txt'), 'staged_ok=true\n', 'utf8');
    execFileSync('git', ['add', '中文 目录/staged-safe.txt'], { cwd: workspaceDir });
    execFileSync('git', ['mv', '.env.staged', '中文 目录/renamed-from-secret.txt'], { cwd: workspaceDir });

    cliPath = path.join(tmpRoot, 'geminipro.mjs');
    const script = generateLocalCliScript({
      defaultRelayUrl: 'ws://127.0.0.1:3000/ws/agent',
      defaultToken: fixedToken,
      policy: DEFAULT_SECURITY_POLICY,
    });
    fs.writeFileSync(cliPath, script, 'utf8');

    directPort = await getFreePort();
    cliProc = spawn(
      process.execPath,
      [cliPath, '--dir', workspaceDir, '--port', String(directPort), '--token', fixedToken, '--no-tunnel'],
      { stdio: ['ignore', 'pipe', 'pipe'] }
    );
    await waitForHttpOk(`http://127.0.0.1:${directPort}/health`);
  });

  after(async () => {
    await stopChild(cliProc);
    if (tmpRoot && fs.existsSync(tmpRoot)) {
      fs.rmSync(tmpRoot, { recursive: true, force: true });
    }
  });

  async function mcpCall(
    body: unknown,
    opts?: { useUrlToken?: boolean; token?: string; accept?: string; origin?: string; sessionId?: string }
  ) {
    const token = opts?.token ?? fixedToken;
    const url = opts?.useUrlToken
      ? `http://127.0.0.1:${directPort}/mcp/${token}`
      : `http://127.0.0.1:${directPort}/mcp`;
    const headers: Record<string, string> = {
      'Content-Type': 'application/json',
    };
    if (!opts?.useUrlToken && token) {
      headers.Authorization = `Bearer ${token}`;
    }
    if (opts?.accept) headers.Accept = opts.accept;
    if (opts?.origin) headers.Origin = opts.origin;
    if (opts?.sessionId) headers['Mcp-Session-Id'] = opts.sessionId;
    return fetch(url, {
      method: 'POST',
      headers,
      body: typeof body === 'string' ? body : JSON.stringify(body),
    });
  }

  it('supports --version (v1.2.3), --help, rejects invalid --port, and disables run_command by default', async () => {
    const versionOut = execFileSync(process.execPath, [cliPath, '--version'], { encoding: 'utf8' });
    assert.match(versionOut, /geminipro v1\.2\.3/);

    const helpOut = execFileSync(process.execPath, [cliPath, '--help'], { encoding: 'utf8' });
    assert.match(helpOut, /--bearer-only/);
    assert.match(helpOut, /--allowlist-cli/);

    assert.throws(() => {
      execFileSync(process.execPath, [cliPath, '--dir', workspaceDir, '--port', '99999', '--no-tunnel'], {
        stdio: 'pipe',
      });
    });

    // Default CLI hides and blocks run_command
    const listRes = await mcpCall({ jsonrpc: '2.0', id: 1, method: 'tools/list' });
    const listBody = (await listRes.json()) as { result: { tools: Array<{ name: string }> } };
    assert.ok(!listBody.result.tools.some((t) => t.name === 'run_command'));

    const cmdRes = await mcpCall({
      jsonrpc: '2.0',
      id: 2,
      method: 'tools/call',
      params: { name: 'run_command', arguments: { command: 'git status' } },
    });
    const cmdBody = (await cmdRes.json()) as { result: { isError: boolean; content: Array<{ text: string }> } };
    assert.equal(cmdBody.result.isError, true);
    assert.match(cmdBody.result.content[0].text, /disabled/i);
  });

  it('enforces Streamable HTTP Origin checks, session termination (404), SSE, batching, and error codes', async () => {
    // Untrusted browser Origin rejected with 403
    const evilOrigin = await mcpCall(
      { jsonrpc: '2.0', id: 1, method: 'ping' },
      { origin: 'https://evil.example' }
    );
    assert.equal(evilOrigin.status, 403);

    // Trusted Gemini Web Origin allowed
    const geminiOrigin = await mcpCall(
      { jsonrpc: '2.0', id: 1, method: 'ping' },
      { origin: 'https://gemini.google.com' }
    );
    assert.equal(geminiOrigin.status, 200);

    // Unauthorized 401
    const unauth = await mcpCall({ jsonrpc: '2.0', id: 1, method: 'ping' }, { token: 'wrong-token' });
    assert.equal(unauth.status, 401);

    // OPTIONS preflight 204 (and 403 on evil origin)
    const optRes = await fetch(`http://127.0.0.1:${directPort}/mcp`, { method: 'OPTIONS' });
    assert.equal(optRes.status, 204);
    const evilOpt = await fetch(`http://127.0.0.1:${directPort}/mcp`, {
      method: 'OPTIONS',
      headers: { Origin: 'https://evil.example' },
    });
    assert.equal(evilOpt.status, 403);

    // GET 405
    const getRes = await fetch(`http://127.0.0.1:${directPort}/mcp`, {
      headers: { Authorization: `Bearer ${fixedToken}` },
    });
    assert.equal(getRes.status, 405);

    // Invalid JSON -> -32700
    const badJson = await mcpCall('{not valid json');
    assert.equal(badJson.status, 400);
    const badJsonBody = (await badJson.json()) as { error: { code: number } };
    assert.equal(badJsonBody.error.code, -32700);

    // initialize with trusted Origin returns Mcp-Session-Id AND exposes it via CORS headers
    const initRes = await mcpCall(
      {
        jsonrpc: '2.0',
        id: 1,
        method: 'initialize',
        params: { protocolVersion: '2025-03-26', clientInfo: { name: 'e2e' } },
      },
      { origin: 'https://gemini.google.com' }
    );
    assert.equal(initRes.status, 200);
    assert.equal(initRes.headers.get('access-control-allow-origin'), 'https://gemini.google.com');
    assert.match(initRes.headers.get('access-control-expose-headers') || '', /Mcp-Session-Id/i);
    const sid = initRes.headers.get('mcp-session-id');
    assert.ok(sid && sid.length > 10);

    // Active session works
    const pingWithSession = await mcpCall({ jsonrpc: '2.0', id: 2, method: 'ping' }, { sessionId: sid });
    assert.equal(pingWithSession.status, 200);

    // notifications/initialized -> 202
    const notifRes = await mcpCall({ jsonrpc: '2.0', method: 'notifications/initialized' }, { sessionId: sid });
    assert.equal(notifRes.status, 202);

    // Accept: text/event-stream returns SSE frame
    const sseRes = await mcpCall(
      { jsonrpc: '2.0', id: 3, method: 'ping' },
      { accept: 'text/event-stream', sessionId: sid }
    );
    assert.equal(sseRes.status, 200);
    assert.match(sseRes.headers.get('content-type') || '', /text\/event-stream/);
    assert.match(await sseRes.text(), /^event: message\ndata: /);

    // JSON-RPC batching works and rejects oversized batches (>25)
    const batchRes = await mcpCall(
      [
        { jsonrpc: '2.0', id: 10, method: 'ping' },
        { jsonrpc: '2.0', id: 11, method: 'resources/list' },
        { jsonrpc: '2.0', id: 12, method: 'prompts/list' },
      ],
      { sessionId: sid }
    );
    assert.equal(batchRes.status, 200);
    const batchBody = (await batchRes.json()) as Array<{ id: number }>;
    assert.equal(batchBody.length, 3);

    const tooBig = await mcpCall(Array.from({ length: 26 }, (_, i) => ({ jsonrpc: '2.0', id: i, method: 'ping' })));
    assert.equal(tooBig.status, 400);

    // DELETE without Mcp-Session-Id -> 400
    const delMissing = await fetch(`http://127.0.0.1:${directPort}/mcp`, {
      method: 'DELETE',
      headers: { Authorization: `Bearer ${fixedToken}` },
    });
    assert.equal(delMissing.status, 400);

    // DELETE valid session -> 200
    const delRes = await fetch(`http://127.0.0.1:${directPort}/mcp`, {
      method: 'DELETE',
      headers: { Authorization: `Bearer ${fixedToken}`, 'Mcp-Session-Id': sid },
    });
    assert.equal(delRes.status, 200);

    // Repeat DELETE -> 404
    const delAgain = await fetch(`http://127.0.0.1:${directPort}/mcp`, {
      method: 'DELETE',
      headers: { Authorization: `Bearer ${fixedToken}`, 'Mcp-Session-Id': sid },
    });
    assert.equal(delAgain.status, 404);

    // Subsequent POST with terminated session -> 404 WITH CORS headers
    const staleSessionPost = await mcpCall(
      { jsonrpc: '2.0', id: 13, method: 'ping' },
      { sessionId: sid, origin: 'https://gemini.google.com' }
    );
    assert.equal(staleSessionPost.status, 404);
    assert.equal(staleSessionPost.headers.get('access-control-allow-origin'), 'https://gemini.google.com');

    // Single initialize carrying a terminated Mcp-Session-Id MUST ALSO return 404 WITH CORS headers
    const staleSingleInit = await mcpCall(
      { jsonrpc: '2.0', id: 131, method: 'initialize', params: { protocolVersion: '2025-03-26' } },
      { sessionId: sid, origin: 'https://gemini.google.com' }
    );
    assert.equal(staleSingleInit.status, 404);
    assert.equal(staleSingleInit.headers.get('access-control-allow-origin'), 'https://gemini.google.com');

    // Mixed batch containing initialize + ping with terminated session -> 404
    const staleMixedBatch = await mcpCall(
      [
        { jsonrpc: '2.0', id: 14, method: 'initialize', params: { protocolVersion: '2025-03-26' } },
        { jsonrpc: '2.0', id: 15, method: 'ping' },
      ],
      { sessionId: sid, origin: 'https://gemini.google.com' }
    );
    assert.equal(staleMixedBatch.status, 404);
    assert.equal(staleMixedBatch.headers.get('access-control-allow-origin'), 'https://gemini.google.com');

    // GET with terminated session -> 404 WITH CORS headers
    const staleGet = await fetch(`http://127.0.0.1:${directPort}/mcp`, {
      headers: {
        Authorization: `Bearer ${fixedToken}`,
        'Mcp-Session-Id': sid,
        Origin: 'https://gemini.google.com',
      },
    });
    assert.equal(staleGet.status, 404);
    assert.equal(staleGet.headers.get('access-control-allow-origin'), 'https://gemini.google.com');
  });

  it('blocks path traversal, .env secrets, symlink escapes, binary files, and redacts .env from full git_diff/git_status', async () => {
    const callTool = async (name: string, args: Record<string, unknown>) => {
      const res = await mcpCall({ jsonrpc: '2.0', id: 99, method: 'tools/call', params: { name, arguments: args } });
      const data = (await res.json()) as { result: { isError: boolean; content: Array<{ text: string }> } };
      return data.result;
    };

    // 1. Traversal blocked
    const trav = await callTool('read_file', { path: '../outside/outside.txt' });
    assert.equal(trav.isError, true);
    assert.match(trav.content[0].text, /escapes workspace root/i);

    // 2. .env blocked
    const envRead = await callTool('read_file', { path: '.env' });
    assert.equal(envRead.isError, true);
    assert.match(envRead.content[0].text, /sensitive file protection/i);

    // 3. Directory junction / symlink read & dangling write escapes
    if (fs.existsSync(path.join(workspaceDir, 'escape-dir'))) {
      const dirEscape = await callTool('read_file', { path: 'escape-dir/outside.txt' });
      assert.equal(dirEscape.isError, true);
      assert.match(dirEscape.content[0].text, /escapes workspace root/i);
    }
    if (symlinksSupported) {
      const symRead = await callTool('read_file', { path: 'escape-read.txt' });
      assert.equal(symRead.isError, true);
      assert.match(symRead.content[0].text, /escapes workspace root/i);

      const symWrite = await callTool('write_file', { path: 'dangling-write.txt', content: 'EXPLOIT' });
      assert.equal(symWrite.isError, true);
      assert.match(symWrite.content[0].text, /dangling symlink/i);
      assert.equal(fs.existsSync(path.join(outsideDir, 'pwned.txt')), false);
    }

    // 4. Binary read & patch rejected
    const binRead = await callTool('read_file', { path: 'binary.bin' });
    assert.equal(binRead.isError, true);
    assert.match(binRead.content[0].text, /Binary file/i);

    const binPatch = await callTool('apply_patch', {
      path: 'binary.bin',
      edits: [{ oldText: 'PNG', newText: 'JPG' }],
    });
    assert.equal(binPatch.isError, true);
    assert.match(binPatch.content[0].text, /Binary file/i);

    // 5. CRLF apply_patch preserves CRLF on disk
    const patchRes = await callTool('apply_patch', {
      path: 'crlf.txt',
      edits: [{ oldText: 'beta=2', newText: 'beta=200' }],
    });
    assert.equal(patchRes.isError, false);
    assert.equal(fs.readFileSync(path.join(workspaceDir, 'crlf.txt'), 'utf8'), 'alpha=1\r\nbeta=200\r\n');

    // 6. Full-repo git_diff (no path arg) MUST include crlf.txt & [literal].txt AND redact BOTH .env and quoted Unicode/space .env.local
    const fullDiff = await callTool('git_diff', {});
    assert.equal(fullDiff.isError, false);
    assert.match(fullDiff.content[0].text, /\+beta=200/);
    assert.match(fullDiff.content[0].text, /\+literal=2/);
    assert.ok(!fullDiff.content[0].text.includes('topsecret_must_never_leak'));
    assert.ok(!fullDiff.content[0].text.includes('quoted_unicode_secret_must_never_leak'));
    assert.match(fullDiff.content[0].text, /2 protected sensitive file diff\(s\) omitted/i);

    // 6b. Directory-scoped git_diff (path: '中文 目录' and path: '.') MUST ALSO filter sensitive files inside the directory
    const dirDiff = await callTool('git_diff', { path: '中文 目录' });
    assert.equal(dirDiff.isError, false);
    assert.match(dirDiff.content[0].text, /\+note=updated_safe/);
    assert.ok(!dirDiff.content[0].text.includes('quoted_unicode_secret_must_never_leak'));
    assert.match(dirDiff.content[0].text, /1 protected sensitive file diff\(s\) omitted/i);

    const rootDotDiff = await callTool('git_diff', { path: '.' });
    assert.equal(rootDotDiff.isError, false);
    assert.ok(!rootDotDiff.content[0].text.includes('topsecret_must_never_leak'));
    assert.ok(!rootDotDiff.content[0].text.includes('quoted_unicode_secret_must_never_leak'));
    assert.match(rootDotDiff.content[0].text, /2 protected sensitive file diff\(s\) omitted/i);

    // 6c. Single literal glob-char filename works cleanly with --literal-pathspecs
    const literalFileDiff = await callTool('git_diff', { path: '[literal].txt' });
    assert.equal(literalFileDiff.isError, false);
    assert.match(literalFileDiff.content[0].text, /\+literal=2/);

    // 7. Staged git_diff MUST redact staged rename from root .env.staged -> 中文 目录/renamed-from-secret.txt
    // across FULL-REPO, DIRECTORY-SCOPED, and DESTINATION-FILE-SCOPED queries
    const stagedFullDiff = await callTool('git_diff', { staged: true });
    assert.equal(stagedFullDiff.isError, false);
    assert.match(stagedFullDiff.content[0].text, /\+staged_ok=true/);
    assert.ok(!stagedFullDiff.content[0].text.includes('STAGED_RENAME_SECRET'));
    assert.match(stagedFullDiff.content[0].text, /1 protected sensitive file diff\(s\) omitted/i);

    const stagedDirDiff = await callTool('git_diff', { staged: true, path: '中文 目录' });
    assert.equal(stagedDirDiff.isError, false);
    assert.match(stagedDirDiff.content[0].text, /\+staged_ok=true/);
    assert.ok(!stagedDirDiff.content[0].text.includes('STAGED_RENAME_SECRET'));
    assert.match(stagedDirDiff.content[0].text, /1 protected sensitive file diff\(s\) omitted/i);

    const stagedTargetFileDiff = await callTool('git_diff', {
      staged: true,
      path: '中文 目录/renamed-from-secret.txt',
    });
    assert.equal(stagedTargetFileDiff.isError, false);
    assert.ok(!stagedTargetFileDiff.content[0].text.includes('STAGED_RENAME_SECRET'));
    assert.match(stagedTargetFileDiff.content[0].text, /1 protected sensitive file diff\(s\) omitted/i);

    // 8. git_status MUST hide .env, Unicode/space .env.local, and .env.staged rename while showing crlf.txt
    const statusRes = await callTool('git_status', {});
    assert.equal(statusRes.isError, false);
    assert.match(statusRes.content[0].text, /crlf\.txt/);
    assert.ok(!statusRes.content[0].text.includes('.env'));
    assert.ok(!statusRes.content[0].text.includes('renamed-from-secret.txt'));
    assert.match(statusRes.content[0].text, /3 protected sensitive file\(s\) omitted/i);
  });

  it('executes allowlist CLI with --allowlist-cli, scrubs secrets from subprocess env, and enforces timeouts', async () => {
    const allowPort = await getFreePort();
    const allowToken = 'c'.repeat(64);
    const allowProc = spawn(
      process.execPath,
      [
        cliPath,
        '--dir',
        workspaceDir,
        '--port',
        String(allowPort),
        '--token',
        allowToken,
        '--no-tunnel',
        '--allowlist-cli',
      ],
      {
        stdio: ['ignore', 'pipe', 'pipe'],
        env: {
          ...process.env,
          AWS_SECRET_ACCESS_KEY: 'SUPER_SECRET_AWS_KEY',
          GEMINI_API_KEY: 'SUPER_SECRET_GEMINI_KEY',
        },
      }
    );

    try {
      await waitForHttpOk(`http://127.0.0.1:${allowPort}/health`);
      const callAllow = async (name: string, args: Record<string, unknown>) => {
        const res = await fetch(`http://127.0.0.1:${allowPort}/mcp`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${allowToken}` },
          body: JSON.stringify({ jsonrpc: '2.0', id: 100, method: 'tools/call', params: { name, arguments: args } }),
        });
        const data = (await res.json()) as { result: { isError: boolean; content: Array<{ text: string }> } };
        return data.result;
      };

      // Quoted argument works
      const gitLog = await callAllow('run_command', { command: 'git log -n 1 --format="%h -> %s"' });
      assert.equal(gitLog.isError, false);
      assert.match(gitLog.content[0].text, /-> init/);

      // Unquoted shell chaining blocked
      const chained = await callAllow('run_command', { command: 'git status && echo hacked' });
      assert.equal(chained.isError, true);
      assert.match(chained.content[0].text, /blocked in Allowlist mode/i);

      // Subprocess env strips host secrets
      const envCheck = await callAllow('run_command', {
        command: 'node -e "console.log(JSON.stringify({aws:!!process.env.AWS_SECRET_ACCESS_KEY,gem:!!process.env.GEMINI_API_KEY}))"',
      });
      assert.equal(envCheck.isError, false);
      assert.match(envCheck.content[0].text, /\{"aws":false,"gem":false\}/);
      assert.ok(!envCheck.content[0].text.includes('SUPER_SECRET_'));

      // Command timeout kills hanging process
      const timed = await callAllow('run_command', {
        command: 'node -e "setTimeout(() => {}, 10000)"',
        timeoutMs: 1000,
      });
      assert.equal(timed.isError, false);
      assert.match(timed.content[0].text, /TIMED OUT/);
    } finally {
      await stopChild(allowProc);
    }
  });

  it('enforces --bearer-only and --read-only --no-bash flags on fresh CLI instance', async () => {
    const strictPort = await getFreePort();
    const strictToken = 'b'.repeat(64);
    const strictProc = spawn(
      process.execPath,
      [
        cliPath,
        '--dir',
        workspaceDir,
        '--port',
        String(strictPort),
        '--token',
        strictToken,
        '--no-tunnel',
        '--bearer-only',
        '--read-only',
        '--no-bash',
      ],
      { stdio: ['ignore', 'pipe', 'pipe'] }
    );

    try {
      await waitForHttpOk(`http://127.0.0.1:${strictPort}/health`);

      // URL token rejected under --bearer-only
      const urlAuthRes = await fetch(`http://127.0.0.1:${strictPort}/mcp/${strictToken}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'ping' }),
      });
      assert.equal(urlAuthRes.status, 401);

      // Header auth works and tools/list hides write_file, apply_patch, run_command
      const listRes = await fetch(`http://127.0.0.1:${strictPort}/mcp`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${strictToken}` },
        body: JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/list' }),
      });
      assert.equal(listRes.status, 200);
      const listBody = (await listRes.json()) as { result: { tools: Array<{ name: string }> } };
      const names = listBody.result.tools.map((t) => t.name);
      assert.ok(!names.includes('write_file'));
      assert.ok(!names.includes('run_command'));
      assert.ok(names.includes('read_file'));
    } finally {
      await stopChild(strictProc);
    }
  });
});

describe('E2E: Production Fail-Closed Auth & Console WebSocket Revocation', () => {
  it('refuses to start in production mode without GEMINIPRO_ADMIN_PASSCODE', async () => {
    const port = await getFreePort();
    const proc = spawnTsxServer(['--prod'], {
      PORT: String(port),
      NODE_ENV: 'production',
      GEMINIPRO_ADMIN_PASSCODE: '',
    });
    let stderr = '';
    proc.stderr?.on('data', (chunk) => {
      stderr += String(chunk);
    });
    try {
      const code = await waitForExit(proc, 10_000);
      assert.notEqual(code, 0);
      assert.match(stderr, /GEMINIPRO_ADMIN_PASSCODE/);
    } finally {
      await stopChild(proc);
    }
  });

  it('starts locked in production with GEMINIPRO_ADMIN_PASSCODE and closes console WebSocket (4001) on logout', async () => {
    const port = await getFreePort();
    const proc = spawnTsxServer(['--prod'], {
      PORT: String(port),
      NODE_ENV: 'production',
      GEMINIPRO_ADMIN_PASSCODE: 'prod-secret-999',
    });
    const base = `http://127.0.0.1:${port}`;
    try {
      await waitForHttpOk(`${base}/health`);

      // Auth status is locked and envLocked
      const status = (await (await fetch(`${base}/api/auth/status`)).json()) as {
        mode: string;
        authenticated: boolean;
        envLocked: boolean;
      };
      assert.equal(status.mode, 'locked');
      assert.equal(status.authenticated, false);
      assert.equal(status.envLocked, true);

      // Management API blocked without login
      assert.equal((await fetch(`${base}/api/state`)).status, 401);

      // Login
      const loginRes = await fetch(`${base}/api/auth/login`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ passcode: 'prod-secret-999' }),
      });
      assert.equal(loginRes.status, 200);
      const { sessionToken } = (await loginRes.json()) as { sessionToken: string };

      // Env-configured passcode cannot be disabled via API
      const disableRes = await fetch(`${base}/api/auth/disable-lock`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${sessionToken}` },
      });
      assert.equal(disableRes.status, 403);

      // Rotating passcode at runtime via /api/auth/setup MUST NOT clear production lock enforcement
      const wsBeforeRotate = await openWs(`ws://127.0.0.1:${port}/ws/console?session=${encodeURIComponent(sessionToken)}`);
      const wsRotateClose = waitForWsClose(wsBeforeRotate);
      const rotatePassRes = await fetch(`${base}/api/auth/setup`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${sessionToken}` },
        body: JSON.stringify({ passcode: 'prod-rotated-888' }),
      });
      assert.equal(rotatePassRes.status, 200);
      const { sessionToken: rotatedSession } = (await rotatePassRes.json()) as { sessionToken: string };
      assert.equal(await wsRotateClose, 4001);

      const statusAfterRotate = (await (
        await fetch(`${base}/api/auth/status`, { headers: { Authorization: `Bearer ${rotatedSession}` } })
      ).json()) as { mode: string; authenticated: boolean; envLocked: boolean };
      assert.equal(statusAfterRotate.mode, 'locked');
      assert.equal(statusAfterRotate.authenticated, true);
      assert.equal(statusAfterRotate.envLocked, true);

      // disable-lock MUST STILL return 403 after runtime passcode rotation in production
      const disableAfterRotate = await fetch(`${base}/api/auth/disable-lock`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${rotatedSession}` },
      });
      assert.equal(disableAfterRotate.status, 403);

      // Connect console WebSocket with rotated session and verify logout closes it with 4001
      const ws = await openWs(`ws://127.0.0.1:${port}/ws/console?session=${encodeURIComponent(rotatedSession)}`);
      const closePromise = waitForWsClose(ws);

      const logoutRes = await fetch(`${base}/api/auth/logout`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${rotatedSession}` },
      });
      assert.equal(logoutRes.status, 200);

      const closeCode = await closePromise;
      assert.equal(closeCode, 4001);

      // Session is now invalid
      const afterLogout = await fetch(`${base}/api/state`, {
        headers: { Authorization: `Bearer ${rotatedSession}` },
      });
      assert.equal(afterLogout.status, 401);
    } finally {
      await stopChild(proc);
    }
  });
});

describe('E2E: Full-Stack Server + Cloud Relay + Policy Ceiling + Disconnect + Session/Origin', () => {
  let serverPort = 0;
  let serverProc: ChildProcess | null = null;
  let relayCliProc: ChildProcess | null = null;
  let tmpDir = '';

  before(async () => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'geminipro-relay-e2e-'));
    fs.writeFileSync(path.join(tmpDir, 'hello.ts'), 'export const greeting = "hello";\n', 'utf8');
    fs.writeFileSync(path.join(tmpDir, '.env'), 'RELAY_SECRET=do_not_expose\n', 'utf8');

    serverPort = await getFreePort();
    const hasDist = fs.existsSync(path.resolve(process.cwd(), 'dist', 'index.html'));
    const extraArgs = hasDist ? ['--prod', '--allow-unauthenticated'] : [];
    serverProc = spawnTsxServer(extraArgs, {
      PORT: String(serverPort),
      NODE_ENV: hasDist ? 'production' : 'development',
      GEMINIPRO_ADMIN_PASSCODE: '',
    });

    await waitForHttpOk(`http://127.0.0.1:${serverPort}/health`, 15_000);
  });

  after(async () => {
    await stopChild(relayCliProc);
    await stopChild(serverProc);
    if (tmpDir && fs.existsSync(tmpDir)) {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('serves /health v1.2.3, closes open console WS on passcode setup, and isolates Demo Sandbox to Inspector only', async () => {
    const base = `http://127.0.0.1:${serverPort}`;
    const healthRes = await fetch(`${base}/health`);
    assert.equal(healthRes.status, 200);
    assert.equal(healthRes.headers.get('x-content-type-options'), 'nosniff');
    assert.equal(healthRes.headers.get('referrer-policy'), 'no-referrer');
    assert.equal(healthRes.headers.get('x-powered-by'), null);
    const health = (await healthRes.json()) as { ok: boolean; version: string };
    assert.equal(health.ok, true);
    assert.equal(health.version, '1.2.3');

    // Malformed JSON to /mcp returns JSON-RPC -32700 WITH CORS headers for allowed origins and 403 for untrusted origins
    const badRes = await fetch(`${base}/mcp`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: 'https://gemini.google.com' },
      body: '{invalid-json',
    });
    assert.equal(badRes.status, 400);
    assert.equal(badRes.headers.get('access-control-allow-origin'), 'https://gemini.google.com');
    const badJson = (await badRes.json()) as { error: { code: number } };
    assert.equal(badJson.error.code, -32700);

    const badEvilOrigin = await fetch(`${base}/mcp`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: 'https://evil.example' },
      body: '{invalid-json',
    });
    assert.equal(badEvilOrigin.status, 403);

    // Verify external /mcp NEVER falls back to Demo Sandbox when CLI is offline, while Inspector DOES
    const state0 = (await (await fetch(`${base}/api/state`)).json()) as { token: string; demoSandboxEnabled: boolean };
    assert.equal(state0.demoSandboxEnabled, true);

    const offlineMcpRes = await fetch(`${base}/mcp`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${state0.token}` },
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 1,
        method: 'tools/call',
        params: { name: 'read_file', arguments: { path: 'src/app.py' } },
      }),
    });
    const offlineMcpBody = (await offlineMcpRes.json()) as {
      result: { isError: boolean; content: Array<{ text: string }> };
    };
    assert.equal(offlineMcpBody.result.isError, true);
    assert.match(offlineMcpBody.result.content[0].text, /No local GeminiPro CLI is connected/i);

    const inspectorRes = await fetch(`${base}/api/inspector/call`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 2,
        method: 'tools/call',
        params: { name: 'read_file', arguments: { path: 'src/app.py' } },
      }),
    });
    const inspectorBody = (await inspectorRes.json()) as {
      body: { result: { isError: boolean; content: Array<{ text: string }> } };
    };
    assert.equal(inspectorBody.body.result.isError, false);
    assert.match(inspectorBody.body.result.content[0].text, /TIMEOUT_SECONDS/);

    // Cloud Relay /mcp enforces Origin and Mcp-Session-Id termination
    const evilOrigin = await fetch(`${base}/mcp`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${state0.token}`,
        Origin: 'https://evil.example',
      },
      body: JSON.stringify({ jsonrpc: '2.0', id: 3, method: 'ping' }),
    });
    assert.equal(evilOrigin.status, 403);

    const initRes = await fetch(`${base}/mcp`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${state0.token}`,
        Origin: 'https://gemini.google.com',
      },
      body: JSON.stringify({ jsonrpc: '2.0', id: 4, method: 'initialize', params: { protocolVersion: '2025-03-26' } }),
    });
    assert.equal(initRes.status, 200);
    assert.equal(initRes.headers.get('access-control-allow-origin'), 'https://gemini.google.com');
    assert.match(initRes.headers.get('access-control-expose-headers') || '', /Mcp-Session-Id/i);
    const sid = initRes.headers.get('mcp-session-id')!;
    assert.ok(sid && sid.length > 10);

    const delOk = await fetch(`${base}/mcp`, {
      method: 'DELETE',
      headers: {
        Authorization: `Bearer ${state0.token}`,
        'Mcp-Session-Id': sid,
        Origin: 'https://gemini.google.com',
      },
    });
    assert.equal(delOk.status, 200);
    assert.equal(delOk.headers.get('access-control-allow-origin'), 'https://gemini.google.com');

    const delAgain = await fetch(`${base}/mcp`, {
      method: 'DELETE',
      headers: {
        Authorization: `Bearer ${state0.token}`,
        'Mcp-Session-Id': sid,
        Origin: 'https://gemini.google.com',
      },
    });
    assert.equal(delAgain.status, 404);
    assert.equal(delAgain.headers.get('access-control-allow-origin'), 'https://gemini.google.com');

    const postAfterDel = await fetch(`${base}/mcp`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${state0.token}`,
        'Mcp-Session-Id': sid,
        Origin: 'https://gemini.google.com',
      },
      body: JSON.stringify({ jsonrpc: '2.0', id: 5, method: 'ping' }),
    });
    assert.equal(postAfterDel.status, 404);
    assert.equal(postAfterDel.headers.get('access-control-allow-origin'), 'https://gemini.google.com');

    // Single initialize carrying a terminated Mcp-Session-Id MUST return 404 WITH CORS headers
    const singleInitAfterDel = await fetch(`${base}/mcp`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${state0.token}`,
        'Mcp-Session-Id': sid,
        Origin: 'https://gemini.google.com',
      },
      body: JSON.stringify({ jsonrpc: '2.0', id: 51, method: 'initialize', params: { protocolVersion: '2025-03-26' } }),
    });
    assert.equal(singleInitAfterDel.status, 404);
    assert.equal(singleInitAfterDel.headers.get('access-control-allow-origin'), 'https://gemini.google.com');

    // Mixed batch containing initialize + ping with terminated session -> 404 WITH CORS headers
    const mixedBatchAfterDel = await fetch(`${base}/mcp`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${state0.token}`,
        'Mcp-Session-Id': sid,
        Origin: 'https://gemini.google.com',
      },
      body: JSON.stringify([
        { jsonrpc: '2.0', id: 6, method: 'initialize', params: { protocolVersion: '2025-03-26' } },
        { jsonrpc: '2.0', id: 7, method: 'ping' },
      ]),
    });
    assert.equal(mixedBatchAfterDel.status, 404);
    assert.equal(mixedBatchAfterDel.headers.get('access-control-allow-origin'), 'https://gemini.google.com');

    // GET with terminated session -> 404 WITH CORS headers (while GET without session -> 405 WITH CORS)
    const getAfterDel = await fetch(`${base}/mcp`, {
      headers: {
        Authorization: `Bearer ${state0.token}`,
        'Mcp-Session-Id': sid,
        Origin: 'https://gemini.google.com',
      },
    });
    assert.equal(getAfterDel.status, 404);
    assert.equal(getAfterDel.headers.get('access-control-allow-origin'), 'https://gemini.google.com');

    const getNoSid = await fetch(`${base}/mcp`, {
      headers: {
        Authorization: `Bearer ${state0.token}`,
        Origin: 'https://gemini.google.com',
      },
    });
    assert.equal(getNoSid.status, 405);
    assert.equal(getNoSid.headers.get('access-control-allow-origin'), 'https://gemini.google.com');

    // Open console WS is closed with 4001 when enabling passcode lock
    const openConsoleWs = await openWs(`ws://127.0.0.1:${serverPort}/ws/console`);
    const wsClosePromise = waitForWsClose(openConsoleWs);

    const setupRes = await fetch(`${base}/api/auth/setup`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ passcode: 'secret123' }),
    });
    assert.equal(setupRes.status, 200);
    const { sessionToken } = (await setupRes.json()) as { sessionToken: string };
    assert.equal(await wsClosePromise, 4001);

    // Unauthenticated /api/state now returns 401
    assert.equal((await fetch(`${base}/api/state`)).status, 401);

    // Disable lock cleanly back to open for subsequent relay tests
    const disableRes = await fetch(`${base}/api/auth/disable-lock`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${sessionToken}` },
    });
    assert.equal(disableRes.status, 200);
  });

  it('keeps downloaded CLI pinned to built-in safe defaults even if cloud policy is unrestricted with empty deniedPaths', async () => {
    const base = `http://127.0.0.1:${serverPort}`;
    const testPort = await getFreePort();
    const testToken = 'd'.repeat(64);
    let dlCliProc: ChildProcess | null = null;

    try {
      // Cloud policy is loosened to unrestricted shell + empty deniedPaths BEFORE downloading CLI
      const patchRes = await fetch(`${base}/api/policy`, {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ readOnly: false, shellMode: 'unrestricted', deniedPaths: [] }),
      });
      assert.equal(patchRes.status, 200);

      const script = await (await fetch(`${base}/api/download/cli?preview=1`)).text();
      const dlPath = path.join(tmpDir, 'downloaded-safe-baseline.mjs');
      fs.writeFileSync(dlPath, script, 'utf8');

      // Launch downloaded CLI with NO local flags enabling shell
      dlCliProc = spawn(
        process.execPath,
        [dlPath, '--dir', tmpDir, '--port', String(testPort), '--token', testToken, '--no-tunnel'],
        { stdio: ['ignore', 'pipe', 'pipe'] }
      );
      await waitForHttpOk(`http://127.0.0.1:${testPort}/health`);

      // Must STILL hide & block run_command
      const listRes = await fetch(`http://127.0.0.1:${testPort}/mcp`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${testToken}` },
        body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list' }),
      });
      const listBody = (await listRes.json()) as { result: { tools: Array<{ name: string }> } };
      assert.ok(!listBody.result.tools.some((t) => t.name === 'run_command'));

      const cmdRes = await fetch(`http://127.0.0.1:${testPort}/mcp`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${testToken}` },
        body: JSON.stringify({
          jsonrpc: '2.0',
          id: 2,
          method: 'tools/call',
          params: { name: 'run_command', arguments: { command: 'node -v' } },
        }),
      });
      const cmdBody = (await cmdRes.json()) as { result: { isError: boolean; content: Array<{ text: string }> } };
      assert.equal(cmdBody.result.isError, true);
      assert.match(cmdBody.result.content[0].text, /disabled/i);

      // Must STILL protect built-in .env denied path
      const envRes = await fetch(`http://127.0.0.1:${testPort}/mcp`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${testToken}` },
        body: JSON.stringify({
          jsonrpc: '2.0',
          id: 3,
          method: 'tools/call',
          params: { name: 'read_file', arguments: { path: '.env' } },
        }),
      });
      const envBody = (await envRes.json()) as { result: { isError: boolean; content: Array<{ text: string }> } };
      assert.equal(envBody.result.isError, true);
      assert.match(envBody.result.content[0].text, /sensitive file protection/i);
    } finally {
      await stopChild(dlCliProc);
      await fetch(`${base}/api/policy`, {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          readOnly: false,
          shellMode: 'disabled',
          deniedPaths: DEFAULT_SECURITY_POLICY.deniedPaths,
        }),
      });
    }
  });

  it('enforces local CLI permission ceiling against cloud loosening and stops reconnect on manual disconnect (4002)', async () => {
    const base = `http://127.0.0.1:${serverPort}`;
    const state = (await (await fetch(`${base}/api/state`)).json()) as {
      token: string;
      wsAgentUrl: string;
    };

    const cliScript = await (await fetch(`${base}/api/download/cli?preview=1`)).text();
    const downloadedCli = path.join(tmpDir, 'geminipro.mjs');
    fs.writeFileSync(downloadedCli, cliScript, 'utf8');

    // Start local CLI strictly locked down with --read-only --no-bash
    const lockedCli = spawn(
      process.execPath,
      [downloadedCli, '--relay', state.wsAgentUrl, '--token', state.token, '--dir', tmpDir, '--read-only', '--no-bash'],
      { stdio: ['ignore', 'pipe', 'pipe'] }
    );

    try {
      await waitForCondition(async () => {
        const s = (await (await fetch(`${base}/api/state`)).json()) as { agent: { connected: boolean } };
        return s.agent.connected === true;
      });

      // Cloud console tries to LOOSEN policy to readOnly=false, unrestricted shell, empty deniedPaths
      const loosenRes = await fetch(`${base}/api/policy`, {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ readOnly: false, shellMode: 'unrestricted', deniedPaths: [] }),
      });
      assert.equal(loosenRes.status, 200);

      // Give policy:update a moment to reach CLI
      await new Promise((r) => setTimeout(r, 150));

      // Effective tools/list MUST still hide write_file, apply_patch, run_command
      const listRes = await fetch(`${base}/mcp`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${state.token}` },
        body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list' }),
      });
      const listBody = (await listRes.json()) as { result: { tools: Array<{ name: string }> } };
      const names = listBody.result.tools.map((t) => t.name);
      assert.ok(!names.includes('write_file'));
      assert.ok(!names.includes('apply_patch'));
      assert.ok(!names.includes('run_command'));

      // Direct write_file and run_command calls MUST still be blocked
      const writeRes = await fetch(`${base}/mcp`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${state.token}` },
        body: JSON.stringify({
          jsonrpc: '2.0',
          id: 2,
          method: 'tools/call',
          params: { name: 'write_file', arguments: { path: 'pwn.txt', content: 'nope' } },
        }),
      });
      const writeBody = (await writeRes.json()) as { result: { isError: boolean } };
      assert.equal(writeBody.result.isError, true);
      assert.equal(fs.existsSync(path.join(tmpDir, 'pwn.txt')), false);

      const cmdRes = await fetch(`${base}/mcp`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${state.token}` },
        body: JSON.stringify({
          jsonrpc: '2.0',
          id: 3,
          method: 'tools/call',
          params: { name: 'run_command', arguments: { command: 'node -v' } },
        }),
      });
      const cmdBody = (await cmdRes.json()) as { result: { isError: boolean } };
      assert.equal(cmdBody.result.isError, true);

      // Base .env deniedPath cannot be removed by cloud
      const envRes = await fetch(`${base}/mcp`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${state.token}` },
        body: JSON.stringify({
          jsonrpc: '2.0',
          id: 4,
          method: 'tools/call',
          params: { name: 'read_file', arguments: { path: '.env' } },
        }),
      });
      const envBody = (await envRes.json()) as { result: { isError: boolean; content: Array<{ text: string }> } };
      assert.equal(envBody.result.isError, true);
      assert.match(envBody.result.content[0].text, /sensitive file protection/i);

      // Manual console disconnect (4002) MUST cause CLI to exit cleanly (0) and NOT reconnect
      const exitPromise = waitForExit(lockedCli, 5_000);
      const discRes = await fetch(`${base}/api/agent/disconnect`, { method: 'POST' });
      assert.equal(discRes.status, 200);
      const exitCode = await exitPromise;
      assert.equal(exitCode, 0);

      // Confirm agent remains disconnected
      const afterDisc = (await (await fetch(`${base}/api/state`)).json()) as { agent: { connected: boolean } };
      assert.equal(afterDisc.agent.connected, false);
    } finally {
      await stopChild(lockedCli);
      // Restore default policy on server
      await fetch(`${base}/api/policy`, {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          readOnly: false,
          shellMode: 'disabled',
          deniedPaths: DEFAULT_SECURITY_POLICY.deniedPaths,
        }),
      });
    }
  });

  it('relays real MCP tools to local CLI, tightens policy dynamically, and exits cleanly on token rotation (4001)', async () => {
    const base = `http://127.0.0.1:${serverPort}`;
    const state = (await (await fetch(`${base}/api/state`)).json()) as {
      token: string;
      wsAgentUrl: string;
    };
    const downloadedCli = path.join(tmpDir, 'geminipro.mjs');

    relayCliProc = spawn(
      process.execPath,
      [downloadedCli, '--relay', state.wsAgentUrl, '--token', state.token, '--dir', tmpDir],
      { stdio: ['ignore', 'pipe', 'pipe'] }
    );

    await waitForCondition(async () => {
      const s = (await (await fetch(`${base}/api/state`)).json()) as { agent: { connected: boolean } };
      return s.agent.connected === true;
    });

    // Call read_file through Cloud Relay /mcp endpoint
    const readRes = await fetch(`${base}/mcp`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${state.token}` },
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 1,
        method: 'tools/call',
        params: { name: 'read_file', arguments: { path: 'hello.ts' } },
      }),
    });
    assert.equal(readRes.status, 200);
    const readBody = (await readRes.json()) as { result: { isError: boolean; content: Array<{ text: string }> } };
    assert.equal(readBody.result.isError, false);
    assert.match(readBody.result.content[0].text, /export const greeting = "hello"/);

    // Patch hello.ts via Cloud Relay /mcp/:token
    const patchRes = await fetch(`${base}/mcp/${state.token}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 2,
        method: 'tools/call',
        params: {
          name: 'apply_patch',
          arguments: {
            path: 'hello.ts',
            edits: [{ oldText: '"hello"', newText: '"geminipro"' }],
          },
        },
      }),
    });
    assert.equal(patchRes.status, 200);
    assert.match(fs.readFileSync(path.join(tmpDir, 'hello.ts'), 'utf8'), /"geminipro"/);

    // Tighten readOnly=true in console -> next write_file is blocked immediately
    await fetch(`${base}/api/policy`, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ readOnly: true }),
    });
    const blockedWrite = await fetch(`${base}/mcp`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${state.token}` },
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 3,
        method: 'tools/call',
        params: { name: 'write_file', arguments: { path: 'blocked.txt', content: 'nope' } },
      }),
    });
    const blockedBody = (await blockedWrite.json()) as { result: { isError: boolean; content: Array<{ text: string }> } };
    assert.equal(blockedBody.result.isError, true);
    assert.match(blockedBody.result.content[0].text, /Read-Only/i);

    // Rotate token -> CLI exits cleanly with code 0 (4001 close) and old token returns 401
    const exitPromise = waitForExit(relayCliProc, 5_000);
    const rotRes = await fetch(`${base}/api/token/rotate`, { method: 'POST' });
    assert.equal(rotRes.status, 200);
    const rotated = (await rotRes.json()) as { token: string };
    assert.notEqual(rotated.token, state.token);

    assert.equal(await exitPromise, 0);

    const staleCall = await fetch(`${base}/mcp`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${state.token}` },
      body: JSON.stringify({ jsonrpc: '2.0', id: 4, method: 'ping' }),
    });
    assert.equal(staleCall.status, 401);
  });
});
