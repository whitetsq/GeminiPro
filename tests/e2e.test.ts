import { describe, it, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import net from 'node:net';
import { spawn, execFileSync, type ChildProcess } from 'node:child_process';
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

async function waitForHttpOk(url: string, timeoutMs = 10_000): Promise<void> {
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
  it('filters active tools and blocks disallowed calls under readOnly and disabled shell', () => {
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
  it('enforces path traversal, denied files, quote-aware allowlist, and resets cleanly', () => {
    const sb = new DemoSandboxWorkspace();
    assert.throws(
      () => sb.executeTool('read_file', { path: '../secret.txt' }, DEFAULT_SECURITY_POLICY),
      /traversal/i
    );
    assert.throws(
      () => sb.executeTool('write_file', { path: '.env.local', content: 'KEY=1' }, DEFAULT_SECURITY_POLICY),
      /protected/i
    );
    // Quoted arrow should be allowed in allowlist mode
    const quotedRes = sb.executeTool(
      'run_command',
      { command: 'git log --format="%h -> %s"' },
      DEFAULT_SECURITY_POLICY
    );
    assert.equal(quotedRes.commandOutput?.exitCode, 0);
    // Unquoted shell chaining must be blocked
    assert.throws(
      () => sb.executeTool('run_command', { command: 'git status && rm -rf .' }, DEFAULT_SECURITY_POLICY),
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
  const fixedToken = 'a'.repeat(64);

  before(async () => {
    tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'geminipro-e2e-'));
    workspaceDir = path.join(tmpRoot, 'workspace');
    outsideDir = path.join(tmpRoot, 'outside');
    fs.mkdirSync(workspaceDir, { recursive: true });
    fs.mkdirSync(outsideDir, { recursive: true });

    fs.writeFileSync(path.join(workspaceDir, 'README.md'), '# Test Repo\n', 'utf8');
    fs.writeFileSync(path.join(workspaceDir, 'crlf.txt'), 'alpha=1\r\nbeta=2\r\n', 'utf8');
    fs.writeFileSync(path.join(workspaceDir, '.env'), 'SECRET=topsecret\n', 'utf8');
    fs.writeFileSync(path.join(workspaceDir, 'binary.bin'), Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x00, 0x01]));
    fs.writeFileSync(path.join(outsideDir, 'outside.txt'), 'DO_NOT_READ', 'utf8');

    // Existing symlink pointing outside workspace
    fs.symlinkSync(path.join(outsideDir, 'outside.txt'), path.join(workspaceDir, 'escape-read.txt'));
    // Dangling symlink pointing to non-existent file outside workspace
    fs.symlinkSync(path.join(outsideDir, 'pwned.txt'), path.join(workspaceDir, 'dangling-write.txt'));

    // Initialize a real git repo in workspaceDir
    execFileSync('git', ['init', '-q'], { cwd: workspaceDir });
    execFileSync('git', ['config', 'user.email', 'test@geminipro.local'], { cwd: workspaceDir });
    execFileSync('git', ['config', 'user.name', 'GeminiPro Test'], { cwd: workspaceDir });
    execFileSync('git', ['add', 'README.md', 'crlf.txt'], { cwd: workspaceDir });
    execFileSync('git', ['commit', '-q', '-m', 'init'], { cwd: workspaceDir });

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

  async function mcpCall(body: unknown, opts?: { useUrlToken?: boolean; token?: string; accept?: string }) {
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
    if (opts?.accept) {
      headers.Accept = opts.accept;
    }
    return fetch(url, {
      method: 'POST',
      headers,
      body: typeof body === 'string' ? body : JSON.stringify(body),
    });
  }

  it('supports --version, --help, and rejects invalid --port', () => {
    const versionOut = execFileSync(process.execPath, [cliPath, '--version'], { encoding: 'utf8' });
    assert.match(versionOut, /geminipro v1\.1\.0/);

    const helpOut = execFileSync(process.execPath, [cliPath, '--help'], { encoding: 'utf8' });
    assert.match(helpOut, /--bearer-only/);

    assert.throws(() => {
      execFileSync(process.execPath, [cliPath, '--dir', workspaceDir, '--port', '99999', '--no-tunnel'], {
        stdio: 'pipe',
      });
    });
  });

  it('handles Streamable HTTP lifecycle, auth, SSE, batching, and error codes', async () => {
    // Unauthorized 401
    const unauth = await mcpCall({ jsonrpc: '2.0', id: 1, method: 'ping' }, { token: 'wrong-token' });
    assert.equal(unauth.status, 401);

    // OPTIONS preflight 204
    const optRes = await fetch(`http://127.0.0.1:${directPort}/mcp`, { method: 'OPTIONS' });
    assert.equal(optRes.status, 204);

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

    // initialize returns Mcp-Session-Id
    const initRes = await mcpCall({
      jsonrpc: '2.0',
      id: 1,
      method: 'initialize',
      params: { protocolVersion: '2025-03-26', clientInfo: { name: 'e2e' } },
    });
    assert.equal(initRes.status, 200);
    const sid = initRes.headers.get('mcp-session-id');
    assert.ok(sid && sid.length > 10);

    // notifications/initialized -> 202
    const notifRes = await mcpCall({ jsonrpc: '2.0', method: 'notifications/initialized' });
    assert.equal(notifRes.status, 202);

    // Accept: text/event-stream returns SSE frame
    const sseRes = await mcpCall(
      { jsonrpc: '2.0', id: 2, method: 'ping' },
      { accept: 'text/event-stream' }
    );
    assert.equal(sseRes.status, 200);
    assert.match(sseRes.headers.get('content-type') || '', /text\/event-stream/);
    const sseText = await sseRes.text();
    assert.match(sseText, /^event: message\ndata: /);

    // JSON-RPC batching works and rejects oversized batches (>25)
    const batchRes = await mcpCall([
      { jsonrpc: '2.0', id: 10, method: 'ping' },
      { jsonrpc: '2.0', id: 11, method: 'resources/list' },
      { jsonrpc: '2.0', id: 12, method: 'prompts/list' },
    ]);
    assert.equal(batchRes.status, 200);
    const batchBody = (await batchRes.json()) as Array<{ id: number }>;
    assert.equal(batchBody.length, 3);

    const tooBig = await mcpCall(Array.from({ length: 26 }, (_, i) => ({ jsonrpc: '2.0', id: i, method: 'ping' })));
    assert.equal(tooBig.status, 400);

    // DELETE session cleanup
    const delRes = await fetch(`http://127.0.0.1:${directPort}/mcp`, {
      method: 'DELETE',
      headers: { Authorization: `Bearer ${fixedToken}`, 'Mcp-Session-Id': sid },
    });
    assert.equal(delRes.status, 200);
  });

  it('blocks path traversal, .env secrets, symlink read escape, dangling symlink write escape, and binary files', async () => {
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

    // 3. Existing symlink escape blocked
    const symRead = await callTool('read_file', { path: 'escape-read.txt' });
    assert.equal(symRead.isError, true);
    assert.match(symRead.content[0].text, /escapes workspace root/i);

    // 4. Dangling symlink write escape blocked AND target outside file NOT created
    const symWrite = await callTool('write_file', { path: 'dangling-write.txt', content: 'EXPLOIT' });
    assert.equal(symWrite.isError, true);
    assert.match(symWrite.content[0].text, /dangling symlink/i);
    assert.equal(fs.existsSync(path.join(outsideDir, 'pwned.txt')), false);

    // 5. Binary read & patch rejected
    const binRead = await callTool('read_file', { path: 'binary.bin' });
    assert.equal(binRead.isError, true);
    assert.match(binRead.content[0].text, /Binary file/i);

    const binPatch = await callTool('apply_patch', {
      path: 'binary.bin',
      edits: [{ oldText: 'PNG', newText: 'JPG' }],
    });
    assert.equal(binPatch.isError, true);
    assert.match(binPatch.content[0].text, /Binary file/i);
  });

  it('executes file tools, CRLF apply_patch, git_diff, allowlist CLI, and timeout cleanly', async () => {
    const callTool = async (name: string, args: Record<string, unknown>) => {
      const res = await mcpCall({ jsonrpc: '2.0', id: 100, method: 'tools/call', params: { name, arguments: args } });
      const data = (await res.json()) as { result: { isError: boolean; content: Array<{ text: string }> } };
      return data.result;
    };

    // CRLF apply_patch preserves CRLF on disk
    const patchRes = await callTool('apply_patch', {
      path: 'crlf.txt',
      edits: [{ oldText: 'beta=2', newText: 'beta=200' }],
    });
    assert.equal(patchRes.isError, false);
    assert.equal(fs.readFileSync(path.join(workspaceDir, 'crlf.txt'), 'utf8'), 'alpha=1\r\nbeta=200\r\n');

    // git_diff reflects the edit
    const diffRes = await callTool('git_diff', { path: 'crlf.txt' });
    assert.equal(diffRes.isError, false);
    assert.match(diffRes.content[0].text, /\+beta=200/);

    // Allowlist quoted argument works
    const gitLog = await callTool('run_command', { command: 'git log -n 1 --format="%h -> %s"' });
    assert.equal(gitLog.isError, false);
    assert.match(gitLog.content[0].text, /-> init/);

    // Allowlist unquoted shell chaining blocked
    const chained = await callTool('run_command', { command: 'git status && echo hacked' });
    assert.equal(chained.isError, true);
    assert.match(chained.content[0].text, /blocked in Allowlist mode/i);

    // Command timeout kills hanging process
    const timed = await callTool('run_command', {
      command: 'node -e "setTimeout(() => {}, 10000)"',
      timeoutMs: 1000,
    });
    assert.equal(timed.isError, false);
    assert.match(timed.content[0].text, /TIMED OUT/);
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

describe('E2E: Full-Stack Server + Cloud WebSocket Relay + Console Lock', () => {
  let serverPort = 0;
  let serverProc: ChildProcess | null = null;
  let relayCliProc: ChildProcess | null = null;
  let tmpDir = '';

  before(async () => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'geminipro-relay-e2e-'));
    fs.writeFileSync(path.join(tmpDir, 'hello.ts'), 'export const greeting = "hello";\n', 'utf8');

    serverPort = await getFreePort();
    const hasDist = fs.existsSync(path.resolve(process.cwd(), 'dist', 'index.html'));
    const tsxBin = path.resolve(process.cwd(), 'node_modules', '.bin', 'tsx');
    serverProc = spawn(tsxBin, ['server.ts'], {
      cwd: process.cwd(),
      env: {
        ...process.env,
        PORT: String(serverPort),
        NODE_ENV: hasDist ? 'production' : 'development',
        GEMINIPRO_ADMIN_PASSCODE: '',
      },
      stdio: ['ignore', 'pipe', 'pipe'],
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

  it('serves /health, security headers, clean -32700 JSON error, and optional console lock lifecycle', async () => {
    const base = `http://127.0.0.1:${serverPort}`;
    const healthRes = await fetch(`${base}/health`);
    assert.equal(healthRes.status, 200);
    assert.equal(healthRes.headers.get('x-content-type-options'), 'nosniff');
    assert.equal(healthRes.headers.get('referrer-policy'), 'no-referrer');
    assert.equal(healthRes.headers.get('x-powered-by'), null);
    const health = (await healthRes.json()) as { ok: boolean; version: string };
    assert.equal(health.ok, true);
    assert.equal(health.version, '1.1.0');

    // Malformed JSON to /mcp returns JSON-RPC -32700 instead of HTML
    const badRes = await fetch(`${base}/mcp`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: '{invalid-json',
    });
    assert.equal(badRes.status, 400);
    const badJson = (await badRes.json()) as { error: { code: number } };
    assert.equal(badJson.error.code, -32700);

    // Console starts open
    const status1 = (await (await fetch(`${base}/api/auth/status`)).json()) as { mode: string; authenticated: boolean };
    assert.equal(status1.mode, 'open');
    assert.equal(status1.authenticated, true);

    // Enable optional passcode lock
    const setupRes = await fetch(`${base}/api/auth/setup`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ passcode: 'secret123' }),
    });
    assert.equal(setupRes.status, 200);
    const { sessionToken } = (await setupRes.json()) as { sessionToken: string };
    assert.equal(sessionToken.length, 64);

    // Unauthenticated /api/state now returns 401
    const blockedState = await fetch(`${base}/api/state`);
    assert.equal(blockedState.status, 401);

    // Wrong password returns 401
    const wrongLogin = await fetch(`${base}/api/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ passcode: 'wrongpass' }),
    });
    assert.equal(wrongLogin.status, 401);

    // Correct password unlocks
    const okLogin = await fetch(`${base}/api/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ passcode: 'secret123' }),
    });
    assert.equal(okLogin.status, 200);
    const { sessionToken: freshSession } = (await okLogin.json()) as { sessionToken: string };

    // Disable lock cleanly
    const disableRes = await fetch(`${base}/api/auth/disable-lock`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${freshSession}` },
    });
    assert.equal(disableRes.status, 200);

    const status2 = (await (await fetch(`${base}/api/auth/status`)).json()) as { mode: string };
    assert.equal(status2.mode, 'open');
  });

  it('relays real MCP tools to local CLI over WebSocket, syncs policy, and exits cleanly on token rotation (4001)', async () => {
    const base = `http://127.0.0.1:${serverPort}`;

    // Download CLI script from live server
    const state = (await (await fetch(`${base}/api/state`)).json()) as {
      token: string;
      wsAgentUrl: string;
    };
    assert.equal(state.token.length, 64);

    const cliScript = await (await fetch(`${base}/api/download/cli?preview=1`)).text();
    const downloadedCli = path.join(tmpDir, 'geminipro.mjs');
    fs.writeFileSync(downloadedCli, cliScript, 'utf8');

    // Start CLI in Cloud Relay mode
    relayCliProc = spawn(
      process.execPath,
      [downloadedCli, '--relay', state.wsAgentUrl, '--token', state.token, '--dir', tmpDir],
      { stdio: ['ignore', 'pipe', 'pipe'] }
    );

    // Wait until server reports agent.connected === true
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

    // Toggle readOnly in console policy -> next write_file is blocked immediately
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

    // Rotate token -> CLI should exit cleanly with code 0 (4001 close) and old token returns 401
    const exitPromise = new Promise<number | null>((resolve) => {
      relayCliProc?.once('exit', (code) => resolve(code));
    });
    const rotRes = await fetch(`${base}/api/token/rotate`, { method: 'POST' });
    assert.equal(rotRes.status, 200);
    const rotated = (await rotRes.json()) as { token: string };
    assert.notEqual(rotated.token, state.token);

    const cliExitCode = await Promise.race([
      exitPromise,
      new Promise<string>((r) => setTimeout(() => r('TIMEOUT'), 4000)),
    ]);
    assert.equal(cliExitCode, 0);

    const staleCall = await fetch(`${base}/mcp`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${state.token}` },
      body: JSON.stringify({ jsonrpc: '2.0', id: 4, method: 'ping' }),
    });
    assert.equal(staleCall.status, 401);
  });
});
