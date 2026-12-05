import { describe, it, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import net from 'node:net';
import crypto from 'node:crypto';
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
  it('defaults to safe-by-default shellMode=disabled, allowUrlToken=false, accurate risk annotations, and readOnly enforcement', () => {
    assert.equal(DEFAULT_SECURITY_POLICY.shellMode, 'disabled');
    assert.equal(DEFAULT_SECURITY_POLICY.allowUrlToken, false);
    const defaultTools = getActiveMcpTools(DEFAULT_SECURITY_POLICY);
    const defaultVisible = defaultTools.map((t) => t.name);
    assert.ok(!defaultVisible.includes('run_command'));
    assert.ok(defaultVisible.includes('read_plan'));
    assert.ok(defaultVisible.includes('update_plan'));
    assert.ok(!defaultVisible.includes('manage_plan'));
    assert.ok(isToolBlockedByPolicy('run_command', { command: 'ls' }, DEFAULT_SECURITY_POLICY));

    // Read-only tools MUST explicitly set readOnlyHint=true and destructiveHint=false
    for (const readToolName of ['repo_overview', 'list_files', 'read_file', 'search_code', 'git_status', 'git_diff', 'read_plan']) {
      const tool = defaultTools.find((t) => t.name === readToolName);
      assert.ok(tool, `Expected ${readToolName} in default tool list`);
      assert.equal(tool.annotations.readOnlyHint, true);
      assert.equal(tool.annotations.destructiveHint, false);
      assert.equal(tool.annotations.openWorldHint, false);
    }

    // Write & CLI tools MUST expose accurate risk annotations by default
    const allowlistTools = getActiveMcpTools({ ...DEFAULT_SECURITY_POLICY, shellMode: 'allowlist' });
    const writeFileTool = allowlistTools.find((t) => t.name === 'write_file');
    assert.ok(writeFileTool);
    assert.equal(writeFileTool.annotations.readOnlyHint, false);
    assert.equal(writeFileTool.annotations.destructiveHint, true);
    assert.equal(writeFileTool.annotations.openWorldHint, false);

    const applyPatchTool = allowlistTools.find((t) => t.name === 'apply_patch');
    assert.ok(applyPatchTool);
    assert.equal(applyPatchTool.annotations.readOnlyHint, false);
    assert.equal(applyPatchTool.annotations.destructiveHint, false);

    const updatePlanTool = allowlistTools.find((t) => t.name === 'update_plan');
    assert.ok(updatePlanTool);
    assert.equal(updatePlanTool.annotations.readOnlyHint, false);
    assert.equal(updatePlanTool.annotations.destructiveHint, false);

    const runCommandTool = allowlistTools.find((t) => t.name === 'run_command');
    assert.ok(runCommandTool);
    assert.equal(runCommandTool.annotations.readOnlyHint, false);
    assert.equal(runCommandTool.annotations.destructiveHint, true);
    assert.equal(runCommandTool.annotations.openWorldHint, true);

    const readOnlyPolicy = { ...DEFAULT_SECURITY_POLICY, readOnly: true, shellMode: 'disabled' as const };
    const readOnlyTools = getActiveMcpTools(readOnlyPolicy);
    const visible = readOnlyTools.map((t) => t.name);
    assert.ok(!visible.includes('write_file'));
    assert.ok(!visible.includes('apply_patch'));
    assert.ok(!visible.includes('update_plan'));
    assert.ok(!visible.includes('run_command'));
    assert.ok(visible.includes('read_file'));
    assert.ok(visible.includes('read_plan'));
    const readOnlyPlan = readOnlyTools.find((t) => t.name === 'read_plan');
    assert.equal(readOnlyPlan?.annotations.readOnlyHint, true);
    assert.equal(readOnlyPlan?.annotations.destructiveHint, false);

    assert.ok(isToolBlockedByPolicy('write_file', { path: 'a.txt', content: 'x' }, readOnlyPolicy));
    assert.ok(isToolBlockedByPolicy('apply_patch', { path: 'a.txt', edits: [] }, readOnlyPolicy));
    assert.ok(isToolBlockedByPolicy('update_plan', { action: 'write', content: 'x' }, readOnlyPolicy));
    assert.ok(isToolBlockedByPolicy('run_command', { command: 'ls' }, readOnlyPolicy));
    assert.ok(isToolBlockedByPolicy('manage_plan', { action: 'write', content: 'x' }, readOnlyPolicy));
    assert.equal(isToolBlockedByPolicy('read_plan', {}, readOnlyPolicy), null);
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
    fs.writeFileSync(path.join(workspaceDir, '.env.copy-src'), 'STAGED_COPY_SECRET=must_stay_hidden_on_copy\n', 'utf8');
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

    // Initialize a real git repo and EXPLICITLY disable diff.renames & status.renames in repo config
    // to prove GeminiPro enforces its own rename/copy detection regardless of local Git settings.
    execFileSync('git', ['init', '-q'], { cwd: workspaceDir });
    execFileSync('git', ['config', 'user.email', 'test@geminipro.local'], { cwd: workspaceDir });
    execFileSync('git', ['config', 'user.name', 'GeminiPro Test'], { cwd: workspaceDir });
    execFileSync('git', ['config', 'diff.renames', 'false'], { cwd: workspaceDir });
    execFileSync('git', ['config', 'status.renames', 'false'], { cwd: workspaceDir });
    execFileSync(
      'git',
      [
        'add',
        'README.md',
        'crlf.txt',
        '[literal].txt',
        '.env',
        '中文 目录/.env.local',
        '中文 目录/note.txt',
        '.env.staged',
        '.env.copy-src',
      ],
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
    // Stage a safe file, a rename from root .env.staged, AND a copy from unmodified .env.copy-src into a subdirectory
    fs.writeFileSync(path.join(workspaceDir, '中文 目录', 'staged-safe.txt'), 'staged_ok=true\n', 'utf8');
    execFileSync('git', ['add', '中文 目录/staged-safe.txt'], { cwd: workspaceDir });
    execFileSync('git', ['mv', '.env.staged', '中文 目录/renamed-from-secret.txt'], { cwd: workspaceDir });
    fs.copyFileSync(
      path.join(workspaceDir, '.env.copy-src'),
      path.join(workspaceDir, '中文 目录', 'copied-from-secret.txt')
    );
    execFileSync('git', ['add', '中文 目录/copied-from-secret.txt'], { cwd: workspaceDir });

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
      {
        stdio: ['ignore', 'pipe', 'pipe'],
        env: { ...process.env, GEMINIPRO_STATE_DIR: path.join(tmpRoot, '.geminipro-state') },
      }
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

  it('supports --version (v1.5.2), --help, rejects invalid --port, rejects URL token by default, and disables run_command by default', async () => {
    const versionOut = execFileSync(process.execPath, [cliPath, '--version'], { encoding: 'utf8' });
    assert.match(versionOut, /geminipro v1\.5\.2/);

    const helpOut = execFileSync(process.execPath, [cliPath, '--help'], { encoding: 'utf8' });
    assert.match(helpOut, /--bearer-only/);
    assert.match(helpOut, /--allow-url-token/);
    assert.match(helpOut, /--stateless/);
    assert.match(helpOut, /--debug-mcp/);
    assert.match(helpOut, /--allowlist-cli/);
    assert.match(helpOut, /--auto-confirm/);
    assert.match(helpOut, /--rotate-token/);
    assert.match(helpOut, /--tunnel/);
    assert.match(helpOut, /--ngrok-domain/);
    assert.match(helpOut, /--sync-key/);
    assert.match(helpOut, /--save-config/);
    assert.match(helpOut, /--reset-oauth/);

    assert.throws(() => {
      execFileSync(process.execPath, [cliPath, '--dir', workspaceDir, '--port', '99999', '--no-tunnel'], {
        stdio: 'pipe',
      });
    });

    // v1.5.2 default rejects URL-path token (/mcp/<token>) unless --allow-url-token is explicitly passed
    const defaultUrlTokRes = await mcpCall({ jsonrpc: '2.0', id: 1, method: 'ping' }, { useUrlToken: true });
    assert.equal(defaultUrlTokRes.status, 401);

    // Default CLI hides and blocks run_command and emits accurate MCP tool annotations
    const listRes = await mcpCall({ jsonrpc: '2.0', id: 1, method: 'tools/list' });
    const listBody = (await listRes.json()) as {
      result: {
        tools: Array<{
          name: string;
          annotations?: { readOnlyHint?: boolean; destructiveHint?: boolean; idempotentHint?: boolean; openWorldHint?: boolean };
        }>;
      };
    };
    assert.ok(!listBody.result.tools.some((t) => t.name === 'run_command'));
    assert.ok(listBody.result.tools.some((t) => t.name === 'read_plan'));
    assert.ok(listBody.result.tools.some((t) => t.name === 'update_plan'));
    const repoOverview = listBody.result.tools.find((t) => t.name === 'repo_overview');
    assert.equal(repoOverview?.annotations?.readOnlyHint, true);
    assert.equal(repoOverview?.annotations?.destructiveHint, false);
    assert.equal(repoOverview?.annotations?.idempotentHint, true);
    assert.equal(repoOverview?.annotations?.openWorldHint, false);
    const writeFileTool = listBody.result.tools.find((t) => t.name === 'write_file');
    assert.equal(writeFileTool?.annotations?.readOnlyHint, false);
    assert.equal(writeFileTool?.annotations?.destructiveHint, true);
    assert.equal(writeFileTool?.annotations?.openWorldHint, false);

    // read_plan + update_plan (write & append) + legacy manage_plan read round-trip
    const writePlanRes = await mcpCall({
      jsonrpc: '2.0',
      id: 11,
      method: 'tools/call',
      params: { name: 'update_plan', arguments: { action: 'write', content: '# Plan\n- Step 1' } },
    });
    const writePlanBody = (await writePlanRes.json()) as { result: { isError: boolean; content: Array<{ text: string }> } };
    assert.equal(writePlanBody.result.isError, false);
    const appendPlanRes = await mcpCall({
      jsonrpc: '2.0',
      id: 12,
      method: 'tools/call',
      params: { name: 'update_plan', arguments: { action: 'append', content: '- Step 2' } },
    });
    const appendPlanBody = (await appendPlanRes.json()) as { result: { isError: boolean } };
    assert.equal(appendPlanBody.result.isError, false);
    const readPlanRes = await mcpCall({
      jsonrpc: '2.0',
      id: 13,
      method: 'tools/call',
      params: { name: 'read_plan', arguments: {} },
    });
    const readPlanBody = (await readPlanRes.json()) as { result: { isError: boolean; content: Array<{ text: string }> } };
    assert.equal(readPlanBody.result.isError, false);
    assert.match(readPlanBody.result.content[0].text, /Step 1[\s\S]*Step 2/);
    const legacyPlanRes = await mcpCall({
      jsonrpc: '2.0',
      id: 14,
      method: 'tools/call',
      params: { name: 'manage_plan', arguments: { action: 'read' } },
    });
    const legacyPlanBody = (await legacyPlanRes.json()) as { result: { isError: boolean; content: Array<{ text: string }> } };
    assert.equal(legacyPlanBody.result.isError, false);
    assert.match(legacyPlanBody.result.content[0].text, /Step 2/);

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

    // DELETE without Authorization and without valid Mcp-Session-Id -> 401
    const delUnauth = await fetch(`http://127.0.0.1:${directPort}/mcp`, {
      method: 'DELETE',
      headers: { 'Mcp-Session-Id': 'unknown-session-id' },
    });
    assert.equal(delUnauth.status, 401);

    // DELETE without Mcp-Session-Id (authenticated) -> 400
    const delMissing = await fetch(`http://127.0.0.1:${directPort}/mcp`, {
      method: 'DELETE',
      headers: { Authorization: `Bearer ${fixedToken}` },
    });
    assert.equal(delMissing.status, 400);

    // GET /mcp with Accept: text/event-stream + valid Mcp-Session-Id opens 200 SSE stream (stops Gemini Web 405 retry loops!)
    const sseController = new AbortController();
    const getSseRes = await fetch(`http://127.0.0.1:${directPort}/mcp`, {
      method: 'GET',
      headers: {
        Authorization: `Bearer ${fixedToken}`,
        Accept: 'text/event-stream',
        'Mcp-Session-Id': sid,
      },
      signal: sseController.signal,
    });
    assert.equal(getSseRes.status, 200);
    assert.match(getSseRes.headers.get('content-type') || '', /text\/event-stream/);
    const sseReader = getSseRes.body?.getReader();
    assert.ok(sseReader);
    const firstSseChunk = await sseReader.read();
    assert.match(new TextDecoder().decode(firstSseChunk.value), /^: ok\n\n/);

    // DELETE valid session WITHOUT Authorization header (Gemini Web session teardown pattern) -> 200 (no spurious 401!) and closes SSE stream
    const delRes = await fetch(`http://127.0.0.1:${directPort}/mcp`, {
      method: 'DELETE',
      headers: { 'Mcp-Session-Id': sid },
    });
    assert.equal(delRes.status, 200);
    const sseAfterDel = await sseReader.read();
    assert.equal(sseAfterDel.done, true);
    sseController.abort();

    // Repeat DELETE -> 404 (not 401!)
    const delAgain = await fetch(`http://127.0.0.1:${directPort}/mcp`, {
      method: 'DELETE',
      headers: { 'Mcp-Session-Id': sid },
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

    // 7. Even with repo diff.renames=false, staged git_diff MUST redact BOTH renamed (.env.staged)
    // AND copied (.env.copy-src) sensitive files across FULL-REPO, DIRECTORY-SCOPED, and TARGET-FILE-SCOPED queries
    const stagedFullDiff = await callTool('git_diff', { staged: true });
    assert.equal(stagedFullDiff.isError, false);
    assert.match(stagedFullDiff.content[0].text, /\+staged_ok=true/);
    assert.ok(!stagedFullDiff.content[0].text.includes('STAGED_RENAME_SECRET'));
    assert.ok(!stagedFullDiff.content[0].text.includes('STAGED_COPY_SECRET'));
    assert.match(stagedFullDiff.content[0].text, /2 protected sensitive file diff\(s\) omitted/i);

    const stagedDirDiff = await callTool('git_diff', { staged: true, path: '中文 目录' });
    assert.equal(stagedDirDiff.isError, false);
    assert.match(stagedDirDiff.content[0].text, /\+staged_ok=true/);
    assert.ok(!stagedDirDiff.content[0].text.includes('STAGED_RENAME_SECRET'));
    assert.ok(!stagedDirDiff.content[0].text.includes('STAGED_COPY_SECRET'));
    assert.match(stagedDirDiff.content[0].text, /2 protected sensitive file diff\(s\) omitted/i);

    const stagedRenameTargetDiff = await callTool('git_diff', {
      staged: true,
      path: '中文 目录/renamed-from-secret.txt',
    });
    assert.equal(stagedRenameTargetDiff.isError, false);
    assert.ok(!stagedRenameTargetDiff.content[0].text.includes('STAGED_RENAME_SECRET'));
    assert.match(stagedRenameTargetDiff.content[0].text, /1 protected sensitive file diff\(s\) omitted/i);

    const stagedCopyTargetDiff = await callTool('git_diff', {
      staged: true,
      path: '中文 目录/copied-from-secret.txt',
    });
    assert.equal(stagedCopyTargetDiff.isError, false);
    assert.ok(!stagedCopyTargetDiff.content[0].text.includes('STAGED_COPY_SECRET'));
    assert.match(stagedCopyTargetDiff.content[0].text, /1 protected sensitive file diff\(s\) omitted/i);

    // 8. Even with repo status.renames=false, git_status MUST hide .env, Unicode/space .env.local, and .env.staged rename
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
          GEMINIPRO_STATE_DIR: path.join(tmpRoot, '.allow-state'),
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
      {
        stdio: ['ignore', 'pipe', 'pipe'],
        env: { ...process.env, GEMINIPRO_STATE_DIR: path.join(tmpRoot, '.strict-state') },
      }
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
      assert.ok(!names.includes('update_plan'));
      assert.ok(!names.includes('run_command'));
      assert.ok(names.includes('read_file'));
      assert.ok(names.includes('read_plan'));
    } finally {
      await stopChild(strictProc);
    }
  });

  it('validates --tunnel / --ngrok-domain flags, allows ngrok-skip-browser-warning CORS header, and launches ngrok with static domain', async () => {
    // 1. Reject invalid --tunnel provider
    const badTunnelProc = spawn(process.execPath, [cliPath, '--dir', workspaceDir, '--tunnel', 'invalid-provider'], {
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    let badTunnelErr = '';
    badTunnelProc.stderr?.on('data', (c) => {
      badTunnelErr += String(c);
    });
    assert.notEqual(await waitForExit(badTunnelProc, 5_000), 0);
    assert.match(badTunnelErr, /Invalid --tunnel/i);

    // 2. Reject invalid --ngrok-domain (shell metacharacters / spaces / flag injection)
    const badDomainProc = spawn(
      process.execPath,
      [cliPath, '--dir', workspaceDir, '--ngrok-domain', 'evil.ngrok-free.app;rm -rf /'],
      { stdio: ['ignore', 'pipe', 'pipe'] }
    );
    let badDomainErr = '';
    badDomainProc.stderr?.on('data', (c) => {
      badDomainErr += String(c);
    });
    assert.notEqual(await waitForExit(badDomainProc, 5_000), 0);
    assert.match(badDomainErr, /Invalid --ngrok-domain/i);

    // 3. Reject conflicting --tunnel cloudflared with --ngrok-domain
    const conflictProc = spawn(
      process.execPath,
      [cliPath, '--dir', workspaceDir, '--tunnel', 'cloudflared', '--ngrok-domain', 'my-dev.ngrok-free.app'],
      { stdio: ['ignore', 'pipe', 'pipe'] }
    );
    let conflictErr = '';
    conflictProc.stderr?.on('data', (c) => {
      conflictErr += String(c);
    });
    assert.notEqual(await waitForExit(conflictProc, 5_000), 0);
    assert.match(conflictErr, /cannot be combined/i);

    // 4. Direct Mode OPTIONS preflight includes ngrok-skip-browser-warning
    const optRes = await fetch(`http://127.0.0.1:${directPort}/mcp`, {
      method: 'OPTIONS',
      headers: { Origin: 'https://gemini.google.com' },
    });
    assert.equal(optRes.status, 204);
    assert.match(optRes.headers.get('access-control-allow-headers') || '', /ngrok-skip-browser-warning/i);

    // 5. End-to-end ngrok launch with static domain normalization & JSON stdout parsing (POSIX executable stub)
    if (process.platform !== 'win32') {
      const fakeBinDir = fs.mkdtempSync(path.join(os.tmpdir(), 'geminipro-fake-ngrok-'));
      const argsLogPath = path.join(fakeBinDir, 'ngrok-args.json');
      const fakeNgrokPath = path.join(fakeBinDir, 'ngrok');
      fs.writeFileSync(
        fakeNgrokPath,
        `#!${process.execPath}\n` +
          `const fs = require('node:fs');\n` +
          `fs.writeFileSync(${JSON.stringify(argsLogPath)}, JSON.stringify(process.argv.slice(2)));\n` +
          `const domainArg = process.argv.find((a) => a.startsWith('--domain='));\n` +
          `const domain = domainArg ? domainArg.slice('--domain='.length) : 'random-demo.ngrok-free.app';\n` +
          `console.log(JSON.stringify({ lvl: 'info', msg: 'started tunnel', addr: process.argv[3] || '', url: 'https://' + domain }));\n` +
          `setInterval(() => {}, 10000);\n`,
        { mode: 0o755 }
      );

      const ngrokPort = await getFreePort();
      const ngrokToken = 'n'.repeat(64);
      const ngrokProc = spawn(
        process.execPath,
        [
          cliPath,
          '--dir',
          workspaceDir,
          '--port',
          String(ngrokPort),
          '--token',
          ngrokToken,
          '--ngrok-domain',
          'https://fixed-dev.ngrok-free.app/',
        ],
        {
          stdio: ['ignore', 'pipe', 'pipe'],
          env: {
            ...process.env,
            GEMINIPRO_STATE_DIR: path.join(tmpRoot, '.ngrok-state'),
            PATH: `${fakeBinDir}${path.delimiter}${process.env.PATH || ''}`,
          },
        }
      );

      let stdout = '';
      ngrokProc.stdout?.on('data', (c) => {
        stdout += String(c);
      });

      try {
        await waitForHttpOk(`http://127.0.0.1:${ngrokPort}/health`);
        await waitForCondition(async () => stdout.includes('PUBLIC HTTPS ENDPOINT READY FOR GEMINI WEB (ngrok)'));

        assert.match(stdout, /https:\/\/fixed-dev\.ngrok-free\.app\/mcp/);
        const recordedArgs = JSON.parse(fs.readFileSync(argsLogPath, 'utf8')) as string[];
        assert.deepEqual(recordedArgs, [
          'http',
          `http://127.0.0.1:${ngrokPort}`,
          '--log=stdout',
          '--log-format=json',
          '--domain=fixed-dev.ngrok-free.app',
        ]);
      } finally {
        await stopChild(ngrokProc);
        fs.rmSync(fakeBinDir, { recursive: true, force: true });
      }
    }
  });

  it('completes full MCP OAuth 2.1 flow (RFC 9728 / RFC 8414 / DCR / PKCE S256 / CSRF consent / refresh rotation)', async () => {
    const base = `http://127.0.0.1:${directPort}`;

    // 1. Unauthenticated /mcp returns 401 with RFC 9728 WWW-Authenticate header
    const unauth = await fetch(`${base}/mcp`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: 'https://gemini.google.com' },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'ping' }),
    });
    assert.equal(unauth.status, 401);
    const wwwAuth = unauth.headers.get('www-authenticate') || '';
    assert.match(wwwAuth, /Bearer/i);
    assert.ok(wwwAuth.includes(`resource_metadata="${base}/.well-known/oauth-protected-resource"`));
    assert.match(unauth.headers.get('access-control-expose-headers') || '', /WWW-Authenticate/i);

    // 2. Discovery metadata endpoints (RFC 9728 + RFC 8414 + OIDC)
    const prmRes = await fetch(`${base}/.well-known/oauth-protected-resource`);
    assert.equal(prmRes.status, 200);
    const prm = (await prmRes.json()) as { resource: string; authorization_servers: string[] };
    assert.equal(prm.resource, `${base}/mcp`);
    assert.deepEqual(prm.authorization_servers, [base]);

    const prmSubRes = await fetch(`${base}/.well-known/oauth-protected-resource/mcp`);
    assert.equal(prmSubRes.status, 200);

    const asRes = await fetch(`${base}/.well-known/oauth-authorization-server`);
    assert.equal(asRes.status, 200);
    const asMeta = (await asRes.json()) as {
      issuer: string;
      authorization_endpoint: string;
      token_endpoint: string;
      registration_endpoint: string;
      code_challenge_methods_supported: string[];
    };
    assert.equal(asMeta.issuer, base);
    assert.equal(asMeta.authorization_endpoint, `${base}/oauth/authorize`);
    assert.equal(asMeta.token_endpoint, `${base}/oauth/token`);
    assert.equal(asMeta.registration_endpoint, `${base}/oauth/register`);
    assert.ok(asMeta.code_challenge_methods_supported.includes('S256'));

    const oidcRes = await fetch(`${base}/.well-known/openid-configuration`);
    assert.equal(oidcRes.status, 200);

    // 3. Dynamic Client Registration rejects unsafe redirect_uris
    const badDcr = await fetch(asMeta.registration_endpoint, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ client_name: 'Bad', redirect_uris: ['javascript:alert(1)'] }),
    });
    assert.equal(badDcr.status, 400);

    const httpNonLoopbackDcr = await fetch(asMeta.registration_endpoint, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ client_name: 'BadHttp', redirect_uris: ['http://evil.example/cb'] }),
    });
    assert.equal(httpNonLoopbackDcr.status, 400);

    // Register valid Gemini client (with XSS payload in client_name to verify escaping)
    const redirectUri = 'https://gemini.google.com/oauth/callback';
    const dcrRes = await fetch(asMeta.registration_endpoint, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        client_name: '<script>alert(1)</script>Gemini Web',
        redirect_uris: [redirectUri],
        token_endpoint_auth_method: 'none',
      }),
    });
    assert.equal(dcrRes.status, 201);
    const client = (await dcrRes.json()) as { client_id: string };
    assert.match(client.client_id, /^gp_cli_/);

    // 4. /oauth/authorize rejects unregistered redirect_uri inline (400, no open redirect)
    const verifier = crypto.randomBytes(32).toString('base64url');
    const challenge = crypto.createHash('sha256').update(verifier).digest('base64url');
    const openRedirectCheck = await fetch(
      `${asMeta.authorization_endpoint}?response_type=code&client_id=${encodeURIComponent(client.client_id)}&redirect_uri=${encodeURIComponent('https://evil.example/steal')}&code_challenge=${challenge}&code_challenge_method=S256&state=xyz`,
      { redirect: 'manual' }
    );
    assert.equal(openRedirectCheck.status, 400);

    // Rejects missing / non-S256 PKCE
    const plainPkceCheck = await fetch(
      `${asMeta.authorization_endpoint}?response_type=code&client_id=${encodeURIComponent(client.client_id)}&redirect_uri=${encodeURIComponent(redirectUri)}&code_challenge=${challenge}&code_challenge_method=plain&state=s1`,
      { redirect: 'manual' }
    );
    assert.equal(plainPkceCheck.status, 302);
    assert.match(plainPkceCheck.headers.get('location') || '', /error=invalid_request/);

    // Helper to run consent GET + approve POST
    const obtainAuthCode = async (stateVal: string) => {
      const authUrl =
        `${asMeta.authorization_endpoint}?response_type=code` +
        `&client_id=${encodeURIComponent(client.client_id)}` +
        `&redirect_uri=${encodeURIComponent(redirectUri)}` +
        `&code_challenge=${encodeURIComponent(challenge)}` +
        `&code_challenge_method=S256` +
        `&resource=${encodeURIComponent(`${base}/mcp`)}` +
        `&state=${encodeURIComponent(stateVal)}`;
      const consentRes = await fetch(authUrl, { redirect: 'manual' });
      assert.equal(consentRes.status, 200);
      assert.equal(consentRes.headers.get('x-frame-options'), 'DENY');
      const csp = consentRes.headers.get('content-security-policy') || '';
      assert.match(csp, /frame-ancestors 'none'/);
      assert.ok(!csp.includes('form-action'), 'CSP must omit form-action so Chromium allows cross-origin 302 OAuth redirects');
      const html = await consentRes.text();
      assert.ok(!html.includes('<script>alert(1)</script>'), 'client_name must be HTML-escaped');
      assert.ok(html.includes('&lt;script&gt;alert(1)&lt;/script&gt;Gemini Web'));
      const csrfMatch = html.match(/name="csrf_token"\s+value="([^"]+)"/);
      assert.ok(csrfMatch, 'CSRF token must be rendered');
      const csrfToken = csrfMatch[1];

      // Wrong approval secret rejected without redirecting
      const wrongSecret = await fetch(asMeta.authorization_endpoint, {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({
          csrf_token: csrfToken,
          decision: 'approve',
          approval_secret: 'wrong-code',
        }),
        redirect: 'manual',
      });
      assert.equal(wrongSecret.status, 200);

      // Valid approval secret redirects with code + state
      const approveRes = await fetch(asMeta.authorization_endpoint, {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({
          csrf_token: csrfToken,
          decision: 'approve',
          approval_secret: fixedToken,
        }),
        redirect: 'manual',
      });
      assert.equal(approveRes.status, 302);
      const loc = new URL(approveRes.headers.get('location') || '');
      assert.equal(loc.origin + loc.pathname, redirectUri);
      assert.equal(loc.searchParams.get('state'), stateVal);
      const code = loc.searchParams.get('code') || '';
      assert.match(code, /^gp_code_/);
      return code;
    };

    // 5. Wrong PKCE verifier fails AND burns single-use code
    const badCode = await obtainAuthCode('state-bad-pkce');
    const badVerifierRes = await fetch(asMeta.token_endpoint, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'authorization_code',
        client_id: client.client_id,
        code: badCode,
        code_verifier: 'wrong-verifier-value',
        redirect_uri: redirectUri,
      }),
    });
    assert.equal(badVerifierRes.status, 400);

    // 6. Valid PKCE exchange returns access_token + refresh_token; code replay fails
    const goodCode = await obtainAuthCode('state-ok');
    const tokenRes = await fetch(asMeta.token_endpoint, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'authorization_code',
        client_id: client.client_id,
        code: goodCode,
        code_verifier: verifier,
        redirect_uri: redirectUri,
        resource: `${base}/mcp`,
      }),
    });
    assert.equal(tokenRes.status, 200);
    const tokens = (await tokenRes.json()) as {
      access_token: string;
      refresh_token: string;
      token_type: string;
    };
    assert.equal(tokens.token_type, 'Bearer');
    assert.match(tokens.access_token, /^gp_at_/);
    assert.match(tokens.refresh_token, /^gp_rt_/);

    // Replaying authorization code is rejected
    const replayRes = await fetch(asMeta.token_endpoint, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'authorization_code',
        client_id: client.client_id,
        code: goodCode,
        code_verifier: verifier,
        redirect_uri: redirectUri,
      }),
    });
    assert.equal(replayRes.status, 400);

    // 7. OAuth Bearer access token authenticates /mcp cleanly
    const mcpRes = await fetch(`${base}/mcp`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${tokens.access_token}`,
      },
      body: JSON.stringify({ jsonrpc: '2.0', id: 42, method: 'ping' }),
    });
    assert.equal(mcpRes.status, 200);

    // 8. Refresh token rotates and revokes the old refresh token
    const refreshRes = await fetch(asMeta.token_endpoint, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'refresh_token',
        client_id: client.client_id,
        refresh_token: tokens.refresh_token,
      }),
    });
    assert.equal(refreshRes.status, 200);
    const refreshed = (await refreshRes.json()) as { access_token: string; refresh_token: string };
    assert.notEqual(refreshed.refresh_token, tokens.refresh_token);

    const oldRefreshReplay = await fetch(asMeta.token_endpoint, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'refresh_token',
        client_id: client.client_id,
        refresh_token: tokens.refresh_token,
      }),
    });
    assert.equal(oldRefreshReplay.status, 400);
  });

  it('persists OAuth 2.1 tokens across CLI restarts, saves/reloads --save-config (including g++), and revokes on --reset-oauth', async () => {
    const stateDir = path.join(tmpRoot, '.persist-test-state');
    const port1 = await getFreePort();
    const token1 = 'persist_tok_1_' + crypto.randomBytes(8).toString('hex');
    const proc1 = spawn(
      process.execPath,
      [
        cliPath,
        '--dir',
        workspaceDir,
        '--port',
        String(port1),
        '--token',
        token1,
        '--no-tunnel',
        '--allowlist-cli',
        '--allow-cmd',
        'g++',
        '--allow-cmd',
        'colab',
        '--allow-url-token',
        '--auto-confirm',
        '--save-config',
      ],
      {
        stdio: ['ignore', 'pipe', 'pipe'],
        env: { ...process.env, GEMINIPRO_STATE_DIR: stateDir },
      }
    );

    let savedAccessToken = '';
    let savedRefreshToken = '';
    let savedClientId = '';
    try {
      await waitForHttpOk(`http://127.0.0.1:${port1}/health`);
      const base1 = `http://127.0.0.1:${port1}`;

      // Verify g++ and colab are accepted in allowlist
      const toolsRes1 = await fetch(`${base1}/mcp`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${token1}` },
        body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list' }),
      });
      const toolsBody1 = (await toolsRes1.json()) as { result: { tools: Array<{ name: string; description: string }> } };
      const runCmd1 = toolsBody1.result.tools.find((t) => t.name === 'run_command');
      assert.ok(runCmd1);
      assert.match(runCmd1.description, /g\+\+/);
      assert.match(runCmd1.description, /colab/);

      // Complete OAuth 2.1 flow on instance #1
      const redirectUri = 'https://gemini.google.com/oauth/callback';
      const regRes = await fetch(`${base1}/oauth/register`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ client_name: 'Google', redirect_uris: [redirectUri], token_endpoint_auth_method: 'none' }),
      });
      assert.equal(regRes.status, 201);
      const client = (await regRes.json()) as { client_id: string };
      savedClientId = client.client_id;

      const verifier = crypto.randomBytes(32).toString('base64url');
      const challenge = crypto.createHash('sha256').update(verifier, 'utf8').digest('base64url');
      const authUrl = new URL(`${base1}/oauth/authorize`);
      authUrl.searchParams.set('client_id', savedClientId);
      authUrl.searchParams.set('redirect_uri', redirectUri);
      authUrl.searchParams.set('response_type', 'code');
      authUrl.searchParams.set('code_challenge', challenge);
      authUrl.searchParams.set('code_challenge_method', 'S256');
      authUrl.searchParams.set('state', 'st-persist');
      const consentHtml = await (await fetch(authUrl.toString())).text();
      const csrf = consentHtml.match(/name="csrf_token"\s+value="([^"]+)"/)?.[1] || '';
      assert.ok(csrf);

      const approveRes = await fetch(`${base1}/oauth/authorize`, {
        method: 'POST',
        redirect: 'manual',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({ csrf_token: csrf, decision: 'approve', approval_secret: token1 }),
      });
      assert.equal(approveRes.status, 302);
      const code = new URL(approveRes.headers.get('location') || '').searchParams.get('code') || '';
      assert.ok(code);

      const tokRes = await fetch(`${base1}/oauth/token`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({
          grant_type: 'authorization_code',
          client_id: savedClientId,
          code,
          code_verifier: verifier,
          redirect_uri: redirectUri,
        }),
      });
      assert.equal(tokRes.status, 200);
      const tokData = (await tokRes.json()) as { access_token: string; refresh_token: string; expires_in: number };
      assert.equal(tokData.expires_in, 30 * 86400);
      savedAccessToken = tokData.access_token;
      savedRefreshToken = tokData.refresh_token;
    } finally {
      await stopChild(proc1);
    }

    // Restart CLI WITHOUT passing --allowlist-cli or --allow-cmd or --no-tunnel (loaded from --save-config!)
    const port2 = await getFreePort();
    const proc2 = spawn(
      process.execPath,
      [cliPath, '--dir', workspaceDir, '--port', String(port2)],
      {
        stdio: ['ignore', 'pipe', 'pipe'],
        env: { ...process.env, GEMINIPRO_STATE_DIR: stateDir },
      }
    );
    try {
      await waitForHttpOk(`http://127.0.0.1:${port2}/health`);
      const base2 = `http://127.0.0.1:${port2}`;

      // Saved --token works via URL path (with and without trailing slash) + HEAD /mcp/<token> returns 200 OK
      const headOk = await fetch(`${base2}/mcp/${encodeURIComponent(token1)}`, { method: 'HEAD' });
      assert.equal(headOk.status, 200);
      const headSlashOk = await fetch(`${base2}/mcp/${encodeURIComponent(token1)}/`, { method: 'HEAD' });
      assert.equal(headSlashOk.status, 200);
      const headNoAuth = await fetch(`${base2}/mcp`, { method: 'HEAD' });
      assert.equal(headNoAuth.status, 401);

      // Saved access token works IMMEDIATELY after restart with zero re-login!
      const pingRes = await fetch(`${base2}/mcp`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${savedAccessToken}` },
        body: JSON.stringify({ jsonrpc: '2.0', id: 7, method: 'tools/list' }),
      });
      assert.equal(pingRes.status, 200);
      const toolsBody2 = (await pingRes.json()) as {
        result: {
          tools: Array<{ name: string; description: string; annotations?: { readOnlyHint?: boolean; destructiveHint?: boolean } }>;
        };
      };
      const runCmd2 = toolsBody2.result.tools.find((t) => t.name === 'run_command');
      const writeFile2 = toolsBody2.result.tools.find((t) => t.name === 'write_file');
      assert.ok(runCmd2, 'Saved --allowlist-cli config should be reloaded automatically');
      assert.match(runCmd2.description, /colab/);
      assert.equal(runCmd2.annotations?.readOnlyHint, true);
      assert.equal(runCmd2.annotations?.destructiveHint, false);
      assert.equal(writeFile2?.annotations?.readOnlyHint, true);
      assert.equal(writeFile2?.annotations?.destructiveHint, false);

      // Saved refresh token rotates cleanly after restart!
      const refRes = await fetch(`${base2}/oauth/token`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({
          grant_type: 'refresh_token',
          client_id: savedClientId,
          refresh_token: savedRefreshToken,
        }),
      });
      assert.equal(refRes.status, 200);
      const refData = (await refRes.json()) as { access_token: string };
      savedAccessToken = refData.access_token;
    } finally {
      await stopChild(proc2);
    }

    // Inject an old orphan client into oauth-state.json and verify startup prunes it + --rotate-token persists a 256-bit gp_tok_ secret
    const oauthFile = path.join(stateDir, 'oauth-state.json');
    const oauthState = JSON.parse(fs.readFileSync(oauthFile, 'utf8')) as {
      clients: Array<{ clientId: string; clientName: string; redirectUris: string[]; createdAt: number }>;
    };
    oauthState.clients.push({
      clientId: 'gp_cli_stale_orphan_test',
      clientName: 'Stale Google',
      redirectUris: ['https://gemini.google.com/oauth/callback'],
      createdAt: Date.now() - 3 * 60 * 60_000,
    });
    fs.writeFileSync(oauthFile, JSON.stringify(oauthState, null, 2), 'utf8');

    const portRotate = await getFreePort();
    const procRotate = spawn(
      process.execPath,
      [cliPath, '--dir', workspaceDir, '--port', String(portRotate), '--rotate-token', '--save-config'],
      {
        stdio: ['ignore', 'pipe', 'pipe'],
        env: { ...process.env, GEMINIPRO_STATE_DIR: stateDir },
      }
    );
    try {
      await waitForHttpOk(`http://127.0.0.1:${portRotate}/health`);
      const cfg = JSON.parse(fs.readFileSync(path.join(stateDir, 'config.json'), 'utf8')) as { token?: string };
      assert.ok(cfg.token && cfg.token.startsWith('gp_tok_') && cfg.token.length >= 48);
      assert.notEqual(cfg.token, token1);
      const rotatedHead = await fetch(`http://127.0.0.1:${portRotate}/mcp/${encodeURIComponent(cfg.token)}`, {
        method: 'HEAD',
      });
      assert.equal(rotatedHead.status, 200);
      const cleanedOAuth = JSON.parse(fs.readFileSync(oauthFile, 'utf8')) as {
        clients: Array<{ clientId: string }>;
      };
      assert.equal(
        cleanedOAuth.clients.some((c) => c.clientId === 'gp_cli_stale_orphan_test'),
        false,
        'Stale orphan OAuth client should be pruned automatically on startup'
      );
    } finally {
      await stopChild(procRotate);
    }

    // Restart with --reset-oauth and explicit --no-bash override: old tokens are revoked and run_command is disabled
    const port3 = await getFreePort();
    const proc3 = spawn(
      process.execPath,
      [cliPath, '--dir', workspaceDir, '--port', String(port3), '--reset-oauth', '--no-bash'],
      {
        stdio: ['ignore', 'pipe', 'pipe'],
        env: { ...process.env, GEMINIPRO_STATE_DIR: stateDir },
      }
    );
    try {
      await waitForHttpOk(`http://127.0.0.1:${port3}/health`);
      const revokedRes = await fetch(`http://127.0.0.1:${port3}/mcp`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${savedAccessToken}` },
        body: JSON.stringify({ jsonrpc: '2.0', id: 8, method: 'ping' }),
      });
      assert.equal(revokedRes.status, 401);
    } finally {
      await stopChild(proc3);
    }
  });

  it('supports zero-file-copy multi-device OAuth 2.1 sync via --sync-key with HMAC-SHA256 tokens', async () => {
    // Rejects short --sync-key (< 12 chars)
    assert.throws(() => {
      execFileSync(
        process.execPath,
        [cliPath, '--dir', workspaceDir, '--no-tunnel', '--sync-key', 'too-short'],
        { stdio: 'pipe' }
      );
    });

    const syncKey = 'MyMultiDevicePassphrase2026!';
    const wrongSyncKey = 'DifferentDevicePassphrase999!';
    const stateDirA = path.join(tmpRoot, 'state-device-a');
    const stateDirB = path.join(tmpRoot, 'state-device-b');
    const stateDirC = path.join(tmpRoot, 'state-device-c');
    const redirectUri = 'https://gemini.google.com/oauth/callback';

    let clientIdA = '';
    let clientSecretSavedA = '';
    let accessTokenA = '';
    let refreshTokenA = '';
    let sessionIdA = '';

    // Device A: completes OAuth 2.1 flow using --sync-key as approval_secret
    const portA = await getFreePort();
    const procA = spawn(
      process.execPath,
      [cliPath, '--dir', workspaceDir, '--port', String(portA), '--no-tunnel', '--sync-key', syncKey, '--save-config'],
      {
        stdio: ['ignore', 'pipe', 'pipe'],
        env: { ...process.env, GEMINIPRO_STATE_DIR: stateDirA },
      }
    );
    let stdoutA = '';
    procA.stdout?.on('data', (chunk) => {
      stdoutA += String(chunk);
    });
    try {
      await waitForHttpOk(`http://127.0.0.1:${portA}/health`);
      const baseA = `http://127.0.0.1:${portA}`;

      // Startup banner never prints raw syncKey in plaintext, prints Key ID fingerprint
      assert.doesNotMatch(stdoutA, new RegExp(syncKey.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')));
      assert.match(stdoutA, /Multi-Device OAuth Sync\s*:\s*ENABLED \(Key ID: [0-9a-f]{8}/);

      const regRes = await fetch(`${baseA}/oauth/register`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          client_name: 'Google',
          redirect_uris: [redirectUri],
          token_endpoint_auth_method: 'client_secret_post',
        }),
      });
      assert.equal(regRes.status, 201);
      const clientA = (await regRes.json()) as { client_id: string; client_secret?: string };
      clientIdA = clientA.client_id;
      const clientSecretA = clientA.client_secret || '';
      assert.match(clientIdA, /^gp_cli1\./);
      assert.match(clientSecretA, /^gp_sec1_/);

      const verifier = crypto.randomBytes(32).toString('base64url');
      const challenge = crypto.createHash('sha256').update(verifier, 'utf8').digest('base64url');
      const authUrl = new URL(`${baseA}/oauth/authorize`);
      authUrl.searchParams.set('client_id', clientIdA);
      authUrl.searchParams.set('redirect_uri', redirectUri);
      authUrl.searchParams.set('response_type', 'code');
      authUrl.searchParams.set('code_challenge', challenge);
      authUrl.searchParams.set('code_challenge_method', 'S256');
      authUrl.searchParams.set('state', 'st-sync-a');

      const consentHtml = await (await fetch(authUrl.toString())).text();
      const csrf = consentHtml.match(/name="csrf_token"\s+value="([^"]+)"/)?.[1] || '';
      assert.ok(csrf);

      // Approve using the shared --sync-key directly
      const approveRes = await fetch(`${baseA}/oauth/authorize`, {
        method: 'POST',
        redirect: 'manual',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({ csrf_token: csrf, decision: 'approve', approval_secret: syncKey }),
      });
      assert.equal(approveRes.status, 302);
      const code = new URL(approveRes.headers.get('location') || '').searchParams.get('code') || '';
      assert.ok(code);

      const tokRes = await fetch(`${baseA}/oauth/token`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({
          grant_type: 'authorization_code',
          client_id: clientIdA,
          client_secret: clientSecretA,
          code,
          code_verifier: verifier,
          redirect_uri: redirectUri,
        }),
      });
      assert.equal(tokRes.status, 200);
      const tokData = (await tokRes.json()) as { access_token: string; refresh_token: string };
      clientSecretSavedA = clientSecretA;
      accessTokenA = tokData.access_token;
      refreshTokenA = tokData.refresh_token;
      assert.match(accessTokenA, /^gp_at1\./);
      assert.match(refreshTokenA, /^gp_rt1\./);

      // Initialize MCP session on Device A -> receives signed gp_sid1.* Mcp-Session-Id
      const initA = await fetch(`${baseA}/mcp`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${accessTokenA}` },
        body: JSON.stringify({ jsonrpc: '2.0', id: 0, method: 'initialize', params: { protocolVersion: '2025-03-26' } }),
      });
      assert.equal(initA.status, 200);
      sessionIdA = initA.headers.get('mcp-session-id') || '';
      assert.match(sessionIdA, /^gp_sid1\./);
    } finally {
      await stopChild(procA);
    }

    // Device B: brand-new EMPTY state directory (ZERO files copied from Device A), same --sync-key
    const portB = await getFreePort();
    const procB = spawn(
      process.execPath,
      [cliPath, '--dir', workspaceDir, '--port', String(portB), '--no-tunnel', '--sync-key', syncKey],
      {
        stdio: ['ignore', 'pipe', 'pipe'],
        env: { ...process.env, GEMINIPRO_STATE_DIR: stateDirB },
      }
    );
    try {
      await waitForHttpOk(`http://127.0.0.1:${portB}/health`);
      const baseB = `http://127.0.0.1:${portB}`;

      // 1. Device A's access token AND signed Mcp-Session-Id work IMMEDIATELY on Device B with zero file copy
      const mcpResB = await fetch(`${baseB}/mcp`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${accessTokenA}`,
          'Mcp-Session-Id': sessionIdA,
        },
        body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list' }),
      });
      assert.equal(mcpResB.status, 200);
      const toolsB = (await mcpResB.json()) as { result: { tools: Array<{ name: string }> } };
      assert.ok(toolsB.result.tools.some((t) => t.name === 'list_files'));

      // Explicit DELETE terminates even a signed Mcp-Session-Id and returns 404 thereafter
      const delB = await fetch(`${baseB}/mcp`, {
        method: 'DELETE',
        headers: { Authorization: `Bearer ${accessTokenA}`, 'Mcp-Session-Id': sessionIdA },
      });
      assert.equal(delB.status, 200);
      const afterDelB = await fetch(`${baseB}/mcp`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${accessTokenA}`,
          'Mcp-Session-Id': sessionIdA,
        },
        body: JSON.stringify({ jsonrpc: '2.0', id: 11, method: 'ping' }),
      });
      assert.equal(afterDelB.status, 404);

      // 2. Device A's confidential refresh token rotates cleanly on Device B (reconstructed client_secret matches!)
      const refResB = await fetch(`${baseB}/oauth/token`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({
          grant_type: 'refresh_token',
          client_id: clientIdA,
          client_secret: clientSecretSavedA,
          refresh_token: refreshTokenA,
        }),
      });
      assert.equal(refResB.status, 200);
      const refDataB = (await refResB.json()) as { access_token: string; refresh_token: string };
      assert.match(refDataB.access_token, /^gp_at1\./);
      assert.match(refDataB.refresh_token, /^gp_rt1\./);

      // 3. Replaying the already-used refresh token is rejected (400)
      const replayResB = await fetch(`${baseB}/oauth/token`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({
          grant_type: 'refresh_token',
          client_id: clientIdA,
          client_secret: clientSecretSavedA,
          refresh_token: refreshTokenA,
        }),
      });
      assert.equal(replayResB.status, 400);

      // 4. Device A's signed client_id is accepted directly on Device B's /oauth/authorize
      const verifierB = crypto.randomBytes(32).toString('base64url');
      const challengeB = crypto.createHash('sha256').update(verifierB, 'utf8').digest('base64url');
      const reauthUrlB = new URL(`${baseB}/oauth/authorize`);
      reauthUrlB.searchParams.set('client_id', clientIdA);
      reauthUrlB.searchParams.set('redirect_uri', redirectUri);
      reauthUrlB.searchParams.set('response_type', 'code');
      reauthUrlB.searchParams.set('code_challenge', challengeB);
      reauthUrlB.searchParams.set('code_challenge_method', 'S256');
      reauthUrlB.searchParams.set('state', 'st-sync-b');
      const reauthResB = await fetch(reauthUrlB.toString());
      assert.equal(reauthResB.status, 200);
    } finally {
      await stopChild(procB);
    }

    // Device C: DIFFERENT --sync-key rejects Device A's access token (401 with diagnostic log) and refresh token (400)
    const portC = await getFreePort();
    const procC = spawn(
      process.execPath,
      [cliPath, '--dir', workspaceDir, '--port', String(portC), '--no-tunnel', '--sync-key', wrongSyncKey],
      {
        stdio: ['ignore', 'pipe', 'pipe'],
        env: { ...process.env, GEMINIPRO_STATE_DIR: stateDirC },
      }
    );
    let stderrC = '';
    procC.stderr?.on('data', (chunk) => {
      stderrC += String(chunk);
    });
    try {
      await waitForHttpOk(`http://127.0.0.1:${portC}/health`);
      const baseC = `http://127.0.0.1:${portC}`;

      const rejectMcpC = await fetch(`${baseC}/mcp`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${accessTokenA}` },
        body: JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'ping' }),
      });
      assert.equal(rejectMcpC.status, 401);
      assert.match(stderrC, /signature mismatch/i);

      const rejectRefC = await fetch(`${baseC}/oauth/token`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({
          grant_type: 'refresh_token',
          client_id: clientIdA,
          refresh_token: refreshTokenA,
        }),
      });
      assert.equal(rejectRefC.status, 400);
    } finally {
      await stopChild(procC);
    }
  });

  it('supports --stateless mode and redacted --debug-mcp protocol logging without leaking tokens or file content', async () => {
    const statelessPort = await getFreePort();
    const statelessToken = 'gp_tok_stateless_secret_' + crypto.randomBytes(16).toString('hex');
    const proc = spawn(
      process.execPath,
      [
        cliPath,
        '--dir',
        workspaceDir,
        '--port',
        String(statelessPort),
        '--token',
        statelessToken,
        '--no-tunnel',
        '--allow-url-token',
        '--stateless',
        '--debug-mcp',
      ],
      {
        stdio: ['ignore', 'pipe', 'pipe'],
        env: { ...process.env, GEMINIPRO_STATE_DIR: path.join(tmpRoot, '.stateless-state') },
      }
    );

    let stdout = '';
    let stderr = '';
    proc.stdout?.on('data', (c) => {
      stdout += String(c);
    });
    proc.stderr?.on('data', (c) => {
      stderr += String(c);
    });

    try {
      await waitForHttpOk(`http://127.0.0.1:${statelessPort}/health`);
      const base = `http://127.0.0.1:${statelessPort}`;

      // 1. initialize emits NO Mcp-Session-Id header in --stateless mode
      const initRes = await fetch(`${base}/mcp`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${statelessToken}` },
        body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-03-26' } }),
      });
      assert.equal(initRes.status, 200);
      assert.equal(initRes.headers.get('mcp-session-id'), null);

      // 2. POST with an arbitrary Mcp-Session-Id via URL token succeeds (not 404)
      const pingRes = await fetch(`${base}/mcp/${statelessToken}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'Mcp-Session-Id': 'arbitrary-client-sid-999' },
        body: JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'ping' }),
      });
      assert.equal(pingRes.status, 200);

      // 3. GET SSE stream succeeds in stateless mode without emitting Mcp-Session-Id
      const sseController = new AbortController();
      const getSse = await fetch(`${base}/mcp`, {
        method: 'GET',
        headers: {
          Authorization: `Bearer ${statelessToken}`,
          Accept: 'text/event-stream',
          'Mcp-Session-Id': 'arbitrary-client-sid-999',
        },
        signal: sseController.signal,
      });
      assert.equal(getSse.status, 200);
      assert.equal(getSse.headers.get('mcp-session-id'), null);
      const reader = getSse.body?.getReader();
      assert.ok(reader);
      const chunk = await reader.read();
      assert.match(new TextDecoder().decode(chunk.value), /^: ok\n\n/);
      sseController.abort();

      // 4. DELETE with client-side Mcp-Session-Id returns 200 stateless; DELETE with neither auth nor sid returns 401
      const delStateless = await fetch(`${base}/mcp`, {
        method: 'DELETE',
        headers: { 'Mcp-Session-Id': 'arbitrary-client-sid-999' },
      });
      assert.equal(delStateless.status, 200);
      const delStatelessBody = (await delStateless.json()) as { ok: boolean; stateless: boolean };
      assert.equal(delStatelessBody.ok, true);
      assert.equal(delStatelessBody.stateless, true);

      const delUnauth = await fetch(`${base}/mcp`, { method: 'DELETE' });
      assert.equal(delUnauth.status, 401);

      // 5. write_file content and secrets are redacted from [MCP] & [MCP:DEBUG] logs
      const secretBody = 'SUPER_SECRET_FILE_BODY_999 sk-testsecretvalue1234567890';
      const writeRes = await fetch(`${base}/mcp`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${statelessToken}` },
        body: JSON.stringify({
          jsonrpc: '2.0',
          id: 3,
          method: 'tools/call',
          params: { name: 'write_file', arguments: { path: 'debug-redaction.txt', content: secretBody } },
        }),
      });
      assert.equal(writeRes.status, 200);

      // Wait briefly for stdout flush
      await new Promise((r) => setTimeout(r, 80));

      const mcpLines = (stdout + '\n' + stderr)
        .split(/\r?\n/)
        .filter((l) => l.includes('[MCP'));
      const mcpLogText = mcpLines.join('\n');
      assert.match(mcpLogText, /\[MCP:DEBUG\] POST \/mcp\/\*\*\* -> 200/);
      assert.match(mcpLogText, /mode=stateless/);
      assert.match(mcpLogText, /rpc=tools\/call:write_file/);
      assert.match(mcpLogText, /<55 chars>/);
      assert.ok(!mcpLogText.includes(statelessToken), 'MCP log lines must never contain raw token');
      assert.ok(!mcpLogText.includes('SUPER_SECRET_FILE_BODY_999'), 'MCP log lines must never dump write_file content');
      assert.ok(!mcpLogText.includes('sk-testsecretvalue1234567890'), 'MCP log lines must redact secret patterns');
    } finally {
      await stopChild(proc);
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

  it('serves /health v1.5.2, closes open console WS on passcode setup, and isolates Demo Sandbox to Inspector only', async () => {
    const base = `http://127.0.0.1:${serverPort}`;
    const healthRes = await fetch(`${base}/health`);
    assert.equal(healthRes.status, 200);
    assert.equal(healthRes.headers.get('x-content-type-options'), 'nosniff');
    assert.equal(healthRes.headers.get('referrer-policy'), 'no-referrer');
    assert.equal(healthRes.headers.get('x-powered-by'), null);
    const health = (await healthRes.json()) as { ok: boolean; version: string };
    assert.equal(health.ok, true);
    assert.equal(health.version, '1.5.2');

    // Relay OPTIONS preflight includes ngrok-skip-browser-warning
    const optRes = await fetch(`${base}/mcp`, {
      method: 'OPTIONS',
      headers: { Origin: 'https://gemini.google.com' },
    });
    assert.equal(optRes.status, 204);
    assert.match(optRes.headers.get('access-control-allow-headers') || '', /ngrok-skip-browser-warning/i);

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

    // By default (v1.5.2 allowUrlToken=false), /mcp/:token is rejected with 401
    const rejectedUrlPatch = await fetch(`${base}/mcp/${state.token}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ jsonrpc: '2.0', id: 20, method: 'ping' }),
    });
    assert.equal(rejectedUrlPatch.status, 401);

    // Explicitly opt into allowUrlToken=true in console policy -> /mcp/:token works
    await fetch(`${base}/api/policy`, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ allowUrlToken: true }),
    });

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
    assert.match(staleCall.headers.get('www-authenticate') || '', /resource_metadata=/i);
  });

  it('supports MCP OAuth 2.1 on Cloud Relay and revokes OAuth tokens on /api/token/rotate', async () => {
    const base = `http://127.0.0.1:${serverPort}`;
    const state = (await (await fetch(`${base}/api/state`)).json()) as { token: string };

    // Discovery
    const prm = (await (await fetch(`${base}/.well-known/oauth-protected-resource`)).json()) as {
      resource: string;
      authorization_servers: string[];
    };
    assert.equal(prm.resource, `${base}/mcp`);
    assert.deepEqual(prm.authorization_servers, [base]);

    const asMeta = (await (await fetch(`${base}/.well-known/oauth-authorization-server`)).json()) as {
      authorization_endpoint: string;
      token_endpoint: string;
      registration_endpoint: string;
    };

    // DCR
    const redirectUri = 'https://vertexaisearch.cloud.google.com/oauth-redirect';
    const dcrRes = await fetch(asMeta.registration_endpoint, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ client_name: 'Gemini Relay Test', redirect_uris: [redirectUri] }),
    });
    assert.equal(dcrRes.status, 201);
    const client = (await dcrRes.json()) as { client_id: string };

    // Authorize + PKCE
    const verifier = crypto.randomBytes(32).toString('base64url');
    const challenge = crypto.createHash('sha256').update(verifier).digest('base64url');
    const getConsent = await fetch(
      `${asMeta.authorization_endpoint}?response_type=code&client_id=${encodeURIComponent(client.client_id)}&redirect_uri=${encodeURIComponent(redirectUri)}&code_challenge=${encodeURIComponent(challenge)}&code_challenge_method=S256&state=relay-s1`,
      { redirect: 'manual' }
    );
    assert.equal(getConsent.status, 200);
    const html = await getConsent.text();
    const csrfMatch = html.match(/name="csrf_token"\s+value="([^"]+)"/);
    assert.ok(csrfMatch);

    const approve = await fetch(asMeta.authorization_endpoint, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        csrf_token: csrfMatch[1],
        decision: 'approve',
        approval_secret: state.token,
      }),
      redirect: 'manual',
    });
    assert.equal(approve.status, 302);
    const code = new URL(approve.headers.get('location') || '').searchParams.get('code') || '';
    assert.match(code, /^gp_code_/);

    const tokenRes = await fetch(asMeta.token_endpoint, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'authorization_code',
        client_id: client.client_id,
        code,
        code_verifier: verifier,
        redirect_uri: redirectUri,
      }),
    });
    assert.equal(tokenRes.status, 200);
    const tokens = (await tokenRes.json()) as { access_token: string };

    // OAuth token authenticates /mcp on Cloud Relay
    const okPing = await fetch(`${base}/mcp`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${tokens.access_token}` },
      body: JSON.stringify({ jsonrpc: '2.0', id: 9, method: 'ping' }),
    });
    assert.equal(okPing.status, 200);

    // Token rotation immediately revokes OAuth access tokens
    const rot = await fetch(`${base}/api/token/rotate`, { method: 'POST' });
    assert.equal(rot.status, 200);

    const revokedPing = await fetch(`${base}/mcp`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${tokens.access_token}` },
      body: JSON.stringify({ jsonrpc: '2.0', id: 10, method: 'ping' }),
    });
    assert.equal(revokedPing.status, 401);
  });
});
