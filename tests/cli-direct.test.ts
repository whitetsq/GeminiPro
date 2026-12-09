import assert from 'node:assert/strict';
import { execFileSync, spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import { GEMINIPRO_VERSION } from '../src/core/version.ts';
import { createPkcePair, ensureCliBuilt, getFreePort, stopChild, waitForHttpOk } from './helpers.ts';

test('Local-first offline CLI subcommands: init, doctor, analyze, task, diff, verify', () => {
  const cliPath = ensureCliBuilt();
  const wsDir = fs.mkdtempSync(path.join(os.tmpdir(), 'gp-cli-local-'));
  const stateDir = path.join(wsDir, '.isolated-state');
  const env = { ...process.env, GEMINIPRO_STATE_DIR: stateDir };

  try {
    fs.mkdirSync(path.join(wsDir, 'src'), { recursive: true });
    fs.writeFileSync(
      path.join(wsDir, 'package.json'),
      JSON.stringify({
        name: 'local-first-demo',
        scripts: { test: 'node -e "console.log(42)"' },
      }),
      'utf8'
    );
    fs.writeFileSync(path.join(wsDir, 'src', 'service.ts'), 'export const v = 1;\n', 'utf8');

    // --version
    const ver = execFileSync(process.execPath, [cliPath, '--version'], { env, encoding: 'utf8' });
    assert.ok(ver.includes(`geminipro v${GEMINIPRO_VERSION}`));

    // init (default read-only)
    const initOut = JSON.parse(
      execFileSync(process.execPath, [cliPath, 'init', '--dir', wsDir, '--json'], { env, encoding: 'utf8' })
    );
    assert.equal(initOut.ok, true);
    assert.equal(initOut.config.policy.readOnly, true);
    assert.equal(initOut.config.policy.shellMode, 'disabled');
    assert.ok(fs.readFileSync(path.join(wsDir, '.gitignore'), 'utf8').includes('.geminipro/'));

    // doctor
    const doctorOut = JSON.parse(
      execFileSync(process.execPath, [cliPath, 'doctor', '--dir', wsDir, '--json'], { env, encoding: 'utf8' })
    );
    assert.equal(doctorOut.ok, true);

    // analyze
    const analyzeOut = JSON.parse(
      execFileSync(process.execPath, [cliPath, 'analyze', '--dir', wsDir, '--json'], { env, encoding: 'utf8' })
    );
    assert.equal(analyzeOut.initialized, true);
    assert.equal(analyzeOut.policySummary.readOnly, true);
    assert.ok(analyzeOut.verifyCommands.some((v: { name: string }) => v.name === 'test'));

    // task run -> list -> show -> resume
    const taskCreated = JSON.parse(
      execFileSync(
        process.execPath,
        [cliPath, 'task', 'run', 'Improve service module', '--dir', wsDir, '--json'],
        { env, encoding: 'utf8' }
      )
    );
    assert.equal(taskCreated.status, 'awaiting_approval');
    assert.ok(taskCreated.id.startsWith('tsk_'));

    const taskList = JSON.parse(
      execFileSync(process.execPath, [cliPath, 'task', 'list', '--dir', wsDir, '--json'], { env, encoding: 'utf8' })
    );
    assert.equal(taskList.count, 1);

    const taskShown = JSON.parse(
      execFileSync(
        process.execPath,
        [cliPath, 'task', 'show', taskCreated.id, '--dir', wsDir, '--json'],
        { env, encoding: 'utf8' }
      )
    );
    assert.equal(taskShown.id, taskCreated.id);

    const taskResumed = JSON.parse(
      execFileSync(
        process.execPath,
        [cliPath, 'task', 'resume', taskCreated.id, '--dir', wsDir, '--allow-write', '--allowlist-cli', '--json'],
        { env, encoding: 'utf8' }
      )
    );
    assert.equal(taskResumed.status, 'running');

    // verify is BLOCKED (exit 2) by default shellMode=disabled
    let blockedCode = 0;
    try {
      execFileSync(process.execPath, [cliPath, 'verify', '--dir', wsDir, '--json'], {
        env,
        encoding: 'utf8',
      });
    } catch (err) {
      const e = err as { status?: number; stdout?: string };
      blockedCode = e.status ?? 0;
      const report = JSON.parse(String(e.stdout || '{}'));
      assert.equal(report.blocked, true);
    }
    assert.equal(blockedCode, 2);

    // verify passes when explicitly unlocked with --allowlist-cli and attaches run to task
    const verifyPass = JSON.parse(
      execFileSync(
        process.execPath,
        [cliPath, 'verify', '--dir', wsDir, '--allowlist-cli', '--task', taskCreated.id, '--json'],
        { env, encoding: 'utf8' }
      )
    );
    assert.equal(verifyPass.passed, true);
    assert.equal(verifyPass.checks[0].status, 'passed');

    const taskAfterVerify = JSON.parse(
      execFileSync(
        process.execPath,
        [cliPath, 'task', 'show', taskCreated.id, '--dir', wsDir, '--json'],
        { env, encoding: 'utf8' }
      )
    );
    assert.equal(taskAfterVerify.verificationRuns.length, 1);
    assert.equal(taskAfterVerify.verificationRuns[0].passed, true);

    // diff in non-git dir returns clean JSON
    const diffOut = JSON.parse(
      execFileSync(process.execPath, [cliPath, 'diff', '--dir', wsDir, '--json'], { env, encoding: 'utf8' })
    );
    assert.equal(diffOut.isGitRepo, false);
  } finally {
    fs.rmSync(wsDir, { recursive: true, force: true });
  }
});

test('Local MCP Server (serve): Streamable HTTP protocol, DELETE self-term, SSE, --allowlist-cli env scrub, and --sync-key', async () => {
  const cliPath = ensureCliBuilt();
  const wsDir = fs.mkdtempSync(path.join(os.tmpdir(), 'gp-cli-serve-'));
  const stateDir1 = path.join(wsDir, '.state1');
  const stateDir2 = path.join(wsDir, '.state2');
  const syncKey = 'multi-device-sync-secret-2026';
  const port1 = await getFreePort();
  const token1 = 'gp_tok_serve_primary_12345';

  fs.writeFileSync(path.join(wsDir, 'hello.txt'), 'world\n', 'utf8');

  const child1 = spawn(
    process.execPath,
    [
      cliPath,
      'serve',
      '--dir',
      wsDir,
      '--port',
      String(port1),
      '--no-tunnel',
      '--allow-write',
      '--allowlist-cli',
      '--allow-url-token',
      '--sync-key',
      syncKey,
      '--debug-mcp',
      '--token',
      token1,
    ],
    {
      env: { ...process.env, GEMINIPRO_STATE_DIR: stateDir1, SECRET_LEAK_VAR: 'DO_NOT_LEAK_ENV' },
      stdio: 'pipe',
    }
  );

  let logs1 = '';
  child1.stdout?.on('data', (c: Buffer) => {
    logs1 += c.toString('utf8');
  });

  let issuedMultiDeviceAccessToken = '';
  try {
    await waitForHttpOk(`http://127.0.0.1:${port1}/health`);
    assert.ok(!logs1.includes(syncKey), '--sync-key plaintext must never be printed');

    // Origin check blocks untrusted origins
    const badOrigin = await fetch(`http://127.0.0.1:${port1}/mcp`, {
      method: 'POST',
      headers: { Origin: 'https://evil.attacker.test', Authorization: `Bearer ${token1}` },
      body: '{}',
    });
    assert.equal(badOrigin.status, 403);

    // HEAD /mcp/<token> succeeds when --allow-url-token is active
    const headUrl = await fetch(`http://127.0.0.1:${port1}/mcp/${token1}`, { method: 'HEAD' });
    assert.equal(headUrl.status, 200);

    // Initialize session -> GET SSE -> DELETE without Authorization -> 404 on terminated session
    const initRes = await fetch(`http://127.0.0.1:${port1}/mcp`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${token1}` },
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 1,
        method: 'initialize',
        params: { clientInfo: { name: 'CLI Test' } },
      }),
    });
    assert.equal(initRes.status, 200);
    const sid = initRes.headers.get('mcp-session-id')!;
    assert.ok(sid && sid.startsWith('gp_sid1.'));

    // GET /mcp opens SSE stream with ": ok"
    const sseController = new AbortController();
    const sseRes = await fetch(`http://127.0.0.1:${port1}/mcp`, {
      method: 'GET',
      headers: { Authorization: `Bearer ${token1}`, 'Mcp-Session-Id': sid },
      signal: sseController.signal,
    });
    assert.equal(sseRes.status, 200);
    assert.ok((sseRes.headers.get('content-type') || '').includes('text/event-stream'));
    sseController.abort();

    // run_command with scrubbed env (SECRET_LEAK_VAR must not leak)
    const cmdRes = await fetch(`http://127.0.0.1:${port1}/mcp`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${token1}`,
        'Mcp-Session-Id': sid,
      },
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 2,
        method: 'tools/call',
        params: {
          name: 'run_command',
          arguments: { command: 'node -e "console.log(process.env.SECRET_LEAK_VAR ? \'LEAKED\' : \'CLEAN\')"' },
        },
      }),
    });
    const cmdData = JSON.parse(
      ((await cmdRes.json()) as { result: { content: Array<{ text: string }> } }).result.content[0].text
    );
    assert.equal(cmdData.exitCode, 0);
    assert.equal(cmdData.stdout.trim(), 'CLEAN');

    // DELETE /mcp without Authorization succeeds using Mcp-Session-Id
    const delRes = await fetch(`http://127.0.0.1:${port1}/mcp`, {
      method: 'DELETE',
      headers: { 'Mcp-Session-Id': sid },
    });
    assert.equal(delRes.status, 200);

    // Subsequent request with terminated session gets 404
    const afterDel = await fetch(`http://127.0.0.1:${port1}/mcp`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${token1}`,
        'Mcp-Session-Id': sid,
      },
      body: JSON.stringify({ jsonrpc: '2.0', id: 3, method: 'ping' }),
    });
    assert.equal(afterDel.status, 404);

    // Complete OAuth flow to get a multi-device gp_at1.* token
    const reg = await fetch(`http://127.0.0.1:${port1}/oauth/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        client_name: 'Sync Client',
        redirect_uris: ['https://gemini.google.com/sync-cb'],
      }),
    });
    const { client_id: clientId } = (await reg.json()) as { client_id: string };
    const { verifier, challenge } = createPkcePair();
    const authGet = await fetch(
      `http://127.0.0.1:${port1}/oauth/authorize?response_type=code&client_id=${encodeURIComponent(clientId)}&redirect_uri=${encodeURIComponent('https://gemini.google.com/sync-cb')}&code_challenge=${encodeURIComponent(challenge)}&code_challenge_method=S256&scope=mcp:tools`
    );
    const csrf = (await authGet.text()).match(/name="csrf_token" value="([^"]+)"/)![1];
    const authPost = await fetch(`http://127.0.0.1:${port1}/oauth/authorize`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ csrf_token: csrf, decision: 'approve', approval_secret: token1 }),
      redirect: 'manual',
    });
    const code = new URL(authPost.headers.get('location')!).searchParams.get('code')!;
    const tokRes = await fetch(`http://127.0.0.1:${port1}/oauth/token`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'authorization_code',
        client_id: clientId,
        code,
        code_verifier: verifier,
        redirect_uri: 'https://gemini.google.com/sync-cb',
      }),
    });
    issuedMultiDeviceAccessToken = ((await tokRes.json()) as { access_token: string }).access_token;
    assert.ok(issuedMultiDeviceAccessToken.startsWith('gp_at1.'));
  } finally {
    await stopChild(child1);
  }

  // Second completely separate machine state dir with SAME --sync-key must accept gp_at1.* token
  const port2 = await getFreePort();
  const child2 = spawn(
    process.execPath,
    [
      cliPath,
      'serve',
      '--dir',
      wsDir,
      '--port',
      String(port2),
      '--no-tunnel',
      '--stateless',
      '--sync-key',
      syncKey,
    ],
    { env: { ...process.env, GEMINIPRO_STATE_DIR: stateDir2 }, stdio: 'pipe' }
  );

  try {
    await waitForHttpOk(`http://127.0.0.1:${port2}/health`);
    const listRes = await fetch(`http://127.0.0.1:${port2}/mcp`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${issuedMultiDeviceAccessToken}`,
      },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list' }),
    });
    assert.equal(listRes.status, 200);
    const listJson = (await listRes.json()) as { result: { tools: Array<{ name: string }> } };
    // Default read-only in child2 must exclude write_file
    assert.ok(!listJson.result.tools.some((t) => t.name === 'write_file'));
    assert.ok(listJson.result.tools.some((t) => t.name === 'read_file'));
  } finally {
    await stopChild(child2);
    fs.rmSync(wsDir, { recursive: true, force: true });
  }
});
