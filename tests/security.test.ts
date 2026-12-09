import assert from 'node:assert/strict';
import { execFileSync, spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import WebSocket from 'ws';
import {
  createPkcePair,
  ensureCliBuilt,
  getFreePort,
  spawnTsxServer,
  stopChild,
  waitForHttpOk,
} from './helpers.ts';

test('Security #1: Concurrent write race & expectedRevision conflict protection on local CLI', async () => {
  const cliPath = ensureCliBuilt();
  const wsDir = fs.mkdtempSync(path.join(os.tmpdir(), 'gp-sec-race-'));
  const port = await getFreePort();
  const token = 'gp_tok_sec_race_test_0001';
  fs.writeFileSync(path.join(wsDir, 'counter.txt'), 'v0\n', 'utf8');

  const child = spawn(
    process.execPath,
    [
      cliPath,
      'serve',
      '--dir',
      wsDir,
      '--port',
      String(port),
      '--no-tunnel',
      '--ephemeral-oauth',
      '--allow-write',
      '--token',
      token,
    ],
    { stdio: 'pipe' }
  );

  const callTool = async (name: string, args: Record<string, unknown>, id = 1) => {
    const res = await fetch(`http://127.0.0.1:${port}/mcp`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${token}` },
      body: JSON.stringify({ jsonrpc: '2.0', id, method: 'tools/call', params: { name, arguments: args } }),
    });
    return (await res.json()) as { result: { isError: boolean; content: Array<{ text: string }> } };
  };

  try {
    await waitForHttpOk(`http://127.0.0.1:${port}/health`);

    const read1 = await callTool('read_file', { path: 'counter.txt' }, 1);
    const parsedRead = JSON.parse(read1.result.content[0].text) as { revision: string };
    const rev0 = parsedRead.revision;
    assert.ok(rev0.startsWith('rev_'));

    // Fire 5 concurrent writes using the SAME expectedRevision:
    // Exactly 1 must succeed and the other 4 must fail with REVISION_CONFLICT!
    const outcomes = await Promise.all(
      [1, 2, 3, 4, 5].map((n) =>
        callTool(
          'write_file',
          { path: 'counter.txt', content: `winner-${n}\n`, expectedRevision: rev0 },
          10 + n
        )
      )
    );

    const successes = outcomes.filter((o) => !o.result.isError);
    const conflicts = outcomes.filter(
      (o) => o.result.isError && o.result.content[0].text.includes('REVISION_CONFLICT')
    );
    assert.equal(successes.length, 1, 'Exactly one concurrent write with shared expectedRevision should succeed');
    assert.equal(conflicts.length, 4, 'All other 4 concurrent writes must fail with REVISION_CONFLICT');
  } finally {
    await stopChild(child);
    fs.rmSync(wsDir, { recursive: true, force: true });
  }
});

test('Security #2: Cloud server OAuth persistence across restart & strict scope/redirect_uri HTTP checks', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'gp-sec-oauth-'));
  const oauthStateFile = path.join(tmpDir, 'cloud-oauth.json');
  const port1 = await getFreePort();
  const baseUrl1 = `http://127.0.0.1:${port1}`;

  const srv1 = spawnTsxServer(port1, {
    GEMINIPRO_OAUTH_STATE_FILE: oauthStateFile,
    GEMINIPRO_TOKEN: 'gp_tok_restart_test_1234',
  });

  let savedAccessToken = '';
  try {
    await waitForHttpOk(`${baseUrl1}/health`);

    // 1. Register client
    const regRes = await fetch(`${baseUrl1}/oauth/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        client_name: 'Restart Persistence Client',
        redirect_uris: ['https://gemini.google.com/oauth/cb'],
      }),
    });
    assert.equal(regRes.status, 201);
    const { client_id: clientId } = (await regRes.json()) as { client_id: string };

    // 2. Reject unknown scope
    const { verifier, challenge } = createPkcePair();
    const badScope = await fetch(
      `${baseUrl1}/oauth/authorize?response_type=code&client_id=${encodeURIComponent(clientId)}&redirect_uri=${encodeURIComponent('https://gemini.google.com/oauth/cb')}&code_challenge=${encodeURIComponent(challenge)}&code_challenge_method=S256&scope=mcp:tools%20evil:admin`,
      { redirect: 'manual' }
    );
    assert.equal(badScope.status, 302);
    assert.ok((badScope.headers.get('location') || '').includes('error=invalid_scope'));

    // 3. Complete valid authorize flow
    const getAuth = await fetch(
      `${baseUrl1}/oauth/authorize?response_type=code&client_id=${encodeURIComponent(clientId)}&redirect_uri=${encodeURIComponent('https://gemini.google.com/oauth/cb')}&code_challenge=${encodeURIComponent(challenge)}&code_challenge_method=S256&scope=mcp:tools`
    );
    assert.equal(getAuth.status, 200);
    const html = await getAuth.text();
    const csrf = html.match(/name="csrf_token" value="([^"]+)"/)?.[1];
    assert.ok(csrf);

    const postAuth = await fetch(`${baseUrl1}/oauth/authorize`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        csrf_token: csrf,
        decision: 'approve',
        approval_secret: 'gp_tok_restart_test_1234',
      }),
      redirect: 'manual',
    });
    assert.equal(postAuth.status, 302);
    const code = new URL(postAuth.headers.get('location')!).searchParams.get('code')!;
    assert.ok(code);

    // 4. Reject token exchange with mismatched redirect_uri
    const badToken = await fetch(`${baseUrl1}/oauth/token`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'authorization_code',
        client_id: clientId,
        code,
        code_verifier: verifier,
        redirect_uri: 'https://evil.example/cb',
      }),
    });
    assert.equal(badToken.status, 400);

    // Re-issue auth code and exchange validly
    const getAuth2 = await fetch(
      `${baseUrl1}/oauth/authorize?response_type=code&client_id=${encodeURIComponent(clientId)}&redirect_uri=${encodeURIComponent('https://gemini.google.com/oauth/cb')}&code_challenge=${encodeURIComponent(challenge)}&code_challenge_method=S256&scope=mcp:tools`
    );
    const csrf2 = (await getAuth2.text()).match(/name="csrf_token" value="([^"]+)"/)![1];
    const postAuth2 = await fetch(`${baseUrl1}/oauth/authorize`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        csrf_token: csrf2,
        decision: 'approve',
        approval_secret: 'gp_tok_restart_test_1234',
      }),
      redirect: 'manual',
    });
    const code2 = new URL(postAuth2.headers.get('location')!).searchParams.get('code')!;

    const tokRes = await fetch(`${baseUrl1}/oauth/token`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'authorization_code',
        client_id: clientId,
        code: code2,
        code_verifier: verifier,
        redirect_uri: 'https://gemini.google.com/oauth/cb',
      }),
    });
    assert.equal(tokRes.status, 200);
    savedAccessToken = ((await tokRes.json()) as { access_token: string }).access_token;
    assert.ok(fs.existsSync(oauthStateFile), 'OAuth state file must be persisted on disk');
  } finally {
    await stopChild(srv1.child);
  }

  // Restart server on a new port pointing to the SAME GEMINIPRO_OAUTH_STATE_FILE
  const port2 = await getFreePort();
  const baseUrl2 = `http://127.0.0.1:${port2}`;
  const srv2 = spawnTsxServer(port2, {
    GEMINIPRO_OAUTH_STATE_FILE: oauthStateFile,
    GEMINIPRO_TOKEN: 'gp_tok_restart_test_1234',
  });

  try {
    await waitForHttpOk(`${baseUrl2}/health`);
    const mcpRes = await fetch(`${baseUrl2}/mcp`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${savedAccessToken}`,
      },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list' }),
    });
    assert.equal(mcpRes.status, 200, 'Persisted OAuth access token must remain valid after server restart');
  } finally {
    await stopChild(srv2.child);
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('Security #3: Zero secret leakage across audit logs, /api/state, and /ws/console broadcasts', async () => {
  const port = await getFreePort();
  const baseUrl = `http://127.0.0.1:${port}`;
  const srv = spawnTsxServer(port, { GEMINIPRO_EPHEMERAL_OAUTH: '1' });

  const wsMessages: string[] = [];
  let ws: WebSocket | null = null;

  try {
    await waitForHttpOk(`${baseUrl}/health`);

    ws = new WebSocket(`ws://127.0.0.1:${port}/ws/console`);
    await new Promise<void>((resolve, reject) => {
      ws!.once('open', () => resolve());
      ws!.once('error', reject);
    });
    ws.on('message', (data) => wsMessages.push(String(data)));

    const leakedApiKey = 'sk-proj-LEAKTEST99887766554433221100';
    const leakedBearer = 'gp_tok_LEAKBEARER9988776655443322';
    const rawBodyMarker = 'UNIQUE_RAW_SOURCE_SECRET_BODY_9911';

    // Invoke write_file on Demo Sandbox containing simulated secrets
    const res = await fetch(`${baseUrl}/api/inspector/call`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 1,
        method: 'tools/call',
        params: {
          name: 'write_file',
          arguments: {
            path: 'notes/secret-check.txt',
            content: `${rawBodyMarker}\nOPENAI_API_KEY=${leakedApiKey}\nAuthorization: Bearer ${leakedBearer}\n`,
          },
        },
      }),
    });
    assert.equal(res.status, 200);

    // Also attempt blocked .env read
    await fetch(`${baseUrl}/api/inspector/call`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 2,
        method: 'tools/call',
        params: { name: 'read_file', arguments: { path: '.env' } },
      }),
    });

    await new Promise((r) => setTimeout(r, 250));

    // Assert /api/state contains zero leaked secrets or raw write body
    const stateRes = await fetch(`${baseUrl}/api/state`);
    const stateText = await stateRes.text();
    assert.ok(!stateText.includes(leakedApiKey), '/api/state must never contain raw API keys');
    assert.ok(!stateText.includes(leakedBearer), '/api/state must never contain raw Bearer tokens');
    assert.ok(!stateText.includes(rawBodyMarker), '/api/state must never expose raw write_file body');

    // Assert /ws/console broadcasts contain zero leaked secrets
    const wsJoined = wsMessages.join('\n');
    assert.ok(wsJoined.includes('log:appended'));
    assert.ok(!wsJoined.includes(leakedApiKey), '/ws/console must never broadcast raw API keys');
    assert.ok(!wsJoined.includes(leakedBearer), '/ws/console must never broadcast raw Bearer tokens');
    assert.ok(!wsJoined.includes(rawBodyMarker), '/ws/console must never broadcast raw write_file body');
  } finally {
    ws?.close();
    await stopChild(srv.child);
  }
});

test('Security #4: Path traversal, symlink escape, binary rejection, and Git rename/copy .env redaction', async () => {
  const cliPath = ensureCliBuilt();
  const outerDir = fs.mkdtempSync(path.join(os.tmpdir(), 'gp-sec-fs-'));
  const wsDir = path.join(outerDir, 'repo');
  fs.mkdirSync(wsDir, { recursive: true });
  fs.writeFileSync(path.join(outerDir, 'outside.txt'), 'OUTSIDE_SECRET\n', 'utf8');
  fs.writeFileSync(path.join(wsDir, '.env'), 'DB_PASSWORD=super_secret_env_value\n', 'utf8');
  fs.writeFileSync(path.join(wsDir, 'bin.dat'), Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x00, 0x01]));
  fs.writeFileSync(path.join(wsDir, 'ok.txt'), 'hello\n', 'utf8');

  // Create symlink escaping workspace + dangling symlink
  fs.symlinkSync(path.join(outerDir, 'outside.txt'), path.join(wsDir, 'escape-link.txt'));
  fs.symlinkSync(path.join(outerDir, 'nonexistent-outside.txt'), path.join(wsDir, 'dangling-link.txt'));

  // Init Git repo with diff.renames=false & status.renames=false and copy .env -> leaked.txt
  execFileSync('git', ['init'], { cwd: wsDir, stdio: 'ignore' });
  execFileSync('git', ['config', 'user.email', 'test@example.com'], { cwd: wsDir, stdio: 'ignore' });
  execFileSync('git', ['config', 'user.name', 'Test'], { cwd: wsDir, stdio: 'ignore' });
  execFileSync('git', ['config', 'diff.renames', 'false'], { cwd: wsDir, stdio: 'ignore' });
  execFileSync('git', ['config', 'status.renames', 'false'], { cwd: wsDir, stdio: 'ignore' });
  execFileSync('git', ['add', '.env', 'ok.txt'], { cwd: wsDir, stdio: 'ignore' });
  execFileSync('git', ['commit', '-m', 'init'], { cwd: wsDir, stdio: 'ignore' });
  fs.copyFileSync(path.join(wsDir, '.env'), path.join(wsDir, 'copied-env.txt'));
  execFileSync('git', ['add', 'copied-env.txt'], { cwd: wsDir, stdio: 'ignore' });

  const port = await getFreePort();
  const token = 'gp_tok_sec_fs_0001';
  const child = spawn(
    process.execPath,
    [cliPath, 'serve', '--dir', wsDir, '--port', String(port), '--no-tunnel', '--ephemeral-oauth', '--token', token],
    { stdio: 'pipe' }
  );

  const callTool = async (name: string, args: Record<string, unknown>) => {
    const res = await fetch(`http://127.0.0.1:${port}/mcp`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${token}` },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name, arguments: args } }),
    });
    return (await res.json()) as { result: { isError: boolean; content: Array<{ text: string }> } };
  };

  try {
    await waitForHttpOk(`http://127.0.0.1:${port}/health`);

    assert.equal((await callTool('read_file', { path: '../outside.txt' })).result.isError, true);
    assert.equal((await callTool('read_file', { path: 'escape-link.txt' })).result.isError, true);
    assert.equal((await callTool('read_file', { path: 'dangling-link.txt' })).result.isError, true);
    assert.equal((await callTool('read_file', { path: '.env' })).result.isError, true);
    assert.equal((await callTool('read_file', { path: 'bin.dat' })).result.isError, true);

    // Git diff must redact copied .env contents even with repo diff.renames=false
    const stagedDiff = await callTool('git_diff', { staged: true });
    assert.equal(stagedDiff.result.isError, false);
    assert.ok(!stagedDiff.result.content[0].text.includes('super_secret_env_value'));
  } finally {
    await stopChild(child);
    fs.rmSync(outerDir, { recursive: true, force: true });
  }
});
