import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import { GEMINIPRO_VERSION, RELAY_PROTOCOL_VERSION } from '../src/core/version.ts';
import {
  ensureCliBuilt,
  getFreePort,
  spawnTsxServer,
  stopChild,
  waitForCondition,
  waitForHttpOk,
} from './helpers.ts';

test('Relay E2E: protocol v2.0 handshake, default read-only ceiling, --allow-write edits, and token rotation disconnect', async () => {
  const cliPath = ensureCliBuilt();
  const wsDir = fs.mkdtempSync(path.join(os.tmpdir(), 'gp-relay-e2e-'));
  fs.writeFileSync(path.join(wsDir, 'notes.txt'), 'initial-line\n', 'utf8');

  const serverPort = await getFreePort();
  const baseUrl = `http://127.0.0.1:${serverPort}`;
  const fixedToken = 'gp_tok_relay_e2e_0001';

  const srv = spawnTsxServer(serverPort, {
    GEMINIPRO_TOKEN: fixedToken,
    GEMINIPRO_EPHEMERAL_OAUTH: '1',
  });

  try {
    const health = await waitForHttpOk(`${baseUrl}/health`);
    assert.equal(health.version, GEMINIPRO_VERSION);

    // 1. Connect CLI with default read-only (no --allow-write)
    const roCli = spawn(
      process.execPath,
      [
        cliPath,
        'connect',
        '--relay',
        `ws://127.0.0.1:${serverPort}/ws/agent`,
        '--token',
        fixedToken,
        '--dir',
        wsDir,
      ],
      { stdio: 'pipe' }
    );

    try {
      await waitForCondition(async () => {
        const st = (await (await fetch(`${baseUrl}/api/state`)).json()) as {
          agent: { connected: boolean; protocolVersion?: string };
        };
        return st.agent.connected === true && Boolean(st.agent.protocolVersion);
      }, 10_000, 'read-only relay CLI handshake');

      const st = (await (await fetch(`${baseUrl}/api/state`)).json()) as {
        agent: { protocolVersion?: string; capabilities?: string[] };
      };
      assert.equal(st.agent.protocolVersion, RELAY_PROTOCOL_VERSION);
      assert.ok(st.agent.capabilities?.includes('workspace-lock'));

      // Cloud policy defaults to readOnly=false, yet local CLI read-only ceiling MUST block write_file
      const blockedWrite = await fetch(`${baseUrl}/mcp`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${fixedToken}` },
        body: JSON.stringify({
          jsonrpc: '2.0',
          id: 1,
          method: 'tools/call',
          params: {
            name: 'write_file',
            arguments: { path: 'notes.txt', content: 'should-be-blocked\n' },
          },
        }),
      });
      const blockedJson = (await blockedWrite.json()) as { result: { isError: boolean } };
      assert.equal(blockedJson.result.isError, true);
      assert.equal(fs.readFileSync(path.join(wsDir, 'notes.txt'), 'utf8'), 'initial-line\n');
    } finally {
      await stopChild(roCli);
    }

    // 2. Connect CLI with --allow-write -> verify remote read/write/patch & clean exit on token rotation
    const rwCli = spawn(
      process.execPath,
      [
        cliPath,
        'connect',
        '--relay',
        `ws://127.0.0.1:${serverPort}/ws/agent`,
        '--token',
        fixedToken,
        '--dir',
        wsDir,
        '--allow-write',
      ],
      { stdio: 'pipe' }
    );

    try {
      await waitForCondition(async () => {
        const st = (await (await fetch(`${baseUrl}/api/state`)).json()) as {
          agent: { connected: boolean; protocolVersion?: string };
        };
        return st.agent.connected === true && Boolean(st.agent.protocolVersion);
      }, 10_000, 'writable relay CLI handshake');

      const patchRes = await fetch(`${baseUrl}/mcp`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${fixedToken}` },
        body: JSON.stringify({
          jsonrpc: '2.0',
          id: 2,
          method: 'tools/call',
          params: {
            name: 'apply_patch',
            arguments: {
              path: 'notes.txt',
              edits: [{ oldText: 'initial-line', newText: 'patched-via-relay' }],
            },
          },
        }),
      });
      const patchJson = (await patchRes.json()) as { result: { isError: boolean } };
      assert.equal(patchJson.result.isError, false);
      assert.equal(fs.readFileSync(path.join(wsDir, 'notes.txt'), 'utf8'), 'patched-via-relay\n');

      // Rotate token -> CLI must receive close 4001 and exit cleanly
      const exitPromise = new Promise<number | null>((resolve) => {
        rwCli.once('exit', (code) => resolve(code));
      });
      const rotRes = await fetch(`${baseUrl}/api/token/rotate`, { method: 'POST' });
      assert.equal(rotRes.status, 200);
      const exitCode = await Promise.race([
        exitPromise,
        new Promise<number>((_, reject) =>
          setTimeout(() => reject(new Error('Relay CLI did not exit on token rotation')), 6000)
        ),
      ]);
      assert.equal(exitCode, 0);
    } finally {
      await stopChild(rwCli);
    }
  } finally {
    await stopChild(srv.child);
    fs.rmSync(wsDir, { recursive: true, force: true });
  }
});

test('Relay E2E: Production mode enforces console auth and Demo Sandbox is isolated to Inspector', async () => {
  const serverPort = await getFreePort();
  const baseUrl = `http://127.0.0.1:${serverPort}`;
  const fixedToken = 'gp_tok_prod_auth_0001';

  const srv = spawnTsxServer(
    serverPort,
    {
      NODE_ENV: 'production',
      GEMINIPRO_ADMIN_PASSCODE: 'strong-passcode-2026',
      GEMINIPRO_TOKEN: fixedToken,
      GEMINIPRO_EPHEMERAL_OAUTH: '1',
    },
    ['--prod']
  );

  try {
    await waitForHttpOk(`${baseUrl}/health`);

    // Unauthenticated /api/state must fail closed (401)
    const unauthState = await fetch(`${baseUrl}/api/state`);
    assert.equal(unauthState.status, 401);

    // External /mcp call when no local agent is connected must NOT fall back to Demo Sandbox
    const extMcp = await fetch(`${baseUrl}/mcp`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${fixedToken}` },
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 1,
        method: 'tools/call',
        params: { name: 'list_files', arguments: {} },
      }),
    });
    const extJson = (await extMcp.json()) as { result: { isError: boolean } };
    assert.equal(extJson.result.isError, true);

    // Console login unlocks /api/state and Inspector Demo Sandbox
    const loginRes = await fetch(`${baseUrl}/api/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ passcode: 'strong-passcode-2026' }),
    });
    assert.equal(loginRes.status, 200);
    const { sessionToken } = (await loginRes.json()) as { sessionToken: string };
    assert.ok(sessionToken);

    const authState = await fetch(`${baseUrl}/api/state`, {
      headers: { Authorization: `Bearer ${sessionToken}` },
    });
    assert.equal(authState.status, 200);
  } finally {
    await stopChild(srv.child);
  }
});
