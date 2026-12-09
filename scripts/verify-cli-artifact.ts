import assert from 'node:assert/strict';
import { execFileSync, spawn, type ChildProcess } from 'node:child_process';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { GEMINIPRO_VERSION } from '../src/core/version.ts';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT_DIR = path.resolve(__dirname, '..');
const DIST_CLI = path.join(ROOT_DIR, 'dist', 'geminipro.mjs');

function getFreePort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.listen(0, '127.0.0.1', () => {
      const addr = srv.address();
      const port = typeof addr === 'object' && addr ? addr.port : 0;
      srv.close(() => resolve(port));
    });
    srv.on('error', reject);
  });
}

async function waitForHealth(url: string, timeoutMs = 8000): Promise<Record<string, unknown>> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      const res = await fetch(url);
      if (res.ok) return (await res.json()) as Record<string, unknown>;
    } catch {
      // retry
    }
    await new Promise((r) => setTimeout(r, 120));
  }
  throw new Error(`Timed out waiting for ${url}`);
}

async function stopChild(child: ChildProcess): Promise<void> {
  if (child.exitCode !== null) return;
  await new Promise<void>((resolve) => {
    const timer = setTimeout(() => {
      try {
        child.kill('SIGKILL');
      } catch {
        // ignore
      }
      resolve();
    }, 3000);
    child.once('exit', () => {
      clearTimeout(timer);
      resolve();
    });
    try {
      child.kill('SIGTERM');
    } catch {
      clearTimeout(timer);
      resolve();
    }
  });
}

async function verifyArtifact(): Promise<void> {
  if (!fs.existsSync(DIST_CLI)) {
    throw new Error(`Missing CLI artifact at ${DIST_CLI}. Run "npm run build:cli" first.`);
  }

  // Create a completely isolated directory with zero node_modules
  const isolatedRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'geminipro-artifact-verify-'));
  const isolatedCli = path.join(isolatedRoot, 'geminipro.mjs');
  const workspaceDir = path.join(isolatedRoot, 'sample-repo');
  const stateDir = path.join(isolatedRoot, 'state');

  fs.copyFileSync(DIST_CLI, isolatedCli);
  fs.mkdirSync(path.join(workspaceDir, 'src'), { recursive: true });
  fs.mkdirSync(stateDir, { recursive: true });
  fs.writeFileSync(
    path.join(workspaceDir, 'package.json'),
    JSON.stringify({ name: 'sample-repo', scripts: { test: 'node -e "console.log(123)"' } }, null, 2),
    'utf8'
  );
  fs.writeFileSync(
    path.join(workspaceDir, 'src', 'app.ts'),
    'export const greeting = "hello";\n',
    'utf8'
  );

  const env = { ...process.env, GEMINIPRO_STATE_DIR: stateDir };

  try {
    // 1. --version & --help
    const versionOut = execFileSync(process.execPath, [isolatedCli, '--version'], {
      cwd: isolatedRoot,
      env,
      encoding: 'utf8',
    });
    assert.ok(versionOut.includes(`v${GEMINIPRO_VERSION}`), `Unexpected --version output: ${versionOut}`);

    const helpOut = execFileSync(process.execPath, [isolatedCli, '--help'], {
      cwd: isolatedRoot,
      env,
      encoding: 'utf8',
    });
    for (const cmd of ['init', 'doctor', 'analyze', 'task', 'diff', 'verify', 'serve', 'connect']) {
      assert.ok(helpOut.includes(cmd), `--help output missing subcommand "${cmd}"`);
    }

    // 2. Local-first offline subcommands
    const initJson = JSON.parse(
      execFileSync(process.execPath, [isolatedCli, 'init', '--dir', workspaceDir, '--json'], {
        cwd: isolatedRoot,
        env,
        encoding: 'utf8',
      })
    );
    assert.equal(initJson.ok, true);
    assert.equal(initJson.config.policy.readOnly, true);
    assert.equal(initJson.config.policy.shellMode, 'disabled');

    const doctorJson = JSON.parse(
      execFileSync(process.execPath, [isolatedCli, 'doctor', '--dir', workspaceDir, '--json'], {
        cwd: isolatedRoot,
        env,
        encoding: 'utf8',
      })
    );
    assert.equal(doctorJson.ok, true);

    const analyzeJson = JSON.parse(
      execFileSync(process.execPath, [isolatedCli, 'analyze', '--dir', workspaceDir, '--json'], {
        cwd: isolatedRoot,
        env,
        encoding: 'utf8',
      })
    );
    assert.equal(analyzeJson.workspaceName, 'sample-repo');
    assert.ok(analyzeJson.stats.totalFiles >= 2);

    const taskRunJson = JSON.parse(
      execFileSync(
        process.execPath,
        [isolatedCli, 'task', 'run', 'Update app greeting', '--dir', workspaceDir, '--json'],
        { cwd: isolatedRoot, env, encoding: 'utf8' }
      )
    );
    assert.equal(taskRunJson.status, 'awaiting_approval');

    const taskListJson = JSON.parse(
      execFileSync(process.execPath, [isolatedCli, 'task', 'list', '--dir', workspaceDir, '--json'], {
        cwd: isolatedRoot,
        env,
        encoding: 'utf8',
      })
    );
    assert.equal(taskListJson.count, 1);

    // 3. Default Read-Only MCP server check (must block write_file)
    const roPort = await getFreePort();
    const roToken = 'gp_tok_verify_ro_123456';
    const roChild = spawn(
      process.execPath,
      [
        isolatedCli,
        'serve',
        '--dir',
        workspaceDir,
        '--port',
        String(roPort),
        '--no-tunnel',
        '--ephemeral-oauth',
        '--token',
        roToken,
      ],
      { cwd: isolatedRoot, env, stdio: 'pipe' }
    );

    try {
      const health = await waitForHealth(`http://127.0.0.1:${roPort}/health`);
      assert.equal(health.ok, true);
      assert.equal(health.readOnly, true);

      const roWriteRes = await fetch(`http://127.0.0.1:${roPort}/mcp`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${roToken}`,
        },
        body: JSON.stringify({
          jsonrpc: '2.0',
          id: 1,
          method: 'tools/call',
          params: {
            name: 'write_file',
            arguments: { path: 'blocked.txt', content: 'should fail' },
          },
        }),
      });
      const roWriteJson = (await roWriteRes.json()) as { result: { isError: boolean } };
      assert.equal(roWriteJson.result.isError, true, 'Default read-only serve must block write_file');
      assert.equal(fs.existsSync(path.join(workspaceDir, 'blocked.txt')), false);
    } finally {
      await stopChild(roChild);
    }

    // 4. Explicit --allow-write MCP server check (write + revision conflict)
    const rwPort = await getFreePort();
    const rwToken = 'gp_tok_verify_rw_123456';
    const rwChild = spawn(
      process.execPath,
      [
        isolatedCli,
        'serve',
        '--dir',
        workspaceDir,
        '--port',
        String(rwPort),
        '--no-tunnel',
        '--ephemeral-oauth',
        '--allow-write',
        '--token',
        rwToken,
      ],
      { cwd: isolatedRoot, env, stdio: 'pipe' }
    );

    try {
      const health = await waitForHealth(`http://127.0.0.1:${rwPort}/health`);
      assert.equal(health.readOnly, false);

      const readRes = await fetch(`http://127.0.0.1:${rwPort}/mcp`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${rwToken}` },
        body: JSON.stringify({
          jsonrpc: '2.0',
          id: 1,
          method: 'tools/call',
          params: { name: 'read_file', arguments: { path: 'src/app.ts' } },
        }),
      });
      const readData = JSON.parse(
        ((await readRes.json()) as { result: { content: Array<{ text: string }> } }).result.content[0].text
      );
      assert.ok(typeof readData.revision === 'string' && readData.revision.startsWith('rev_'));

      // Conflict with stale revision must fail cleanly
      const conflictRes = await fetch(`http://127.0.0.1:${rwPort}/mcp`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${rwToken}` },
        body: JSON.stringify({
          jsonrpc: '2.0',
          id: 2,
          method: 'tools/call',
          params: {
            name: 'write_file',
            arguments: {
              path: 'src/app.ts',
              content: 'export const greeting = "conflict";\n',
              expectedRevision: 'rev_stale0000000000',
            },
          },
        }),
      });
      const conflictJson = (await conflictRes.json()) as {
        result: { isError: boolean; content: Array<{ text: string }> };
      };
      assert.equal(conflictJson.result.isError, true);
      assert.ok(conflictJson.result.content[0].text.includes('REVISION_CONFLICT'));
    } finally {
      await stopChild(rwChild);
    }

    console.log(
      `[verify:cli] Standalone zero-dependency artifact verified successfully in isolated dir (${isolatedRoot}).`
    );
  } finally {
    fs.rmSync(isolatedRoot, { recursive: true, force: true });
  }
}

verifyArtifact().catch((err) => {
  console.error('[verify:cli] Verification failed:', err instanceof Error ? err.message : String(err));
  process.exit(1);
});
