import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import { applyPatchEdits, computeUnifiedDiff } from '../src/server/diffUtil.ts';
import {
  DEFAULT_LOCAL_CLI_POLICY,
  DEFAULT_SECURITY_POLICY,
  isToolBlockedByPolicy,
  mergeTightenedPolicy,
  validateToolArguments,
  VersionedPolicyContext,
} from '../src/core/policy.ts';
import { redactSecretStrings, sanitizeAuditLog } from '../src/core/redaction.ts';
import {
  computeFileRevision,
  RevisionConflictError,
  WorkspaceLockCoordinator,
  WorkspaceLockTimeoutError,
} from '../src/core/workspaceLock.ts';
import { FileOAuthStore } from '../src/core/oauthStore.ts';
import { McpOAuthEngine, validateOAuthScope } from '../src/core/oauthCore.ts';
import { readJsonWithRecovery, writePrivateJsonAtomic } from '../src/core/storage.ts';
import { initProjectWorkspace } from '../src/cli/projectConfig.ts';
import { analyzeWorkspace } from '../src/cli/contextEngine.ts';
import { LocalTaskEngine } from '../src/cli/taskEngine.ts';
import { createPkcePair } from './helpers.ts';

test('diffUtil preserves CRLF endings and rejects ambiguous edits', () => {
  const original = 'line1\r\nvalue = 1\r\nline3\r\n';
  const patched = applyPatchEdits(original, [{ oldText: 'value = 1', newText: 'value = 2' }]);
  assert.equal(patched.appliedCount, 1);
  assert.equal(patched.content, 'line1\r\nvalue = 2\r\nline3\r\n');

  const diff = computeUnifiedDiff('a.txt', original, patched.content, 'patch');
  assert.equal(diff.additions, 1);
  assert.equal(diff.deletions, 1);

  assert.throws(() => {
    applyPatchEdits('dup\ndup\n', [{ oldText: 'dup', newText: 'x' }]);
  }, /ambiguous/i);
});

test('policy engine enforces global default read-only for CLI, ceiling tightening, and -32602 validation', () => {
  assert.equal(DEFAULT_LOCAL_CLI_POLICY.readOnly, true);
  assert.equal(DEFAULT_LOCAL_CLI_POLICY.shellMode, 'disabled');
  assert.ok(isToolBlockedByPolicy('write_file', { path: 'a.ts', content: 'x' }, DEFAULT_LOCAL_CLI_POLICY));
  assert.ok(isToolBlockedByPolicy('run_command', { command: 'ls' }, DEFAULT_LOCAL_CLI_POLICY));

  const ceiling = {
    readOnly: true,
    maxShellMode: 'allowlist' as const,
    allowUrlToken: false,
    baseDeniedPaths: ['.env'],
    allowedCommands: ['node', 'npm'],
    maxCommandTimeoutMs: 15_000,
    maxOutputBytes: 16_384,
  };
  const tightened = mergeTightenedPolicy(
    ceiling,
    {
      readOnly: false,
      shellMode: 'unrestricted',
      allowUrlToken: true,
      allowedCommands: ['node', 'rm'],
      maxCommandTimeoutMs: 90_000,
    },
    DEFAULT_LOCAL_CLI_POLICY
  );
  assert.equal(tightened.readOnly, true);
  assert.equal(tightened.shellMode, 'allowlist');
  assert.equal(tightened.allowUrlToken, false);
  assert.deepEqual(tightened.allowedCommands, ['node']);
  assert.equal(tightened.maxCommandTimeoutMs, 15_000);

  const ctx = new VersionedPolicyContext(DEFAULT_SECURITY_POLICY);
  assert.equal(ctx.getVersion(), 1);
  ctx.applyPatch({ readOnly: true });
  assert.equal(ctx.getVersion(), 2);
  assert.equal(ctx.getPolicy().readOnly, true);

  const badRead = validateToolArguments('read_file', { path: '' });
  assert.equal(badRead.ok, false);
  if (!badRead.ok) assert.equal(badRead.code, -32602);

  const badPatch = validateToolArguments('apply_patch', { path: 'a.ts', edits: [] });
  assert.equal(badPatch.ok, false);
  if (!badPatch.ok) assert.equal(badPatch.code, -32602);

  const goodWrite = validateToolArguments('write_file', {
    path: 'a.ts',
    content: 'ok',
    expectedRevision: 'rev_1234567890abcdef',
  });
  assert.equal(goodWrite.ok, true);
});

test('redaction pipeline masks secrets, classifies sensitivity, and strips raw write_file body', () => {
  const sampleSecret = 'Authorization: Bearer gp_tok_SUPERSECRETVALUE1234567890 and sk-proj-ABCDEF12345678901234567890';
  const masked = redactSecretStrings(sampleSecret);
  assert.ok(masked.count >= 2);
  assert.ok(!masked.text.includes('gp_tok_SUPERSECRETVALUE1234567890'));
  assert.ok(!masked.text.includes('sk-proj-ABCDEF12345678901234567890'));

  const sanitized = sanitizeAuditLog({
    id: 'log-1',
    timestamp: new Date().toISOString(),
    source: 'mcp-http',
    target: 'local-agent',
    method: 'tools/call',
    toolName: 'write_file',
    arguments: {
      path: '.env.local',
      content: 'API_KEY=sk-test-123456789012345678901234567890\nSECRET=topsecret',
    },
    status: 'ok',
    durationMs: 12,
    resultPreview: 'Wrote .env.local with Bearer gp_tok_SECRET1234567890',
    fullResult: { token: 'sk-test-123456789012345678901234567890' },
  });

  assert.equal(sanitized.sensitivity, 'restricted');
  assert.ok((sanitized.redactedFields || 0) >= 1);
  const serialized = JSON.stringify(sanitized);
  assert.ok(!serialized.includes('sk-test-123456789012345678901234567890'));
  assert.ok(!serialized.includes('gp_tok_SECRET1234567890'));
  assert.ok(!serialized.includes('topsecret'));
});

test('WorkspaceLockCoordinator runs reads concurrently, serializes writes FIFO, and enforces timeout', async () => {
  const lock = new WorkspaceLockCoordinator({ defaultWaitTimeoutMs: 500 });
  const order: string[] = [];

  // Concurrent reads overlap
  let peakReaders = 0;
  await Promise.all([
    lock.runRead('read_file', async () => {
      peakReaders = Math.max(peakReaders, lock.getStatus().activeReaders);
      await new Promise((r) => setTimeout(r, 40));
    }),
    lock.runRead('read_file', async () => {
      peakReaders = Math.max(peakReaders, lock.getStatus().activeReaders);
      await new Promise((r) => setTimeout(r, 40));
    }),
  ]);
  assert.equal(peakReaders, 2);

  // Writes serialize strictly in FIFO order
  let inWrite = false;
  await Promise.all([
    lock.runWrite('write_file', 'a.ts', async () => {
      assert.equal(inWrite, false);
      inWrite = true;
      order.push('w1-start');
      await new Promise((r) => setTimeout(r, 50));
      order.push('w1-end');
      inWrite = false;
    }),
    lock.runWrite('apply_patch', 'a.ts', async () => {
      assert.equal(inWrite, false);
      inWrite = true;
      order.push('w2-start');
      await new Promise((r) => setTimeout(r, 20));
      order.push('w2-end');
      inWrite = false;
    }),
  ]);
  assert.deepEqual(order, ['w1-start', 'w1-end', 'w2-start', 'w2-end']);

  // Lock timeout triggers WorkspaceLockTimeoutError
  const holder = lock.runWrite('write_file', 'slow.ts', () => new Promise((r) => setTimeout(r, 180)));
  await assert.rejects(
    () => lock.runWrite('write_file', 'slow.ts', () => 'nope', 40),
    (err) => err instanceof WorkspaceLockTimeoutError
  );
  await holder;

  // RevisionConflictError records lastConflict
  await assert.rejects(
    () =>
      lock.runWrite('write_file', 'conflict.ts', () => {
        throw new RevisionConflictError('conflict.ts', computeFileRevision('a'), computeFileRevision('b'));
      }),
    (err) => err instanceof RevisionConflictError
  );
  assert.equal(lock.getStatus().lastConflict?.path, 'conflict.ts');
});

test('OAuth 2.1 strict scope whitelist, redirect_uri enforcement, and FileOAuthStore corruption recovery', () => {
  assert.equal(validateOAuthScope('mcp:tools mcp:read').ok, true);
  assert.equal(validateOAuthScope('mcp:tools admin:root').ok, false);

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'gp-oauth-unit-'));
  const storePath = path.join(tmpDir, 'oauth-state.json');

  try {
    // Corruption recovery backs up invalid file
    fs.writeFileSync(storePath, '{corrupted json!!!', 'utf8');
    const recovery = readJsonWithRecovery(storePath);
    assert.equal(recovery.recoveredFromCorruption, true);
    assert.ok(recovery.backupPath && fs.existsSync(recovery.backupPath));

    // Strict OAuth flow with FileOAuthStore persistence
    const engine1 = new McpOAuthEngine({ store: new FileOAuthStore(storePath) });
    const reg = engine1.registerClient({
      client_name: 'Unit Client',
      redirect_uris: ['https://gemini.google.com/callback'],
    });
    assert.equal(reg.status, 201);
    const { client_id: clientId } = JSON.parse(reg.body) as { client_id: string };

    // Unknown scope must be rejected
    const { verifier, challenge } = createPkcePair();
    const badScopeRes = engine1.handleAuthorizeGet(
      {
        response_type: 'code',
        client_id: clientId,
        redirect_uri: 'https://gemini.google.com/callback',
        code_challenge: challenge,
        code_challenge_method: 'S256',
        scope: 'mcp:tools superuser:all',
      },
      'https://example.test',
      {
        serviceTitle: 'Test',
        workspaceLabel: 'ws',
        policySummary: 'ro',
        secretLabel: 'code',
        secretHint: 'hint',
      }
    );
    assert.equal(badScopeRes.status, 302);
    assert.ok(badScopeRes.headers.Location.includes('error=invalid_scope'));

    // Valid authorize GET -> POST
    const okGet = engine1.handleAuthorizeGet(
      {
        response_type: 'code',
        client_id: clientId,
        redirect_uri: 'https://gemini.google.com/callback',
        code_challenge: challenge,
        code_challenge_method: 'S256',
        scope: 'mcp:tools',
        state: 'xyz',
      },
      'https://example.test',
      {
        serviceTitle: 'Test',
        workspaceLabel: 'ws',
        policySummary: 'ro',
        secretLabel: 'code',
        secretHint: 'hint',
      }
    );
    assert.equal(okGet.status, 200);
    const csrfMatch = okGet.body.match(/name="csrf_token" value="([^"]+)"/);
    assert.ok(csrfMatch);

    const postRes = engine1.handleAuthorizePost(
      {
        csrf_token: csrfMatch[1],
        decision: 'approve',
        approval_secret: 'secret123',
      },
      '127.0.0.1',
      (s) => s === 'secret123',
      {
        serviceTitle: 'Test',
        workspaceLabel: 'ws',
        policySummary: 'ro',
        secretLabel: 'code',
        secretHint: 'hint',
      }
    );
    assert.equal(postRes.status, 302);
    const redirectUrl = new URL(postRes.headers.Location);
    const code = redirectUrl.searchParams.get('code')!;
    assert.ok(code);

    // Missing redirect_uri on /oauth/token must be rejected (OAuth 2.1 strict)
    const missingRedirect = engine1.handleTokenPost(
      {
        grant_type: 'authorization_code',
        client_id: clientId,
        code,
        code_verifier: verifier,
      },
      undefined,
      'https://example.test'
    );
    assert.equal(missingRedirect.status, 400);
    assert.ok(missingRedirect.body.includes('redirect_uri'));

    // Re-issue code and complete valid token exchange
    const okGet2 = engine1.handleAuthorizeGet(
      {
        response_type: 'code',
        client_id: clientId,
        redirect_uri: 'https://gemini.google.com/callback',
        code_challenge: challenge,
        code_challenge_method: 'S256',
        scope: 'mcp:tools',
      },
      'https://example.test',
      {
        serviceTitle: 'Test',
        workspaceLabel: 'ws',
        policySummary: 'ro',
        secretLabel: 'code',
        secretHint: 'hint',
      }
    );
    const csrf2 = okGet2.body.match(/name="csrf_token" value="([^"]+)"/)![1];
    const post2 = engine1.handleAuthorizePost(
      { csrf_token: csrf2, decision: 'approve', approval_secret: 'secret123' },
      '127.0.0.1',
      (s) => s === 'secret123',
      {
        serviceTitle: 'Test',
        workspaceLabel: 'ws',
        policySummary: 'ro',
        secretLabel: 'code',
        secretHint: 'hint',
      }
    );
    const code2 = new URL(post2.headers.Location).searchParams.get('code')!;
    const tokRes = engine1.handleTokenPost(
      {
        grant_type: 'authorization_code',
        client_id: clientId,
        code: code2,
        code_verifier: verifier,
        redirect_uri: 'https://gemini.google.com/callback',
      },
      undefined,
      'https://example.test'
    );
    assert.equal(tokRes.status, 200);
    const { access_token: accessToken } = JSON.parse(tokRes.body) as { access_token: string };

    // New engine instance restores token from FileOAuthStore
    const engine2 = new McpOAuthEngine({ store: new FileOAuthStore(storePath) });
    assert.equal(engine2.verifyAccessToken(accessToken), true);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('LocalTaskEngine & ContextEngine persist tasks atomically and respect default read-only', async () => {
  const wsDir = fs.mkdtempSync(path.join(os.tmpdir(), 'gp-task-unit-'));
  try {
    fs.mkdirSync(path.join(wsDir, 'src'), { recursive: true });
    fs.writeFileSync(
      path.join(wsDir, 'package.json'),
      JSON.stringify({ name: 'demo-app', scripts: { test: 'node -e "process.exit(0)"' } }),
      'utf8'
    );
    fs.writeFileSync(path.join(wsDir, 'src', 'auth.ts'), 'export const auth = true;\n', 'utf8');

    const init = initProjectWorkspace(wsDir);
    assert.equal(init.created, true);
    assert.equal(init.config.policy.readOnly, true);

    const analysis = analyzeWorkspace(wsDir, DEFAULT_LOCAL_CLI_POLICY);
    assert.ok(analysis.detectedStacks.includes('Node.js / JavaScript'));
    assert.equal(analysis.verifyCommands.length, 1);

    const engine = new LocalTaskEngine(wsDir);
    const task = await engine.createAndPlanTask('Refactor auth module', DEFAULT_LOCAL_CLI_POLICY);
    assert.equal(task.status, 'awaiting_approval');
    assert.ok(task.suggestedFiles.includes('src/auth.ts'));
    assert.equal(engine.listTasks().length, 1);

    const resumed = engine.resumeTask(task.id, {
      ...DEFAULT_LOCAL_CLI_POLICY,
      readOnly: false,
      shellMode: 'allowlist',
    });
    assert.equal(resumed.status, 'running');
    assert.ok(resumed.checkpoints.length >= 3);

    // Atomic JSON write sanity check
    const customPath = path.join(wsDir, '.geminipro', 'extra.json');
    writePrivateJsonAtomic(customPath, { ok: true });
    assert.deepEqual(readJsonWithRecovery(customPath).data, { ok: true });
  } finally {
    fs.rmSync(wsDir, { recursive: true, force: true });
  }
});
