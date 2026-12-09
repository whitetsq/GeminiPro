import fs from 'node:fs';
import path from 'node:path';
import { execFile, execFileSync, spawn } from 'node:child_process';
import type { FileDiffPayload, SecurityPolicy } from '../shared/types.ts';
import {
  ALLOWED_CMD_NAME_RE,
  isToolBlockedByPolicy,
  matchesDeniedPattern,
  validateToolArguments,
  VersionedPolicyContext,
} from '../core/policy.ts';
import {
  computeFileRevision,
  RevisionConflictError,
  WorkspaceLockCoordinator,
} from '../core/workspaceLock.ts';
import { applyPatchEdits, computeUnifiedDiff, type PatchEdit } from '../server/diffUtil.ts';

export const IGNORED_DIRS = new Set([
  'node_modules',
  '.git',
  'dist',
  'build',
  '.next',
  '.venv',
  'venv',
  '__pycache__',
  'target',
  '.turbo',
  '.cache',
]);

export const SAFE_ENV_KEYS = [
  'PATH',
  'Path',
  'HOME',
  'USERPROFILE',
  'HOMEDRIVE',
  'HOMEPATH',
  'SYSTEMROOT',
  'SystemRoot',
  'COMSPEC',
  'ComSpec',
  'WINDIR',
  'TEMP',
  'TMP',
  'TMPDIR',
  'LANG',
  'LC_ALL',
  'TERM',
  'SHELL',
  'USER',
  'USERNAME',
  'LOGNAME',
  'PATHEXT',
  'NODE_ENV',
  'NODE_OPTIONS',
  'VIRTUAL_ENV',
  'CONDA_PREFIX',
  'CARGO_HOME',
  'RUSTUP_HOME',
  'GOPATH',
  'GOROOT',
  'JAVA_HOME',
  'PYTHONPATH',
];

const WINDOWS_RESERVED_RE = /^(con|prn|aux|nul|com[1-9]|lpt[1-9])(\.|$)/i;

export function buildSafeChildEnv(): Record<string, string> {
  const out: Record<string, string> = {};
  for (const key of SAFE_ENV_KEYS) {
    const val = process.env[key];
    if (val !== undefined) out[key] = val;
  }
  out.CI = 'true';
  return out;
}

export function resolveSafePath(
  workspaceRoot: string,
  relPath: string,
  deniedPaths: string[]
): { full: string; rel: string } {
  const rootReal = fs.realpathSync(workspaceRoot);
  const raw = String(relPath || '.');
  if (raw.includes('\u0000')) {
    throw new Error('Invalid path: NUL byte is not allowed.');
  }

  const candidate = path.resolve(rootReal, raw);
  if (candidate !== rootReal && !candidate.startsWith(rootReal + path.sep)) {
    throw new Error(`Path "${relPath}" escapes the authorized workspace root.`);
  }

  const normalizedRel = path.relative(rootReal, candidate).replace(/\\/g, '/') || '.';
  if (normalizedRel !== '.') {
    const segments = normalizedRel.split('/');
    for (const seg of segments) {
      if (WINDOWS_RESERVED_RE.test(seg)) {
        throw new Error(`Path "${normalizedRel}" contains a reserved device name.`);
      }
    }
    if (matchesDeniedPattern(normalizedRel, deniedPaths)) {
      throw new Error(`Access denied by security policy for path "${normalizedRel}".`);
    }
  }

  // Walk every existing path segment from root to leaf and reject symlinks escaping workspace
  let cursor = rootReal;
  const parts = normalizedRel === '.' ? [] : normalizedRel.split('/');
  for (let i = 0; i < parts.length; i++) {
    cursor = path.join(cursor, parts[i]);
    let lst: fs.Stats | null = null;
    try {
      lst = fs.lstatSync(cursor);
    } catch {
      lst = null;
    }
    if (!lst) {
      // Remaining segments do not exist yet (e.g., new file to write)
      break;
    }
    if (lst.isSymbolicLink()) {
      let targetReal: string;
      try {
        targetReal = fs.realpathSync(cursor);
      } catch {
        throw new Error(`Refusing to follow dangling symbolic link "${normalizedRel}".`);
      }
      if (targetReal !== rootReal && !targetReal.startsWith(rootReal + path.sep)) {
        throw new Error(`Symbolic link "${normalizedRel}" points outside the workspace root.`);
      }
      const targetRel = path.relative(rootReal, targetReal).replace(/\\/g, '/');
      if (targetRel && matchesDeniedPattern(targetRel, deniedPaths)) {
        throw new Error(`Symbolic link target "${targetRel}" is blocked by security policy.`);
      }
    }
  }

  return { full: candidate, rel: normalizedRel };
}

export interface WalkEntry {
  path: string;
  type: 'file' | 'dir';
  size?: number;
}

export function walkFiles(
  workspaceRoot: string,
  startDir: string,
  maxDepth: number,
  deniedPaths: string[],
  maxEntries = 1000
): WalkEntry[] {
  const results: WalkEntry[] = [];
  const rootReal = fs.realpathSync(workspaceRoot);

  function visit(dirFull: string, depth: number) {
    if (depth > maxDepth || results.length >= maxEntries) return;
    let dirents: fs.Dirent[];
    try {
      dirents = fs.readdirSync(dirFull, { withFileTypes: true });
    } catch {
      return;
    }
    dirents.sort((a, b) => a.name.localeCompare(b.name));

    for (const d of dirents) {
      if (results.length >= maxEntries) break;
      if (d.isSymbolicLink()) continue;
      if (d.isDirectory() && IGNORED_DIRS.has(d.name)) continue;

      const full = path.join(dirFull, d.name);
      const rel = path.relative(rootReal, full).replace(/\\/g, '/');
      if (matchesDeniedPattern(rel, deniedPaths)) continue;

      if (d.isDirectory()) {
        results.push({ path: rel, type: 'dir' });
        if (depth < maxDepth) {
          visit(full, depth + 1);
        }
      } else if (d.isFile()) {
        let size: number | undefined;
        try {
          size = fs.statSync(full).size;
        } catch {
          size = undefined;
        }
        results.push({ path: rel, type: 'file', size });
      }
    }
  }

  visit(startDir, 1);
  return results;
}

export function getGitBranch(workspaceRoot: string): string {
  try {
    const out = execFileSync('git', ['rev-parse', '--abbrev-ref', 'HEAD'], {
      cwd: workspaceRoot,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'ignore'],
      timeout: 5000,
    }).trim();
    return out || 'not-a-git-repo';
  } catch {
    return 'not-a-git-repo';
  }
}

export function parseGitPorcelainPath(rawPath: string): string[] {
  const trimmed = rawPath.trim();
  const unquote = (s: string) => {
    const t = s.trim();
    if (t.startsWith('"') && t.endsWith('"')) {
      try {
        return JSON.parse(t);
      } catch {
        return t.slice(1, -1);
      }
    }
    return t;
  };
  if (trimmed.includes(' -> ')) {
    return trimmed.split(' -> ').map(unquote);
  }
  return [unquote(trimmed)];
}

export function getSafeGitStatus(workspaceRoot: string, deniedPaths: string[]): {
  isGitRepo: boolean;
  branch: string;
  entries: Array<{ status: string; path: string }>;
  redactedCount: number;
} {
  try {
    const branch = getGitBranch(workspaceRoot);
    if (branch === 'not-a-git-repo') {
      return { isGitRepo: false, branch, entries: [], redactedCount: 0 };
    }
    const raw = execFileSync(
      'git',
      ['-c', 'status.renames=copies', 'status', '--porcelain=v1', '-uall'],
      {
        cwd: workspaceRoot,
        encoding: 'utf8',
        stdio: ['ignore', 'pipe', 'ignore'],
        timeout: 10_000,
      }
    );
    const entries: Array<{ status: string; path: string }> = [];
    let redactedCount = 0;

    for (const line of raw.split(/\r?\n/)) {
      if (!line || line.length < 4) continue;
      const status = line.slice(0, 2);
      const rest = line.slice(3);
      const candidatePaths = parseGitPorcelainPath(rest);
      const blocked = candidatePaths.some((p) => matchesDeniedPattern(p, deniedPaths));
      if (blocked) {
        redactedCount += 1;
        continue;
      }
      entries.push({ status: status.trim() || '??', path: rest });
    }
    return { isGitRepo: true, branch, entries, redactedCount };
  } catch {
    return { isGitRepo: false, branch: 'not-a-git-repo', entries: [], redactedCount: 0 };
  }
}

function unquoteGitHeaderPath(raw: string): string {
  const cleaned = raw.trim().replace(/^[ab]\//, '');
  if (cleaned.startsWith('"') && cleaned.endsWith('"')) {
    try {
      return JSON.parse(cleaned).replace(/^[ab]\//, '');
    } catch {
      return cleaned.slice(1, -1).replace(/^[ab]\//, '');
    }
  }
  return cleaned;
}

export function filterGitDiffByDeniedPaths(diffText: string, deniedPaths: string[]): {
  diff: string;
  redactedFiles: number;
} {
  if (!diffText.trim()) return { diff: '', redactedFiles: 0 };
  const chunks = diffText.split(/(?=^diff --git )/m);
  const kept: string[] = [];
  let redactedFiles = 0;

  for (const chunk of chunks) {
    if (!chunk.trim()) continue;
    const pathsToCheck: string[] = [];
    const headerMatch = chunk.match(/^diff --git (.+?) (.+?)$/m);
    if (headerMatch) {
      pathsToCheck.push(unquoteGitHeaderPath(headerMatch[1]), unquoteGitHeaderPath(headerMatch[2]));
    }
    for (const line of chunk.split(/\r?\n/).slice(0, 12)) {
      const m = line.match(/^(?:rename from|rename to|copy from|copy to|--- a\/|\+\+\+ b\/)(.+)$/);
      if (m) pathsToCheck.push(unquoteGitHeaderPath(m[1]));
    }

    if (pathsToCheck.some((p) => matchesDeniedPattern(p, deniedPaths))) {
      redactedFiles += 1;
      kept.push('[REDACTED DIFF: matches deniedPaths security policy]\n');
    } else {
      kept.push(chunk);
    }
  }

  return { diff: kept.join(''), redactedFiles };
}

export function getSafeGitDiff(
  workspaceRoot: string,
  deniedPaths: string[],
  options?: { path?: string; staged?: boolean }
): { diff: string; redactedFiles: number; empty: boolean } {
  const gitArgs = [
    '-c',
    'diff.renames=copies',
    'diff',
    '--find-renames',
    '--find-copies',
    '--find-copies-harder',
  ];
  if (options?.staged) {
    gitArgs.push('--cached');
  }
  if (options?.path) {
    const { rel } = resolveSafePath(workspaceRoot, options.path, deniedPaths);
    gitArgs.push('--', rel);
  }

  const raw = execFileSync('git', ['--literal-pathspecs', ...gitArgs], {
    cwd: workspaceRoot,
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'pipe'],
    timeout: 15_000,
    maxBuffer: 2 * 1024 * 1024,
  });

  const filtered = filterGitDiffByDeniedPaths(raw, deniedPaths);
  return {
    diff: filtered.diff,
    redactedFiles: filtered.redactedFiles,
    empty: !filtered.diff.trim(),
  };
}

export function tokenizeShellCommand(command: string): string[] {
  const tokens: string[] = [];
  let current = '';
  let quote: '"' | "'" | null = null;
  let escape = false;

  for (let i = 0; i < command.length; i++) {
    const ch = command[i];
    if (escape) {
      current += ch;
      escape = false;
      continue;
    }
    if (ch === '\\' && quote !== "'") {
      escape = true;
      continue;
    }
    if (quote) {
      if (ch === quote) {
        quote = null;
      } else {
        current += ch;
      }
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
      continue;
    }
    if (/\s/.test(ch)) {
      if (current.length > 0) {
        tokens.push(current);
        current = '';
      }
      continue;
    }
    current += ch;
  }

  if (quote) {
    throw new Error('Unterminated quote in command string.');
  }
  if (current.length > 0) {
    tokens.push(current);
  }
  return tokens;
}

const SHELL_METACHARS_RE = /[|&;<>`\r\n]|\$\(/;

export interface CommandExecutionResult {
  command: string;
  exitCode: number | null;
  timedOut: boolean;
  stdout: string;
  stderr: string;
  truncated: boolean;
  durationMs: number;
}

export async function runCommandSafe(
  workspaceRoot: string,
  command: string,
  policy: SecurityPolicy,
  requestedTimeoutMs?: number
): Promise<CommandExecutionResult> {
  if (policy.shellMode === 'disabled') {
    throw new Error(
      'Local CLI command execution is currently disabled. Pass --allowlist-cli or --allow-all-cli to enable commands.'
    );
  }

  const trimmed = String(command || '').trim();
  if (!trimmed) {
    throw new Error('Command cannot be empty.');
  }

  const timeoutMs = Math.min(
    policy.maxCommandTimeoutMs || 60_000,
    Math.max(100, requestedTimeoutMs || policy.maxCommandTimeoutMs || 60_000)
  );
  const maxOutputBytes = Math.max(4_096, policy.maxOutputBytes || 65_536);
  const safeEnv = buildSafeChildEnv();
  const startedAt = Date.now();

  if (policy.shellMode === 'allowlist') {
    if (SHELL_METACHARS_RE.test(trimmed)) {
      throw new Error(
        'Shell operators (|, &, ;, >, <, `, $(), subshells) are blocked in allowlist mode. Run a single allowed executable or switch to unrestricted mode.'
      );
    }
    const tokens = tokenizeShellCommand(trimmed);
    if (tokens.length === 0) {
      throw new Error('Command cannot be empty.');
    }
    const executable = tokens[0];
    if (!ALLOWED_CMD_NAME_RE.test(executable)) {
      throw new Error(`Invalid executable name "${executable}" in allowlist mode.`);
    }
    const allowSet = new Set(policy.allowedCommands);
    if (!allowSet.has(executable)) {
      throw new Error(
        `Command "${executable}" is not in allowedCommands (${policy.allowedCommands.join(', ')}).`
      );
    }

    // Resolve Windows .cmd / .bat shims safely without shell:true when needed
    let spawnBin = executable;
    let spawnArgs = tokens.slice(1);
    if (process.platform === 'win32' && ['npm', 'npx', 'pnpm', 'yarn', 'tsc'].includes(executable)) {
      spawnBin = process.env.ComSpec || 'cmd.exe';
      spawnArgs = ['/d', '/s', '/c', `${executable}.cmd`, ...tokens.slice(1)];
    }

    return await execChildWithCap(spawnBin, spawnArgs, {
      cwd: workspaceRoot,
      env: safeEnv,
      timeoutMs,
      maxOutputBytes,
      command: trimmed,
      startedAt,
      useShell: false,
    });
  }

  // Unrestricted local CLI mode (still strictly scrubbed env + workspace cwd + timeout + output cap)
  const shellBin =
    process.platform === 'win32' ? process.env.ComSpec || 'cmd.exe' : '/bin/sh';
  const shellArgs =
    process.platform === 'win32' ? ['/d', '/s', '/c', trimmed] : ['-c', trimmed];

  return await execChildWithCap(shellBin, shellArgs, {
    cwd: workspaceRoot,
    env: safeEnv,
    timeoutMs,
    maxOutputBytes,
    command: trimmed,
    startedAt,
    useShell: false,
  });
}

function killProcessTree(pid: number | undefined): void {
  if (!pid) return;
  try {
    if (process.platform === 'win32') {
      execFile('taskkill', ['/pid', String(pid), '/T', '/F'], () => {});
    } else {
      try {
        process.kill(-pid, 'SIGKILL');
      } catch {
        process.kill(pid, 'SIGKILL');
      }
    }
  } catch {
    // ignore already-exited process
  }
}

function execChildWithCap(
  bin: string,
  args: string[],
  opts: {
    cwd: string;
    env: Record<string, string>;
    timeoutMs: number;
    maxOutputBytes: number;
    command: string;
    startedAt: number;
    useShell: boolean;
  }
): Promise<CommandExecutionResult> {
  return new Promise((resolve, reject) => {
    const child = spawn(bin, args, {
      cwd: opts.cwd,
      env: opts.env,
      shell: opts.useShell,
      detached: process.platform !== 'win32',
      stdio: ['ignore', 'pipe', 'pipe'],
    });

    const stdoutChunks: Buffer[] = [];
    const stderrChunks: Buffer[] = [];
    let totalBytes = 0;
    let truncated = false;
    let timedOut = false;

    const timer = setTimeout(() => {
      timedOut = true;
      killProcessTree(child.pid);
    }, opts.timeoutMs);
    timer.unref?.();

    const append = (chunks: Buffer[], chunk: Buffer) => {
      if (totalBytes >= opts.maxOutputBytes) {
        truncated = true;
        return;
      }
      const remaining = opts.maxOutputBytes - totalBytes;
      if (chunk.length > remaining) {
        chunks.push(chunk.subarray(0, remaining));
        totalBytes += remaining;
        truncated = true;
      } else {
        chunks.push(chunk);
        totalBytes += chunk.length;
      }
    };

    child.stdout.on('data', (chunk: Buffer) => append(stdoutChunks, chunk));
    child.stderr.on('data', (chunk: Buffer) => append(stderrChunks, chunk));

    child.on('error', (err) => {
      clearTimeout(timer);
      reject(new Error(`Failed to execute command "${bin}": ${err.message}`));
    });

    child.on('close', (code) => {
      clearTimeout(timer);
      resolve({
        command: opts.command,
        exitCode: timedOut ? null : code,
        timedOut,
        stdout: Buffer.concat(stdoutChunks).toString('utf8'),
        stderr: Buffer.concat(stderrChunks).toString('utf8'),
        truncated,
        durationMs: Date.now() - opts.startedAt,
      });
    });
  });
}

export interface LocalToolExecutionOutput {
  result: unknown;
  diff?: FileDiffPayload;
  summary: string;
}

export interface LocalToolExecutorOptions {
  workspaceRoot: string;
  policyContext: VersionedPolicyContext;
  lockCoordinator: WorkspaceLockCoordinator;
}

export function createLocalToolExecutor(options: LocalToolExecutorOptions) {
  const { workspaceRoot, policyContext, lockCoordinator } = options;

  async function executeTool(
    toolName: string,
    rawArgs: Record<string, unknown> = {}
  ): Promise<LocalToolExecutionOutput> {
    const validation = validateToolArguments(toolName, rawArgs);
    if (!validation.ok) {
      const failure = validation as { ok: false; code: -32602; message: string };
      const err = new Error(failure.message) as Error & { rpcCode?: number };
      err.rpcCode = failure.code;
      throw err;
    }
    const args = (validation as { ok: true; args: Record<string, unknown> }).args;

    // Entry-gate policy check
    const entryPolicy = policyContext.getPolicy();
    const entryBlocked = isToolBlockedByPolicy(toolName, args, entryPolicy);
    if (entryBlocked) {
      throw new Error(entryBlocked);
    }

    return await lockCoordinator.runTool(toolName, args, async () => {
      // Execution-boundary policy re-check (prevents race with live policy updates)
      const policy = policyContext.getPolicy();
      const boundaryBlocked = isToolBlockedByPolicy(toolName, args, policy);
      if (boundaryBlocked) {
        throw new Error(boundaryBlocked);
      }

      switch (toolName) {
        case 'repo_overview': {
          const maxDepth = Math.min(5, Math.max(1, Number(args.maxDepth || 3)));
          const entries = walkFiles(workspaceRoot, workspaceRoot, maxDepth, policy.deniedPaths, 600);
          const langCounts: Record<string, number> = {};
          for (const e of entries) {
            if (e.type !== 'file') continue;
            const ext = path.extname(e.path).toLowerCase() || '(no-ext)';
            langCounts[ext] = (langCounts[ext] || 0) + 1;
          }
          const contextFiles: Record<string, string> = {};
          for (const name of ['AGENTS.md', 'README.md', 'package.json']) {
            try {
              const { full } = resolveSafePath(workspaceRoot, name, policy.deniedPaths);
              if (fs.existsSync(full) && fs.statSync(full).isFile()) {
                contextFiles[name] = fs.readFileSync(full, 'utf8').slice(0, 6000);
              }
            } catch {
              // ignore blocked or missing context files
            }
          }
          const branch = getGitBranch(workspaceRoot);
          return {
            result: {
              workspace: path.basename(workspaceRoot),
              branch,
              totalEntries: entries.length,
              languageCounts: langCounts,
              entries: entries.slice(0, 200),
              contextFiles,
            },
            summary: `Scanned ${entries.length} workspace entries on branch ${branch}`,
          };
        }

        case 'list_files': {
          const relPath = typeof args.path === 'string' && args.path.trim() ? args.path : '.';
          const maxDepth = Math.min(5, Math.max(1, Number(args.maxDepth || 2)));
          const { full, rel } = resolveSafePath(workspaceRoot, relPath, policy.deniedPaths);
          if (!fs.existsSync(full) || !fs.statSync(full).isDirectory()) {
            throw new Error(`Directory not found: "${rel}".`);
          }
          const entries = walkFiles(workspaceRoot, full, maxDepth, policy.deniedPaths, 500);
          return {
            result: { path: rel, count: entries.length, entries },
            summary: `Listed ${entries.length} entries in ${rel}`,
          };
        }

        case 'read_file': {
          const relPath = String(args.path);
          const { full, rel } = resolveSafePath(workspaceRoot, relPath, policy.deniedPaths);
          if (!fs.existsSync(full) || !fs.statSync(full).isFile()) {
            throw new Error(`File not found: "${rel}".`);
          }
          const buf = fs.readFileSync(full);
          if (buf.subarray(0, 8192).includes(0)) {
            throw new Error(`Refusing to read binary file "${rel}".`);
          }
          const text = buf.toString('utf8');
          const revision = computeFileRevision(buf);
          const lines = text.split(/\r?\n/);
          const startLine = Math.max(1, Number(args.startLine || 1));
          const endLine = Math.min(lines.length, Math.max(startLine, Number(args.endLine || startLine + 249)));
          const numbered = lines
            .slice(startLine - 1, endLine)
            .map((line, idx) => `${startLine + idx}: ${line}`)
            .join('\n');

          return {
            result: {
              path: rel,
              revision,
              totalLines: lines.length,
              startLine,
              endLine,
              content: numbered,
            },
            summary: `Read ${rel} (L${startLine}-L${endLine}, ${revision})`,
          };
        }

        case 'search_code': {
          const query = String(args.query);
          const isRegex = Boolean(args.isRegex);
          const relScope = typeof args.path === 'string' && args.path.trim() ? args.path : '.';
          const maxResults = Math.min(100, Math.max(1, Number(args.maxResults || 40)));
          const { full: scopeFull } = resolveSafePath(workspaceRoot, relScope, policy.deniedPaths);

          let matcher: RegExp;
          try {
            matcher = isRegex
              ? new RegExp(query, 'i')
              : new RegExp(query.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'), 'i');
          } catch (err) {
            throw new Error(`Invalid regex pattern: ${err instanceof Error ? err.message : String(err)}`);
          }

          const entries = walkFiles(workspaceRoot, scopeFull, 8, policy.deniedPaths, 2000);
          const matches: Array<{ path: string; line: number; text: string }> = [];

          for (const entry of entries) {
            if (matches.length >= maxResults) break;
            if (entry.type !== 'file') continue;
            if (entry.size !== undefined && entry.size > 512 * 1024) continue;
            try {
              const { full } = resolveSafePath(workspaceRoot, entry.path, policy.deniedPaths);
              const buf = fs.readFileSync(full);
              if (buf.subarray(0, 4096).includes(0)) continue;
              const lines = buf.toString('utf8').split(/\r?\n/);
              for (let i = 0; i < lines.length; i++) {
                if (matcher.test(lines[i])) {
                  matches.push({
                    path: entry.path,
                    line: i + 1,
                    text: lines[i].slice(0, 240),
                  });
                  if (matches.length >= maxResults) break;
                }
              }
            } catch {
              // skip unreadable files
            }
          }

          return {
            result: { query, count: matches.length, matches },
            summary: `Found ${matches.length} match(es) for "${query.slice(0, 32)}"`,
          };
        }

        case 'write_file': {
          const relPath = String(args.path);
          const content = String(args.content);
          const expectedRevision =
            typeof args.expectedRevision === 'string' ? args.expectedRevision : undefined;
          const { full, rel } = resolveSafePath(workspaceRoot, relPath, policy.deniedPaths);

          let before = '';
          if (fs.existsSync(full)) {
            if (!fs.statSync(full).isFile()) {
              throw new Error(`Target path "${rel}" is not a regular file.`);
            }
            const existingBuf = fs.readFileSync(full);
            const currentRev = computeFileRevision(existingBuf);
            if (expectedRevision && expectedRevision !== currentRev) {
              throw new RevisionConflictError(rel, expectedRevision, currentRev);
            }
            before = existingBuf.toString('utf8');
          } else if (expectedRevision) {
            throw new RevisionConflictError(rel, expectedRevision, 'missing');
          }

          fs.mkdirSync(path.dirname(full), { recursive: true });
          const tmpFile = `${full}.gp_tmp_${process.pid}_${Date.now()}`;
          fs.writeFileSync(tmpFile, content, 'utf8');
          fs.renameSync(tmpFile, full);

          const nextRevision = computeFileRevision(content);
          const diff = computeUnifiedDiff(rel, before, content, 'write');
          return {
            result: {
              path: rel,
              revision: nextRevision,
              bytesWritten: Buffer.byteLength(content, 'utf8'),
              additions: diff.additions,
              deletions: diff.deletions,
              unifiedDiff: diff.unifiedDiff,
            },
            diff,
            summary: `Wrote ${rel} (+${diff.additions}/-${diff.deletions}, ${nextRevision})`,
          };
        }

        case 'apply_patch': {
          const relPath = String(args.path);
          const edits = args.edits as PatchEdit[];
          const expectedRevision =
            typeof args.expectedRevision === 'string' ? args.expectedRevision : undefined;
          const { full, rel } = resolveSafePath(workspaceRoot, relPath, policy.deniedPaths);

          if (!fs.existsSync(full) || !fs.statSync(full).isFile()) {
            throw new Error(`File not found: "${rel}".`);
          }
          const existingBuf = fs.readFileSync(full);
          if (existingBuf.subarray(0, 8192).includes(0)) {
            throw new Error(`Refusing to patch binary file "${rel}".`);
          }
          const currentRev = computeFileRevision(existingBuf);
          if (expectedRevision && expectedRevision !== currentRev) {
            throw new RevisionConflictError(rel, expectedRevision, currentRev);
          }

          const before = existingBuf.toString('utf8');
          const { content: after, appliedCount } = applyPatchEdits(before, edits);

          const tmpFile = `${full}.gp_tmp_${process.pid}_${Date.now()}`;
          fs.writeFileSync(tmpFile, after, 'utf8');
          fs.renameSync(tmpFile, full);

          const nextRevision = computeFileRevision(after);
          const diff = computeUnifiedDiff(rel, before, after, 'patch');
          return {
            result: {
              path: rel,
              revision: nextRevision,
              appliedCount,
              additions: diff.additions,
              deletions: diff.deletions,
              unifiedDiff: diff.unifiedDiff,
            },
            diff,
            summary: `Patched ${rel} (${appliedCount} edit(s), +${diff.additions}/-${diff.deletions})`,
          };
        }

        case 'git_status': {
          const status = getSafeGitStatus(workspaceRoot, policy.deniedPaths);
          return {
            result: status,
            summary: status.isGitRepo
              ? `Git status on ${status.branch}: ${status.entries.length} changed file(s)`
              : 'Workspace is not a Git repository',
          };
        }

        case 'git_diff': {
          const targetPath = typeof args.path === 'string' && args.path.trim() ? args.path : undefined;
          const staged = Boolean(args.staged);
          const diffRes = getSafeGitDiff(workspaceRoot, policy.deniedPaths, {
            path: targetPath,
            staged,
          });
          return {
            result: diffRes,
            summary: diffRes.empty
              ? 'No Git diff changes'
              : `Git diff returned (${diffRes.diff.length} chars${diffRes.redactedFiles ? `, ${diffRes.redactedFiles} redacted` : ''})`,
          };
        }

        case 'run_command': {
          const command = String(args.command);
          const timeoutMs = typeof args.timeoutMs === 'number' ? args.timeoutMs : undefined;
          const output = await runCommandSafe(workspaceRoot, command, policy, timeoutMs);
          return {
            result: output,
            summary: output.timedOut
              ? `Command timed out after ${output.durationMs}ms`
              : `Command exited with code ${output.exitCode} (${output.durationMs}ms)`,
          };
        }

        case 'read_plan': {
          const { full, rel } = resolveSafePath(workspaceRoot, '.geminipro/plan.md', policy.deniedPaths);
          const exists = fs.existsSync(full) && fs.statSync(full).isFile();
          const content = exists ? fs.readFileSync(full, 'utf8') : '';
          return {
            result: {
              path: rel,
              exists,
              content,
              revision: exists ? computeFileRevision(content) : null,
            },
            summary: exists ? `Read ${rel} (${content.length} chars)` : 'No workspace plan.md yet',
          };
        }

        case 'update_plan': {
          const action = args.action as 'write' | 'append';
          const content = String(args.content);
          const { full, rel } = resolveSafePath(workspaceRoot, '.geminipro/plan.md', policy.deniedPaths);
          const before = fs.existsSync(full) ? fs.readFileSync(full, 'utf8') : '';
          const after =
            action === 'append' && before
              ? `${before.replace(/\s*$/, '')}\n${content}\n`
              : `${content.replace(/\s*$/, '')}\n`;
          fs.mkdirSync(path.dirname(full), { recursive: true });
          fs.writeFileSync(full, after, 'utf8');
          const diff = computeUnifiedDiff(rel, before, after, 'write');
          return {
            result: {
              path: rel,
              action,
              revision: computeFileRevision(after),
              unifiedDiff: diff.unifiedDiff,
            },
            diff,
            summary: `${action === 'append' ? 'Appended to' : 'Updated'} ${rel}`,
          };
        }

        case 'manage_plan': {
          const action = (args.action as 'read' | 'write' | 'append' | undefined) ?? 'read';
          if (action === 'read') {
            return await executeTool('read_plan', {});
          }
          return await executeTool('update_plan', {
            action,
            content: String(args.content ?? ''),
          });
        }

        default:
          throw new Error(`Unknown tool: "${toolName}".`);
      }
    });
  }

  return { executeTool };
}
