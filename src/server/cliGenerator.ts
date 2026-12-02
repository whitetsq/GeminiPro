import type { SecurityPolicy } from '../shared/types.ts';
import { DEFAULT_SECURITY_POLICY, MCP_TOOL_SPECS } from './mcpTools.ts';

export interface CliGeneratorOptions {
  defaultRelayUrl: string;
  defaultToken: string;
  policy: SecurityPolicy;
}

export function generateLocalCliScript(options: CliGeneratorOptions): string {
  const serializedTools = JSON.stringify(
    MCP_TOOL_SPECS.map((t) => ({
      name: t.name,
      access: t.access,
      description: t.description,
      inputSchema: t.inputSchema,
    })),
    null,
    2
  );

  // Immutable built-in safe baseline (never weakened or shadowed by cloud download state)
  const serializedBuiltinPolicy = JSON.stringify(DEFAULT_SECURITY_POLICY, null, 2);

  return `#!/usr/bin/env node
/**
 * GeminiPro Local CLI & Streamable HTTP MCP Bridge (Zero-Dependency, Node.js 20+)
 *
 * Modes:
 *   1) Local Direct Mode (default, standalone tunnel):
 *        node geminipro.mjs --dir .
 *      Starts a local Streamable HTTP MCP server on 127.0.0.1:3847 and auto-launches
 *      a Cloudflare Quick Tunnel (cloudflared) to print a ready-to-paste https://.../mcp URL.
 *
 *   2) Cloud Relay Mode (zero local tunnel required when GeminiPro server is deployed publicly):
 *        node geminipro.mjs --relay ${options.defaultRelayUrl} --token <TOKEN> --dir .
 *
 * Useful Flags:
 *   --dir <path>           Workspace root directory (default: current working directory)
 *   --port <number>        Local HTTP port in direct mode (default: 3847, auto-increments if busy)
 *   --token <secret>       Use a fixed token (default: fresh random 256-bit token per run in direct mode)
 *   --relay <wss-url>      Connect outbound WebSocket to GeminiPro Cloud Relay
 *   --no-tunnel            Skip launching cloudflared in local direct mode
 *   --read-only            Disable file writes & patches (hard local ceiling)
 *   --no-bash              Disable run_command completely (default, hard local ceiling)
 *   --allowlist-cli        Enable allowlist-only local CLI commands (ceiling: allowlist)
 *   --allow-cmd <name>     Add an executable name to the local CLI allowlist (repeatable)
 *   --allow-all-cli        Allow running arbitrary local CLI commands inside workspace root
 *   --bearer-only          Require Authorization: Bearer <token> header (reject URL-path token)
 *   --version              Print CLI version
 *   --help                 Show usage help
 */

import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import crypto from 'node:crypto';
import { spawn, execFileSync } from 'node:child_process';

const CLI_VERSION = '1.2.3';
const WIN_CMD_SHIMS = new Set(['npm', 'pnpm', 'yarn', 'npx', 'tsc', 'corepack']);
const SHELL_RANK = { disabled: 0, allowlist: 1, unrestricted: 2 };
const SAFE_ENV_KEYS = [
  'PATH',
  'HOME',
  'USERPROFILE',
  'APPDATA',
  'LOCALAPPDATA',
  'TEMP',
  'TMP',
  'TMPDIR',
  'LANG',
  'LC_ALL',
  'LC_CTYPE',
  'TERM',
  'SHELL',
  'ComSpec',
  'SystemRoot',
  'WINDIR',
  'NODE_ENV',
  'CI',
  'FORCE_COLOR',
  'NO_COLOR',
  'VIRTUAL_ENV',
  'GOPATH',
  'CARGO_HOME',
  'RUSTUP_HOME',
  'NVM_DIR',
];
const IGNORED_DIRS = new Set([
  '.git',
  'node_modules',
  'dist',
  'build',
  '.next',
  '.nuxt',
  '__pycache__',
  '.venv',
  'venv',
  'target',
  '.turbo',
  'coverage',
]);

const TOOL_SPECS = ${serializedTools};

// Immutable product security baseline. Cloud downloads cannot weaken or override these defaults.
const BUILTIN_SAFE_POLICY = ${serializedBuiltinPolicy};

// -------------------- CLI Argument Parsing --------------------
function parseArgs(argv) {
  const opts = {
    dir: process.cwd(),
    port: 3847,
    token: '',
    relay: '',
    noTunnel: false,
    readOnly: Boolean(BUILTIN_SAFE_POLICY.readOnly),
    shellMode: BUILTIN_SAFE_POLICY.shellMode || 'disabled',
    allowUrlToken: Boolean(BUILTIN_SAFE_POLICY.allowUrlToken),
    extraAllowedCommands: [],
    help: false,
    version: false,
  };

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '--help' || arg === '-h') opts.help = true;
    else if (arg === '--version' || arg === '-v') opts.version = true;
    else if (arg === '--dir' || arg === '-d') opts.dir = argv[++i] || process.cwd();
    else if (arg === '--port' || arg === '-p') opts.port = Number(argv[++i] || 3847);
    else if (arg === '--token' || arg === '-t') opts.token = argv[++i] || '';
    else if (arg === '--relay' || arg === '-r') opts.relay = argv[++i] || '';
    else if (arg === '--no-tunnel') opts.noTunnel = true;
    else if (arg === '--read-only') opts.readOnly = true;
    else if (arg === '--no-bash') opts.shellMode = 'disabled';
    else if (arg === '--allowlist-cli') opts.shellMode = 'allowlist';
    else if (arg === '--allow-cmd') {
      const cmd = String(argv[++i] || '').trim();
      if (/^[a-zA-Z0-9._-]+$/.test(cmd)) opts.extraAllowedCommands.push(cmd);
    } else if (arg === '--allow-all-cli') opts.shellMode = 'unrestricted';
    else if (arg === '--bearer-only') opts.allowUrlToken = false;
  }
  return opts;
}

const cli = parseArgs(process.argv.slice(2));

if (cli.version) {
  console.log(\`geminipro v\${CLI_VERSION} (Node \${process.version})\`);
  process.exit(0);
}

if (cli.help) {
  console.log(\`
GeminiPro Local CLI v\${CLI_VERSION}

Usage:
  node geminipro.mjs [options]

Options:
  --dir <path>         Authorized workspace root (default: current directory)
  --port <port>        Local MCP server port in direct mode (default: 3847)
  --token <token>      Custom secret token (default: fresh random 256-bit token)
  --relay <wss-url>    Connect to GeminiPro Cloud Relay WebSocket instead of local tunnel
  --no-tunnel          Do not auto-spawn cloudflared in local direct mode
  --read-only          Allow read/search/git inspection only (unbreakable local ceiling)
  --no-bash            Disable local CLI command execution (default, unbreakable ceiling)
  --allowlist-cli      Enable allowlist-only local CLI commands (sets local ceiling to allowlist)
  --allow-cmd <name>   Add an executable name to the local allowlist (repeatable)
  --allow-all-cli      Allow any local CLI command inside workspace root (trusted repos only)
  --bearer-only        Accept only Authorization: Bearer <token> (disallow token in URL path)
  -v, --version        Show CLI version
  -h, --help           Show this help message
\`);
  process.exit(0);
}

if (!fs.existsSync(path.resolve(cli.dir))) {
  console.error(\`[GeminiPro] Workspace directory does not exist: \${path.resolve(cli.dir)}\`);
  process.exit(1);
}

const ROOT_REAL = fs.realpathSync(path.resolve(cli.dir));
const WORKSPACE_NAME = path.basename(ROOT_REAL) || ROOT_REAL;
const ACTIVE_TOKEN = cli.token || crypto.randomBytes(32).toString('hex');
if (!Number.isInteger(cli.port) || cli.port < 1 || cli.port > 65535) {
  console.error(\`[GeminiPro] Invalid --port value: \${cli.port}. Expected an integer between 1 and 65535.\`);
  process.exit(1);
}

const initialAllowedCommands = Array.from(
  new Set([...(BUILTIN_SAFE_POLICY.allowedCommands || []), ...cli.extraAllowedCommands])
);

// Hard local permission ceiling derived strictly from built-in safe defaults + explicit local CLI flags.
// Downloaded or remote cloud policies may ONLY tighten permissions, never loosen beyond this ceiling.
const LOCAL_CEILING = {
  readOnly: Boolean(cli.readOnly),
  maxShellMode: cli.shellMode,
  allowUrlToken: Boolean(cli.allowUrlToken),
  baseDeniedPaths: [...(BUILTIN_SAFE_POLICY.deniedPaths || [])],
  allowedCommands: initialAllowedCommands,
  maxCommandTimeoutMs: BUILTIN_SAFE_POLICY.maxCommandTimeoutMs || 60000,
  maxOutputBytes: BUILTIN_SAFE_POLICY.maxOutputBytes || 65536,
};

let policy = {
  ...BUILTIN_SAFE_POLICY,
  readOnly: LOCAL_CEILING.readOnly,
  shellMode: LOCAL_CEILING.maxShellMode,
  allowUrlToken: LOCAL_CEILING.allowUrlToken,
  allowedCommands: [...LOCAL_CEILING.allowedCommands],
  deniedPaths: [...LOCAL_CEILING.baseDeniedPaths],
};

function mergeTightenedPolicy(remotePolicy) {
  if (!remotePolicy || typeof remotePolicy !== 'object') return policy;
  const remoteShell =
    remotePolicy.shellMode === 'disabled' ||
    remotePolicy.shellMode === 'allowlist' ||
    remotePolicy.shellMode === 'unrestricted'
      ? remotePolicy.shellMode
      : policy.shellMode;
  const effectiveShell =
    SHELL_RANK[remoteShell] <= SHELL_RANK[LOCAL_CEILING.maxShellMode]
      ? remoteShell
      : LOCAL_CEILING.maxShellMode;

  const remoteDenied = Array.isArray(remotePolicy.deniedPaths)
    ? remotePolicy.deniedPaths.map((p) => String(p).trim()).filter(Boolean)
    : [];
  const mergedDenied = Array.from(new Set([...LOCAL_CEILING.baseDeniedPaths, ...remoteDenied]));

  const remoteAllowed = Array.isArray(remotePolicy.allowedCommands)
    ? remotePolicy.allowedCommands.map((c) => String(c).trim()).filter((c) => /^[a-zA-Z0-9._-]+$/.test(c))
    : LOCAL_CEILING.allowedCommands;
  // In allowlist mode, remote can only narrow the locally approved command set
  const ceilingCmdSet = new Set(LOCAL_CEILING.allowedCommands);
  const effectiveAllowed =
    LOCAL_CEILING.maxShellMode === 'unrestricted'
      ? remoteAllowed
      : remoteAllowed.filter((c) => ceilingCmdSet.has(c));

  const remoteTimeout =
    typeof remotePolicy.maxCommandTimeoutMs === 'number'
      ? Math.max(5000, Math.round(remotePolicy.maxCommandTimeoutMs))
      : LOCAL_CEILING.maxCommandTimeoutMs;
  const remoteOutput =
    typeof remotePolicy.maxOutputBytes === 'number'
      ? Math.max(4096, Math.round(remotePolicy.maxOutputBytes))
      : LOCAL_CEILING.maxOutputBytes;

  return {
    readOnly: LOCAL_CEILING.readOnly || Boolean(remotePolicy.readOnly),
    shellMode: effectiveShell,
    allowUrlToken:
      LOCAL_CEILING.allowUrlToken &&
      (typeof remotePolicy.allowUrlToken === 'boolean' ? remotePolicy.allowUrlToken : true),
    allowedCommands: effectiveAllowed,
    deniedPaths: mergedDenied,
    maxCommandTimeoutMs: Math.min(LOCAL_CEILING.maxCommandTimeoutMs, remoteTimeout),
    maxOutputBytes: Math.min(LOCAL_CEILING.maxOutputBytes, remoteOutput),
  };
}

function buildSafeSubprocessEnv() {
  const safe = {};
  for (const key of SAFE_ENV_KEYS) {
    if (typeof process.env[key] === 'string') {
      safe[key] = process.env[key];
    }
  }
  return safe;
}

// -------------------- Security & Path Sandbox --------------------
function timingSafeEqualStr(a, b) {
  const bufA = Buffer.from(String(a || ''));
  const bufB = Buffer.from(String(b || ''));
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

function matchesDeniedPattern(relPath, patterns) {
  const normalized = relPath.replace(/\\\\/g, '/').replace(/^\\.\\//, '');
  const baseName = normalized.split('/').pop() || normalized;
  for (const raw of patterns || []) {
    const pattern = String(raw).trim();
    if (!pattern) continue;
    const escaped = pattern
      .replace(/[.+?^\${}()|[\\]\\\\]/g, '\\\\$&')
      .replace(/\\*/g, '.*');
    const regex = new RegExp('^' + escaped + '$', 'i');
    if (regex.test(normalized) || regex.test(baseName)) return true;
  }
  return false;
}

function resolveSafePath(inputPath, { allowMissing = false } = {}) {
  const rel = String(inputPath ?? '').trim();
  if (!rel) throw new Error('Path is required.');
  const candidate = path.resolve(ROOT_REAL, rel);
  if (candidate !== ROOT_REAL && !candidate.startsWith(ROOT_REAL + path.sep)) {
    throw new Error(\`Access denied: path escapes workspace root ("\${rel}").\`);
  }

  // Detect symlinks (including dangling symlinks where fs.existsSync returns false)
  let lstatEntry = null;
  try {
    lstatEntry = fs.lstatSync(candidate);
  } catch {
    lstatEntry = null;
  }

  let verifiedPath = candidate;
  if (lstatEntry) {
    if (lstatEntry.isSymbolicLink() && !fs.existsSync(candidate)) {
      throw new Error(\`Access denied: dangling symlink cannot be accessed ("\${rel}").\`);
    }
    verifiedPath = fs.realpathSync(candidate);
  } else if (allowMissing) {
    let probe = path.dirname(candidate);
    while (probe !== path.dirname(probe)) {
      let probeLstat = null;
      try {
        probeLstat = fs.lstatSync(probe);
      } catch {
        probeLstat = null;
      }
      if (probeLstat) {
        if (probeLstat.isSymbolicLink() && !fs.existsSync(probe)) {
          throw new Error(\`Access denied: dangling symlink parent ("\${rel}").\`);
        }
        break;
      }
      probe = path.dirname(probe);
    }
    const realParent = fs.realpathSync(probe);
    if (realParent !== ROOT_REAL && !realParent.startsWith(ROOT_REAL + path.sep)) {
      throw new Error(\`Access denied: symlink parent escapes workspace root ("\${rel}").\`);
    }
  } else {
    throw new Error(\`Path does not exist: \${rel}\`);
  }

  if (verifiedPath !== ROOT_REAL && !verifiedPath.startsWith(ROOT_REAL + path.sep)) {
    throw new Error(\`Access denied: resolved symlink escapes workspace root ("\${rel}").\`);
  }

  const relativeToRoot = path.relative(ROOT_REAL, verifiedPath).replace(/\\\\/g, '/');
  if (relativeToRoot && matchesDeniedPattern(relativeToRoot, policy.deniedPaths)) {
    throw new Error(\`Access denied: "\${relativeToRoot}" is blocked by sensitive file protection.\`);
  }

  return { absPath: verifiedPath, relPath: relativeToRoot || '.' };
}

// -------------------- Diff & CRLF-Tolerant Patch Helpers --------------------
function computeUnifiedDiff(filePath, beforeText, afterText, action) {
  const oldLines = beforeText === '' ? [] : beforeText.replace(/\\r\\n/g, '\\n').split('\\n');
  const newLines = afterText === '' ? [] : afterText.replace(/\\r\\n/g, '\\n').split('\\n');

  let prefix = 0;
  while (prefix < oldLines.length && prefix < newLines.length && oldLines[prefix] === newLines[prefix]) {
    prefix++;
  }
  let oldSuffix = oldLines.length - 1;
  let newSuffix = newLines.length - 1;
  while (oldSuffix >= prefix && newSuffix >= prefix && oldLines[oldSuffix] === newLines[newSuffix]) {
    oldSuffix--;
    newSuffix--;
  }
  const removed = oldLines.slice(prefix, oldSuffix + 1);
  const added = newLines.slice(prefix, newSuffix + 1);
  if (removed.length === 0 && added.length === 0) {
    return {
      path: filePath,
      action,
      unifiedDiff: \`--- a/\${filePath}\\n+++ b/\${filePath}\\n(no changes)\`,
      additions: 0,
      deletions: 0,
    };
  }
  const ctxStart = Math.max(0, prefix - 3);
  const ctxEndOld = Math.min(oldLines.length, oldSuffix + 4);
  const ctxBefore = oldLines.slice(ctxStart, prefix);
  const ctxAfter = oldLines.slice(oldSuffix + 1, ctxEndOld);
  const oldCount = ctxBefore.length + removed.length + ctxAfter.length;
  const newCount = ctxBefore.length + added.length + ctxAfter.length;
  const lines = [
    \`--- a/\${filePath}\`,
    \`+++ b/\${filePath}\`,
    \`@@ -\${ctxStart + 1},\${oldCount} +\${ctxStart + 1},\${newCount} @@\`,
    ...ctxBefore.map((l) => ' ' + l),
    ...removed.map((l) => '-' + l),
    ...added.map((l) => '+' + l),
    ...ctxAfter.map((l) => ' ' + l),
  ];
  return {
    path: filePath,
    action,
    unifiedDiff: lines.join('\\n'),
    additions: added.length,
    deletions: removed.length,
  };
}

function applyPatchEdits(original, edits) {
  if (!Array.isArray(edits) || edits.length === 0) {
    throw new Error('edits must be a non-empty array of { oldText, newText }.');
  }
  const usesCrlf = original.includes('\\r\\n');
  let working = original.replace(/\\r\\n/g, '\\n');
  let appliedCount = 0;

  for (let i = 0; i < edits.length; i++) {
    const edit = edits[i];
    if (typeof edit?.oldText !== 'string' || typeof edit?.newText !== 'string' || !edit.oldText) {
      throw new Error(\`Edit #\${i + 1} requires non-empty oldText and string newText.\`);
    }
    const normalizedOld = edit.oldText.replace(/\\r\\n/g, '\\n');
    const normalizedNew = edit.newText.replace(/\\r\\n/g, '\\n');
    const idx = working.indexOf(normalizedOld);
    if (idx === -1) {
      throw new Error(\`Edit #\${i + 1} failed: oldText not found. Read latest file contents first.\`);
    }
    if (edit.replaceAll) {
      const parts = working.split(normalizedOld);
      appliedCount += parts.length - 1;
      working = parts.join(normalizedNew);
    } else {
      const second = working.indexOf(normalizedOld, idx + normalizedOld.length);
      if (second !== -1) {
        throw new Error(\`Edit #\${i + 1} is ambiguous: multiple occurrences found. Add more context or set replaceAll: true.\`);
      }
      working = working.slice(0, idx) + normalizedNew + working.slice(idx + normalizedOld.length);
      appliedCount += 1;
    }
  }
  return {
    content: usesCrlf ? working.replace(/\\n/g, '\\r\\n') : working,
    appliedCount,
  };
}

function walkFiles(dirAbs, maxDepth = 3, currentDepth = 0, out = [], limit = 400) {
  if (currentDepth > maxDepth || out.length >= limit) return out;
  let entries;
  try {
    entries = fs.readdirSync(dirAbs, { withFileTypes: true });
  } catch {
    return out;
  }
  entries.sort((a, b) => a.name.localeCompare(b.name));
  for (const entry of entries) {
    if (out.length >= limit) break;
    if (entry.isSymbolicLink()) continue;
    if (entry.isDirectory() && IGNORED_DIRS.has(entry.name)) continue;
    const full = path.join(dirAbs, entry.name);
    const rel = path.relative(ROOT_REAL, full).replace(/\\\\/g, '/');
    if (matchesDeniedPattern(rel, policy.deniedPaths)) continue;
    if (entry.isDirectory()) {
      out.push(rel + '/');
      walkFiles(full, maxDepth, currentDepth + 1, out, limit);
    } else if (entry.isFile()) {
      out.push(rel);
    }
  }
  return out;
}

function getGitBranch() {
  try {
    return execFileSync('git', ['rev-parse', '--abbrev-ref', 'HEAD'], {
      cwd: ROOT_REAL,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'ignore'],
    }).trim();
  } catch {
    return 'not-a-git-repo';
  }
}

function tokenizeCommand(cmdStr) {
  const tokens = [];
  let current = '';
  let quote = null;
  for (let i = 0; i < cmdStr.length; i++) {
    const ch = cmdStr[i];
    if (quote) {
      if (ch === quote) quote = null;
      else current += ch;
    } else if (ch === '"' || ch === "'") {
      quote = ch;
    } else if (/\\s/.test(ch)) {
      if (current) {
        tokens.push(current);
        current = '';
      }
    } else {
      current += ch;
    }
  }
  if (current) tokens.push(current);
  return tokens;
}

function hasUnquotedShellOps(cmdStr) {
  let quote = null;
  for (let i = 0; i < cmdStr.length; i++) {
    const ch = cmdStr[i];
    if (quote) {
      if (ch === quote) quote = null;
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
      continue;
    }
    if (ch === ';' || ch === '|' || ch === '&' || ch === '\`' || ch === '>' || ch === '<' || ch === '\\n' || ch === '\\r') {
      return true;
    }
    if (ch === '$' && cmdStr[i + 1] === '(') {
      return true;
    }
  }
  return false;
}

function runCommandSafe(commandStr, requestedTimeoutMs) {
  return new Promise((resolve, reject) => {
    const trimmed = String(commandStr || '').trim();
    if (!trimmed) return reject(new Error('command must be non-empty.'));
    if (policy.shellMode === 'disabled') {
      return reject(new Error('Local CLI execution is disabled (--no-bash).'));
    }

    const timeoutMs = Math.min(
      policy.maxCommandTimeoutMs || 60000,
      Math.max(1000, Number(requestedTimeoutMs || policy.maxCommandTimeoutMs || 60000))
    );
    const maxBytes = policy.maxOutputBytes || 65536;

    let child;
    if (policy.shellMode === 'allowlist') {
      if (hasUnquotedShellOps(trimmed)) {
        return reject(
          new Error(
            'Shell operators (&&, |, ;, redirects) are blocked in Allowlist mode. Start with --allow-all-cli or switch policy in console.'
          )
        );
      }
      const parts = tokenizeCommand(trimmed);
      if (parts.length === 0) return reject(new Error('Empty command.'));
      const executable = parts[0];
      if (!(policy.allowedCommands || []).includes(executable)) {
        return reject(
          new Error(
            \`Executable "\${executable}" is not in allowlist (\${(policy.allowedCommands || []).join(', ')}).\`
          )
        );
      }
      const safeEnv = buildSafeSubprocessEnv();
      if (process.platform === 'win32' && WIN_CMD_SHIMS.has(executable.toLowerCase())) {
        if (/[&|<>^%\\r\\n]/.test(trimmed)) {
          return reject(
            new Error('Special cmd.exe characters are blocked for Windows .cmd shims in Allowlist mode.')
          );
        }
        child = spawn(process.env.ComSpec || 'cmd.exe', ['/d', '/s', '/c', executable, ...parts.slice(1)], {
          cwd: ROOT_REAL,
          shell: false,
          env: safeEnv,
        });
      } else {
        child = spawn(executable, parts.slice(1), {
          cwd: ROOT_REAL,
          shell: false,
          env: safeEnv,
        });
      }
    } else {
      const isWin = process.platform === 'win32';
      const shellBin = isWin ? process.env.ComSpec || 'cmd.exe' : '/bin/bash';
      const shellArgs = isWin ? ['/c', trimmed] : ['-lc', trimmed];
      child = spawn(shellBin, shellArgs, {
        cwd: ROOT_REAL,
        shell: false,
        env: buildSafeSubprocessEnv(),
      });
    }

    let stdout = '';
    let stderr = '';
    let timedOut = false;
    let killFallbackTimer = null;

    const timer = setTimeout(() => {
      timedOut = true;
      child.kill('SIGTERM');
      killFallbackTimer = setTimeout(() => {
        try { child.kill('SIGKILL'); } catch {}
      }, 1500);
    }, timeoutMs);

    child.stdout?.on('data', (chunk) => {
      if (stdout.length < maxBytes) {
        stdout += chunk.toString('utf8').slice(0, maxBytes - stdout.length);
      }
    });
    child.stderr?.on('data', (chunk) => {
      if (stderr.length < maxBytes) {
        stderr += chunk.toString('utf8').slice(0, maxBytes - stderr.length);
      }
    });

    child.on('error', (err) => {
      clearTimeout(timer);
      if (killFallbackTimer) clearTimeout(killFallbackTimer);
      reject(new Error(\`Failed to start command: \${err.message}\`));
    });

    child.on('close', (code) => {
      clearTimeout(timer);
      if (killFallbackTimer) clearTimeout(killFallbackTimer);
      const outputPayload = {
        command: trimmed,
        exitCode: code,
        stdout: stdout.trimEnd(),
        stderr: stderr.trimEnd(),
        timedOut,
      };
      const parts = [\`$ \${trimmed}\`, \`Exit code: \${code ?? 'null'}\${timedOut ? ' (TIMED OUT)' : ''}\`];
      if (outputPayload.stdout) parts.push('', 'STDOUT:', outputPayload.stdout);
      if (outputPayload.stderr) parts.push('', 'STDERR:', outputPayload.stderr);
      resolve({ text: parts.join('\\n'), commandOutput: outputPayload });
    });
  });
}

// -------------------- MCP Tool Executor --------------------
async function executeTool(toolName, args = {}) {
  if (policy.readOnly && (toolName === 'write_file' || toolName === 'apply_patch')) {
    throw new Error('Workspace is in Read-Only mode.');
  }
  if (policy.readOnly && toolName === 'manage_plan' && args.action && args.action !== 'read') {
    throw new Error('Workspace is in Read-Only mode. Only manage_plan read is allowed.');
  }

  switch (toolName) {
    case 'repo_overview': {
      const maxDepth = Math.min(5, Math.max(1, Number(args.maxDepth || 3)));
      const items = walkFiles(ROOT_REAL, maxDepth, 0, [], 250);
      const extCounts = {};
      for (const item of items) {
        if (item.endsWith('/')) continue;
        const ext = path.extname(item) || '(no ext)';
        extCounts[ext] = (extCounts[ext] || 0) + 1;
      }
      let agentsSnippet = '';
      for (const docName of ['AGENTS.md', 'README.md']) {
        try {
          const { absPath } = resolveSafePath(docName);
          const st = fs.statSync(absPath);
          if (st.isFile() && st.size <= 512 * 1024) {
            const buf = fs.readFileSync(absPath);
            if (!buf.subarray(0, 4096).includes(0)) {
              const content = buf.toString('utf8').slice(0, 1500);
              agentsSnippet += \`\\n--- \${docName} ---\\n\${content}\\n\`;
            }
          }
        } catch {
          // ignore missing, denied, or symlink-escaped docs
        }
      }
      const text = [
        \`Workspace: \${WORKSPACE_NAME}\`,
        \`Root: \${ROOT_REAL}\`,
        \`Git Branch: \${getGitBranch()}\`,
        \`Shell Policy: \${policy.shellMode} | Read-Only: \${policy.readOnly}\`,
        '',
        \`Entries (depth <= \${maxDepth}, showing \${items.length}):\`,
        ...items.map((f) => '  ' + f),
        '',
        'File Extensions:',
        ...Object.entries(extCounts)
          .sort((a, b) => b[1] - a[1])
          .slice(0, 12)
          .map(([ext, count]) => \`  \${ext}: \${count}\`),
        agentsSnippet,
      ].join('\\n');
      return { text };
    }

    case 'list_files': {
      const targetRel = typeof args.path === 'string' && args.path.trim() ? args.path : '.';
      const { absPath, relPath } = resolveSafePath(targetRel);
      const stat = fs.statSync(absPath);
      if (!stat.isDirectory()) {
        throw new Error(\`Path is not a directory: \${relPath}\`);
      }
      const maxDepth = Math.min(5, Math.max(1, Number(args.maxDepth || 2)));
      const items = walkFiles(absPath, maxDepth, 0, [], 300);
      return { text: items.length ? items.join('\\n') : '(empty directory)' };
    }

    case 'read_file': {
      const { absPath, relPath } = resolveSafePath(args.path);
      const stat = fs.statSync(absPath);
      if (!stat.isFile()) throw new Error(\`Not a regular file: \${relPath}\`);
      if (stat.size > 2 * 1024 * 1024) throw new Error('File exceeds 2MB safety cap.');
      const buf = fs.readFileSync(absPath);
      if (buf.subarray(0, 8192).includes(0)) {
        throw new Error(\`Binary file detected ("\${relPath}", \${stat.size} bytes). Binary files cannot be read as UTF-8 text.\`);
      }
      const raw = buf.toString('utf8');
      if (raw.length === 0) {
        return { text: \`File: \${relPath} (empty file, 0 lines)\` };
      }
      const lines = raw.replace(/\\r\\n/g, '\\n').split('\\n');
      const startLine = Math.max(1, Math.min(lines.length, Number(args.startLine || 1)));
      const endLine = Math.min(lines.length, Math.max(startLine, Number(args.endLine || startLine + 249)));
      const body = lines
        .slice(startLine - 1, endLine)
        .map((line, i) => \`\${String(startLine + i).padStart(4, ' ')} | \${line}\`)
        .join('\\n');
      return { text: \`File: \${relPath} (lines \${startLine}-\${endLine} of \${lines.length})\\n\${body}\` };
    }

    case 'search_code': {
      const query = String(args.query || '').trim();
      if (!query) throw new Error('query is required.');
      const base = typeof args.path === 'string' && args.path.trim()
        ? resolveSafePath(args.path).absPath
        : ROOT_REAL;
      const isRegex = Boolean(args.isRegex);
      const maxResults = Math.min(100, Math.max(1, Number(args.maxResults || 40)));
      let regex;
      try {
        regex = isRegex
          ? new RegExp(query, 'gi')
          : new RegExp(query.replace(/[.*+?^\${}()|[\\]\\\\]/g, '\\\\$&'), 'gi');
      } catch (err) {
        throw new Error(\`Invalid search regex: \${err.message}\`);
      }

      const files = walkFiles(base, 6, 0, [], 800).filter((f) => !f.endsWith('/'));
      const matches = [];
      for (const rel of files) {
        if (matches.length >= maxResults) break;
        const full = path.join(ROOT_REAL, rel);
        try {
          const stat = fs.statSync(full);
          if (stat.size > 512 * 1024) continue;
          const buf = fs.readFileSync(full);
          if (buf.includes(0)) continue;
          const lines = buf.toString('utf8').split(/\\r?\\n/);
          for (let i = 0; i < lines.length; i++) {
            regex.lastIndex = 0;
            if (regex.test(lines[i])) {
              matches.push(\`\${rel}:\${i + 1}: \${lines[i].trim().slice(0, 200)}\`);
              if (matches.length >= maxResults) break;
            }
          }
        } catch {
          // ignore unreadable file
        }
      }
      return { text: matches.length ? matches.join('\\n') : \`No matches found for "\${query}".\` };
    }

    case 'write_file': {
      const { absPath, relPath } = resolveSafePath(args.path, { allowMissing: true });
      const next = String(args.content ?? '');
      if (Buffer.byteLength(next, 'utf8') > 2 * 1024 * 1024) {
        throw new Error('File content exceeds 2MB safety cap.');
      }
      const prev = fs.existsSync(absPath) ? fs.readFileSync(absPath, 'utf8') : '';
      fs.mkdirSync(path.dirname(absPath), { recursive: true });
      fs.writeFileSync(absPath, next, 'utf8');
      const diff = computeUnifiedDiff(relPath, prev, next, 'write');
      return {
        text: \`Wrote \${relPath} (+\${diff.additions} / -\${diff.deletions}).\\n\\n\${diff.unifiedDiff}\`,
        diff,
      };
    }

    case 'apply_patch': {
      const { absPath, relPath } = resolveSafePath(args.path);
      const stat = fs.statSync(absPath);
      if (!stat.isFile()) throw new Error(\`Not a regular file: \${relPath}\`);
      if (stat.size > 2 * 1024 * 1024) throw new Error('File exceeds 2MB safety cap.');
      const buf = fs.readFileSync(absPath);
      if (buf.subarray(0, 8192).includes(0)) {
        throw new Error(\`Binary file detected ("\${relPath}"). Cannot apply text patch to binary files.\`);
      }
      const prev = buf.toString('utf8');
      const { content: next, appliedCount } = applyPatchEdits(prev, args.edits);
      fs.writeFileSync(absPath, next, 'utf8');
      const diff = computeUnifiedDiff(relPath, prev, next, 'patch');
      return {
        text: \`Applied \${appliedCount} edit(s) to \${relPath} (+\${diff.additions} / -\${diff.deletions}).\\n\\n\${diff.unifiedDiff}\`,
        diff,
      };
    }

    case 'git_status': {
      if (getGitBranch() === 'not-a-git-repo') {
        return { text: 'Current workspace is not a Git repository (no .git directory found).' };
      }
      try {
        // Use machine-readable NUL-delimited porcelain output to avoid core.quotePath quoting/octal escapes
        const raw = execFileSync('git', ['-c', 'core.quotePath=false', 'status', '--porcelain=v1', '-z', '--branch'], {
          cwd: ROOT_REAL,
          encoding: 'utf8',
          maxBuffer: 2 * 1024 * 1024,
        });
        const tokens = raw.split('\\u0000');
        const outLines = [];
        let redactedCount = 0;
        for (let i = 0; i < tokens.length; i++) {
          const entry = tokens[i];
          if (!entry) continue;
          if (entry.startsWith('## ')) {
            outLines.push(entry);
            continue;
          }
          const xy = entry.slice(0, 2);
          const firstPath = entry.slice(3);
          const isRenameOrCopy = xy.includes('R') || xy.includes('C');
          const secondPath = isRenameOrCopy && i + 1 < tokens.length ? tokens[++i] : null;
          const candidates = secondPath ? [firstPath, secondPath] : [firstPath];
          if (candidates.some((p) => matchesDeniedPattern(p, policy.deniedPaths))) {
            redactedCount += 1;
            continue;
          }
          outLines.push(secondPath ? \`\${xy} \${secondPath} -> \${firstPath}\` : \`\${xy} \${firstPath}\`);
        }
        if (redactedCount > 0) {
          outLines.push(\`# [\${redactedCount} protected sensitive file(s) omitted by GeminiPro policy]\`);
        }
        return { text: outLines.join('\\n').trim() || '(clean working tree)' };
      } catch (err) {
        return { text: \`Git status unavailable: \${err.message}\` };
      }
    }

    case 'git_diff': {
      if (getGitBranch() === 'not-a-git-repo') {
        return { text: 'Current workspace is not a Git repository (no .git directory found).' };
      }
      // --literal-pathspecs prevents Git from interpreting filenames or args.path as globs/pathspec magic
      const baseGitArgs = ['--literal-pathspecs', '-c', 'core.quotePath=false', 'diff'];
      if (args.staged) baseGitArgs.push('--cached');
      try {
        let requestedScope = null;
        if (typeof args.path === 'string' && args.path.trim()) {
          const { relPath } = resolveSafePath(args.path, { allowMissing: true });
          if (relPath && relPath !== '.') {
            requestedScope = relPath.replace(/\\\\/g, '/').replace(/\\/+$/, '');
          }
        }

        const isWithinScope = (candidatePath) => {
          if (!requestedScope) return true;
          const normalized = String(candidatePath || '').replace(/\\\\/g, '/').replace(/^\\.\\//, '');
          return normalized === requestedScope || normalized.startsWith(requestedScope + '/');
        };

        // Unified fail-closed pipeline for file, directory, and full-repo diffs:
        // ALWAYS run --name-status -z across the FULL repository BEFORE scoping so Git's diffcore-rename
        // exposes protected rename/copy sources even when the caller queries only the destination file/directory.
        const metaRaw = execFileSync('git', [...baseGitArgs, '--name-status', '-z'], {
          cwd: ROOT_REAL,
          encoding: 'utf8',
          maxBuffer: 2 * 1024 * 1024,
        });
        const tokens = metaRaw.split('\\u0000');
        const safeFilesSet = new Set();
        let redactedCount = 0;

        for (let i = 0; i < tokens.length; i++) {
          const statusToken = tokens[i];
          if (!statusToken) continue;
          const code = statusToken[0];
          if (code === 'R' || code === 'C') {
            const oldPath = tokens[++i] || '';
            const newPath = tokens[++i] || '';
            const oldInScope = isWithinScope(oldPath);
            const newInScope = isWithinScope(newPath);
            if (!oldInScope && !newInScope) continue;
            if (
              !oldPath ||
              !newPath ||
              matchesDeniedPattern(oldPath, policy.deniedPaths) ||
              matchesDeniedPattern(newPath, policy.deniedPaths)
            ) {
              redactedCount += 1;
              continue;
            }
            if (oldInScope) safeFilesSet.add(oldPath);
            if (newInScope) safeFilesSet.add(newPath);
          } else {
            const filePath = tokens[++i] || '';
            if (!isWithinScope(filePath)) continue;
            if (!filePath || matchesDeniedPattern(filePath, policy.deniedPaths)) {
              redactedCount += 1;
              continue;
            }
            safeFilesSet.add(filePath);
          }
        }

        const safeFiles = Array.from(safeFilesSet);
        const diffChunks = [];
        const maxOut = policy.maxOutputBytes || 65536;
        // Batch path arguments to stay well within Windows/POSIX argv length limits
        const BATCH_SIZE = 80;
        for (let offset = 0; offset < safeFiles.length; offset += BATCH_SIZE) {
          const batch = safeFiles.slice(offset, offset + BATCH_SIZE);
          const chunk = execFileSync('git', [...baseGitArgs, '--no-renames', '--', ...batch], {
            cwd: ROOT_REAL,
            encoding: 'utf8',
            maxBuffer: 2 * 1024 * 1024,
          });
          if (chunk) diffChunks.push(chunk);
          if (diffChunks.join('').length >= maxOut) break;
        }

        const redactionNote =
          redactedCount > 0
            ? \`# [\${redactedCount} protected sensitive file diff(s) omitted by GeminiPro policy]\`
            : '';
        let combined = diffChunks.join('').trim();
        if (redactionNote) {
          const budget = Math.max(0, maxOut - redactionNote.length - 2);
          combined = combined ? \`\${combined.slice(0, budget)}\\n\${redactionNote}\` : redactionNote;
        } else {
          combined = combined.slice(0, maxOut);
        }
        return { text: combined || '(no git diff)' };
      } catch (err) {
        return { text: \`Git diff unavailable: \${err.message}\` };
      }
    }

    case 'run_command': {
      return await runCommandSafe(args.command, args.timeoutMs);
    }

    case 'manage_plan': {
      const action = String(args.action || 'read');
      const { absPath, relPath } = resolveSafePath('.geminipro/plan.md', { allowMissing: true });
      if (action === 'read') {
        return {
          text: fs.existsSync(absPath) ? fs.readFileSync(absPath, 'utf8') : '(no .geminipro/plan.md yet)',
        };
      }
      const prev = fs.existsSync(absPath) ? fs.readFileSync(absPath, 'utf8') : '';
      const content = String(args.content ?? '');
      const next = action === 'append' ? \`\${prev.trimEnd()}\\n\${content}\\n\` : content;
      fs.mkdirSync(path.dirname(absPath), { recursive: true });
      fs.writeFileSync(absPath, next, 'utf8');
      const diff = computeUnifiedDiff(relPath, prev, next, 'write');
      return { text: \`Updated \${relPath} (\${action}).\`, diff };
    }

    default:
      throw new Error(\`Unknown tool: \${toolName}\`);
  }
}

function getVisibleTools() {
  return TOOL_SPECS.filter((t) => {
    if (policy.readOnly && t.access === 'write' && t.name !== 'manage_plan') return false;
    if (policy.shellMode === 'disabled' && t.access === 'cli') return false;
    return true;
  }).map(({ name, description, inputSchema }) => ({ name, description, inputSchema }));
}

function sendRpcResponse(req, res, payload, extraHeaders = {}) {
  const accept = String(req.headers.accept || '');
  const wantsSseOnly = accept.includes('text/event-stream') && !accept.includes('application/json') && !accept.includes('*/*');
  if (wantsSseOnly) {
    res.writeHead(200, {
      'Content-Type': 'text/event-stream; charset=utf-8',
      'Cache-Control': 'no-cache',
      ...extraHeaders,
    });
    res.end(\`event: message\\ndata: \${JSON.stringify(payload)}\\n\\n\`);
    return;
  }
  res.writeHead(200, { 'Content-Type': 'application/json', ...extraHeaders });
  res.end(JSON.stringify(payload));
}

// -------------------- Mode 1: Cloud Relay WebSocket Client --------------------
function startRelayMode(relayUrl) {
  if (typeof WebSocket === 'undefined') {
    console.error('[GeminiPro] Error: Native WebSocket requires Node.js 21+ (recommended Node 22).');
    process.exit(1);
  }

  let reconnectDelay = 1500;
  let ws;
  let heartbeatTimer;
  let shuttingDown = false;

  const shutdownRelay = () => {
    shuttingDown = true;
    clearInterval(heartbeatTimer);
    try { ws?.close(1000, 'CLI stopped by user'); } catch {}
    process.exit(0);
  };
  process.on('SIGINT', shutdownRelay);
  process.on('SIGTERM', shutdownRelay);

  function connect() {
    if (shuttingDown) return;
    const fullWsUrl = \`\${relayUrl}\${relayUrl.includes('?') ? '&' : '?'}token=\${encodeURIComponent(ACTIVE_TOKEN)}\`;
    console.log(\`[GeminiPro] Connecting to Cloud Relay: \${relayUrl} ...\`);
    ws = new WebSocket(fullWsUrl);

    ws.addEventListener('open', () => {
      reconnectDelay = 1500;
      console.log(\`[GeminiPro] Connected! Workspace: \${WORKSPACE_NAME} (\${ROOT_REAL})\`);
      console.log(\`[GeminiPro] Policy: readOnly=\${policy.readOnly}, shellMode=\${policy.shellMode}\`);
      ws.send(
        JSON.stringify({
          type: 'agent:hello',
          payload: {
            workspaceName: WORKSPACE_NAME,
            rootPath: ROOT_REAL,
            gitBranch: getGitBranch(),
            platform: \`\${os.platform()} \${os.arch()}\`,
            nodeVersion: process.version,
            cliVersion: CLI_VERSION,
            localShellMode: LOCAL_CEILING.maxShellMode,
            localReadOnly: LOCAL_CEILING.readOnly,
          },
        })
      );
      clearInterval(heartbeatTimer);
      heartbeatTimer = setInterval(() => {
        if (ws.readyState === WebSocket.OPEN) {
          ws.send(JSON.stringify({ type: 'agent:heartbeat', gitBranch: getGitBranch() }));
        }
      }, 20000);
    });

    ws.addEventListener('message', async (event) => {
      let msg;
      try {
        msg = JSON.parse(String(event.data));
      } catch {
        return;
      }

      if (msg.type === 'policy:update' && msg.policy) {
        policy = mergeTightenedPolicy(msg.policy);
        console.log(
          \`[GeminiPro] Policy synced (bounded by local ceiling): readOnly=\${policy.readOnly}, shellMode=\${policy.shellMode}\`
        );
        return;
      }

      if (msg.type === 'tool:invoke') {
        const started = Date.now();
        console.log(\`[MCP] -> \${msg.toolName} \${JSON.stringify(msg.arguments || {}).slice(0, 140)}\`);
        try {
          const result = await executeTool(msg.toolName, msg.arguments || {});
          const ms = Date.now() - started;
          console.log(\`[MCP] <- \${msg.toolName} OK (\${ms}ms)\`);
          ws.send(
            JSON.stringify({
              type: 'tool:result',
              callId: msg.callId,
              ok: true,
              durationMs: ms,
              result,
            })
          );
        } catch (err) {
          const ms = Date.now() - started;
          console.error(\`[MCP] <- \${msg.toolName} ERROR (\${ms}ms): \${err.message}\`);
          ws.send(
            JSON.stringify({
              type: 'tool:result',
              callId: msg.callId,
              ok: false,
              durationMs: ms,
              error: err.message,
            })
          );
        }
      }
    });

    ws.addEventListener('close', (ev) => {
      clearInterval(heartbeatTimer);
      if (shuttingDown) return;
      if (ev.code === 4001) {
        console.error('[GeminiPro] Access token was rotated on the console. Restart with the new token from GeminiPro.');
        process.exit(0);
      }
      if (ev.code === 4002) {
        console.log('[GeminiPro] Disconnected manually from GeminiPro Console. Exiting without reconnecting.');
        process.exit(0);
      }
      console.warn(\`[GeminiPro] Relay disconnected (code=\${ev.code}). Reconnecting in \${reconnectDelay}ms...\`);
      setTimeout(connect, reconnectDelay);
      reconnectDelay = Math.min(15000, Math.round(reconnectDelay * 1.5));
    });

    ws.addEventListener('error', (err) => {
      if (!shuttingDown) {
        console.error('[GeminiPro] WebSocket error:', err.message || 'connection failed');
      }
    });
  }

  connect();
}

// -------------------- Mode 2: Local Direct Streamable HTTP Server --------------------
function startLocalDirectMode() {
  const activeSessions = new Set();

  function isAllowedOrigin(req) {
    const originHeader = req.headers.origin;
    if (!originHeader) return true;
    let parsed;
    try {
      parsed = new URL(originHeader);
    } catch {
      return false;
    }
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return false;
    const reqHost = String(req.headers['x-forwarded-host'] || req.headers.host || '').split(',')[0].trim().toLowerCase();
    if (reqHost && parsed.host.toLowerCase() === reqHost) return true;
    const h = parsed.hostname.toLowerCase();
    return (
      h === 'localhost' ||
      h === '127.0.0.1' ||
      h === '::1' ||
      h === '[::1]' ||
      h === 'gemini.google.com' ||
      h === 'aistudio.google.com'
    );
  }

  function verifyRequestAuth(req, urlObj) {
    const authHeader = req.headers.authorization || '';
    if (authHeader.startsWith('Bearer ')) {
      const candidate = authHeader.slice(7).trim();
      if (timingSafeEqualStr(candidate, ACTIVE_TOKEN)) return true;
    }
    if (policy.allowUrlToken) {
      const match = urlObj.pathname.match(/^\\/mcp\\/([^/]+)$/);
      if (match && timingSafeEqualStr(decodeURIComponent(match[1]), ACTIVE_TOKEN)) {
        return true;
      }
    }
    return false;
  }

  const server = http.createServer(async (req, res) => {
    const urlObj = new URL(req.url || '/', \`http://127.0.0.1:\${cli.port}\`);

    if (req.method === 'GET' && urlObj.pathname === '/health') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: true, workspace: WORKSPACE_NAME, version: CLI_VERSION }));
      return;
    }

    const isMcpRoute = urlObj.pathname === '/mcp' || urlObj.pathname.startsWith('/mcp/');
    if (!isMcpRoute) {
      res.writeHead(404, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'Not found' }));
      return;
    }

    if (!isAllowedOrigin(req)) {
      res.writeHead(403, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ jsonrpc: '2.0', id: null, error: { code: -32003, message: 'Forbidden: Origin not permitted' } }));
      return;
    }

    const corsOriginHeaders = req.headers.origin
      ? {
          'Access-Control-Allow-Origin': req.headers.origin,
          Vary: 'Origin',
          'Access-Control-Expose-Headers': 'Mcp-Session-Id',
        }
      : {};

    if (req.method === 'OPTIONS') {
      res.writeHead(204, {
        ...corsOriginHeaders,
        'Access-Control-Allow-Methods': 'POST, DELETE, OPTIONS',
        'Access-Control-Allow-Headers': 'Content-Type, Authorization, Mcp-Session-Id, Accept',
      });
      res.end();
      return;
    }

    if (!verifyRequestAuth(req, urlObj)) {
      res.writeHead(401, { 'Content-Type': 'application/json', ...corsOriginHeaders });
      res.end(JSON.stringify({ jsonrpc: '2.0', error: { code: -32001, message: 'Unauthorized MCP token' } }));
      return;
    }

    if (req.method === 'DELETE') {
      const sid = typeof req.headers['mcp-session-id'] === 'string' ? req.headers['mcp-session-id'].trim() : '';
      if (!sid) {
        res.writeHead(400, { 'Content-Type': 'application/json', ...corsOriginHeaders });
        res.end(JSON.stringify({ error: 'Mcp-Session-Id header is required.' }));
        return;
      }
      if (!activeSessions.has(sid)) {
        res.writeHead(404, { 'Content-Type': 'application/json', ...corsOriginHeaders });
        res.end(JSON.stringify({ error: 'Session not found or already terminated.' }));
        return;
      }
      activeSessions.delete(sid);
      res.writeHead(200, { 'Content-Type': 'application/json', ...corsOriginHeaders });
      res.end(JSON.stringify({ ok: true }));
      return;
    }

    if (req.method !== 'POST') {
      const sid = typeof req.headers['mcp-session-id'] === 'string' ? req.headers['mcp-session-id'].trim() : '';
      if (sid && !activeSessions.has(sid)) {
        res.writeHead(404, { 'Content-Type': 'application/json', ...corsOriginHeaders });
        res.end(JSON.stringify({ error: 'Session not found or terminated. Call initialize to start a new session.' }));
        return;
      }
      res.writeHead(405, { 'Content-Type': 'application/json', Allow: 'POST, DELETE, OPTIONS', ...corsOriginHeaders });
      res.end(JSON.stringify({ error: 'Method Not Allowed. Use POST for MCP Streamable HTTP.' }));
      return;
    }

    const chunks = [];
    let totalBytes = 0;
    for await (const chunk of req) {
      const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
      totalBytes += buf.length;
      if (totalBytes > 2 * 1024 * 1024) {
        res.writeHead(413, { 'Content-Type': 'application/json', ...corsOriginHeaders });
        res.end(JSON.stringify({ jsonrpc: '2.0', id: null, error: { code: -32600, message: 'Payload too large (max 2MB)' } }));
        req.destroy();
        return;
      }
      chunks.push(buf);
    }
    const rawBody = Buffer.concat(chunks).toString('utf8');

    let parsedBody;
    try {
      parsedBody = JSON.parse(rawBody);
    } catch {
      res.writeHead(400, { 'Content-Type': 'application/json', ...corsOriginHeaders });
      res.end(JSON.stringify({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error' } }));
      return;
    }

    // Streamable HTTP 2025-03-26: ANY request carrying an unknown/terminated Mcp-Session-Id MUST return 404
    const sessionHeader = typeof req.headers['mcp-session-id'] === 'string'
      ? req.headers['mcp-session-id'].trim()
      : '';

    if (sessionHeader && !activeSessions.has(sessionHeader)) {
      res.writeHead(404, { 'Content-Type': 'application/json', ...corsOriginHeaders });
      res.end(
        JSON.stringify({
          jsonrpc: '2.0',
          id: null,
          error: { code: -32000, message: 'Session not found or terminated. Call initialize without Mcp-Session-Id to start a new session.' },
        })
      );
      return;
    }

    async function processSingleRpc(rpc) {
      if (!rpc || typeof rpc !== 'object' || Array.isArray(rpc)) {
        return { isNotification: false, payload: { jsonrpc: '2.0', id: null, error: { code: -32600, message: 'Invalid Request' } }, headers: {} };
      }
      const { id, method, params } = rpc;
      if (typeof method === 'string' && (method.startsWith('notifications/') || id === undefined)) {
        return { isNotification: true, payload: null, headers: {} };
      }
      if (method === 'initialize') {
        const sessionId = crypto.randomUUID();
        activeSessions.add(sessionId);
        if (activeSessions.size > 200) {
          const oldest = activeSessions.values().next().value;
          if (oldest) activeSessions.delete(oldest);
        }
        const protocolVersion = params?.protocolVersion || '2025-03-26';
        console.log(\`[MCP] Initialized session \${sessionId} (\${params?.clientInfo?.name || 'client'})\`);
        return {
          isNotification: false,
          headers: { 'Mcp-Session-Id': sessionId },
          payload: {
            jsonrpc: '2.0',
            id,
            result: {
              protocolVersion,
              capabilities: { tools: { listChanged: false } },
              serverInfo: { name: 'GeminiPro Local Bridge', version: CLI_VERSION },
            },
          },
        };
      }
      if (method === 'ping') return { isNotification: false, headers: {}, payload: { jsonrpc: '2.0', id, result: {} } };
      if (method === 'resources/list') return { isNotification: false, headers: {}, payload: { jsonrpc: '2.0', id, result: { resources: [] } } };
      if (method === 'resources/templates/list') return { isNotification: false, headers: {}, payload: { jsonrpc: '2.0', id, result: { resourceTemplates: [] } } };
      if (method === 'prompts/list') return { isNotification: false, headers: {}, payload: { jsonrpc: '2.0', id, result: { prompts: [] } } };
      if (method === 'tools/list') return { isNotification: false, headers: {}, payload: { jsonrpc: '2.0', id, result: { tools: getVisibleTools() } } };
      if (method === 'tools/call') {
        const toolName = params?.name;
        const toolArgs = params?.arguments || {};
        const started = Date.now();
        console.log(\`[MCP] -> \${toolName} \${JSON.stringify(toolArgs).slice(0, 140)}\`);
        try {
          const result = await executeTool(toolName, toolArgs);
          console.log(\`[MCP] <- \${toolName} OK (\${Date.now() - started}ms)\`);
          return {
            isNotification: false,
            headers: {},
            payload: {
              jsonrpc: '2.0',
              id,
              result: { content: [{ type: 'text', text: result.text }], isError: false },
            },
          };
        } catch (err) {
          console.error(\`[MCP] <- \${toolName} ERROR: \${err.message}\`);
          return {
            isNotification: false,
            headers: {},
            payload: {
              jsonrpc: '2.0',
              id,
              result: { content: [{ type: 'text', text: \`Error: \${err.message}\` }], isError: true },
            },
          };
        }
      }
      return {
        isNotification: false,
        headers: {},
        payload: { jsonrpc: '2.0', id: id ?? null, error: { code: -32601, message: \`Method not found: \${method}\` } },
      };
    }

    if (Array.isArray(parsedBody)) {
      if (parsedBody.length === 0) {
        res.writeHead(400, { 'Content-Type': 'application/json', ...corsOriginHeaders });
        res.end(JSON.stringify({ jsonrpc: '2.0', id: null, error: { code: -32600, message: 'Empty batch' } }));
        return;
      }
      if (parsedBody.length > 25) {
        res.writeHead(400, { 'Content-Type': 'application/json', ...corsOriginHeaders });
        res.end(JSON.stringify({ jsonrpc: '2.0', id: null, error: { code: -32600, message: 'Batch size exceeds limit (max 25)' } }));
        return;
      }
      const results = await Promise.all(parsedBody.map((item) => processSingleRpc(item)));
      const mergedHeaders = Object.assign({}, corsOriginHeaders, ...results.map((r) => r.headers));
      const payloads = results.filter((r) => !r.isNotification).map((r) => r.payload);
      if (payloads.length === 0) {
        res.writeHead(202, mergedHeaders);
        res.end();
        return;
      }
      sendRpcResponse(req, res, payloads, mergedHeaders);
      return;
    }

    const single = await processSingleRpc(parsedBody);
    const outHeaders = { ...corsOriginHeaders, ...single.headers };
    if (single.isNotification) {
      res.writeHead(202, outHeaders);
      res.end();
      return;
    }
    sendRpcResponse(req, res, single.payload, outHeaders);
  });

  function listenWithFallback(port, attemptsLeft = 10) {
    server.once('error', (err) => {
      if (err.code === 'EADDRINUSE' && attemptsLeft > 0) {
        console.warn(\`[GeminiPro] Port \${port} is busy, trying \${port + 1}...\`);
        listenWithFallback(port + 1, attemptsLeft - 1);
      } else {
        console.error('[GeminiPro] Failed to bind local server:', err.message);
        process.exit(1);
      }
    });

    server.listen(port, '127.0.0.1', () => {
      cli.port = port;
      console.log('');
      console.log('==================================================================');
      console.log(\`  GeminiPro Local MCP Server v\${CLI_VERSION}\`);
      console.log(\`  Workspace : \${ROOT_REAL}\`);
      console.log(\`  Git Branch: \${getGitBranch()}\`);
      console.log(\`  Policy    : readOnly=\${policy.readOnly} | shellMode=\${policy.shellMode} | urlToken=\${policy.allowUrlToken}\`);
      console.log('------------------------------------------------------------------');
      console.log(\`  Local Endpoint (Header Auth): http://127.0.0.1:\${port}/mcp\`);
      console.log(\`  Bearer Token                : \${ACTIVE_TOKEN}\`);
      if (policy.allowUrlToken) {
        console.log(\`  Local Endpoint (URL Token)  : http://127.0.0.1:\${port}/mcp/\${ACTIVE_TOKEN}\`);
      }
      console.log('==================================================================');
      console.log('  Security tip: Never share your token URL. Press Ctrl+C to shut down immediately.');
      console.log('');

      if (!cli.noTunnel) {
        launchCloudflared(port);
      }
    });
  }

  let activeTunnel = null;
  const shutdownDirect = () => {
    if (activeTunnel) {
      try { activeTunnel.kill('SIGTERM'); } catch {}
    }
    server.close(() => process.exit(0));
    setTimeout(() => process.exit(0), 1500).unref();
  };
  process.on('SIGINT', shutdownDirect);
  process.on('SIGTERM', shutdownDirect);

  function launchCloudflared(port) {
    console.log('[Tunnel] Starting Cloudflare Quick Tunnel (cloudflared)...');
    const tunnel = spawn('cloudflared', ['tunnel', '--url', \`http://127.0.0.1:\${port}\`, '--no-autoupdate'], {
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    activeTunnel = tunnel;

    let printed = false;
    const handleOutput = (chunk) => {
      const text = chunk.toString('utf8');
      const match = text.match(/https:\\/\\/[a-z0-9-]+\\.trycloudflare\\.com/i);
      if (match && !printed) {
        printed = true;
        const publicBase = match[0];
        console.log('');
        console.log('>>> PUBLIC HTTPS ENDPOINT READY FOR GEMINI WEB <<<');
        console.log(\`  Recommended (Header Auth): \${publicBase}/mcp\`);
        console.log(\`  Authorization Header     : Bearer \${ACTIVE_TOKEN}\`);
        if (policy.allowUrlToken) {
          console.log(\`  Quick Paste URL          : \${publicBase}/mcp/\${ACTIVE_TOKEN}\`);
        }
        console.log('');
      }
    };

    tunnel.stdout.on('data', handleOutput);
    tunnel.stderr.on('data', handleOutput);

    tunnel.on('error', () => {
      console.warn('[Tunnel] cloudflared was not found in PATH.');
      console.warn('  Install it quickly:');
      console.warn('    macOS  : brew install cloudflared');
      console.warn('    Windows: winget install Cloudflare.cloudflared');
      console.warn('    Linux  : https://developers.cloudflare.com/cloudflare-one/connections/connect-networks/downloads/');
      console.warn('  Or run GeminiPro in Cloud Relay mode with --relay <wss-url> --token <token>.');
    });
  }

  listenWithFallback(cli.port);
}

if (cli.relay) {
  startRelayMode(cli.relay);
} else {
  startLocalDirectMode();
}
`;
}
