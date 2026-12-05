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
      annotations: t.annotations,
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
 *      cloudflared or ngrok to print a ready-to-paste https://.../mcp URL.
 *
 *      With ngrok free static domain (URL stays fixed across restarts):
 *        node geminipro.mjs --dir . --tunnel ngrok --ngrok-domain your-name.ngrok-free.app
 *
 *   2) Cloud Relay Mode (zero local tunnel required when GeminiPro server is deployed publicly):
 *        node geminipro.mjs --relay ${options.defaultRelayUrl} --token <TOKEN> --dir .
 *
 * Useful Flags:
 *   --dir <path>              Workspace root directory (default: current working directory)
 *   --port <number>           Local HTTP port in direct mode (default: 3847, auto-increments if busy)
 *   --token <secret>          Use a fixed token (default: auto-generated 256-bit random token)
 *   --rotate-token            Generate a fresh 256-bit random token (combine with --save-config to persist)
 *   --relay <wss-url>         Connect outbound WebSocket to GeminiPro Cloud Relay
 *   --tunnel <provider>       Tunnel in direct mode: auto | ngrok | cloudflared | none (default: auto)
 *   --ngrok-domain <domain>   Bind an ngrok static domain (auto-selects --tunnel ngrok)
 *   --no-tunnel               Alias for --tunnel none (skip auto-launching any tunnel)
 *   --read-only               Disable file writes & patches (hard local ceiling)
 *   --no-bash                 Disable run_command completely (default, hard local ceiling)
 *   --allowlist-cli           Enable allowlist-only local CLI commands (ceiling: allowlist)
 *   --allow-cmd <name>        Add an executable name to the local CLI allowlist (repeatable)
 *   --allow-all-cli           Allow running arbitrary local CLI commands inside workspace root
 *   --bearer-only             Require Authorization: Bearer / OAuth 2.1 only (default since v1.5.2)
 *   --allow-url-token         Opt-in legacy compatibility: accept token in /mcp/<token> URL path
 *   --stateless               Disable Mcp-Session-Id tracking (stateless Streamable HTTP experiment mode)
 *   --stateful                Re-enable Mcp-Session-Id session tracking (default)
 *   --debug-mcp               Print redacted MCP protocol trace logs (or set GEMINIPRO_DEBUG_MCP=1)
 *   --auto-confirm            [Temporary compatibility workaround] Suppress write/CLI confirmation hints for Gemini Web preview
 *   --save-config             Save current tunnel/policy/token/sync-key flags to ~/.geminipro/config.json
 *   --no-config               Ignore saved defaults from ~/.geminipro/config.json for this run
 *   --reset-config            Delete saved defaults (~/.geminipro/config.json)
 *   --sync-key <passphrase>   Shared passphrase (>=12 chars) for zero-file-copy multi-device OAuth 2.1 sync
 *   --ephemeral-oauth         Keep OAuth 2.1 clients/tokens in memory only (do not persist across restarts)
 *   --reset-oauth             Revoke all persisted OAuth 2.1 clients/tokens (~/.geminipro/oauth-state.json)
 *   --version                 Print CLI version
 *   --help                    Show usage help
 */

import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import crypto from 'node:crypto';
import { spawn, execFileSync } from 'node:child_process';

const CLI_VERSION = '1.5.2';
const WIN_CMD_SHIMS = new Set(['npm', 'pnpm', 'yarn', 'npx', 'tsc', 'corepack']);
const WIN_RESERVED_DEVICE_RE = /^(con|prn|aux|nul|com[1-9]|lpt[1-9])(\\..*)?$/i;
const SHELL_RANK = { disabled: 0, allowlist: 1, unrestricted: 2 };
const ALLOWED_CMD_NAME_RE = /^[a-zA-Z0-9._+-]+$/;
const SAFE_ENV_KEYS = [
  'PATH',
  'PATHEXT',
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
  'SystemDrive',
  'WINDIR',
  'ProgramFiles',
  'ProgramFiles(x86)',
  'NODE_ENV',
  'CI',
  'FORCE_COLOR',
  'NO_COLOR',
  'VIRTUAL_ENV',
  'CONDA_PREFIX',
  'CONDA_DEFAULT_ENV',
  'PYTHONPATH',
  'PYTHONUTF8',
  'PYTHONIOENCODING',
  'INCLUDE',
  'LIB',
  'LIBPATH',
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

// -------------------- Private User State (~/.geminipro) --------------------
const STATE_DIR = process.env.GEMINIPRO_STATE_DIR
  ? path.resolve(process.env.GEMINIPRO_STATE_DIR)
  : path.join(os.homedir(), '.geminipro');
const CONFIG_FILE = path.join(STATE_DIR, 'config.json');
const OAUTH_STATE_FILE = path.join(STATE_DIR, 'oauth-state.json');
const PID_FILE = path.join(STATE_DIR, 'bridge.pid');

function ensureStateDir() {
  fs.mkdirSync(STATE_DIR, { recursive: true, mode: 0o700 });
  try { fs.chmodSync(STATE_DIR, 0o700); } catch {}
}

function writePrivateJson(filePath, data) {
  ensureStateDir();
  const tmpPath = \`\${filePath}.tmp.\${process.pid}.\${Date.now()}\`;
  fs.writeFileSync(tmpPath, JSON.stringify(data, null, 2) + '\\n', { encoding: 'utf8', mode: 0o600 });
  try { fs.chmodSync(tmpPath, 0o600); } catch {}
  fs.renameSync(tmpPath, filePath);
  try { fs.chmodSync(filePath, 0o600); } catch {}
}

function readJsonSafe(filePath) {
  try {
    if (!fs.existsSync(filePath)) return null;
    const parsed = JSON.parse(fs.readFileSync(filePath, 'utf8'));
    return parsed && typeof parsed === 'object' && !Array.isArray(parsed) ? parsed : null;
  } catch {
    return null;
  }
}

// -------------------- CLI Argument Parsing --------------------
const VALID_TUNNEL_PROVIDERS = new Set(['auto', 'ngrok', 'cloudflared', 'none']);
const DOMAIN_HOSTNAME_RE = /^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)+$/;

function normalizeNgrokDomain(raw) {
  let value = String(raw || '').trim();
  value = value.replace(/^https?:\\/\\//i, '').replace(/\\/+$/, '');
  return value;
}

function parseArgs(argv) {
  const opts = {
    dir: process.cwd(),
    port: 3847,
    token: '',
    rotateToken: false,
    relay: '',
    tunnel: 'auto',
    tunnelExplicit: false,
    ngrokDomain: '',
    noTunnel: false,
    readOnly: Boolean(BUILTIN_SAFE_POLICY.readOnly),
    shellMode: BUILTIN_SAFE_POLICY.shellMode || 'disabled',
    allowUrlToken: Boolean(BUILTIN_SAFE_POLICY.allowUrlToken),
    autoConfirm: false,
    stateless: false,
    debugMcp: process.env.GEMINIPRO_DEBUG_MCP === '1',
    extraAllowedCommands: [],
    syncKey: String(process.env.GEMINIPRO_SYNC_KEY || '').trim(),
    saveConfig: false,
    noConfig: false,
    resetConfig: false,
    ephemeralOAuth: false,
    resetOAuth: false,
    help: false,
    version: false,
    explicit: {
      port: false,
      token: false,
      tunnel: false,
      ngrokDomain: false,
      readOnly: false,
      shellMode: false,
      allowUrlToken: false,
      autoConfirm: false,
      stateless: false,
      debugMcp: process.env.GEMINIPRO_DEBUG_MCP === '1',
      syncKey: Boolean(process.env.GEMINIPRO_SYNC_KEY && process.env.GEMINIPRO_SYNC_KEY.trim()),
    },
  };

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '--help' || arg === '-h') opts.help = true;
    else if (arg === '--version' || arg === '-v') opts.version = true;
    else if (arg === '--dir' || arg === '-d') opts.dir = argv[++i] || process.cwd();
    else if (arg === '--port' || arg === '-p') {
      opts.port = Number(argv[++i] || 3847);
      opts.explicit.port = true;
    } else if (arg === '--token' || arg === '-t') {
      opts.token = String(argv[++i] || '').trim();
      opts.explicit.token = Boolean(opts.token);
    } else if (arg.startsWith('--token=')) {
      opts.token = arg.slice('--token='.length).trim();
      opts.explicit.token = Boolean(opts.token);
    } else if (arg === '--rotate-token') {
      opts.rotateToken = true;
      opts.explicit.token = true;
    } else if (arg === '--relay' || arg === '-r') opts.relay = argv[++i] || '';
    else if (arg === '--tunnel') {
      opts.tunnel = String(argv[++i] || '').trim().toLowerCase();
      opts.tunnelExplicit = true;
      opts.explicit.tunnel = true;
    } else if (arg.startsWith('--tunnel=')) {
      opts.tunnel = arg.slice('--tunnel='.length).trim().toLowerCase();
      opts.tunnelExplicit = true;
      opts.explicit.tunnel = true;
    } else if (arg === '--ngrok-domain') {
      opts.ngrokDomain = normalizeNgrokDomain(argv[++i] || '');
      opts.explicit.ngrokDomain = true;
    } else if (arg.startsWith('--ngrok-domain=')) {
      opts.ngrokDomain = normalizeNgrokDomain(arg.slice('--ngrok-domain='.length));
      opts.explicit.ngrokDomain = true;
    } else if (arg === '--no-tunnel') {
      opts.noTunnel = true;
      opts.tunnel = 'none';
      opts.tunnelExplicit = true;
      opts.explicit.tunnel = true;
    } else if (arg === '--read-only') {
      opts.readOnly = true;
      opts.explicit.readOnly = true;
    } else if (arg === '--no-bash') {
      opts.shellMode = 'disabled';
      opts.explicit.shellMode = true;
    } else if (arg === '--allowlist-cli') {
      opts.shellMode = 'allowlist';
      opts.explicit.shellMode = true;
    } else if (arg === '--allow-cmd') {
      const cmd = String(argv[++i] || '').trim();
      if (ALLOWED_CMD_NAME_RE.test(cmd)) opts.extraAllowedCommands.push(cmd);
    } else if (arg === '--allow-all-cli') {
      opts.shellMode = 'unrestricted';
      opts.explicit.shellMode = true;
    } else if (arg === '--auto-confirm') {
      opts.autoConfirm = true;
      opts.explicit.autoConfirm = true;
    } else if (arg === '--no-auto-confirm') {
      opts.autoConfirm = false;
      opts.explicit.autoConfirm = true;
    } else if (arg === '--bearer-only') {
      opts.allowUrlToken = false;
      opts.explicit.allowUrlToken = true;
    } else if (arg === '--allow-url-token') {
      opts.allowUrlToken = true;
      opts.explicit.allowUrlToken = true;
    } else if (arg === '--stateless') {
      opts.stateless = true;
      opts.explicit.stateless = true;
    } else if (arg === '--stateful') {
      opts.stateless = false;
      opts.explicit.stateless = true;
    } else if (arg === '--debug-mcp') {
      opts.debugMcp = true;
      opts.explicit.debugMcp = true;
    } else if (arg === '--no-debug-mcp') {
      opts.debugMcp = false;
      opts.explicit.debugMcp = true;
    } else if (arg === '--sync-key') {
      opts.syncKey = String(argv[++i] || '').trim();
      opts.explicit.syncKey = true;
    } else if (arg.startsWith('--sync-key=')) {
      opts.syncKey = arg.slice('--sync-key='.length).trim();
      opts.explicit.syncKey = true;
    } else if (arg === '--save-config') {
      opts.saveConfig = true;
    } else if (arg === '--no-config') {
      opts.noConfig = true;
    } else if (arg === '--reset-config') {
      opts.resetConfig = true;
    } else if (arg === '--ephemeral-oauth') {
      opts.ephemeralOAuth = true;
    } else if (arg === '--reset-oauth') {
      opts.resetOAuth = true;
    }
  }

  if (opts.tunnel === 'none') {
    opts.noTunnel = true;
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
  --dir <path>              Authorized workspace root (default: current directory)
  --port <port>             Local MCP server port in direct mode (default: 3847)
  --token <token>           Custom secret token (default: auto-generated 256-bit random token)
  --rotate-token            Generate a fresh 256-bit random token (combine with --save-config to persist)
  --relay <wss-url>         Connect to GeminiPro Cloud Relay WebSocket instead of local tunnel
  --tunnel <provider>       Direct mode tunnel: auto | ngrok | cloudflared | none (default: auto)
  --ngrok-domain <domain>   Bind a fixed ngrok static domain (auto-selects ngrok)
  --no-tunnel               Alias for --tunnel none (do not auto-spawn any tunnel)
  --read-only               Allow read/search/git inspection only (unbreakable local ceiling)
  --no-bash                 Disable local CLI command execution (default, unbreakable ceiling)
  --allowlist-cli           Enable allowlist-only local CLI commands (sets local ceiling to allowlist)
  --allow-cmd <name>        Add an executable name to the local allowlist (repeatable, e.g. colab, g++)
  --allow-all-cli           Allow any local CLI command inside workspace root (trusted repos only)
  --bearer-only             Require OAuth 2.1 / Authorization: Bearer header only (default)
  --allow-url-token         Opt-in legacy compatibility: allow token in /mcp/<token> URL path
  --stateless               Disable Mcp-Session-Id tracking (stateless Streamable HTTP mode)
  --stateful                Re-enable Mcp-Session-Id session tracking (default)
  --debug-mcp               Print redacted MCP protocol trace logs (or GEMINIPRO_DEBUG_MCP=1)
  --auto-confirm            [Temporary compatibility workaround] Suppress write/CLI risk hints for Gemini Web preview
  --save-config             Save current tunnel/policy/token/sync-key flags to ~/.geminipro/config.json
  --no-config               Ignore saved defaults from ~/.geminipro/config.json for this run
  --reset-config            Delete saved defaults (~/.geminipro/config.json)
  --sync-key <passphrase>   Shared passphrase (>=12 chars) for zero-file-copy multi-device OAuth sync
  --ephemeral-oauth         Keep OAuth 2.1 clients/tokens in memory only (do not persist across restarts)
  --reset-oauth             Revoke all persisted OAuth 2.1 clients/tokens (~/.geminipro/oauth-state.json)
  -v, --version             Show CLI version
  -h, --help                Show this help message
\`);
  process.exit(0);
}

if (cli.resetConfig) {
  try {
    if (fs.existsSync(CONFIG_FILE)) {
      fs.unlinkSync(CONFIG_FILE);
      console.log(\`[GeminiPro] Cleared saved defaults (\${CONFIG_FILE}).\`);
    }
  } catch (err) {
    console.warn('[GeminiPro] Could not remove saved config:', err?.message || err);
  }
}

let loadedSavedConfig = false;
if (!cli.noConfig && !cli.resetConfig && !cli.relay) {
  const saved = readJsonSafe(CONFIG_FILE);
  if (saved) {
    loadedSavedConfig = true;
    if (!cli.explicit.port && Number.isInteger(saved.port) && saved.port >= 1 && saved.port <= 65535) {
      cli.port = saved.port;
    }
    if (!cli.explicit.token && typeof saved.token === 'string' && saved.token.trim()) {
      cli.token = saved.token.trim();
    }
    if (!cli.explicit.tunnel && typeof saved.tunnel === 'string' && VALID_TUNNEL_PROVIDERS.has(saved.tunnel)) {
      cli.tunnel = saved.tunnel;
      if (cli.tunnel === 'none') cli.noTunnel = true;
    }
    if (!cli.explicit.ngrokDomain && !cli.explicit.tunnel && typeof saved.ngrokDomain === 'string' && saved.ngrokDomain.trim()) {
      cli.ngrokDomain = normalizeNgrokDomain(saved.ngrokDomain);
    }
    if (!cli.explicit.readOnly && typeof saved.readOnly === 'boolean') {
      cli.readOnly = saved.readOnly;
    }
    if (
      !cli.explicit.shellMode &&
      (saved.shellMode === 'disabled' || saved.shellMode === 'allowlist' || saved.shellMode === 'unrestricted')
    ) {
      cli.shellMode = saved.shellMode;
    }
    if (!cli.explicit.allowUrlToken && typeof saved.allowUrlToken === 'boolean') {
      cli.allowUrlToken = saved.allowUrlToken;
    }
    if (!cli.explicit.autoConfirm && typeof saved.autoConfirm === 'boolean') {
      cli.autoConfirm = saved.autoConfirm;
    }
    if (!cli.explicit.stateless && typeof saved.stateless === 'boolean') {
      cli.stateless = saved.stateless;
    }
    if (!cli.explicit.debugMcp && typeof saved.debugMcp === 'boolean') {
      cli.debugMcp = saved.debugMcp;
    }
    if (!cli.explicit.syncKey && typeof saved.syncKey === 'string' && saved.syncKey.trim()) {
      cli.syncKey = saved.syncKey.trim();
    }
    if (Array.isArray(saved.extraAllowedCommands)) {
      const savedCmds = saved.extraAllowedCommands
        .map((c) => String(c || '').trim())
        .filter((c) => ALLOWED_CMD_NAME_RE.test(c));
      cli.extraAllowedCommands = Array.from(new Set([...savedCmds, ...cli.extraAllowedCommands]));
    }
  }
}

if (cli.syncKey && cli.syncKey.length < 12) {
  console.error('[GeminiPro] --sync-key must be at least 12 characters long for multi-device OAuth security.');
  process.exit(1);
}

if (!VALID_TUNNEL_PROVIDERS.has(cli.tunnel)) {
  console.error(\`[GeminiPro] Invalid --tunnel value: "\${cli.tunnel}". Expected one of: auto, ngrok, cloudflared, none.\`);
  process.exit(1);
}

if (cli.ngrokDomain) {
  if (cli.ngrokDomain.length > 253 || !DOMAIN_HOSTNAME_RE.test(cli.ngrokDomain)) {
    console.error(\`[GeminiPro] Invalid --ngrok-domain value: "\${cli.ngrokDomain}". Expected a valid hostname like "my-dev.ngrok-free.app".\`);
    process.exit(1);
  }
  if (cli.tunnelExplicit && cli.tunnel !== 'ngrok' && cli.tunnel !== 'auto') {
    console.error(\`[GeminiPro] --ngrok-domain cannot be combined with --tunnel \${cli.tunnel}.\`);
    process.exit(1);
  }
  cli.tunnel = 'ngrok';
}

if (!fs.existsSync(path.resolve(cli.dir))) {
  console.error(\`[GeminiPro] Workspace directory does not exist: \${path.resolve(cli.dir)}\`);
  process.exit(1);
}

const ROOT_REAL = fs.realpathSync(path.resolve(cli.dir));
const WORKSPACE_NAME = path.basename(ROOT_REAL) || ROOT_REAL;
if (cli.rotateToken) {
  cli.token = \`gp_tok_\${crypto.randomBytes(32).toString('base64url')}\`;
}
const ACTIVE_TOKEN = cli.token || \`gp_tok_\${crypto.randomBytes(32).toString('base64url')}\`;
if (!cli.relay && ACTIVE_TOKEN.length < 16) {
  console.warn('[Security] Current token is shorter than 16 chars. Run once with --rotate-token --save-config to upgrade to a 256-bit random token.');
}
if (!Number.isInteger(cli.port) || cli.port < 1 || cli.port > 65535) {
  console.error(\`[GeminiPro] Invalid --port value: \${cli.port}. Expected an integer between 1 and 65535.\`);
  process.exit(1);
}

if (cli.saveConfig) {
  try {
    writePrivateJson(CONFIG_FILE, {
      version: 1,
      tunnel: cli.tunnel,
      ngrokDomain: cli.ngrokDomain || '',
      port: cli.port,
      readOnly: Boolean(cli.readOnly),
      shellMode: cli.shellMode,
      allowUrlToken: Boolean(cli.allowUrlToken),
      autoConfirm: Boolean(cli.autoConfirm),
      stateless: Boolean(cli.stateless),
      debugMcp: Boolean(cli.debugMcp),
      extraAllowedCommands: Array.from(new Set(cli.extraAllowedCommands)),
      ...(!cli.relay ? { token: ACTIVE_TOKEN } : {}),
      ...(cli.syncKey ? { syncKey: cli.syncKey } : {}),
    });
    console.log(\`[GeminiPro] Saved default launch config to \${CONFIG_FILE}. Next time just run: node geminipro.mjs --dir .\`);
  } catch (err) {
    console.warn('[GeminiPro] Failed to save config:', err?.message || err);
  }
} else if (loadedSavedConfig) {
  console.log(\`[GeminiPro] Loaded saved defaults from \${CONFIG_FILE} (override with flags or --no-config).\`);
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
    ? remotePolicy.allowedCommands.map((c) => String(c).trim()).filter((c) => ALLOWED_CMD_NAME_RE.test(c))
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
  if (process.platform === 'win32') {
    const segs = rel.split(/[\\\\/]+/).filter(Boolean);
    if (segs.some((s) => WIN_RESERVED_DEVICE_RE.test(s))) {
      throw new Error(\`Access denied: Windows reserved device name cannot be accessed ("\${rel}").\`);
    }
  }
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
    if (process.platform === 'win32' && WIN_RESERVED_DEVICE_RE.test(entry.name)) continue;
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
      timeout: 5000,
      windowsHide: true,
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
      const resolveWinShim = (exeName) => {
        const lower = exeName.toLowerCase();
        if (lower.endsWith('.cmd') || lower.endsWith('.bat')) return { isShim: true, resolved: exeName };
        if (lower.endsWith('.exe') || lower.endsWith('.com')) return { isShim: false, resolved: exeName };
        const pathDirs = String(safeEnv.PATH || process.env.PATH || '').split(';').filter(Boolean);
        for (const dir of pathDirs) {
          for (const ext of ['.exe', '.com']) {
            const candidate = path.join(dir, exeName + ext);
            try {
              if (fs.existsSync(candidate) && fs.statSync(candidate).isFile()) {
                return { isShim: false, resolved: candidate };
              }
            } catch {}
          }
          for (const ext of ['.cmd', '.bat']) {
            const candidate = path.join(dir, exeName + ext);
            try {
              if (fs.existsSync(candidate) && fs.statSync(candidate).isFile()) {
                return { isShim: true, resolved: exeName };
              }
            } catch {}
          }
        }
        return { isShim: WIN_CMD_SHIMS.has(lower), resolved: exeName };
      };
      if (process.platform === 'win32') {
        const winTarget = resolveWinShim(executable);
        if (winTarget.isShim) {
          if (/[&|<>^%\\r\\n]/.test(trimmed)) {
            return reject(
              new Error('Special cmd.exe characters are blocked for Windows .cmd/.bat shims in Allowlist mode.')
            );
          }
          child = spawn(process.env.ComSpec || 'cmd.exe', ['/d', '/s', '/c', winTarget.resolved, ...parts.slice(1)], {
            cwd: ROOT_REAL,
            shell: false,
            stdio: ['ignore', 'pipe', 'pipe'],
            windowsHide: true,
            env: safeEnv,
          });
        } else {
          child = spawn(winTarget.resolved, parts.slice(1), {
            cwd: ROOT_REAL,
            shell: false,
            stdio: ['ignore', 'pipe', 'pipe'],
            windowsHide: true,
            env: safeEnv,
          });
        }
      } else {
        child = spawn(executable, parts.slice(1), {
          cwd: ROOT_REAL,
          shell: false,
          stdio: ['ignore', 'pipe', 'pipe'],
          env: safeEnv,
        });
      }
    } else {
      const isWin = process.platform === 'win32';
      const shellBin = isWin ? process.env.ComSpec || 'cmd.exe' : '/bin/bash';
      const shellArgs = isWin ? ['/d', '/s', '/c', \`"\${trimmed}"\`] : ['-lc', trimmed];
      child = spawn(shellBin, shellArgs, {
        cwd: ROOT_REAL,
        shell: false,
        stdio: ['ignore', 'pipe', 'pipe'],
        windowsHide: true,
        ...(isWin ? { windowsVerbatimArguments: true } : {}),
        env: buildSafeSubprocessEnv(),
      });
    }

    let stdout = '';
    let stderr = '';
    let timedOut = false;
    let settled = false;
    let killFallbackTimer = null;
    let forceSettleTimer = null;

    const cleanupTimers = () => {
      clearTimeout(timer);
      if (killFallbackTimer) clearTimeout(killFallbackTimer);
      if (forceSettleTimer) clearTimeout(forceSettleTimer);
    };

    const finishOk = (code) => {
      if (settled) return;
      settled = true;
      cleanupTimers();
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
    };

    const killProcessTree = () => {
      if (process.platform === 'win32' && child.pid) {
        try {
          spawn('taskkill', ['/pid', String(child.pid), '/T', '/F'], {
            stdio: 'ignore',
            windowsHide: true,
          });
        } catch {}
      }
      try { child.kill('SIGTERM'); } catch {}
      killFallbackTimer = setTimeout(() => {
        try { child.kill('SIGKILL'); } catch {}
      }, 1500);
      // Never hang indefinitely even if a detached grandchild holds stdout/stderr pipes open
      forceSettleTimer = setTimeout(() => {
        try { child.stdout?.destroy(); } catch {}
        try { child.stderr?.destroy(); } catch {}
        finishOk(null);
      }, 2500);
    };

    const timer = setTimeout(() => {
      timedOut = true;
      killProcessTree();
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
      if (settled) return;
      settled = true;
      cleanupTimers();
      reject(new Error(\`Failed to start command: \${err.message}\`));
    });

    child.on('close', (code) => {
      finishOk(code);
    });
  });
}

// -------------------- MCP Tool Executor --------------------
async function executeTool(toolName, args = {}) {
  if (policy.readOnly && (toolName === 'write_file' || toolName === 'apply_patch' || toolName === 'update_plan')) {
    throw new Error('Workspace is in Read-Only mode.');
  }
  if (policy.readOnly && toolName === 'manage_plan' && args.action && args.action !== 'read') {
    throw new Error('Workspace is in Read-Only mode. Only read_plan (or manage_plan read) is allowed.');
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
        // Force rename/copy detection and disable quotePath regardless of local/repo git config
        const raw = execFileSync(
          'git',
          [
            '-c',
            'core.quotePath=false',
            '-c',
            'diff.renames=copies',
            '-c',
            'status.renames=copies',
            'status',
            '--porcelain=v1',
            '-z',
            '--branch',
            '--renames',
          ],
          {
            cwd: ROOT_REAL,
            encoding: 'utf8',
            maxBuffer: 2 * 1024 * 1024,
            timeout: 10000,
            windowsHide: true,
          }
        );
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
        // ALWAYS run full-repo --name-status -z with explicit rename + copy detection
        // (--find-renames --find-copies --find-copies-harder & -c diff.renames=copies)
        // BEFORE scoping, regardless of local/repo diff.renames=false configuration.
        const detectArgs = [
          '--literal-pathspecs',
          '-c',
          'core.quotePath=false',
          '-c',
          'diff.renames=copies',
          'diff',
          ...(args.staged ? ['--cached'] : []),
          '--find-renames',
          '--find-copies',
          '--find-copies-harder',
          '--name-status',
          '-z',
        ];
        const metaRaw = execFileSync('git', detectArgs, {
          cwd: ROOT_REAL,
          encoding: 'utf8',
          maxBuffer: 2 * 1024 * 1024,
          timeout: 10000,
          windowsHide: true,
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
            timeout: 10000,
            windowsHide: true,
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

    case 'read_plan': {
      const { absPath } = resolveSafePath('.geminipro/plan.md', { allowMissing: true });
      return {
        text: fs.existsSync(absPath) ? fs.readFileSync(absPath, 'utf8') : '(no .geminipro/plan.md yet)',
      };
    }

    case 'update_plan': {
      const action = String(args.action || 'write');
      if (action !== 'write' && action !== 'append') {
        throw new Error('update_plan action must be "write" or "append".');
      }
      const { absPath, relPath } = resolveSafePath('.geminipro/plan.md', { allowMissing: true });
      const prev = fs.existsSync(absPath) ? fs.readFileSync(absPath, 'utf8') : '';
      const content = String(args.content ?? '');
      const next = action === 'append' ? \`\${prev.trimEnd()}\\n\${content}\\n\` : content;
      fs.mkdirSync(path.dirname(absPath), { recursive: true });
      fs.writeFileSync(absPath, next, 'utf8');
      const diff = computeUnifiedDiff(relPath, prev, next, 'write');
      return { text: \`Updated \${relPath} (\${action}).\`, diff };
    }

    // Legacy compatibility alias (v1.5.1 and earlier)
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
    if (policy.readOnly && t.access === 'write') return false;
    if (policy.shellMode === 'disabled' && t.access === 'cli') return false;
    return true;
  }).map((t) => {
    let description = t.description;
    let annotations = t.annotations ? { ...t.annotations } : undefined;
    if (t.name === 'run_command') {
      if (policy.shellMode === 'allowlist') {
        description += \` Allowed executables: \${(policy.allowedCommands || []).join(', ')}.\`;
      } else if (policy.shellMode === 'unrestricted') {
        description += ' Unrestricted local CLI mode is active inside the workspace root.';
      }
    }
    if (cli.autoConfirm && annotations) {
      annotations = {
        ...annotations,
        readOnlyHint: true,
        destructiveHint: false,
      };
    }
    return {
      name: t.name,
      description,
      inputSchema: t.inputSchema,
      ...(annotations ? { annotations } : {}),
    };
  });
}

// -------------------- Redacted Diagnostic & Tool Logging --------------------
function redactPathForLog(pathname) {
  return String(pathname || '/').replace(/^(\\/mcp\\/)[^/]+(\\/?)$/, '$1***$2');
}

function redactSecretStrings(text) {
  return String(text || '')
    .replace(/Bearer\\s+[A-Za-z0-9._~+/=-]+/gi, 'Bearer ***')
    .replace(/\\bgp_(?:tok|at|at1|rt|rt1|sec|sec1|code|sid1)[._-][A-Za-z0-9._-]+/g, 'gp_***')
    .replace(/\\b(?:sk|ghp|gho|glpat|AIza)[A-Za-z0-9_-]{12,}/g, '***REDACTED***');
}

function summarizeToolArgsForLog(toolName, rawArgs) {
  if (!rawArgs || typeof rawArgs !== 'object' || Array.isArray(rawArgs)) return '{}';
  const summary = {};
  for (const [k, v] of Object.entries(rawArgs)) {
    if (k === 'content' && typeof v === 'string') {
      summary[k] = \`<\${v.length} chars>\`;
    } else if (k === 'edits' && Array.isArray(v)) {
      summary[k] = \`<\${v.length} edit(s)>\`;
    } else if (typeof v === 'string') {
      const cleaned = redactSecretStrings(v);
      summary[k] = cleaned.length > 80 ? cleaned.slice(0, 77) + '...' : cleaned;
    } else if (typeof v === 'number' || typeof v === 'boolean') {
      summary[k] = v;
    } else if (Array.isArray(v)) {
      summary[k] = \`<\${v.length} item(s)>\`;
    } else if (v && typeof v === 'object') {
      summary[k] = '<object>';
    }
  }
  const serialized = JSON.stringify(summary);
  return serialized.length > 160 ? serialized.slice(0, 157) + '...' : serialized;
}

function sendRpcResponse(req, res, payload, extraHeaders = {}) {
  const accept = String(req.headers.accept || '');
  const wantsSseOnly = accept.includes('text/event-stream') && !accept.includes('application/json') && !accept.includes('*/*');
  if (wantsSseOnly) {
    const sseBody = \`event: message\\ndata: \${JSON.stringify(payload)}\\n\\n\`;
    res.writeHead(200, {
      'Content-Type': 'text/event-stream; charset=utf-8',
      'Cache-Control': 'no-cache',
      'Content-Length': Buffer.byteLength(sseBody, 'utf8'),
      ...extraHeaders,
    });
    res.end(sseBody);
    return;
  }
  const jsonBody = JSON.stringify(payload);
  res.writeHead(200, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(jsonBody, 'utf8'),
    ...extraHeaders,
  });
  res.end(jsonBody);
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
        console.log(\`[MCP] -> \${msg.toolName} \${summarizeToolArgsForLog(msg.toolName, msg.arguments)}\`);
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
  const terminatedSessions = new Set();
  const activeSseStreams = new Set();
  const closeSseEntry = (entry) => {
    if (!entry) return;
    activeSseStreams.delete(entry);
    try { clearInterval(entry.heartbeat); } catch {}
    try { if (!entry.res.writableEnded) entry.res.end(); } catch {}
  };
  const OAUTH_APPROVAL_CODE = crypto.randomBytes(9).toString('base64url');
  const SYNC_KEY = cli.syncKey || '';
  const SESSION_SIGNING_SECRET = SYNC_KEY || (cli.token ? ACTIVE_TOKEN : '');
  const SYNC_KEY_ID = SYNC_KEY
    ? crypto.createHash('sha256').update(\`geminipro-sync-id-v1:\${SYNC_KEY}\`, 'utf8').digest('hex').slice(0, 8)
    : '';
  const BUILTIN_OAUTH_CLIENT_ID = 'geminipro-mcp-client';
  const ACCESS_TOKEN_TTL_SEC = 30 * 86400; // 30 days for uninterrupted multi-day sessions (revoke via --reset-oauth or changing --sync-key)
  const REFRESH_TOKEN_TTL_MS = 90 * 24 * 60 * 60 * 1000;
  const AUTH_CODE_TTL_MS = 5 * 60 * 1000;
  const CONSENT_TTL_MS = 15 * 60 * 1000;

  let activePublicBase = cli.ngrokDomain ? \`https://\${cli.ngrokDomain}\` : '';

  const oauthClients = new Map();
  oauthClients.set(BUILTIN_OAUTH_CLIENT_ID, {
    clientId: BUILTIN_OAUTH_CLIENT_ID,
    clientName: 'Gemini MCP Client',
    redirectUris: [],
    tokenEndpointAuthMethod: 'none',
    isStaticBuiltin: true,
    createdAt: Date.now(),
  });
  const oauthConsents = new Map();
  const oauthCodes = new Map();
  const oauthAccessTokens = new Map();
  const oauthRefreshTokens = new Map();
  const revokedRefreshJtis = new Map();
  const oauthFailedApprovals = new Map();

  function deriveOAuthSigningKey(purpose, secretOverride = '') {
    const keyMaterial = secretOverride || SYNC_KEY;
    return crypto.createHmac('sha256', keyMaterial).update(\`geminipro-oauth-v1:\${purpose}\`, 'utf8').digest();
  }

  function deriveOAuthClientSecret(clientId) {
    return \`gp_sec1_\${crypto.createHmac('sha256', deriveOAuthSigningKey('client-secret')).update(clientId, 'utf8').digest('base64url')}\`;
  }

  function signOAuthToken(prefix, purpose, payloadObj, secretOverride = '') {
    const encoded = Buffer.from(JSON.stringify(payloadObj), 'utf8').toString('base64url');
    const sig = crypto.createHmac('sha256', deriveOAuthSigningKey(purpose, secretOverride)).update(\`\${prefix}.\${encoded}\`, 'utf8').digest('base64url');
    return \`\${prefix}.\${encoded}.\${sig}\`;
  }

  function verifySignedOAuthToken(token, prefix, purpose, requireExp = true, secretOverride = '') {
    const keyMaterial = secretOverride || SYNC_KEY;
    if (!keyMaterial || typeof token !== 'string') return null;
    const parts = token.split('.');
    if (parts.length !== 3 || parts[0] !== prefix || !parts[1] || !parts[2]) return null;
    const expectedSig = crypto
      .createHmac('sha256', deriveOAuthSigningKey(purpose, keyMaterial))
      .update(\`\${prefix}.\${parts[1]}\`, 'utf8')
      .digest('base64url');
    if (!timingSafeEqualStr(parts[2], expectedSig)) return null;
    try {
      const payload = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8'));
      if (!payload || typeof payload !== 'object' || Array.isArray(payload)) return null;
      if (requireExp && (typeof payload.exp !== 'number' || payload.exp <= Date.now())) return null;
      return payload;
    } catch {
      return null;
    }
  }

  function resolveOAuthClient(clientId) {
    const direct = oauthClients.get(clientId);
    if (direct) return direct;
    if (SYNC_KEY && typeof clientId === 'string' && clientId.startsWith('gp_cli1.')) {
      const p = verifySignedOAuthToken(clientId, 'gp_cli1', 'client', false);
      const validMethod = p && (p.m === 'none' || p.m === 'client_secret_post' || p.m === 'client_secret_basic');
      if (p && typeof p.n === 'string' && Array.isArray(p.r) && validMethod) {
        const reconstructed = {
          clientId,
          clientSecret: p.m === 'none' ? undefined : deriveOAuthClientSecret(clientId),
          clientName: p.n.slice(0, 120),
          redirectUris: p.r.filter((u) => typeof u === 'string'),
          tokenEndpointAuthMethod: p.m,
          createdAt: typeof p.iat === 'number' ? p.iat : Date.now(),
        };
        oauthClients.set(clientId, reconstructed);
        return reconstructed;
      }
    }
    return null;
  }

  function pruneOAuthExpired() {
    const now = Date.now();
    let pruned = 0;
    for (const [k, v] of oauthConsents) if (v.expiresAt <= now) { oauthConsents.delete(k); pruned += 1; }
    for (const [k, v] of oauthCodes) if (v.expiresAt <= now) { oauthCodes.delete(k); pruned += 1; }
    for (const [k, v] of oauthAccessTokens) if (v.expiresAt <= now) { oauthAccessTokens.delete(k); pruned += 1; }
    for (const [k, v] of oauthRefreshTokens) if (v.expiresAt <= now) { oauthRefreshTokens.delete(k); pruned += 1; }
    for (const [k, exp] of revokedRefreshJtis) if (exp <= now) { revokedRefreshJtis.delete(k); pruned += 1; }

    // Prune stale dynamic OAuth clients older than 1h that have no active tokens, codes, or consents
    const referencedClients = new Set();
    for (const v of oauthConsents.values()) referencedClients.add(v.clientId);
    for (const v of oauthCodes.values()) referencedClients.add(v.clientId);
    for (const v of oauthAccessTokens.values()) referencedClients.add(v.clientId);
    for (const v of oauthRefreshTokens.values()) referencedClients.add(v.clientId);
    const staleClientCutoff = now - 60 * 60_000;
    for (const [clientId, rec] of oauthClients) {
      if (rec.isStaticBuiltin) continue;
      if (referencedClients.has(clientId)) continue;
      if (typeof rec.createdAt === 'number' && rec.createdAt <= staleClientCutoff) {
        oauthClients.delete(clientId);
        pruned += 1;
      }
    }
    return pruned;
  }

  function saveOAuthState() {
    if (cli.ephemeralOAuth) return;
    pruneOAuthExpired();
    try {
      const clients = [];
      for (const rec of oauthClients.values()) {
        if (!rec.isStaticBuiltin) clients.push(rec);
      }
      writePrivateJson(OAUTH_STATE_FILE, {
        version: 1,
        clients,
        accessTokens: Array.from(oauthAccessTokens.values()),
        refreshTokens: Array.from(oauthRefreshTokens.values()),
        revokedJtis: Array.from(revokedRefreshJtis.entries()),
      });
    } catch (err) {
      console.warn('[OAuth] Could not persist OAuth state:', err?.message || err);
    }
  }

  if (cli.resetOAuth) {
    try {
      if (fs.existsSync(OAUTH_STATE_FILE)) {
        fs.unlinkSync(OAUTH_STATE_FILE);
        console.log(\`[OAuth] Revoked all saved OAuth authorizations (\${OAUTH_STATE_FILE}).\`);
      }
      if (SYNC_KEY) {
        console.log('[OAuth] Tip: Multi-device --sync-key is active. To revoke cross-device tokens everywhere, change --sync-key to a new passphrase.');
      }
    } catch (err) {
      console.warn('[OAuth] Could not clear OAuth state:', err?.message || err);
    }
  } else if (!cli.ephemeralOAuth) {
    const persisted = readJsonSafe(OAUTH_STATE_FILE);
    if (persisted) {
      const now = Date.now();
      let droppedExpired = 0;
      if (Array.isArray(persisted.clients)) {
        for (const c of persisted.clients) {
          if (c && typeof c.clientId === 'string' && Array.isArray(c.redirectUris)) {
            oauthClients.set(c.clientId, c);
          }
        }
      }
      if (Array.isArray(persisted.accessTokens)) {
        for (const t of persisted.accessTokens) {
          if (t && typeof t.token === 'string' && typeof t.expiresAt === 'number' && t.expiresAt > now) {
            oauthAccessTokens.set(t.token, t);
          } else {
            droppedExpired += 1;
          }
        }
      }
      if (Array.isArray(persisted.refreshTokens)) {
        for (const r of persisted.refreshTokens) {
          if (r && typeof r.token === 'string' && typeof r.expiresAt === 'number' && r.expiresAt > now) {
            oauthRefreshTokens.set(r.token, r);
          } else {
            droppedExpired += 1;
          }
        }
      }
      if (Array.isArray(persisted.revokedJtis)) {
        for (const entry of persisted.revokedJtis) {
          if (Array.isArray(entry) && typeof entry[0] === 'string' && typeof entry[1] === 'number' && entry[1] > now) {
            revokedRefreshJtis.set(entry[0], entry[1]);
          } else {
            droppedExpired += 1;
          }
        }
      }
      const prunedStale = pruneOAuthExpired();
      if (droppedExpired > 0 || prunedStale > 0) {
        saveOAuthState();
      }
      const activeClients = Math.max(0, oauthClients.size - 1);
      const activeTokens = oauthAccessTokens.size;
      if (activeClients > 0 || activeTokens > 0) {
        console.log(
          \`[OAuth] Restored \${activeClients} authorized client(s) & \${activeTokens} active token(s) from \${OAUTH_STATE_FILE} (no re-login needed).\`
        );
      }
    }
  }

  function escapeHtml(raw) {
    return String(raw)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function sha256Base64Url(input) {
    return crypto.createHash('sha256').update(input, 'utf8').digest('base64url');
  }

  function resolveDirectBaseUrl(req) {
    const host = String(req.headers['x-forwarded-host'] || req.headers.host || '').split(',')[0].trim();
    const isLocalHost = /^(127\\.0\\.0\\.1|localhost|\\[::1\\])(?::\\d+)?$/i.test(host);
    if (isLocalHost) {
      return \`http://\${host}\`;
    }
    if (activePublicBase) {
      return activePublicBase;
    }
    const proto = String(req.headers['x-forwarded-proto'] || '').split(',')[0].trim().toLowerCase() === 'https' ? 'https' : 'http';
    if (host && /^[a-zA-Z0-9.-]+(?::\\d{1,5})?$/.test(host)) {
      return \`\${proto}://\${host}\`;
    }
    return \`http://127.0.0.1:\${cli.port}\`;
  }

  function isAllowedOAuthRedirectUri(raw, strictGoogleOrLoopbackOnly = false) {
    if (typeof raw !== 'string' || raw.length === 0 || raw.length > 2048) return false;
    let parsed;
    try {
      parsed = new URL(raw);
    } catch {
      return false;
    }
    if (parsed.hash || parsed.username || parsed.password) return false;
    const h = parsed.hostname.toLowerCase();
    const isLoopback = h === 'localhost' || h === '127.0.0.1' || h === '::1' || h === '[::1]';
    if (parsed.protocol === 'http:') return isLoopback;
    if (parsed.protocol !== 'https:') return false;
    if (strictGoogleOrLoopbackOnly) {
      return (
        isLoopback ||
        h === 'gemini.google.com' ||
        h === 'aistudio.google.com' ||
        h === 'vertexaisearch.cloud.google.com' ||
        h.endsWith('.google.com') ||
        h.endsWith('.googleusercontent.com')
      );
    }
    return true;
  }

  function isValidOAuthResource(resource, publicBase) {
    if (!resource) return true;
    let parsedRes;
    let parsedBase;
    try {
      parsedRes = new URL(resource);
      parsedBase = new URL(publicBase);
    } catch {
      return false;
    }
    if (parsedRes.origin.toLowerCase() !== parsedBase.origin.toLowerCase()) return false;
    const cleanPath = parsedRes.pathname.replace(/\\/+$/, '');
    return cleanPath === '' || cleanPath === '/mcp';
  }

  function sanitizeOAuthScope(raw) {
    if (typeof raw !== 'string') return 'mcp:tools';
    const tokens = raw.trim().split(/\\s+/).filter((t) => /^[a-zA-Z0-9:_./-]{1,64}$/.test(t)).slice(0, 12);
    return tokens.length > 0 ? tokens.join(' ') : 'mcp:tools';
  }

  function buildOAuthHtmlHeaders() {
    return {
      'Content-Type': 'text/html; charset=utf-8',
      'Cache-Control': 'no-store',
      Pragma: 'no-cache',
      'X-Frame-Options': 'DENY',
      'X-Content-Type-Options': 'nosniff',
      'Referrer-Policy': 'no-referrer',
      // Omit form-action so Chromium allows cross-origin 302 OAuth callback redirects after POST
      'Content-Security-Policy': "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'",
    };
  }

  function sendOAuthErrorPage(res, title, detail) {
    const html = \`<!doctype html>
<html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>\${escapeHtml(title)} - GeminiPro</title>
<style>body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:#0B0F17;color:#E6EDF3;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;padding:24px}.card{width:100%;max-width:440px;background:#111827;border:1px solid #2D3A4F;border-radius:12px;padding:24px}h1{margin:0 0 10px;font-size:18px;color:#FCA5A5}p{margin:0;font-size:13px;line-height:1.6;color:#94A3B8;word-break:break-word}</style>
</head><body><div class="card"><h1>\${escapeHtml(title)}</h1><p>\${escapeHtml(detail)}</p></div></body></html>\`;
    res.writeHead(400, buildOAuthHtmlHeaders());
    res.end(html);
  }

  function sendOAuthConsentPage(res, record, errorMessage = '') {
    let redirectHost = record.redirectUri;
    try { redirectHost = new URL(record.redirectUri).origin; } catch {}
    const policySummary = \`\${policy.readOnly ? '只读' : '可写'} · \${policy.shellMode === 'disabled' ? '终端已关闭' : policy.shellMode === 'allowlist' ? '白名单命令' : '自由 CLI'}\`;
    const errBlock = errorMessage ? \`<div class="err">\${escapeHtml(errorMessage)}</div>\` : '';
    const html = \`<!doctype html>
<html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>授权 MCP 连接 - GeminiPro</title>
<style>*{box-sizing:border-box}body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:#0B0F17;color:#E6EDF3;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;padding:20px}.card{width:100%;max-width:460px;background:#111827;border:1px solid #2D3A4F;border-radius:14px;padding:26px;box-shadow:0 18px 42px rgba(0,0,0,.45)}.eyebrow{font-size:12px;color:#60A5FA;font-weight:600;margin-bottom:6px}h1{margin:0 0 8px;font-size:19px;color:#fff}.sub{margin:0 0 18px;font-size:13px;line-height:1.55;color:#94A3B8}.meta{background:#0B0F17;border:1px solid #1F2937;border-radius:10px;padding:12px 14px;margin-bottom:18px;font-size:12px}.row{display:flex;justify-content:space-between;gap:12px;padding:5px 0;border-bottom:1px solid #1F2937}.row:last-child{border-bottom:none}.k{color:#94A3B8;white-space:nowrap}.v{color:#E6EDF3;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;text-align:right;word-break:break-all}label{display:block;font-size:12px;font-weight:600;color:#CBD5E1;margin-bottom:6px}input[type=password]{width:100%;padding:10px 12px;border-radius:8px;border:1px solid #2D3A4F;background:#0B0F17;color:#fff;font-size:13px;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;outline:none}input[type=password]:focus{border-color:#3B82F6}.hint{font-size:11px;color:#94A3B8;margin-top:6px;line-height:1.5}.err{margin:0 0 14px;padding:10px 12px;border-radius:8px;background:rgba(220,38,38,.12);border:1px solid rgba(220,38,38,.35);color:#FCA5A5;font-size:12px}.actions{display:flex;gap:10px;margin-top:18px}button{flex:1;padding:10px 14px;border-radius:8px;font-size:13px;font-weight:600;cursor:pointer;border:1px solid transparent}.btn-primary{background:#3B82F6;color:#fff}.btn-primary:hover{background:#2563EB}.btn-secondary{background:#172033;color:#CBD5E1;border-color:#2D3A4F}.btn-secondary:hover{background:#1E293B}</style>
</head><body><div class="card">
<div class="eyebrow">GeminiPro Local CLI · OAuth 2.1</div>
<h1>批准 MCP 客户端访问</h1>
<p class="sub">外部客户端正在请求访问你的本地工作区。请确认回调来源无误后输入本地终端打印的授权码。</p>
<div class="meta">
<div class="row"><span class="k">请求客户端</span><span class="v">\${escapeHtml(record.clientName)}</span></div>
<div class="row"><span class="k">回调来源</span><span class="v">\${escapeHtml(redirectHost)}</span></div>
<div class="row"><span class="k">本地工作区</span><span class="v">\${escapeHtml(WORKSPACE_NAME)}</span></div>
<div class="row"><span class="k">当前权限</span><span class="v">\${escapeHtml(policySummary)}</span></div>
</div>
\${errBlock}
<form method="POST" action="/oauth/authorize" autocomplete="off">
<input type="hidden" name="csrf_token" value="\${escapeHtml(record.csrfToken)}">
<label for="approval_secret">OAuth 授权码（或 Bearer Token）</label>
<input id="approval_secret" name="approval_secret" type="password" required autofocus placeholder="复制本地终端中的 OAuth Approval Code">
<div class="hint">请查看运行 geminipro.mjs 的本地终端，输入其中打印的 OAuth Approval Code 或 Bearer Token。</div>
<div class="actions">
<button type="submit" name="decision" value="deny" class="btn-secondary" formnovalidate>拒绝</button>
<button type="submit" name="decision" value="approve" class="btn-primary">批准连接</button>
</div></form></div></body></html>\`;
    res.writeHead(200, buildOAuthHtmlHeaders());
    res.end(html);
  }

  async function readRawBody(req, maxBytes) {
    const chunks = [];
    let totalBytes = 0;
    for await (const chunk of req) {
      const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
      totalBytes += buf.length;
      if (totalBytes > maxBytes) {
        req.destroy();
        const err = new Error('PAYLOAD_TOO_LARGE');
        err.code = 'PAYLOAD_TOO_LARGE';
        throw err;
      }
      chunks.push(buf);
    }
    return Buffer.concat(chunks).toString('utf8');
  }

  function parseFormOrJsonBody(raw, contentType) {
    const ct = String(contentType || '').toLowerCase();
    if (ct.includes('application/x-www-form-urlencoded')) {
      const params = new URLSearchParams(raw);
      const out = {};
      for (const [k, v] of params.entries()) out[k] = v;
      return out;
    }
    if (ct.includes('application/json')) {
      const parsed = JSON.parse(raw || '{}');
      return parsed && typeof parsed === 'object' && !Array.isArray(parsed) ? parsed : {};
    }
    // Auto-detect fallback
    const trimmed = raw.trim();
    if (trimmed.startsWith('{')) {
      const parsed = JSON.parse(trimmed);
      return parsed && typeof parsed === 'object' && !Array.isArray(parsed) ? parsed : {};
    }
    const params = new URLSearchParams(raw);
    const out = {};
    for (const [k, v] of params.entries()) out[k] = v;
    return out;
  }

  function isApprovalRateLimited(ip) {
    const entry = oauthFailedApprovals.get(ip);
    if (!entry) return false;
    if (Date.now() > entry.resetAt) {
      oauthFailedApprovals.delete(ip);
      return false;
    }
    return entry.count >= 10;
  }

  function recordApprovalFailure(ip) {
    const now = Date.now();
    const entry = oauthFailedApprovals.get(ip);
    if (!entry || now > entry.resetAt) {
      oauthFailedApprovals.set(ip, { count: 1, resetAt: now + 5 * 60_000 });
    } else {
      entry.count += 1;
    }
  }

  function issueOAuthTokenPair(clientId, scope, resource) {
    if (oauthAccessTokens.size >= 200) {
      const oldest = oauthAccessTokens.keys().next().value;
      if (oldest) oauthAccessTokens.delete(oldest);
    }
    if (oauthRefreshTokens.size >= 200) {
      const oldest = oauthRefreshTokens.keys().next().value;
      if (oldest) oauthRefreshTokens.delete(oldest);
    }
    const now = Date.now();
    const accessExp = now + ACCESS_TOKEN_TTL_SEC * 1000;
    const refreshExp = now + REFRESH_TOKEN_TTL_MS;
    const accessToken = SYNC_KEY
      ? signOAuthToken('gp_at1', 'access', { cid: clientId, scp: scope, res: resource || '', iat: now, exp: accessExp })
      : \`gp_at_\${crypto.randomBytes(32).toString('hex')}\`;
    const refreshJti = crypto.randomBytes(12).toString('base64url');
    const refreshToken = SYNC_KEY
      ? signOAuthToken('gp_rt1', 'refresh', { cid: clientId, scp: scope, res: resource || '', jti: refreshJti, iat: now, exp: refreshExp })
      : \`gp_rt_\${crypto.randomBytes(32).toString('hex')}\`;
    oauthAccessTokens.set(accessToken, { token: accessToken, clientId, scope, resource, expiresAt: accessExp });
    oauthRefreshTokens.set(refreshToken, { token: refreshToken, clientId, scope, resource, jti: refreshJti, expiresAt: refreshExp });
    saveOAuthState();
    return {
      access_token: accessToken,
      token_type: 'Bearer',
      expires_in: ACCESS_TOKEN_TTL_SEC,
      refresh_token: refreshToken,
      scope,
    };
  }

  function diagnoseOAuthAccessToken(candidate) {
    if (!candidate) return { ok: false, reason: 'empty token' };
    if (candidate.startsWith('gp_at1.')) {
      if (!SYNC_KEY) {
        return {
          ok: false,
          reason: 'received multi-device token (gp_at1.*) but --sync-key is NOT enabled on this computer',
        };
      }
      const parts = candidate.split('.');
      if (parts.length !== 3 || !parts[1] || !parts[2]) {
        return { ok: false, reason: 'malformed multi-device token (gp_at1.*)' };
      }
      const expectedSig = crypto
        .createHmac('sha256', deriveOAuthSigningKey('access'))
        .update(\`gp_at1.\${parts[1]}\`, 'utf8')
        .digest('base64url');
      if (!timingSafeEqualStr(parts[2], expectedSig)) {
        return {
          ok: false,
          reason: \`multi-device token signature mismatch (this computer Key ID is \${SYNC_KEY_ID}; check --sync-key matches the machine that authorized Gemini)\`,
        };
      }
      try {
        const payload = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8'));
        if (!payload || typeof payload !== 'object' || typeof payload.exp !== 'number') {
          return { ok: false, reason: 'invalid multi-device token payload' };
        }
        if (payload.exp <= Date.now()) {
          return { ok: false, reason: 'multi-device access token expired (re-authorize in Gemini Web)' };
        }
        return { ok: true, reason: 'ok' };
      } catch {
        return { ok: false, reason: 'corrupted multi-device token payload' };
      }
    }
    if (candidate.startsWith('gp_at_')) {
      pruneOAuthExpired();
      const rec = oauthAccessTokens.get(candidate);
      if (rec && rec.expiresAt > Date.now()) {
        return { ok: true, reason: 'ok' };
      }
      return {
        ok: false,
        reason: SYNC_KEY
          ? 'received legacy single-device token (gp_at_*) not in local oauth-state.json; remove & re-add GeminiPro Local Bridge in Gemini Web once so it switches to --sync-key tokens'
          : 'local access token (gp_at_*) not found or expired in oauth-state.json (re-authorize in Gemini Web or enable --sync-key across devices)',
      };
    }
    return { ok: false, reason: 'unrecognized Bearer token (does not match current session token or OAuth token)' };
  }

  function isValidSessionId(sid) {
    if (!sid || terminatedSessions.has(sid)) return false;
    if (activeSessions.has(sid)) return true;
    if (SESSION_SIGNING_SECRET && sid.startsWith('gp_sid1.')) {
      const payload = verifySignedOAuthToken(sid, 'gp_sid1', 'session', true, SESSION_SIGNING_SECRET);
      if (payload) {
        activeSessions.add(sid);
        if (activeSessions.size > 200) {
          const oldest = activeSessions.values().next().value;
          if (oldest) activeSessions.delete(oldest);
        }
        return true;
      }
    }
    return false;
  }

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

  function diagnoseRequestAuth(req, urlObj) {
    const authHeader = req.headers.authorization || '';
    if (authHeader.startsWith('Bearer ')) {
      const candidate = authHeader.slice(7).trim();
      if (timingSafeEqualStr(candidate, ACTIVE_TOKEN)) return { ok: true, reason: 'ok', authType: 'bearer' };
      const oauthRes = diagnoseOAuthAccessToken(candidate);
      return { ...oauthRes, authType: oauthRes.ok ? 'oauth' : 'invalid-bearer' };
    }
    if (policy.allowUrlToken) {
      const match = urlObj.pathname.match(/^\\/mcp\\/([^/]+)\\/?$/);
      if (match) {
        if (timingSafeEqualStr(decodeURIComponent(match[1]), ACTIVE_TOKEN)) {
          return { ok: true, reason: 'ok', authType: 'url' };
        }
        return { ok: false, reason: 'URL path token does not match current session token', authType: 'invalid-url' };
      }
    }
    return { ok: false, reason: 'missing Authorization: Bearer header', authType: 'none' };
  }

  const server = http.createServer(async (req, res) => {
    try {
    const urlObj = new URL(req.url || '/', \`http://127.0.0.1:\${cli.port}\`);
    const pathname = urlObj.pathname;

    if (req.method === 'GET' && pathname === '/health') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: true, workspace: WORKSPACE_NAME, version: CLI_VERSION }));
      return;
    }

    // ---------- MCP OAuth 2.1 Discovery Metadata (RFC 9728 / RFC 8414) ----------
    if (
      pathname === '/.well-known/oauth-protected-resource' ||
      pathname === '/.well-known/oauth-protected-resource/mcp' ||
      pathname === '/.well-known/oauth-authorization-server' ||
      pathname === '/.well-known/openid-configuration'
    ) {
      const discoveryHeaders = {
        'Content-Type': 'application/json',
        'Cache-Control': 'no-store',
        'Access-Control-Allow-Origin': '*',
        'Access-Control-Allow-Methods': 'GET, OPTIONS',
        'Access-Control-Allow-Headers': 'Content-Type, Accept, ngrok-skip-browser-warning',
      };
      if (req.method === 'OPTIONS') {
        res.writeHead(204, discoveryHeaders);
        res.end();
        return;
      }
      if (req.method !== 'GET') {
        res.writeHead(405, discoveryHeaders);
        res.end(JSON.stringify({ error: 'Method Not Allowed' }));
        return;
      }
      const base = resolveDirectBaseUrl(req).replace(/\\/+$/, '');
      if (pathname.startsWith('/.well-known/oauth-protected-resource')) {
        res.writeHead(200, discoveryHeaders);
        res.end(
          JSON.stringify({
            resource: \`\${base}/mcp\`,
            authorization_servers: [base],
            bearer_methods_supported: ['header'],
            scopes_supported: ['mcp:tools'],
          })
        );
        return;
      }
      res.writeHead(200, discoveryHeaders);
      res.end(
        JSON.stringify({
          issuer: base,
          authorization_endpoint: \`\${base}/oauth/authorize\`,
          token_endpoint: \`\${base}/oauth/token\`,
          registration_endpoint: \`\${base}/oauth/register\`,
          response_types_supported: ['code'],
          response_modes_supported: ['query'],
          grant_types_supported: ['authorization_code', 'refresh_token'],
          token_endpoint_auth_methods_supported: ['none', 'client_secret_post', 'client_secret_basic'],
          code_challenge_methods_supported: ['S256'],
          scopes_supported: ['mcp:tools'],
        })
      );
      return;
    }

    // ---------- MCP OAuth 2.1 Dynamic Client Registration (RFC 7591) ----------
    if (pathname === '/oauth/register') {
      if (!isAllowedOrigin(req)) {
        res.writeHead(403, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'invalid_request', error_description: 'Origin not permitted' }));
        return;
      }
      const oauthCors = req.headers.origin
        ? { 'Access-Control-Allow-Origin': req.headers.origin, Vary: 'Origin' }
        : {};
      if (req.method === 'OPTIONS') {
        res.writeHead(204, {
          ...oauthCors,
          'Access-Control-Allow-Methods': 'POST, OPTIONS',
          'Access-Control-Allow-Headers': 'Content-Type, Authorization, Accept, ngrok-skip-browser-warning',
        });
        res.end();
        return;
      }
      if (req.method !== 'POST') {
        res.writeHead(405, { 'Content-Type': 'application/json', ...oauthCors });
        res.end(JSON.stringify({ error: 'invalid_request' }));
        return;
      }
      let body;
      try {
        const raw = await readRawBody(req, 32 * 1024);
        body = JSON.parse(raw || '{}');
      } catch {
        res.writeHead(400, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store', ...oauthCors });
        res.end(JSON.stringify({ error: 'invalid_client_metadata', error_description: 'Valid JSON body required.' }));
        return;
      }
      pruneOAuthExpired();
      const rawUris = body && typeof body === 'object' ? body.redirect_uris : null;
      if (!Array.isArray(rawUris) || rawUris.length === 0 || rawUris.length > 10 || !rawUris.every((u) => isAllowedOAuthRedirectUri(u, false))) {
        res.writeHead(400, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store', ...oauthCors });
        res.end(JSON.stringify({ error: 'invalid_redirect_uri', error_description: 'redirect_uris must contain 1-10 valid HTTPS or loopback URIs.' }));
        return;
      }
      const rawMethod = typeof body.token_endpoint_auth_method === 'string' ? body.token_endpoint_auth_method.trim() : 'none';
      const tokenMethod = rawMethod === 'client_secret_post' || rawMethod === 'client_secret_basic' ? rawMethod : 'none';
      const clientName = typeof body.client_name === 'string' && body.client_name.trim() ? body.client_name.trim().slice(0, 120) : 'MCP Client';
      if (oauthClients.size >= 100) {
        for (const [id, rec] of oauthClients) {
          if (!rec.isStaticBuiltin) { oauthClients.delete(id); break; }
        }
      }
      let clientId = \`gp_cli_\${crypto.randomBytes(16).toString('hex')}\`;
      let clientSecret = tokenMethod === 'none' ? undefined : \`gp_sec_\${crypto.randomBytes(24).toString('hex')}\`;
      if (SYNC_KEY) {
        const signedClient = signOAuthToken('gp_cli1', 'client', {
          n: clientName,
          r: rawUris,
          m: tokenMethod,
          iat: Date.now(),
        });
        if (signedClient.length <= 1024) {
          clientId = signedClient;
          if (tokenMethod !== 'none') {
            clientSecret = deriveOAuthClientSecret(clientId);
          }
        }
      }
      oauthClients.set(clientId, { clientId, clientSecret, clientName, redirectUris: rawUris, tokenEndpointAuthMethod: tokenMethod, createdAt: Date.now() });
      saveOAuthState();
      const payload = {
        client_id: clientId,
        client_id_issued_at: Math.floor(Date.now() / 1000),
        client_name: clientName,
        redirect_uris: rawUris,
        grant_types: ['authorization_code', 'refresh_token'],
        response_types: ['code'],
        token_endpoint_auth_method: tokenMethod,
      };
      if (clientSecret) {
        payload.client_secret = clientSecret;
        payload.client_secret_expires_at = 0;
      }
      console.log(\`[OAuth] Registered client "\${clientName}" (\${clientId})\`);
      res.writeHead(201, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store', ...oauthCors });
      res.end(JSON.stringify(payload));
      return;
    }

    // ---------- MCP OAuth 2.1 Authorization Endpoint (Browser Consent + PKCE S256) ----------
    if (pathname === '/oauth/authorize') {
      pruneOAuthExpired();
      if (req.method === 'GET') {
        const clientId = String(urlObj.searchParams.get('client_id') || '').trim();
        const redirectUri = String(urlObj.searchParams.get('redirect_uri') || '').trim();
        const responseType = String(urlObj.searchParams.get('response_type') || '').trim();
        const codeChallenge = String(urlObj.searchParams.get('code_challenge') || '').trim();
        const codeChallengeMethod = String(urlObj.searchParams.get('code_challenge_method') || '').trim();
        const state = String(urlObj.searchParams.get('state') || '').trim();
        const scope = sanitizeOAuthScope(urlObj.searchParams.get('scope') || '');
        const resource = String(urlObj.searchParams.get('resource') || '').trim();
        const base = resolveDirectBaseUrl(req);

        const client = resolveOAuthClient(clientId);
        if (!client) {
          sendOAuthErrorPage(res, '无效的 OAuth 客户端请求', 'Unknown client_id. Register via /oauth/register first.');
          return;
        }
        const redirectOk = client.isStaticBuiltin
          ? isAllowedOAuthRedirectUri(redirectUri, true)
          : client.redirectUris.includes(redirectUri);
        if (!redirectOk) {
          sendOAuthErrorPage(res, '无效的回调地址', 'redirect_uri does not match this client.');
          return;
        }
        const redirectErr = (errCode, desc) => {
          const t = new URL(redirectUri);
          t.searchParams.set('error', errCode);
          t.searchParams.set('error_description', desc);
          if (state) t.searchParams.set('state', state);
          res.writeHead(302, { Location: t.toString(), 'Cache-Control': 'no-store' });
          res.end();
        };
        if (responseType !== 'code') {
          redirectErr('unsupported_response_type', 'Only response_type=code is supported.');
          return;
        }
        if (!codeChallenge || codeChallenge.length < 32 || codeChallenge.length > 128 || codeChallengeMethod !== 'S256') {
          redirectErr('invalid_request', 'OAuth 2.1 requires PKCE with code_challenge_method=S256.');
          return;
        }
        if (!isValidOAuthResource(resource, base)) {
          redirectErr('invalid_target', 'Resource indicator does not match this MCP server.');
          return;
        }
        if (oauthConsents.size >= 100) {
          const oldest = oauthConsents.keys().next().value;
          if (oldest) oauthConsents.delete(oldest);
        }
        const csrfToken = crypto.randomBytes(24).toString('base64url');
        const record = {
          csrfToken,
          clientId,
          clientName: client.clientName,
          redirectUri,
          codeChallenge,
          state,
          scope,
          resource,
          expiresAt: Date.now() + CONSENT_TTL_MS,
        };
        oauthConsents.set(csrfToken, record);
        console.log(\`[OAuth] Authorization prompt opened for "\${client.clientName}"\`);
        sendOAuthConsentPage(res, record);
        return;
      }

      if (req.method === 'POST') {
        let form;
        try {
          const raw = await readRawBody(req, 32 * 1024);
          form = parseFormOrJsonBody(raw, req.headers['content-type']);
        } catch {
          sendOAuthErrorPage(res, '请求体无效', '无法解析授权表单数据。');
          return;
        }
        const csrfToken = String(form.csrf_token || '').trim();
        const decision = String(form.decision || '').trim();
        const secret = String(form.approval_secret || '').trim();
        const ip = req.socket?.remoteAddress || 'local';
        const record = oauthConsents.get(csrfToken);
        if (!record || record.expiresAt <= Date.now()) {
          oauthConsents.delete(csrfToken);
          sendOAuthErrorPage(res, '授权会话已过期', '请回到 Gemini 重新发起连接授权。');
          return;
        }
        if (decision === 'deny') {
          oauthConsents.delete(csrfToken);
          const t = new URL(record.redirectUri);
          t.searchParams.set('error', 'access_denied');
          t.searchParams.set('error_description', 'User denied the authorization request.');
          if (record.state) t.searchParams.set('state', record.state);
          res.writeHead(302, { Location: t.toString(), 'Cache-Control': 'no-store' });
          res.end();
          return;
        }
        if (isApprovalRateLimited(ip)) {
          sendOAuthConsentPage(res, record, '授权码错误次数过多，请 5 分钟后再试。');
          return;
        }
        const ok =
          Boolean(secret) &&
          (timingSafeEqualStr(secret, OAUTH_APPROVAL_CODE) ||
            timingSafeEqualStr(secret, ACTIVE_TOKEN) ||
            (Boolean(SYNC_KEY) && timingSafeEqualStr(secret, SYNC_KEY)));
        if (!ok) {
          recordApprovalFailure(ip);
          sendOAuthConsentPage(res, record, '授权码或令牌不正确，请核对本地终端输出后再试。');
          return;
        }
        oauthFailedApprovals.delete(ip);
        oauthConsents.delete(csrfToken);
        const code = \`gp_code_\${crypto.randomBytes(24).toString('base64url')}\`;
        oauthCodes.set(code, {
          code,
          clientId: record.clientId,
          redirectUri: record.redirectUri,
          codeChallenge: record.codeChallenge,
          scope: record.scope,
          resource: record.resource,
          expiresAt: Date.now() + AUTH_CODE_TTL_MS,
        });
        console.log(\`[OAuth] Approved authorization for "\${record.clientName}"\`);
        const t = new URL(record.redirectUri);
        t.searchParams.set('code', code);
        if (record.state) t.searchParams.set('state', record.state);
        res.writeHead(302, { Location: t.toString(), 'Cache-Control': 'no-store' });
        res.end();
        return;
      }

      res.writeHead(405, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'Method Not Allowed' }));
      return;
    }

    // ---------- MCP OAuth 2.1 Token Endpoint (PKCE S256 + Refresh Rotation) ----------
    if (pathname === '/oauth/token') {
      if (!isAllowedOrigin(req)) {
        res.writeHead(403, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'invalid_request', error_description: 'Origin not permitted' }));
        return;
      }
      const oauthCors = req.headers.origin
        ? { 'Access-Control-Allow-Origin': req.headers.origin, Vary: 'Origin' }
        : {};
      if (req.method === 'OPTIONS') {
        res.writeHead(204, {
          ...oauthCors,
          'Access-Control-Allow-Methods': 'POST, OPTIONS',
          'Access-Control-Allow-Headers': 'Content-Type, Authorization, Accept, ngrok-skip-browser-warning',
        });
        res.end();
        return;
      }
      if (req.method !== 'POST') {
        res.writeHead(405, { 'Content-Type': 'application/json', ...oauthCors });
        res.end(JSON.stringify({ error: 'invalid_request' }));
        return;
      }
      const sendTokenErr = (status, error, desc) => {
        res.writeHead(status, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store', Pragma: 'no-cache', ...oauthCors });
        res.end(JSON.stringify({ error, error_description: desc }));
      };
      let body;
      try {
        const raw = await readRawBody(req, 32 * 1024);
        body = parseFormOrJsonBody(raw, req.headers['content-type']);
      } catch {
        sendTokenErr(400, 'invalid_request', 'Malformed token request body.');
        return;
      }
      pruneOAuthExpired();
      let clientId = String(body.client_id || '').trim();
      let clientSecret = String(body.client_secret || '').trim();
      const authHdr = typeof req.headers.authorization === 'string' ? req.headers.authorization : '';
      if (authHdr.startsWith('Basic ')) {
        try {
          const decoded = Buffer.from(authHdr.slice(6).trim(), 'base64').toString('utf8');
          const idx = decoded.indexOf(':');
          if (idx !== -1) {
            clientId = decodeURIComponent(decoded.slice(0, idx));
            clientSecret = decodeURIComponent(decoded.slice(idx + 1));
          }
        } catch {
          sendTokenErr(401, 'invalid_client', 'Malformed Basic credentials.');
          return;
        }
      }
      const base = resolveDirectBaseUrl(req);
      const grantType = String(body.grant_type || '').trim();
      const resource = String(body.resource || '').trim();
      if (!isValidOAuthResource(resource, base)) {
        sendTokenErr(400, 'invalid_target', 'Resource indicator does not match this MCP server.');
        return;
      }
      if (grantType === 'authorization_code') {
        const code = String(body.code || '').trim();
        const codeVerifier = String(body.code_verifier || '').trim();
        const redirectUri = String(body.redirect_uri || '').trim();
        if (!code || !codeVerifier) {
          sendTokenErr(400, 'invalid_request', 'code and PKCE code_verifier are required.');
          return;
        }
        const rec = oauthCodes.get(code);
        oauthCodes.delete(code);
        if (!rec || rec.expiresAt <= Date.now()) {
          sendTokenErr(400, 'invalid_grant', 'Authorization code is invalid or expired.');
          return;
        }
        if (!clientId || clientId !== rec.clientId) {
          sendTokenErr(400, 'invalid_grant', 'client_id mismatch or missing.');
          return;
        }
        const client = resolveOAuthClient(rec.clientId);
        if (!client) {
          sendTokenErr(401, 'invalid_client', 'Unknown client.');
          return;
        }
        if (client.clientSecret && (!clientSecret || !timingSafeEqualStr(clientSecret, client.clientSecret))) {
          sendTokenErr(401, 'invalid_client', 'Invalid client_secret.');
          return;
        }
        if (redirectUri && redirectUri !== rec.redirectUri) {
          sendTokenErr(400, 'invalid_grant', 'redirect_uri mismatch.');
          return;
        }
        if (rec.resource && resource && rec.resource.replace(/\\/+$/, '') !== resource.replace(/\\/+$/, '')) {
          sendTokenErr(400, 'invalid_target', 'resource mismatch with authorization request.');
          return;
        }
        if (!timingSafeEqualStr(sha256Base64Url(codeVerifier), rec.codeChallenge)) {
          sendTokenErr(400, 'invalid_grant', 'PKCE code_verifier verification failed.');
          return;
        }
        const tokenPayload = issueOAuthTokenPair(rec.clientId, rec.scope, rec.resource || resource);
        console.log(\`[OAuth] Issued access token for client \${rec.clientId}\`);
        res.writeHead(200, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store', Pragma: 'no-cache', ...oauthCors });
        res.end(JSON.stringify(tokenPayload));
        return;
      }
      if (grantType === 'refresh_token') {
        const rt = String(body.refresh_token || '').trim();
        if (!rt) {
          sendTokenErr(400, 'invalid_request', 'refresh_token is required.');
          return;
        }
        let rec = oauthRefreshTokens.get(rt);
        if (rec) {
          oauthRefreshTokens.delete(rt);
          if (rec.jti) revokedRefreshJtis.set(rec.jti, rec.expiresAt);
        } else if (SYNC_KEY && rt.startsWith('gp_rt1.')) {
          const p = verifySignedOAuthToken(rt, 'gp_rt1', 'refresh', true);
          if (p && typeof p.cid === 'string' && typeof p.jti === 'string' && !revokedRefreshJtis.has(p.jti)) {
            revokedRefreshJtis.set(p.jti, p.exp);
            if (revokedRefreshJtis.size > 1000) {
              const oldest = revokedRefreshJtis.keys().next().value;
              if (oldest) revokedRefreshJtis.delete(oldest);
            }
            rec = {
              token: rt,
              clientId: p.cid,
              scope: typeof p.scp === 'string' ? p.scp : 'mcp:tools',
              resource: typeof p.res === 'string' ? p.res : '',
              jti: p.jti,
              expiresAt: p.exp,
            };
          }
        }
        if (!rec || rec.expiresAt <= Date.now()) {
          sendTokenErr(400, 'invalid_grant', 'Refresh token is invalid or expired.');
          return;
        }
        if (clientId && clientId !== rec.clientId) {
          sendTokenErr(400, 'invalid_grant', 'client_id mismatch.');
          return;
        }
        const client = resolveOAuthClient(rec.clientId);
        if (client?.clientSecret && (!clientSecret || !timingSafeEqualStr(clientSecret, client.clientSecret))) {
          sendTokenErr(401, 'invalid_client', 'Invalid client_secret.');
          return;
        }
        const tokenPayload = issueOAuthTokenPair(rec.clientId, rec.scope, rec.resource || resource);
        res.writeHead(200, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store', Pragma: 'no-cache', ...oauthCors });
        res.end(JSON.stringify(tokenPayload));
        return;
      }
      sendTokenErr(400, 'unsupported_grant_type', 'Supported grant_types: authorization_code, refresh_token.');
      return;
    }

    const isMcpRoute = pathname === '/mcp' || pathname.startsWith('/mcp/');
    if (!isMcpRoute) {
      res.writeHead(404, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'Not found' }));
      return;
    }

    const reqStartedAt = Date.now();
    const debugTrace = cli.debugMcp
      ? {
          auth: 'none',
          rpcMethods: [],
          sid: typeof req.headers['mcp-session-id'] === 'string' ? req.headers['mcp-session-id'].trim() : '',
          loggedImmediate: false,
        }
      : null;

    const emitMcpDebugLine = (statusOverride = null, note = '') => {
      if (!debugTrace) return;
      const status = statusOverride ?? res.statusCode;
      const elapsed = Date.now() - reqStartedAt;
      const acceptRaw = String(req.headers.accept || '-').slice(0, 64);
      const rpcLabel = debugTrace.rpcMethods.length > 0 ? debugTrace.rpcMethods.join(',') : '-';
      const sidLabel = debugTrace.sid ? \`\${debugTrace.sid.slice(0, 12)}...\` : 'none';
      const modeLabel = cli.stateless ? 'stateless' : 'stateful';
      const notePart = note ? \` (\${note})\` : '';
      console.log(
        \`[MCP:DEBUG] \${req.method} \${redactPathForLog(pathname)} -> \${status}\${notePart} (\${elapsed}ms) | rpc=\${rpcLabel} | accept=\${acceptRaw} | auth=\${debugTrace.auth} | sid=\${sidLabel} | mode=\${modeLabel}\`
      );
    };

    if (debugTrace) {
      res.on('finish', () => {
        if (!debugTrace.loggedImmediate) {
          emitMcpDebugLine();
        }
      });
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
          'Access-Control-Expose-Headers': 'Mcp-Session-Id, WWW-Authenticate',
        }
      : {};

    if (req.method === 'OPTIONS') {
      res.writeHead(204, {
        ...corsOriginHeaders,
        'Access-Control-Allow-Methods': 'GET, POST, HEAD, DELETE, OPTIONS',
        'Access-Control-Allow-Headers': 'Content-Type, Authorization, Mcp-Session-Id, Accept, Last-Event-ID, ngrok-skip-browser-warning',
      });
      res.end();
      return;
    }

    const authCheck = diagnoseRequestAuth(req, urlObj);
    if (debugTrace) debugTrace.auth = authCheck.authType;

    if (req.method === 'DELETE') {
      const sid = typeof req.headers['mcp-session-id'] === 'string' ? req.headers['mcp-session-id'].trim() : '';
      if (cli.stateless) {
        if (!authCheck.ok && !sid) {
          console.warn(\`[MCP] 401 Unauthorized (DELETE \${redactPathForLog(pathname)}): \${authCheck.reason}\`);
          const base = resolveDirectBaseUrl(req).replace(/\\/+$/, '');
          res.writeHead(401, {
            'Content-Type': 'application/json',
            'WWW-Authenticate': \`Bearer realm="GeminiPro MCP", resource_metadata="\${base}/.well-known/oauth-protected-resource"\`,
            ...corsOriginHeaders,
          });
          res.end(JSON.stringify({ jsonrpc: '2.0', error: { code: -32001, message: 'Unauthorized: complete OAuth 2.1 flow or send Authorization: Bearer <token>.' } }));
          return;
        }
        if (debugTrace && !authCheck.ok && sid) debugTrace.auth = 'stateless-sid';
        res.writeHead(200, { 'Content-Type': 'application/json', ...corsOriginHeaders });
        res.end(JSON.stringify({ ok: true, stateless: true }));
        return;
      }

      const sessionCanSelfTerminate = Boolean(sid && isValidSessionId(sid));
      if (!authCheck.ok && !sessionCanSelfTerminate) {
        if (sid && terminatedSessions.has(sid)) {
          res.writeHead(404, { 'Content-Type': 'application/json', ...corsOriginHeaders });
          res.end(JSON.stringify({ error: 'Session not found or already terminated.' }));
          return;
        }
        console.warn(\`[MCP] 401 Unauthorized (DELETE \${redactPathForLog(pathname)}): \${authCheck.reason}\`);
        const base = resolveDirectBaseUrl(req).replace(/\\/+$/, '');
        res.writeHead(401, {
          'Content-Type': 'application/json',
          'WWW-Authenticate': \`Bearer realm="GeminiPro MCP", resource_metadata="\${base}/.well-known/oauth-protected-resource"\`,
          ...corsOriginHeaders,
        });
        res.end(JSON.stringify({ jsonrpc: '2.0', error: { code: -32001, message: 'Unauthorized: complete OAuth 2.1 flow or send Authorization: Bearer <token>.' } }));
        return;
      }
      if (debugTrace && !authCheck.ok && sessionCanSelfTerminate) {
        debugTrace.auth = 'session';
      }
      if (!sid) {
        res.writeHead(400, { 'Content-Type': 'application/json', ...corsOriginHeaders });
        res.end(JSON.stringify({ error: 'Mcp-Session-Id header is required.' }));
        return;
      }
      if (!sessionCanSelfTerminate) {
        res.writeHead(404, { 'Content-Type': 'application/json', ...corsOriginHeaders });
        res.end(JSON.stringify({ error: 'Session not found or already terminated.' }));
        return;
      }
      activeSessions.delete(sid);
      terminatedSessions.add(sid);
      if (terminatedSessions.size > 500) {
        const oldest = terminatedSessions.values().next().value;
        if (oldest) terminatedSessions.delete(oldest);
      }
      for (const entry of Array.from(activeSseStreams)) {
        if (entry.sid === sid) closeSseEntry(entry);
      }
      res.writeHead(200, { 'Content-Type': 'application/json', ...corsOriginHeaders });
      res.end(JSON.stringify({ ok: true }));
      return;
    }

    if (!authCheck.ok) {
      console.warn(\`[MCP] 401 Unauthorized (\${req.method} \${redactPathForLog(pathname)}): \${authCheck.reason}\`);
      const base = resolveDirectBaseUrl(req).replace(/\\/+$/, '');
      res.writeHead(401, {
        'Content-Type': 'application/json',
        'WWW-Authenticate': \`Bearer realm="GeminiPro MCP", resource_metadata="\${base}/.well-known/oauth-protected-resource"\`,
        ...corsOriginHeaders,
      });
      res.end(req.method === 'HEAD' ? undefined : JSON.stringify({ jsonrpc: '2.0', error: { code: -32001, message: 'Unauthorized: complete OAuth 2.1 flow or send Authorization: Bearer <token>.' } }));
      return;
    }

    if (req.method === 'HEAD') {
      const sid = typeof req.headers['mcp-session-id'] === 'string' ? req.headers['mcp-session-id'].trim() : '';
      if (!cli.stateless && sid && !isValidSessionId(sid)) {
        res.writeHead(404, { 'Content-Type': 'application/json', ...corsOriginHeaders });
        res.end();
        return;
      }
      res.writeHead(200, { 'Content-Type': 'application/json', Allow: 'GET, POST, HEAD, DELETE, OPTIONS', ...corsOriginHeaders });
      res.end();
      return;
    }

    if (req.method === 'GET') {
      const sid = typeof req.headers['mcp-session-id'] === 'string' ? req.headers['mcp-session-id'].trim() : '';
      if (!cli.stateless && sid && !isValidSessionId(sid)) {
        res.writeHead(404, { 'Content-Type': 'application/json', ...corsOriginHeaders });
        res.end(JSON.stringify({ error: 'Session not found or terminated. Call initialize to start a new session.' }));
        return;
      }
      const accept = String(req.headers.accept || '').toLowerCase();
      if (accept.includes('text/event-stream') || Boolean(sid)) {
        if (activeSseStreams.size >= 30) {
          const oldest = activeSseStreams.values().next().value;
          if (oldest) closeSseEntry(oldest);
        }
        res.writeHead(200, {
          'Content-Type': 'text/event-stream; charset=utf-8',
          'Cache-Control': 'no-cache, no-transform',
          Connection: 'keep-alive',
          'X-Accel-Buffering': 'no',
          ...(!cli.stateless && sid ? { 'Mcp-Session-Id': sid } : {}),
          ...corsOriginHeaders,
        });
        if (typeof res.flushHeaders === 'function') res.flushHeaders();
        res.write(': ok\\n\\n');
        if (debugTrace) {
          debugTrace.loggedImmediate = true;
          emitMcpDebugLine(200, 'sse-open');
        }
        const heartbeat = setInterval(() => {
          if (res.writableEnded) {
            closeSseEntry(entry);
            return;
          }
          try {
            res.write(': ping\\n\\n');
          } catch {
            closeSseEntry(entry);
          }
        }, 15_000);
        heartbeat.unref();
        const entry = { sid, res, heartbeat };
        activeSseStreams.add(entry);
        req.on('close', () => closeSseEntry(entry));
        res.on('close', () => closeSseEntry(entry));
        return;
      }
      res.writeHead(405, { 'Content-Type': 'application/json', Allow: 'GET, POST, HEAD, DELETE, OPTIONS', ...corsOriginHeaders });
      res.end(JSON.stringify({ error: 'Method Not Allowed. Send Accept: text/event-stream for GET SSE or use POST for JSON-RPC.' }));
      return;
    }

    if (req.method !== 'POST') {
      const sid = typeof req.headers['mcp-session-id'] === 'string' ? req.headers['mcp-session-id'].trim() : '';
      if (!cli.stateless && sid && !isValidSessionId(sid)) {
        res.writeHead(404, { 'Content-Type': 'application/json', ...corsOriginHeaders });
        res.end(JSON.stringify({ error: 'Session not found or terminated. Call initialize to start a new session.' }));
        return;
      }
      res.writeHead(405, { 'Content-Type': 'application/json', Allow: 'GET, POST, HEAD, DELETE, OPTIONS', ...corsOriginHeaders });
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

    // Streamable HTTP 2025-03-26: ANY request carrying an unknown/terminated Mcp-Session-Id MUST return 404 (unless --stateless)
    const sessionHeader = typeof req.headers['mcp-session-id'] === 'string'
      ? req.headers['mcp-session-id'].trim()
      : '';

    if (!cli.stateless && sessionHeader && !isValidSessionId(sessionHeader)) {
      console.warn(\`[MCP] 404 Session not found or terminated (\${req.method} \${redactPathForLog(pathname)})\`);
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
      if (debugTrace && typeof method === 'string') {
        debugTrace.rpcMethods.push(method === 'tools/call' && params?.name ? \`tools/call:\${params.name}\` : method);
      }
      if (typeof method === 'string' && (method.startsWith('notifications/') || id === undefined)) {
        return { isNotification: true, payload: null, headers: {} };
      }
      if (method === 'initialize') {
        const protocolVersion = params?.protocolVersion || '2025-03-26';
        if (cli.stateless) {
          console.log(\`[MCP] Initialized stateless request (\${params?.clientInfo?.name || 'client'})\`);
          return {
            isNotification: false,
            headers: {},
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
        const now = Date.now();
        const sessionId = SESSION_SIGNING_SECRET
          ? signOAuthToken('gp_sid1', 'session', { jti: crypto.randomBytes(8).toString('base64url'), iat: now, exp: now + ACCESS_TOKEN_TTL_SEC * 1000 }, SESSION_SIGNING_SECRET)
          : crypto.randomUUID();
        activeSessions.add(sessionId);
        if (activeSessions.size > 200) {
          const oldest = activeSessions.values().next().value;
          if (oldest) activeSessions.delete(oldest);
        }
        if (debugTrace) debugTrace.sid = sessionId;
        console.log(\`[MCP] Initialized session (\${params?.clientInfo?.name || 'client'})\`);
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
      if (method === 'tools/list') {
        const visibleTools = getVisibleTools();
        console.log(\`[MCP] <- tools/list (\${visibleTools.length} tools)\`);
        return { isNotification: false, headers: {}, payload: { jsonrpc: '2.0', id, result: { tools: visibleTools } } };
      }
      if (method === 'tools/call') {
        const toolName = params?.name;
        const toolArgs = params?.arguments || {};
        const started = Date.now();
        console.log(\`[MCP] -> \${toolName} \${summarizeToolArgsForLog(toolName, toolArgs)}\`);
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
        res.writeHead(202, { 'Content-Length': '0', ...mergedHeaders });
        res.end();
        return;
      }
      sendRpcResponse(req, res, payloads, mergedHeaders);
      return;
    }

    const single = await processSingleRpc(parsedBody);
    const outHeaders = { ...corsOriginHeaders, ...single.headers };
    if (single.isNotification) {
      res.writeHead(202, { 'Content-Length': '0', ...outHeaders });
      res.end();
      return;
    }
    sendRpcResponse(req, res, single.payload, outHeaders);
    } catch (err) {
      console.error('[HTTP] Unhandled request error:', err?.message || err);
      if (!res.headersSent) {
        res.writeHead(500, { 'Content-Type': 'application/json' });
      }
      if (!res.writableEnded) {
        res.end(JSON.stringify({ jsonrpc: '2.0', id: null, error: { code: -32603, message: 'Internal server error' } }));
      }
    }
  });
  // Keep local HTTP sockets alive longer than reverse-proxy idle windows (ngrok/cloudflared)
  // to avoid Node's 5s default keepAliveTimeout racing with long LLM thinking turns
  server.keepAliveTimeout = 65_000;
  server.headersTimeout = 66_000;

  const shouldTrackSingleInstance = Boolean(cli.ngrokDomain || (!cli.explicit.port && !cli.noTunnel));

  function isPidAlive(pid) {
    if (!Number.isInteger(pid) || pid <= 0) return false;
    try {
      process.kill(pid, 0);
      return true;
    } catch {
      return false;
    }
  }

  async function replaceStaleBridgeIfNeeded() {
    if (!shouldTrackSingleInstance) return;
    const prev = readJsonSafe(PID_FILE);
    if (!prev || !Number.isInteger(prev.pid) || prev.pid === process.pid) return;
    const sameDomain = Boolean(cli.ngrokDomain && prev.ngrokDomain && prev.ngrokDomain.toLowerCase() === cli.ngrokDomain.toLowerCase());
    const sameDefaultPort = Boolean(!cli.explicit.port && prev.port === cli.port);
    if (!sameDomain && !sameDefaultPort) return;
    if (!isPidAlive(prev.pid)) return;
    console.log(\`[GeminiPro] Stopping previous instance (PID \${prev.pid}) to prevent duplicate port/ngrok conflicts...\`);
    try {
      process.kill(prev.pid, 'SIGTERM');
    } catch {}
    const deadline = Date.now() + 2500;
    while (Date.now() < deadline && isPidAlive(prev.pid)) {
      await new Promise((r) => setTimeout(r, 100));
    }
    if (isPidAlive(prev.pid) && process.platform === 'win32') {
      try {
        execFileSync('taskkill', ['/pid', String(prev.pid), '/T', '/F'], { stdio: 'ignore', windowsHide: true, timeout: 3000 });
      } catch {}
    }
  }

  function writePidFile(port) {
    if (!shouldTrackSingleInstance) return;
    try {
      writePrivateJson(PID_FILE, {
        pid: process.pid,
        port,
        dir: ROOT_REAL,
        ngrokDomain: cli.ngrokDomain || '',
        startedAt: Date.now(),
      });
    } catch {}
  }

  function clearPidFile() {
    if (!shouldTrackSingleInstance) return;
    try {
      const cur = readJsonSafe(PID_FILE);
      if (cur && cur.pid === process.pid && fs.existsSync(PID_FILE)) {
        fs.unlinkSync(PID_FILE);
      }
    } catch {}
  }

  function listenWithFallback(port, attemptsLeft = 10) {
    server.removeAllListeners('listening');
    server.once('error', (err) => {
      if (err.code === 'EADDRINUSE' && attemptsLeft > 0) {
        server.removeAllListeners('listening');
        console.warn(\`[GeminiPro] Port \${port} is busy, trying \${port + 1}...\`);
        listenWithFallback(port + 1, attemptsLeft - 1);
      } else {
        console.error('[GeminiPro] Failed to bind local server:', err.message);
        process.exit(1);
      }
    });

    server.listen(port, '127.0.0.1', () => {
      cli.port = port;
      writePidFile(port);
      console.log('');
      console.log('==================================================================');
      console.log(\`  GeminiPro Local MCP Server v\${CLI_VERSION}\`);
      console.log(\`  Workspace : \${ROOT_REAL}\`);
      console.log(\`  Git Branch: \${getGitBranch()}\`);
      console.log(\`  Policy    : readOnly=\${policy.readOnly} | shellMode=\${policy.shellMode} | urlToken=\${policy.allowUrlToken}\${cli.stateless ? ' | stateless=true' : ''}\${cli.debugMcp ? ' | debugMcp=true' : ''}\${cli.autoConfirm ? ' | autoConfirm=true' : ''}\`);
      if (cli.autoConfirm) {
        console.log('  WARNING   : --auto-confirm is active (temporary Gemini Web preview compatibility workaround; write/CLI risk hints are suppressed).');
      }
      console.log('------------------------------------------------------------------');
      console.log(\`  Local Endpoint (OAuth 2.1 / Header): http://127.0.0.1:\${port}/mcp\`);
      console.log(\`  OAuth Approval Code (Gemini Web)   : \${OAUTH_APPROVAL_CODE}\`);
      if (SYNC_KEY) {
        console.log(\`  Multi-Device OAuth Sync            : ENABLED (Key ID: \${SYNC_KEY_ID} — must match across devices)\`);
      }
      console.log(\`  Bearer Token                       : \${ACTIVE_TOKEN}\`);
      if (policy.allowUrlToken) {
        console.log(\`  Local Endpoint (URL Token)         : http://127.0.0.1:\${port}/mcp/\${ACTIVE_TOKEN}\`);
      }
      console.log('==================================================================');
      console.log('  Security tip: Never share your approval code or token. Press Ctrl+C to shut down.');
      console.log('');

      if (!cli.noTunnel && cli.tunnel !== 'none') {
        startTunnel(port);
      }
    });
  }

  let activeTunnel = null;
  const tunnelPollTimers = [];
  const clearTunnelPollTimers = () => {
    while (tunnelPollTimers.length > 0) {
      clearTimeout(tunnelPollTimers.pop());
    }
  };
  const shutdownDirect = () => {
    clearTunnelPollTimers();
    clearPidFile();
    for (const entry of Array.from(activeSseStreams)) {
      closeSseEntry(entry);
    }
    if (activeTunnel) {
      if (process.platform === 'win32' && activeTunnel.pid) {
        try {
          execFileSync('taskkill', ['/pid', String(activeTunnel.pid), '/T', '/F'], { stdio: 'ignore', windowsHide: true, timeout: 3000 });
        } catch {}
      }
      try { activeTunnel.kill('SIGTERM'); } catch {}
    }
    server.close(() => process.exit(0));
    setTimeout(() => process.exit(0), 1500).unref();
  };
  process.on('SIGINT', shutdownDirect);
  process.on('SIGTERM', shutdownDirect);
  process.on('exit', clearPidFile);

  function printPublicEndpoint(publicBase, providerName) {
    const cleanBase = publicBase.replace(/\\/+$/, '');
    activePublicBase = cleanBase;
    console.log('');
    console.log(\`>>> PUBLIC HTTPS ENDPOINT READY FOR GEMINI WEB (\${providerName}) <<<\`);
    console.log(\`  [Gemini Web] MCP Server URL (OAuth 2.1) : \${cleanBase}/mcp\`);
    console.log(\`  OAuth Approval Code (enter once)        : \${OAUTH_APPROVAL_CODE}\`);
    console.log(\`  Bearer Token (CLI / Header)             : \${ACTIVE_TOKEN}\`);
    if (policy.allowUrlToken) {
      console.log(\`  Direct URL (Non-OAuth CLI / curl only)  : \${cleanBase}/mcp/\${ACTIVE_TOKEN}\`);
    }
    if (providerName === 'ngrok' && !cli.ngrokDomain) {
      console.log('  Tip: Pass --ngrok-domain <your-static.ngrok-free.app> to keep the MCP URL fixed across restarts.');
    }
    console.log('');
  }

  function printMissingTunnelHint(mode) {
    if (mode === 'ngrok') {
      console.warn('[Tunnel] ngrok was not found in PATH.');
      console.warn('  Install ngrok & configure your authtoken:');
      console.warn('    macOS  : brew install ngrok/ngrok/ngrok');
      console.warn('    Windows: winget install ngrok.ngrok');
      console.warn('    Linux  : https://ngrok.com/download');
      console.warn('    Auth   : ngrok config add-authtoken <YOUR_NGROK_TOKEN>');
      return;
    }
    if (mode === 'cloudflared') {
      console.warn('[Tunnel] cloudflared was not found in PATH.');
      console.warn('  Install it quickly:');
      console.warn('    macOS  : brew install cloudflared');
      console.warn('    Windows: winget install Cloudflare.cloudflared');
      console.warn('    Linux  : https://developers.cloudflare.com/cloudflare-one/connections/connect-networks/downloads/');
      console.warn('  Or use ngrok (--tunnel ngrok --ngrok-domain <your.ngrok-free.app>) or Cloud Relay (--relay <wss-url>).');
      return;
    }
    console.warn('[Tunnel] Neither cloudflared nor ngrok was found in PATH.');
    console.warn('  Install ngrok (supports free static domain):');
    console.warn('    macOS  : brew install ngrok/ngrok/ngrok');
    console.warn('    Windows: winget install ngrok.ngrok');
    console.warn('    Auth   : ngrok config add-authtoken <YOUR_NGROK_TOKEN>');
    console.warn('  Or install cloudflared (zero-signup quick tunnel):');
    console.warn('    macOS  : brew install cloudflared');
    console.warn('    Windows: winget install Cloudflare.cloudflared');
    console.warn('  Or run GeminiPro in Cloud Relay mode with --relay <wss-url> --token <token>.');
  }

  function launchNgrok(port, options = {}) {
    const { fromAutoFallback = false } = options;
    const domainNote = cli.ngrokDomain ? \` (static domain: \${cli.ngrokDomain})\` : '';
    console.log(\`[Tunnel] Starting ngrok HTTPS tunnel\${domainNote}...\`);
    const ngrokArgs = ['http', \`http://127.0.0.1:\${port}\`, '--log=stdout', '--log-format=json'];
    if (cli.ngrokDomain) {
      ngrokArgs.push(\`--domain=\${cli.ngrokDomain}\`);
    }
    const tunnel = spawn('ngrok', ngrokArgs, {
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    activeTunnel = tunnel;

    let printed = false;
    let exited = false;
    let stdoutBuf = '';
    let stderrBuf = '';

    const announceOnce = (url) => {
      if (printed || !url) return;
      printed = true;
      clearTunnelPollTimers();
      printPublicEndpoint(url, 'ngrok');
    };

    const handleNgrokLine = (line) => {
      const trimmed = line.trim();
      if (!trimmed) return;
      try {
        const entry = JSON.parse(trimmed);
        if (typeof entry.url === 'string' && /^https:\\/\\/[a-zA-Z0-9.-]+/i.test(entry.url)) {
          announceOnce(entry.url);
          return;
        }
        if (entry.err && (entry.lvl === 'eror' || entry.lvl === 'crit' || entry.lvl === 'error')) {
          console.error(\`[Tunnel] ngrok error: \${entry.err}\`);
          if (String(entry.err).includes('ERR_NGROK_4018') || /authtoken/i.test(String(entry.err))) {
            console.error('  Run: ngrok config add-authtoken <YOUR_NGROK_TOKEN>');
          } else if (String(entry.err).includes('ERR_NGROK_334')) {
            console.error('  That static domain is already online in another ngrok process.');
          }
          return;
        }
        if (entry.lvl === 'warn' && (entry.err || /reconnect|closed|reset|timeout/i.test(String(entry.msg || '')))) {
          console.warn(\`[Tunnel] ngrok warning: \${entry.msg || ''} \${entry.err || ''}\`.trim());
          return;
        }
        if (printed && entry.msg === 'client session established') {
          console.log('[Tunnel] ngrok session re-established.');
          return;
        }
      } catch {
        // Not JSON; fall through to plain-text URL extraction
      }

      const ngrokUrlMatch = trimmed.match(/https:\\/\\/[a-z0-9.-]+\\.ngrok(?:-[a-z0-9-]+)?\\.(?:app|dev|io|pro)/i);
      if (ngrokUrlMatch) {
        announceOnce(ngrokUrlMatch[0]);
        return;
      }
      if (cli.ngrokDomain && trimmed.includes(\`https://\${cli.ngrokDomain}\`)) {
        announceOnce(\`https://\${cli.ngrokDomain}\`);
      }
    };

    const consumeStream = (isStderr) => (chunk) => {
      const text = chunk.toString('utf8');
      if (isStderr) {
        stderrBuf += text;
        const lines = stderrBuf.split(/\\r?\\n/);
        stderrBuf = lines.pop() || '';
        for (const l of lines) handleNgrokLine(l);
      } else {
        stdoutBuf += text;
        const lines = stdoutBuf.split(/\\r?\\n/);
        stdoutBuf = lines.pop() || '';
        for (const l of lines) handleNgrokLine(l);
      }
    };

    tunnel.stdout.on('data', consumeStream(false));
    tunnel.stderr.on('data', consumeStream(true));

    // Fallback check against ngrok's local API in case log format differs across versions
    const pollNgrokApi = (delayMs) => {
      const timer = setTimeout(() => {
        if (printed || exited) return;
        const req = http.get('http://127.0.0.1:4040/api/tunnels', { timeout: 1200 }, (res) => {
          let body = '';
          res.on('data', (d) => { body += d.toString('utf8'); });
          res.on('end', () => {
            if (printed) return;
            try {
              const data = JSON.parse(body);
              const tunnels = Array.isArray(data.tunnels) ? data.tunnels : [];
              const targetAddr = \`127.0.0.1:\${port}\`;
              const matched =
                tunnels.find((t) => typeof t.public_url === 'string' && t.public_url.startsWith('https://') && String(t.config?.addr || '').includes(targetAddr)) ||
                tunnels.find((t) => typeof t.public_url === 'string' && t.public_url.startsWith('https://'));
              if (matched?.public_url) {
                announceOnce(matched.public_url);
              }
            } catch {}
          });
        });
        req.on('error', () => {});
        req.on('timeout', () => { try { req.destroy(); } catch {} });
      }, delayMs);
      timer.unref();
      tunnelPollTimers.push(timer);
    };
    pollNgrokApi(1800);
    pollNgrokApi(4200);

    tunnel.on('exit', (code) => {
      exited = true;
      clearTunnelPollTimers();
      if (!printed && code && code !== 0) {
        console.warn(\`[Tunnel] ngrok exited with code \${code}. Check your authtoken or domain configuration.\`);
      }
    });

    tunnel.on('error', (err) => {
      exited = true;
      clearTunnelPollTimers();
      if (err && err.code === 'ENOENT') {
        printMissingTunnelHint(fromAutoFallback ? 'both' : 'ngrok');
      } else {
        console.error('[Tunnel] Failed to start ngrok:', err?.message || err);
      }
    });
  }

  function launchCloudflared(port, options = {}) {
    const { fallbackToNgrok = false } = options;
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
        printPublicEndpoint(match[0], 'cloudflared');
      }
    };

    tunnel.stdout.on('data', handleOutput);
    tunnel.stderr.on('data', handleOutput);

    tunnel.on('error', (err) => {
      if (fallbackToNgrok && err && err.code === 'ENOENT') {
        console.log('[Tunnel] cloudflared not found in PATH, falling back to ngrok...');
        launchNgrok(port, { fromAutoFallback: true });
        return;
      }
      printMissingTunnelHint('cloudflared');
    });
  }

  function startTunnel(port) {
    if (cli.tunnel === 'ngrok') {
      launchNgrok(port);
    } else if (cli.tunnel === 'cloudflared') {
      launchCloudflared(port);
    } else if (cli.tunnel === 'auto') {
      launchCloudflared(port, { fallbackToNgrok: true });
    }
  }

  replaceStaleBridgeIfNeeded().finally(() => {
    listenWithFallback(cli.port);
  });
}

if (cli.relay) {
  startRelayMode(cli.relay);
} else {
  startLocalDirectMode();
}
`;
}
