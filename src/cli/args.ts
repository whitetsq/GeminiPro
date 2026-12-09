import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import type { SecurityPolicy, ShellMode } from '../shared/types.ts';
import {
  ALLOWED_CMD_NAME_RE,
  DEFAULT_ALLOWED_COMMANDS,
  DEFAULT_DENIED_PATHS,
  DEFAULT_LOCAL_CLI_POLICY,
  type LocalPolicyCeiling,
} from '../core/policy.ts';
import { ensurePrivateDir, readJsonWithRecovery, writePrivateJsonAtomic } from '../core/storage.ts';
import { GEMINIPRO_VERSION } from '../core/version.ts';
import { buildPolicyFromProjectConfig, loadProjectConfig } from './projectConfig.ts';

export type CliCommand =
  | 'init'
  | 'doctor'
  | 'analyze'
  | 'task'
  | 'diff'
  | 'verify'
  | 'serve'
  | 'connect';

export interface ParsedCliArgs {
  command: CliCommand;
  positionals: string[];
  dir: string;
  port: number;
  portExplicit: boolean;
  token: string;
  tokenExplicit: boolean;
  rotateToken: boolean;
  relay: string;
  tunnel: 'auto' | 'ngrok' | 'cloudflare' | 'none';
  tunnelExplicit: boolean;
  ngrokDomain: string;
  ngrokDomainExplicit: boolean;
  allowWrite?: boolean;
  readOnlyExplicit?: boolean;
  shellMode?: ShellMode;
  extraAllowedCommands: string[];
  autoConfirm: boolean;
  autoConfirmExplicit: boolean;
  bearerOnly: boolean;
  bearerOnlyExplicit: boolean;
  allowUrlToken: boolean;
  allowUrlTokenExplicit: boolean;
  stateless: boolean;
  statelessExplicit: boolean;
  debugMcp: boolean;
  debugMcpExplicit: boolean;
  syncKey: string;
  syncKeyExplicit: boolean;
  saveConfig: boolean;
  noConfig: boolean;
  resetConfig: boolean;
  ephemeralOAuth: boolean;
  resetOAuth: boolean;
  json: boolean;
  force: boolean;
  staged: boolean;
  taskId: string;
  providerId: string;
  verifyCmd: string;
  showHelp: boolean;
  showVersion: boolean;
}

export interface PersistedUserConfig {
  version: 2;
  savedAt: string;
  port?: number;
  token?: string;
  tunnel?: 'auto' | 'ngrok' | 'cloudflare' | 'none';
  ngrokDomain?: string;
  readOnly?: boolean;
  shellMode?: ShellMode;
  extraAllowedCommands?: string[];
  autoConfirm?: boolean;
  bearerOnly?: boolean;
  allowUrlToken?: boolean;
  stateless?: boolean;
  debugMcp?: boolean;
  syncKey?: string;
  relay?: string;
}

const KNOWN_COMMANDS = new Set<CliCommand>([
  'init',
  'doctor',
  'analyze',
  'task',
  'diff',
  'verify',
  'serve',
  'connect',
]);

export function getStateDir(): string {
  const fromEnv = (process.env.GEMINIPRO_STATE_DIR || '').trim();
  if (fromEnv) return path.resolve(fromEnv);
  return path.join(os.homedir(), '.geminipro');
}

export function getUserConfigPath(): string {
  return path.join(getStateDir(), 'config.json');
}

export function getOAuthStatePath(): string {
  return path.join(getStateDir(), 'oauth-state.json');
}

export function getPidFilePath(): string {
  return path.join(getStateDir(), 'bridge.pid');
}

export function normalizeNgrokDomain(raw: string): string {
  return String(raw || '')
    .trim()
    .replace(/^https?:\/\//i, '')
    .replace(/\/.*$/, '')
    .toLowerCase();
}

export function generateBridgeToken(): string {
  return `gp_tok_${crypto.randomBytes(32).toString('base64url')}`;
}

export function generateApprovalCode(): string {
  return crypto.randomBytes(9).toString('base64url');
}

export function printVersion(): void {
  console.log(`geminipro v${GEMINIPRO_VERSION} (Node ${process.version})`);
}

export function printHelp(): void {
  console.log(`GeminiPro Local-First CLI v${GEMINIPRO_VERSION}

Usage:
  geminipro <command> [options]

Core Local Commands (offline, default read-only):
  init                     Initialize .geminipro/project.json with read-only baseline
  doctor                   Inspect environment, permissions, Git, and tunnel tooling
  analyze                  Scan workspace structure, tech stacks, and verify scripts
  task run "<goal>"        Create & plan a persistent local task with checkpoints
  task list                List persisted local tasks
  task show <id>           Inspect a task's steps, checkpoints, and verification runs
  task resume <id>         Resume a task under current permission flags
  diff [--staged]          Show safe, secret-redacted Git diff for the workspace
  verify [--cmd "<cmd>"]   Run local verification checks (requires --allowlist-cli)

Collaboration Modes (optional):
  serve                    Start local Streamable HTTP MCP server (default read-only)
  connect --relay <url>    Connect outbound WebSocket to a GeminiPro Cloud Relay

Security & Permission Flags (Global Default: Read-Only & Shell Disabled):
  --allow-write            Explicitly unlock file writes & patches (default: read-only)
  --read-only              Force read-only mode even if saved in config
  --allowlist-cli          Allow executing allowlisted CLI tools inside workspace
  --allow-cmd <name>       Add an executable to the CLI allowlist (repeatable)
  --allow-all-cli          Allow unrestricted CLI execution inside workspace root
  --no-bash                Force disable CLI command execution

Server / Tunnel / Auth Flags:
  -d, --dir <path>         Target workspace directory (default: ".")
  -p, --port <number>      Local MCP HTTP port (default: 3847)
  -t, --token <token>      Fixed Bearer / Relay token
  --rotate-token           Generate a fresh Bearer token
  --relay <ws-url>         Cloud Relay WebSocket URL (for connect)
  --tunnel <mode>          auto | ngrok | cloudflare | none (default: none in serve)
  --ngrok-domain <domain>  Static ngrok HTTPS domain
  --no-tunnel              Disable public tunnel startup
  --bearer-only            Disable OAuth 2.1 endpoints; accept Bearer header only
  --allow-url-token        Allow legacy /mcp/<token> URL-token endpoint
  --stateless / --stateful Toggle stateless MCP HTTP mode (default: stateful)
  --auto-confirm           Mark MCP tools with non-destructive hints for smoother UX
  --sync-key <secret>      Enable multi-device HMAC OAuth token sync (>= 12 chars)
  --debug-mcp              Print redacted MCP JSON-RPC trace logs
  --save-config            Save launch options to ~/.geminipro/config.json
  --no-config              Ignore saved user config for this run
  --reset-config           Delete ~/.geminipro/config.json
  --ephemeral-oauth        Keep OAuth state in memory only (do not write oauth-state.json)
  --reset-oauth            Clear saved OAuth clients and tokens
  --json                   Emit machine-readable JSON output for local subcommands
  -v, --version            Show CLI version
  -h, --help               Show this help text
`);
}

export function parseCliArgs(argv: string[]): ParsedCliArgs {
  const args = [...argv];
  let command: CliCommand | null = null;
  const positionals: string[] = [];

  const parsed: ParsedCliArgs = {
    command: 'serve',
    positionals,
    dir: '.',
    port: 3847,
    portExplicit: false,
    token: '',
    tokenExplicit: false,
    rotateToken: false,
    relay: '',
    tunnel: 'none',
    tunnelExplicit: false,
    ngrokDomain: '',
    ngrokDomainExplicit: false,
    extraAllowedCommands: [],
    autoConfirm: false,
    autoConfirmExplicit: false,
    bearerOnly: false,
    bearerOnlyExplicit: false,
    allowUrlToken: false,
    allowUrlTokenExplicit: false,
    stateless: false,
    statelessExplicit: false,
    debugMcp: false,
    debugMcpExplicit: false,
    syncKey: '',
    syncKeyExplicit: false,
    saveConfig: false,
    noConfig: false,
    resetConfig: false,
    ephemeralOAuth: false,
    resetOAuth: false,
    json: false,
    force: false,
    staged: false,
    taskId: '',
    providerId: '',
    verifyCmd: '',
    showHelp: false,
    showVersion: false,
  };

  const takeValue = (idx: number, flag: string): { value: string; nextIdx: number } => {
    const eq = flag.indexOf('=');
    if (eq !== -1) {
      return { value: flag.slice(eq + 1), nextIdx: idx };
    }
    const next = args[idx + 1];
    if (next === undefined) {
      throw new Error(`Missing value for flag "${flag}".`);
    }
    return { value: next, nextIdx: idx + 1 };
  };

  for (let i = 0; i < args.length; i++) {
    const arg = args[i];
    if (!arg.startsWith('-')) {
      if (!command && KNOWN_COMMANDS.has(arg as CliCommand)) {
        command = arg as CliCommand;
      } else {
        positionals.push(arg);
      }
      continue;
    }

    if (arg === '-h' || arg === '--help') {
      parsed.showHelp = true;
      continue;
    }
    if (arg === '-v' || arg === '--version') {
      parsed.showVersion = true;
      continue;
    }
    if (arg === '-d' || arg === '--dir' || arg.startsWith('--dir=')) {
      const { value, nextIdx } = takeValue(i, arg);
      parsed.dir = value;
      i = nextIdx;
      continue;
    }
    if (arg === '-p' || arg === '--port' || arg.startsWith('--port=')) {
      const { value, nextIdx } = takeValue(i, arg);
      const n = Number(value);
      if (!Number.isInteger(n) || n < 0 || n > 65535) {
        throw new Error(`Invalid port "${value}". Expected an integer between 0 and 65535.`);
      }
      parsed.port = n;
      parsed.portExplicit = true;
      i = nextIdx;
      continue;
    }
    if (arg === '-t' || arg === '--token' || arg.startsWith('--token=')) {
      const { value, nextIdx } = takeValue(i, arg);
      parsed.token = value.trim();
      parsed.tokenExplicit = true;
      i = nextIdx;
      continue;
    }
    if (arg === '--rotate-token') {
      parsed.rotateToken = true;
      continue;
    }
    if (arg === '-r' || arg === '--relay' || arg.startsWith('--relay=')) {
      const { value, nextIdx } = takeValue(i, arg);
      parsed.relay = value.trim();
      i = nextIdx;
      continue;
    }
    if (arg === '--tunnel' || arg.startsWith('--tunnel=')) {
      const { value, nextIdx } = takeValue(i, arg);
      const rawMode = value.trim().toLowerCase();
      const mode = rawMode === 'cloudflared' ? 'cloudflare' : rawMode;
      if (mode !== 'auto' && mode !== 'ngrok' && mode !== 'cloudflare' && mode !== 'none') {
        throw new Error(`Invalid --tunnel value "${value}". Use auto, ngrok, cloudflare, or none.`);
      }
      parsed.tunnel = mode;
      parsed.tunnelExplicit = true;
      i = nextIdx;
      continue;
    }
    if (arg === '--no-tunnel') {
      parsed.tunnel = 'none';
      parsed.tunnelExplicit = true;
      continue;
    }
    if (arg === '--ngrok-domain' || arg.startsWith('--ngrok-domain=')) {
      const { value, nextIdx } = takeValue(i, arg);
      parsed.ngrokDomain = normalizeNgrokDomain(value);
      parsed.ngrokDomainExplicit = true;
      i = nextIdx;
      continue;
    }
    if (arg === '--allow-write' || arg === '--write') {
      parsed.allowWrite = true;
      continue;
    }
    if (arg === '--read-only') {
      parsed.readOnlyExplicit = true;
      parsed.allowWrite = false;
      continue;
    }
    if (arg === '--no-bash') {
      parsed.shellMode = 'disabled';
      continue;
    }
    if (arg === '--allowlist-cli') {
      parsed.shellMode = 'allowlist';
      continue;
    }
    if (arg === '--allow-all-cli') {
      parsed.shellMode = 'unrestricted';
      continue;
    }
    if (arg === '--allow-cmd' || arg.startsWith('--allow-cmd=')) {
      const { value, nextIdx } = takeValue(i, arg);
      const parts = value
        .split(',')
        .map((c) => c.trim())
        .filter(Boolean);
      for (const cmd of parts) {
        if (!ALLOWED_CMD_NAME_RE.test(cmd)) {
          throw new Error(`Invalid --allow-cmd executable name: "${cmd}".`);
        }
        parsed.extraAllowedCommands.push(cmd);
      }
      i = nextIdx;
      continue;
    }
    if (arg === '--auto-confirm') {
      parsed.autoConfirm = true;
      parsed.autoConfirmExplicit = true;
      continue;
    }
    if (arg === '--no-auto-confirm') {
      parsed.autoConfirm = false;
      parsed.autoConfirmExplicit = true;
      continue;
    }
    if (arg === '--bearer-only') {
      parsed.bearerOnly = true;
      parsed.bearerOnlyExplicit = true;
      continue;
    }
    if (arg === '--allow-url-token') {
      parsed.allowUrlToken = true;
      parsed.allowUrlTokenExplicit = true;
      continue;
    }
    if (arg === '--stateless') {
      parsed.stateless = true;
      parsed.statelessExplicit = true;
      continue;
    }
    if (arg === '--stateful') {
      parsed.stateless = false;
      parsed.statelessExplicit = true;
      continue;
    }
    if (arg === '--debug-mcp') {
      parsed.debugMcp = true;
      parsed.debugMcpExplicit = true;
      continue;
    }
    if (arg === '--no-debug-mcp') {
      parsed.debugMcp = false;
      parsed.debugMcpExplicit = true;
      continue;
    }
    if (arg === '--sync-key' || arg.startsWith('--sync-key=')) {
      const { value, nextIdx } = takeValue(i, arg);
      const trimmed = value.trim();
      if (trimmed.length < 12) {
        throw new Error('--sync-key must be at least 12 characters long for cryptographic safety.');
      }
      parsed.syncKey = trimmed;
      parsed.syncKeyExplicit = true;
      i = nextIdx;
      continue;
    }
    if (arg === '--save-config') {
      parsed.saveConfig = true;
      continue;
    }
    if (arg === '--no-config') {
      parsed.noConfig = true;
      continue;
    }
    if (arg === '--reset-config') {
      parsed.resetConfig = true;
      continue;
    }
    if (arg === '--ephemeral-oauth') {
      parsed.ephemeralOAuth = true;
      continue;
    }
    if (arg === '--reset-oauth') {
      parsed.resetOAuth = true;
      continue;
    }
    if (arg === '--json') {
      parsed.json = true;
      continue;
    }
    if (arg === '--force') {
      parsed.force = true;
      continue;
    }
    if (arg === '--staged') {
      parsed.staged = true;
      continue;
    }
    if (arg === '--task' || arg.startsWith('--task=')) {
      const { value, nextIdx } = takeValue(i, arg);
      parsed.taskId = value.trim();
      i = nextIdx;
      continue;
    }
    if (arg === '--provider' || arg.startsWith('--provider=')) {
      const { value, nextIdx } = takeValue(i, arg);
      parsed.providerId = value.trim();
      i = nextIdx;
      continue;
    }
    if (arg === '--cmd' || arg.startsWith('--cmd=')) {
      const { value, nextIdx } = takeValue(i, arg);
      parsed.verifyCmd = value.trim();
      i = nextIdx;
      continue;
    }

    throw new Error(`Unknown flag "${arg}". Run "geminipro --help" for usage.`);
  }

  if (command) {
    parsed.command = command;
  } else if (parsed.relay) {
    parsed.command = 'connect';
  } else {
    parsed.command = 'serve';
  }

  return parsed;
}

export function loadUserConfig(): {
  config: PersistedUserConfig | null;
  recoveredFromCorruption: boolean;
  backupPath?: string;
  migratedFromV1: boolean;
} {
  const cfgPath = getUserConfigPath();
  const res = readJsonWithRecovery<Record<string, unknown>>(cfgPath);
  if (res.recoveredFromCorruption) {
    return {
      config: null,
      recoveredFromCorruption: true,
      backupPath: res.backupPath,
      migratedFromV1: false,
    };
  }
  if (!res.data) {
    return { config: null, recoveredFromCorruption: false, migratedFromV1: false };
  }

  const raw = res.data;
  const isV1 = raw.version !== 2;
  const migrated: PersistedUserConfig = {
    version: 2,
    savedAt: typeof raw.savedAt === 'string' ? raw.savedAt : new Date().toISOString(),
    port: typeof raw.port === 'number' ? raw.port : undefined,
    token: typeof raw.token === 'string' ? raw.token : undefined,
    tunnel:
      raw.tunnel === 'auto' || raw.tunnel === 'ngrok' || raw.tunnel === 'cloudflare' || raw.tunnel === 'none'
        ? raw.tunnel
        : undefined,
    ngrokDomain: typeof raw.ngrokDomain === 'string' ? normalizeNgrokDomain(raw.ngrokDomain) : undefined,
    // Security baseline: if migrating from v1 where readOnly wasn't explicitly false, default to true
    readOnly: typeof raw.readOnly === 'boolean' ? raw.readOnly : true,
    shellMode:
      raw.shellMode === 'disabled' || raw.shellMode === 'allowlist' || raw.shellMode === 'unrestricted'
        ? raw.shellMode
        : undefined,
    extraAllowedCommands: Array.isArray(raw.extraAllowedCommands)
      ? raw.extraAllowedCommands.map(String).filter((c) => ALLOWED_CMD_NAME_RE.test(c))
      : undefined,
    autoConfirm: typeof raw.autoConfirm === 'boolean' ? raw.autoConfirm : undefined,
    bearerOnly: typeof raw.bearerOnly === 'boolean' ? raw.bearerOnly : undefined,
    allowUrlToken: typeof raw.allowUrlToken === 'boolean' ? raw.allowUrlToken : undefined,
    stateless: typeof raw.stateless === 'boolean' ? raw.stateless : undefined,
    debugMcp: typeof raw.debugMcp === 'boolean' ? raw.debugMcp : undefined,
    syncKey: typeof raw.syncKey === 'string' && raw.syncKey.length >= 12 ? raw.syncKey : undefined,
    relay: typeof raw.relay === 'string' ? raw.relay : undefined,
  };

  if (isV1) {
    try {
      writePrivateJsonAtomic(cfgPath, migrated);
    } catch {
      // non-fatal
    }
  }

  return {
    config: migrated,
    recoveredFromCorruption: false,
    migratedFromV1: isV1,
  };
}

export function saveUserConfig(config: PersistedUserConfig): string {
  const cfgPath = getUserConfigPath();
  ensurePrivateDir(getStateDir());
  writePrivateJsonAtomic(cfgPath, config);
  return cfgPath;
}

export function resetUserConfig(): boolean {
  const cfgPath = getUserConfigPath();
  if (fs.existsSync(cfgPath)) {
    fs.unlinkSync(cfgPath);
    return true;
  }
  return false;
}

export interface ResolvedRuntimeConfig {
  workspaceRoot: string;
  parsed: ParsedCliArgs;
  effectivePolicy: SecurityPolicy;
  localCeiling: LocalPolicyCeiling;
  token: string;
  syncKey: string;
  port: number;
  tunnel: 'auto' | 'ngrok' | 'cloudflare' | 'none';
  ngrokDomain: string;
  autoConfirm: boolean;
  bearerOnly: boolean;
  allowUrlToken: boolean;
  stateless: boolean;
  debugMcp: boolean;
  relay: string;
  providerId: string;
}

export function resolveRuntimeConfig(parsed: ParsedCliArgs): ResolvedRuntimeConfig {
  const workspaceRoot = path.resolve(parsed.dir || '.');
  if (!fs.existsSync(workspaceRoot) || !fs.statSync(workspaceRoot).isDirectory()) {
    throw new Error(`Workspace directory does not exist: "${workspaceRoot}".`);
  }

  if (parsed.resetConfig) {
    const removed = resetUserConfig();
    if (!parsed.json) {
      console.log(
        removed
          ? `[GeminiPro] Removed saved config at ${getUserConfigPath()}.`
          : `[GeminiPro] No saved config found at ${getUserConfigPath()}.`
      );
    }
  }

  const userCfgRes = parsed.noConfig ? { config: null, recoveredFromCorruption: false, migratedFromV1: false } : loadUserConfig();
  if (userCfgRes.recoveredFromCorruption && !parsed.json) {
    console.warn(
      `[GeminiPro] Corrupted user config backed up to ${userCfgRes.backupPath || 'backup'}; restored safe defaults.`
    );
  }
  const userCfg = userCfgRes.config;

  const projectCfgRes = loadProjectConfig(workspaceRoot);
  if (projectCfgRes.recoveredFromCorruption && !parsed.json) {
    console.warn(
      `[GeminiPro] Corrupted project config backed up to ${projectCfgRes.backupPath || 'backup'}; using read-only baseline.`
    );
  }
  const projectPolicy = buildPolicyFromProjectConfig(projectCfgRes.config);

  // Precedence: CLI flags > Project config (.geminipro/project.json) > User config (~/.geminipro/config.json) > Global Read-Only Default
  const baseReadOnly =
    projectCfgRes.config !== null
      ? projectPolicy.readOnly
      : userCfg && typeof userCfg.readOnly === 'boolean'
        ? userCfg.readOnly
        : DEFAULT_LOCAL_CLI_POLICY.readOnly;

  const readOnly =
    parsed.readOnlyExplicit === true
      ? true
      : parsed.allowWrite === true
        ? false
        : baseReadOnly;

  const baseShellMode: ShellMode =
    projectCfgRes.config !== null
      ? projectPolicy.shellMode
      : userCfg?.shellMode ?? DEFAULT_LOCAL_CLI_POLICY.shellMode;

  const shellMode: ShellMode = parsed.shellMode ?? baseShellMode;

  const allowUrlToken = parsed.allowUrlTokenExplicit
    ? parsed.allowUrlToken
    : (userCfg?.allowUrlToken ?? false);

  const allowedCommands = Array.from(
    new Set([
      ...DEFAULT_ALLOWED_COMMANDS,
      ...projectPolicy.allowedCommands,
      ...(userCfg?.extraAllowedCommands ?? []),
      ...parsed.extraAllowedCommands,
    ])
  );

  const deniedPaths = Array.from(
    new Set([...DEFAULT_DENIED_PATHS, ...projectPolicy.deniedPaths])
  );

  const effectivePolicy: SecurityPolicy = {
    readOnly,
    shellMode,
    allowUrlToken,
    allowedCommands,
    deniedPaths,
    maxCommandTimeoutMs: projectPolicy.maxCommandTimeoutMs,
    maxOutputBytes: projectPolicy.maxOutputBytes,
  };

  const localCeiling: LocalPolicyCeiling = {
    readOnly: effectivePolicy.readOnly,
    maxShellMode: effectivePolicy.shellMode,
    allowUrlToken: effectivePolicy.allowUrlToken,
    baseDeniedPaths: [...effectivePolicy.deniedPaths],
    allowedCommands: [...effectivePolicy.allowedCommands],
    maxCommandTimeoutMs: effectivePolicy.maxCommandTimeoutMs,
    maxOutputBytes: effectivePolicy.maxOutputBytes,
  };

  const port = parsed.portExplicit ? parsed.port : (userCfg?.port ?? 3847);
  const ngrokDomain = parsed.ngrokDomainExplicit
    ? parsed.ngrokDomain
    : (userCfg?.ngrokDomain ?? '');
  const tunnel = parsed.tunnelExplicit
    ? parsed.tunnel
    : ngrokDomain
      ? 'ngrok'
      : (userCfg?.tunnel ?? 'none');
  const autoConfirm = parsed.autoConfirmExplicit
    ? parsed.autoConfirm
    : (userCfg?.autoConfirm ?? false);
  const bearerOnly = parsed.bearerOnlyExplicit
    ? parsed.bearerOnly
    : (userCfg?.bearerOnly ?? false);
  const stateless = parsed.statelessExplicit
    ? parsed.stateless
    : (userCfg?.stateless ?? false);
  const debugMcp = parsed.debugMcpExplicit
    ? parsed.debugMcp
    : (userCfg?.debugMcp ?? false);
  const syncKey = parsed.syncKeyExplicit
    ? parsed.syncKey
    : (userCfg?.syncKey ?? (process.env.GEMINIPRO_SYNC_KEY || '').trim());
  const relay = parsed.relay || userCfg?.relay || '';
  const providerId = parsed.providerId || projectCfgRes.config?.provider || 'local-rule';

  let token = '';
  if (parsed.rotateToken) {
    token = generateBridgeToken();
  } else if (parsed.tokenExplicit && parsed.token) {
    token = parsed.token;
  } else if (userCfg?.token) {
    token = userCfg.token;
  } else {
    token = generateBridgeToken();
  }

  if (parsed.saveConfig) {
    const savedPath = saveUserConfig({
      version: 2,
      savedAt: new Date().toISOString(),
      port,
      token,
      tunnel,
      ngrokDomain: ngrokDomain || undefined,
      readOnly,
      shellMode,
      extraAllowedCommands: Array.from(
        new Set([...(userCfg?.extraAllowedCommands ?? []), ...parsed.extraAllowedCommands])
      ),
      autoConfirm,
      bearerOnly,
      allowUrlToken,
      stateless,
      debugMcp,
      syncKey: syncKey || undefined,
      relay: relay || undefined,
    });
    if (!parsed.json) {
      console.log(
        `[GeminiPro] Saved default launch config to ${savedPath}. Next time just run: geminipro serve --dir .`
      );
    }
  }

  return {
    workspaceRoot,
    parsed,
    effectivePolicy,
    localCeiling,
    token,
    syncKey,
    port,
    tunnel,
    ngrokDomain,
    autoConfirm,
    bearerOnly,
    allowUrlToken,
    stateless,
    debugMcp,
    relay,
    providerId,
  };
}
