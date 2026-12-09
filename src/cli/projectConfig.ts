import fs from 'node:fs';
import path from 'node:path';
import type { SecurityPolicy, ShellMode } from '../shared/types.ts';
import {
  ALLOWED_CMD_NAME_RE,
  DEFAULT_ALLOWED_COMMANDS,
  DEFAULT_DENIED_PATHS,
  DEFAULT_LOCAL_CLI_POLICY,
} from '../core/policy.ts';
import { readJsonWithRecovery, writePrivateJsonAtomic } from '../core/storage.ts';

export interface ProjectVerifyCommand {
  name: string;
  command: string;
}

export interface ProjectWorkspaceConfig {
  version: 2;
  createdAt: string;
  updatedAt: string;
  provider: string;
  policy: {
    readOnly: boolean;
    shellMode: ShellMode;
    allowedCommands: string[];
    deniedPaths: string[];
    maxCommandTimeoutMs: number;
    maxOutputBytes: number;
  };
  verifyCommands: ProjectVerifyCommand[];
}

export const PROJECT_DIR_NAME = '.geminipro';
export const PROJECT_CONFIG_REL = '.geminipro/project.json';

export function getProjectConfigPath(workspaceRoot: string): string {
  return path.join(workspaceRoot, PROJECT_DIR_NAME, 'project.json');
}

export function detectProjectVerifyCommands(workspaceRoot: string): ProjectVerifyCommand[] {
  const detected: ProjectVerifyCommand[] = [];

  const pkgPath = path.join(workspaceRoot, 'package.json');
  if (fs.existsSync(pkgPath)) {
    try {
      const pkg = JSON.parse(fs.readFileSync(pkgPath, 'utf8')) as {
        scripts?: Record<string, string>;
      };
      const scripts = pkg.scripts || {};
      const preferred: Array<[string, string]> = [
        ['lint', 'npm run lint'],
        ['typecheck', 'npm run typecheck'],
        ['test', 'npm test'],
        ['build', 'npm run build'],
      ];
      for (const [key, cmd] of preferred) {
        if (typeof scripts[key] === 'string' && scripts[key].trim()) {
          detected.push({ name: key, command: cmd });
        }
      }
    } catch {
      // ignore malformed package.json
    }
  }

  if (fs.existsSync(path.join(workspaceRoot, 'pyproject.toml')) || fs.existsSync(path.join(workspaceRoot, 'pytest.ini'))) {
    detected.push({ name: 'pytest', command: 'pytest -q' });
  }
  if (fs.existsSync(path.join(workspaceRoot, 'Cargo.toml'))) {
    detected.push({ name: 'cargo-test', command: 'cargo test' });
  }
  if (fs.existsSync(path.join(workspaceRoot, 'go.mod'))) {
    detected.push({ name: 'go-test', command: 'go test ./...' });
  }

  return detected;
}

export function loadProjectConfig(workspaceRoot: string): {
  config: ProjectWorkspaceConfig | null;
  recoveredFromCorruption: boolean;
  backupPath?: string;
} {
  const filePath = getProjectConfigPath(workspaceRoot);
  const res = readJsonWithRecovery<ProjectWorkspaceConfig>(filePath, {
    validate: (parsed) => {
      if (!parsed || typeof parsed !== 'object') return false;
      const obj = parsed as Record<string, unknown>;
      return obj.version === 2 && Boolean(obj.policy) && typeof obj.policy === 'object';
    },
  });
  return {
    config: res.data,
    recoveredFromCorruption: res.recoveredFromCorruption,
    backupPath: res.backupPath,
  };
}

export function buildPolicyFromProjectConfig(
  projectConfig: ProjectWorkspaceConfig | null
): SecurityPolicy {
  if (!projectConfig) {
    return structuredClone(DEFAULT_LOCAL_CLI_POLICY);
  }
  const p = projectConfig.policy;
  const shellMode: ShellMode =
    p.shellMode === 'disabled' || p.shellMode === 'allowlist' || p.shellMode === 'unrestricted'
      ? p.shellMode
      : 'disabled';
  const allowedCommands = Array.isArray(p.allowedCommands)
    ? p.allowedCommands.map((c) => String(c).trim()).filter((c) => ALLOWED_CMD_NAME_RE.test(c))
    : [...DEFAULT_ALLOWED_COMMANDS];
  const deniedPaths = Array.isArray(p.deniedPaths)
    ? Array.from(new Set([...DEFAULT_DENIED_PATHS, ...p.deniedPaths.map((d) => String(d).trim()).filter(Boolean)]))
    : [...DEFAULT_DENIED_PATHS];

  return {
    readOnly: typeof p.readOnly === 'boolean' ? p.readOnly : true,
    shellMode,
    allowUrlToken: false,
    allowedCommands,
    deniedPaths,
    maxCommandTimeoutMs:
      typeof p.maxCommandTimeoutMs === 'number' && p.maxCommandTimeoutMs >= 5_000
        ? Math.min(180_000, p.maxCommandTimeoutMs)
        : 60_000,
    maxOutputBytes:
      typeof p.maxOutputBytes === 'number' && p.maxOutputBytes >= 4_096
        ? Math.min(262_144, p.maxOutputBytes)
        : 65_536,
  };
}

export function initProjectWorkspace(
  workspaceRoot: string,
  options?: {
    force?: boolean;
    allowWrite?: boolean;
    shellMode?: ShellMode;
    provider?: string;
    updateGitignore?: boolean;
  }
): {
  configPath: string;
  created: boolean;
  updatedGitignore: boolean;
  config: ProjectWorkspaceConfig;
} {
  const configPath = getProjectConfigPath(workspaceRoot);
  const existing = loadProjectConfig(workspaceRoot).config;
  const now = new Date().toISOString();

  if (existing && !options?.force) {
    return {
      configPath,
      created: false,
      updatedGitignore: false,
      config: existing,
    };
  }

  const verifyCommands = detectProjectVerifyCommands(workspaceRoot);
  const config: ProjectWorkspaceConfig = {
    version: 2,
    createdAt: existing?.createdAt ?? now,
    updatedAt: now,
    provider: options?.provider || existing?.provider || 'local-rule',
    policy: {
      readOnly: options?.allowWrite ? false : true,
      shellMode: options?.shellMode ?? 'disabled',
      allowedCommands: [...DEFAULT_ALLOWED_COMMANDS],
      deniedPaths: [...DEFAULT_DENIED_PATHS],
      maxCommandTimeoutMs: 60_000,
      maxOutputBytes: 65_536,
    },
    verifyCommands,
  };

  writePrivateJsonAtomic(configPath, config);

  let updatedGitignore = false;
  if (options?.updateGitignore !== false) {
    const gitignorePath = path.join(workspaceRoot, '.gitignore');
    const ignoreLine = '.geminipro/';
    try {
      const current = fs.existsSync(gitignorePath) ? fs.readFileSync(gitignorePath, 'utf8') : '';
      const lines = current.split(/\r?\n/).map((l) => l.trim());
      if (!lines.includes(ignoreLine) && !lines.includes('.geminipro')) {
        const prefix = current.length > 0 && !current.endsWith('\n') ? '\n' : '';
        fs.writeFileSync(
          gitignorePath,
          `${current}${prefix}# GeminiPro local runtime state\n${ignoreLine}\n`,
          'utf8'
        );
        updatedGitignore = true;
      }
    } catch {
      // Non-fatal if .gitignore cannot be written
    }
  }

  return {
    configPath,
    created: true,
    updatedGitignore,
    config,
  };
}
