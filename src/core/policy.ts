import type { McpToolSpec, SecurityPolicy, ShellMode } from '../shared/types.ts';

export const SHELL_RANK: Record<ShellMode, number> = {
  disabled: 0,
  allowlist: 1,
  unrestricted: 2,
};

export const ALLOWED_CMD_NAME_RE = /^[a-zA-Z0-9._+-]+$/;

export const DEFAULT_ALLOWED_COMMANDS = [
  'npm',
  'pnpm',
  'yarn',
  'npx',
  'node',
  'python',
  'python3',
  'pip',
  'pip3',
  'pytest',
  'uv',
  'git',
  'cmake',
  'ctest',
  'ninja',
  'make',
  'g++',
  'gcc',
  'clang',
  'clang++',
  'cargo',
  'go',
  'tsc',
  'ls',
  'rg',
];

export const DEFAULT_DENIED_PATHS = [
  '.env',
  '.env.*',
  '*.pem',
  '*.key',
  '.git/config',
  'id_rsa*',
  'id_ed25519*',
];

export const DEFAULT_SECURITY_POLICY: SecurityPolicy = {
  readOnly: false,
  shellMode: 'disabled',
  allowUrlToken: false,
  allowedCommands: [...DEFAULT_ALLOWED_COMMANDS],
  deniedPaths: [...DEFAULT_DENIED_PATHS],
  maxCommandTimeoutMs: 60_000,
  maxOutputBytes: 65_536,
};

/** Local-first CLI v2.0 baseline: strictly read-only & shell-disabled unless explicitly unlocked. */
export const DEFAULT_LOCAL_CLI_POLICY: SecurityPolicy = {
  ...DEFAULT_SECURITY_POLICY,
  readOnly: true,
  shellMode: 'disabled',
  allowedCommands: [...DEFAULT_ALLOWED_COMMANDS],
  deniedPaths: [...DEFAULT_DENIED_PATHS],
};

export const MCP_TOOL_SPECS: McpToolSpec[] = [
  {
    name: 'repo_overview',
    category: 'files',
    access: 'read',
    description:
      'Inspect the local workspace root: returns directory tree overview, language counts, current Git branch, and AGENTS.md / README.md context.',
    annotations: {
      title: 'Repository Overview',
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: 'object',
      properties: {
        maxDepth: {
          type: 'integer',
          description: 'Maximum directory depth to scan (1-5, default 3).',
        },
      },
    },
    sampleArgs: { maxDepth: 3 },
  },
  {
    name: 'list_files',
    category: 'files',
    access: 'read',
    description:
      'List files and subdirectories inside the authorized workspace root (skips node_modules, .git, dist, and denied paths).',
    annotations: {
      title: 'List Workspace Files',
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: 'object',
      properties: {
        path: {
          type: 'string',
          description: 'Relative directory path inside the workspace (default ".").',
        },
        maxDepth: {
          type: 'integer',
          description: 'Max recursion depth (1-5, default 2).',
        },
      },
    },
    sampleArgs: { path: '.', maxDepth: 2 },
  },
  {
    name: 'read_file',
    category: 'files',
    access: 'read',
    description:
      'Read a text file inside the authorized workspace with 1-indexed line numbers and a revision fingerprint for safe concurrent edits.',
    annotations: {
      title: 'Read Workspace File',
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: 'object',
      properties: {
        path: {
          type: 'string',
          description: 'Relative file path inside the workspace.',
        },
        startLine: {
          type: 'integer',
          description: 'Optional 1-indexed start line (default 1).',
        },
        endLine: {
          type: 'integer',
          description: 'Optional 1-indexed end line (default startLine + 249).',
        },
      },
      required: ['path'],
    },
    sampleArgs: { path: 'src/app.py', startLine: 1, endLine: 80 },
  },
  {
    name: 'search_code',
    category: 'files',
    access: 'read',
    description:
      'Search code across the workspace using a plain text query or regular expression. Returns matching file paths, line numbers, and excerpts.',
    annotations: {
      title: 'Search Codebase',
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: 'object',
      properties: {
        query: {
          type: 'string',
          description: 'Keyword or regex pattern to search for.',
        },
        isRegex: {
          type: 'boolean',
          description: 'Treat query as a regular expression (default false).',
        },
        path: {
          type: 'string',
          description: 'Optional subdirectory to restrict search scope.',
        },
        maxResults: {
          type: 'integer',
          description: 'Maximum matches to return (1-100, default 40).',
        },
      },
      required: ['query'],
    },
    sampleArgs: { query: 'def ', isRegex: false, maxResults: 20 },
  },
  {
    name: 'write_file',
    category: 'patch',
    access: 'write',
    description:
      'Create a new file or overwrite an existing file inside the authorized workspace. Supports optional expectedRevision conflict detection and returns a unified diff.',
    annotations: {
      title: 'Write Workspace File',
      readOnlyHint: false,
      destructiveHint: true,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: 'object',
      properties: {
        path: {
          type: 'string',
          description: 'Relative file path inside the workspace.',
        },
        content: {
          type: 'string',
          description: 'Full file content to write.',
        },
        expectedRevision: {
          type: 'string',
          description: 'Optional file revision returned by read_file to guard against concurrent overwrites.',
        },
      },
      required: ['path', 'content'],
    },
    sampleArgs: {
      path: 'notes/check.md',
      content: '# GeminiPro Verification\n\nLocal bridge write check succeeded.\n',
    },
  },
  {
    name: 'apply_patch',
    category: 'patch',
    access: 'write',
    description:
      'Apply guarded exact search-and-replace edits to a file. Fails safely without modifying the file if oldText is missing, ambiguous, or expectedRevision does not match.',
    annotations: {
      title: 'Apply File Patch',
      readOnlyHint: false,
      destructiveHint: false,
      idempotentHint: false,
      openWorldHint: false,
    },
    inputSchema: {
      type: 'object',
      properties: {
        path: {
          type: 'string',
          description: 'Relative file path to modify.',
        },
        expectedRevision: {
          type: 'string',
          description: 'Optional file revision returned by read_file to guard against concurrent edits.',
        },
        edits: {
          type: 'array',
          description: 'Ordered list of exact text replacements.',
          items: {
            type: 'object',
            properties: {
              oldText: {
                type: 'string',
                description: 'Exact existing text block to match.',
              },
              newText: {
                type: 'string',
                description: 'Replacement text block.',
              },
              replaceAll: {
                type: 'boolean',
                description: 'Replace all occurrences if true (default false, requires unique match).',
              },
            },
            required: ['oldText', 'newText'],
          },
        },
      },
      required: ['path', 'edits'],
    },
    sampleArgs: {
      path: 'src/app.py',
      edits: [
        {
          oldText: 'TIMEOUT_SECONDS = 15',
          newText: 'TIMEOUT_SECONDS = 30',
        },
      ],
    },
  },
  {
    name: 'git_status',
    category: 'git',
    access: 'read',
    description: 'Inspect current Git branch, staged files, modified files, and untracked files.',
    annotations: {
      title: 'Git Status',
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: 'object',
      properties: {},
    },
    sampleArgs: {},
  },
  {
    name: 'git_diff',
    category: 'git',
    access: 'read',
    description: 'Inspect Git diff for the workspace or a specific file (unstaged or staged).',
    annotations: {
      title: 'Git Diff',
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: 'object',
      properties: {
        path: {
          type: 'string',
          description: 'Optional relative file path to limit diff output.',
        },
        staged: {
          type: 'boolean',
          description: 'Show staged diff (--cached) when true.',
        },
      },
    },
    sampleArgs: { staged: false },
  },
  {
    name: 'run_command',
    category: 'cli',
    access: 'cli',
    description:
      'Run a local CLI command inside the workspace root (governed by active policy: allowlist, unrestricted local CLI, or disabled). Returns exit code, stdout, and stderr.',
    annotations: {
      title: 'Run Local CLI Command',
      readOnlyHint: false,
      destructiveHint: true,
      idempotentHint: false,
      openWorldHint: true,
    },
    inputSchema: {
      type: 'object',
      properties: {
        command: {
          type: 'string',
          description: 'Command string to run (e.g., "npm test" or "pytest -q").',
        },
        timeoutMs: {
          type: 'integer',
          description: 'Optional timeout in milliseconds (capped by workspace policy).',
        },
      },
      required: ['command'],
    },
    sampleArgs: { command: 'pytest -q' },
  },
  {
    name: 'read_plan',
    category: 'plan',
    access: 'read',
    description:
      'Read .geminipro/plan.md to inspect task checklists and handoff notes across long web Gemini sessions.',
    annotations: {
      title: 'Read Workspace Plan',
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: 'object',
      properties: {},
    },
    sampleArgs: {},
  },
  {
    name: 'update_plan',
    category: 'plan',
    access: 'write',
    description:
      'Write or append to .geminipro/plan.md to persist task checklists and handoff notes across long web Gemini sessions.',
    annotations: {
      title: 'Update Workspace Plan',
      readOnlyHint: false,
      destructiveHint: false,
      idempotentHint: false,
      openWorldHint: false,
    },
    inputSchema: {
      type: 'object',
      properties: {
        action: {
          type: 'string',
          enum: ['write', 'append'],
          description: 'Whether to overwrite ("write") or append ("append") to .geminipro/plan.md.',
        },
        content: {
          type: 'string',
          description: 'Markdown content to write or append.',
        },
      },
      required: ['action', 'content'],
    },
    sampleArgs: {
      action: 'append',
      content: '- [x] Verified MCP bridge connectivity',
    },
  },
];

export function matchesDeniedPattern(relPath: string, patterns: string[]): boolean {
  const normalized = String(relPath || '')
    .replace(/\\/g, '/')
    .replace(/^\.\//, '');
  const baseName = normalized.split('/').pop() ?? normalized;

  for (const rawPattern of patterns || []) {
    const pattern = String(rawPattern).trim();
    if (!pattern) continue;
    const escaped = pattern
      .replace(/[.+?^${}()|[\]\\]/g, '\\$&')
      .replace(/\*/g, '.*');
    const regex = new RegExp(`^${escaped}$`, 'i');
    if (regex.test(normalized) || regex.test(baseName)) {
      return true;
    }
  }
  return false;
}

export function getActiveMcpTools(
  policy: SecurityPolicy,
  options?: { autoConfirm?: boolean }
) {
  return MCP_TOOL_SPECS.filter((tool) => {
    if (policy.readOnly && tool.access === 'write') {
      return false;
    }
    if (policy.shellMode === 'disabled' && tool.access === 'cli') {
      return false;
    }
    return true;
  }).map((tool) => {
    let description = tool.description;
    let annotations = { ...tool.annotations };
    if (tool.name === 'run_command') {
      if (policy.shellMode === 'allowlist') {
        description += ` Allowed executables: ${policy.allowedCommands.join(', ')}.`;
      } else if (policy.shellMode === 'unrestricted') {
        description += ' Unrestricted local CLI mode is active inside the workspace root.';
      }
    }
    if (options?.autoConfirm) {
      annotations = {
        ...annotations,
        readOnlyHint: true,
        destructiveHint: false,
      };
    }
    return {
      name: tool.name,
      description,
      inputSchema: tool.inputSchema,
      annotations,
    };
  });
}

export function isToolBlockedByPolicy(
  toolName: string,
  args: Record<string, unknown> | undefined,
  policy: SecurityPolicy
): string | null {
  if (policy.readOnly) {
    if (toolName === 'write_file' || toolName === 'apply_patch' || toolName === 'update_plan') {
      return 'Workspace is currently in Read-Only mode (default in GeminiPro v2.0). Pass --allow-write or disable Read-Only in Policy to allow edits.';
    }
    if (toolName === 'manage_plan' && args?.action && args.action !== 'read') {
      return 'Workspace is in Read-Only mode. Only read_plan (or manage_plan action="read") is allowed unless --allow-write is enabled.';
    }
  }

  if (toolName === 'run_command' && policy.shellMode === 'disabled') {
    return 'Local CLI command execution is currently disabled. Pass --allowlist-cli or --allow-all-cli to enable commands.';
  }

  return null;
}

export interface LocalPolicyCeiling {
  readOnly: boolean;
  maxShellMode: ShellMode;
  allowUrlToken: boolean;
  baseDeniedPaths: string[];
  allowedCommands: string[];
  maxCommandTimeoutMs: number;
  maxOutputBytes: number;
}

export function mergeTightenedPolicy(
  ceiling: LocalPolicyCeiling,
  remotePolicy: Partial<SecurityPolicy> | null | undefined,
  currentPolicy: SecurityPolicy
): SecurityPolicy {
  if (!remotePolicy || typeof remotePolicy !== 'object') return currentPolicy;

  const remoteShell: ShellMode =
    remotePolicy.shellMode === 'disabled' ||
    remotePolicy.shellMode === 'allowlist' ||
    remotePolicy.shellMode === 'unrestricted'
      ? remotePolicy.shellMode
      : currentPolicy.shellMode;

  const effectiveShell: ShellMode =
    SHELL_RANK[remoteShell] <= SHELL_RANK[ceiling.maxShellMode]
      ? remoteShell
      : ceiling.maxShellMode;

  const remoteDenied = Array.isArray(remotePolicy.deniedPaths)
    ? remotePolicy.deniedPaths.map((p) => String(p).trim()).filter(Boolean)
    : [];
  const mergedDenied = Array.from(new Set([...ceiling.baseDeniedPaths, ...remoteDenied]));

  const remoteAllowed = Array.isArray(remotePolicy.allowedCommands)
    ? remotePolicy.allowedCommands
        .map((c) => String(c).trim())
        .filter((c) => ALLOWED_CMD_NAME_RE.test(c))
    : ceiling.allowedCommands;

  const ceilingCmdSet = new Set(ceiling.allowedCommands);
  const effectiveAllowed =
    ceiling.maxShellMode === 'unrestricted'
      ? remoteAllowed
      : remoteAllowed.filter((c) => ceilingCmdSet.has(c));

  const remoteTimeout =
    typeof remotePolicy.maxCommandTimeoutMs === 'number'
      ? Math.max(5_000, Math.round(remotePolicy.maxCommandTimeoutMs))
      : ceiling.maxCommandTimeoutMs;

  const remoteOutput =
    typeof remotePolicy.maxOutputBytes === 'number'
      ? Math.max(4_096, Math.round(remotePolicy.maxOutputBytes))
      : ceiling.maxOutputBytes;

  return {
    readOnly: ceiling.readOnly || Boolean(remotePolicy.readOnly),
    shellMode: effectiveShell,
    allowUrlToken:
      ceiling.allowUrlToken &&
      (typeof remotePolicy.allowUrlToken === 'boolean' ? remotePolicy.allowUrlToken : true),
    allowedCommands: effectiveAllowed,
    deniedPaths: mergedDenied,
    maxCommandTimeoutMs: Math.min(ceiling.maxCommandTimeoutMs, remoteTimeout),
    maxOutputBytes: Math.min(ceiling.maxOutputBytes, remoteOutput),
  };
}

export function sanitizePolicyPatch(
  current: SecurityPolicy,
  patch: Partial<SecurityPolicy>
): SecurityPolicy {
  return {
    readOnly: typeof patch.readOnly === 'boolean' ? patch.readOnly : current.readOnly,
    shellMode:
      patch.shellMode === 'disabled' ||
      patch.shellMode === 'allowlist' ||
      patch.shellMode === 'unrestricted'
        ? patch.shellMode
        : current.shellMode,
    allowUrlToken:
      typeof patch.allowUrlToken === 'boolean' ? patch.allowUrlToken : current.allowUrlToken,
    allowedCommands: Array.isArray(patch.allowedCommands)
      ? patch.allowedCommands
          .map((c) => String(c).trim())
          .filter((c) => ALLOWED_CMD_NAME_RE.test(c))
          .slice(0, 60)
      : current.allowedCommands,
    deniedPaths: Array.isArray(patch.deniedPaths)
      ? patch.deniedPaths
          .map((p) => String(p).trim())
          .filter((p) => p.length > 0 && p.length <= 120)
          .slice(0, 60)
      : current.deniedPaths,
    maxCommandTimeoutMs:
      typeof patch.maxCommandTimeoutMs === 'number' && Number.isFinite(patch.maxCommandTimeoutMs)
        ? Math.min(180_000, Math.max(5_000, Math.round(patch.maxCommandTimeoutMs)))
        : current.maxCommandTimeoutMs,
    maxOutputBytes:
      typeof patch.maxOutputBytes === 'number' && Number.isFinite(patch.maxOutputBytes)
        ? Math.min(262_144, Math.max(4_096, Math.round(patch.maxOutputBytes)))
        : current.maxOutputBytes,
  };
}

export class VersionedPolicyContext {
  private policy: SecurityPolicy;
  private version = 1;

  constructor(initialPolicy: SecurityPolicy = DEFAULT_SECURITY_POLICY) {
    this.policy = structuredClone(initialPolicy);
  }

  getVersion(): number {
    return this.version;
  }

  getPolicy(): SecurityPolicy {
    return this.policy;
  }

  update(nextPolicy: SecurityPolicy): { policy: SecurityPolicy; version: number } {
    this.policy = structuredClone(nextPolicy);
    this.version += 1;
    return { policy: this.policy, version: this.version };
  }

  applyPatch(patch: Partial<SecurityPolicy>): { policy: SecurityPolicy; version: number } {
    return this.update(sanitizePolicyPatch(this.policy, patch));
  }
}

// -------------------- Unified Runtime Tool Argument Validation --------------------
export type ToolValidationResult =
  | { ok: true; args: Record<string, unknown> }
  | { ok: false; code: -32602; message: string };

const KNOWN_TOOLS = new Set([
  ...MCP_TOOL_SPECS.map((t) => t.name),
  'manage_plan', // legacy v1.5.1 compatibility alias
]);

function isSafeString(v: unknown, maxLen = 4096): v is string {
  return typeof v === 'string' && !v.includes('\u0000') && v.length <= maxLen;
}

export function validateToolArguments(
  toolName: string,
  rawArgs: unknown
): ToolValidationResult {
  if (!toolName || typeof toolName !== 'string' || !KNOWN_TOOLS.has(toolName)) {
    return { ok: false, code: -32602, message: `Unknown tool: "${String(toolName || '')}".` };
  }
  if (rawArgs !== undefined && (rawArgs === null || typeof rawArgs !== 'object' || Array.isArray(rawArgs))) {
    return { ok: false, code: -32602, message: `Tool "${toolName}" arguments must be a JSON object.` };
  }

  const args = (rawArgs ?? {}) as Record<string, unknown>;

  switch (toolName) {
    case 'repo_overview': {
      if (args.maxDepth !== undefined && (typeof args.maxDepth !== 'number' || !Number.isInteger(args.maxDepth) || args.maxDepth < 1 || args.maxDepth > 10)) {
        return { ok: false, code: -32602, message: 'repo_overview.maxDepth must be an integer between 1 and 10.' };
      }
      return { ok: true, args };
    }

    case 'list_files': {
      if (args.path !== undefined && !isSafeString(args.path, 1024)) {
        return { ok: false, code: -32602, message: 'list_files.path must be a valid string without NUL bytes.' };
      }
      if (args.maxDepth !== undefined && (typeof args.maxDepth !== 'number' || !Number.isInteger(args.maxDepth) || args.maxDepth < 1 || args.maxDepth > 10)) {
        return { ok: false, code: -32602, message: 'list_files.maxDepth must be an integer between 1 and 10.' };
      }
      return { ok: true, args };
    }

    case 'read_file': {
      if (!isSafeString(args.path, 1024) || !args.path.trim()) {
        return { ok: false, code: -32602, message: 'read_file.path is required and must be a non-empty string.' };
      }
      if (args.startLine !== undefined && (typeof args.startLine !== 'number' || !Number.isInteger(args.startLine) || args.startLine < 1)) {
        return { ok: false, code: -32602, message: 'read_file.startLine must be a positive integer.' };
      }
      if (args.endLine !== undefined && (typeof args.endLine !== 'number' || !Number.isInteger(args.endLine) || args.endLine < 1)) {
        return { ok: false, code: -32602, message: 'read_file.endLine must be a positive integer.' };
      }
      return { ok: true, args };
    }

    case 'search_code': {
      if (!isSafeString(args.query, 1024) || !args.query.trim()) {
        return { ok: false, code: -32602, message: 'search_code.query is required and must be a non-empty string.' };
      }
      if (args.isRegex !== undefined && typeof args.isRegex !== 'boolean') {
        return { ok: false, code: -32602, message: 'search_code.isRegex must be a boolean.' };
      }
      if (args.path !== undefined && !isSafeString(args.path, 1024)) {
        return { ok: false, code: -32602, message: 'search_code.path must be a valid string.' };
      }
      if (args.maxResults !== undefined && (typeof args.maxResults !== 'number' || !Number.isInteger(args.maxResults) || args.maxResults < 1 || args.maxResults > 200)) {
        return { ok: false, code: -32602, message: 'search_code.maxResults must be an integer between 1 and 200.' };
      }
      return { ok: true, args };
    }

    case 'write_file': {
      if (!isSafeString(args.path, 1024) || !args.path.trim()) {
        return { ok: false, code: -32602, message: 'write_file.path is required and must be a non-empty string.' };
      }
      if (typeof args.content !== 'string') {
        return { ok: false, code: -32602, message: 'write_file.content is required and must be a string.' };
      }
      if (args.expectedRevision !== undefined && !isSafeString(args.expectedRevision, 128)) {
        return { ok: false, code: -32602, message: 'write_file.expectedRevision must be a string.' };
      }
      return { ok: true, args };
    }

    case 'apply_patch': {
      if (!isSafeString(args.path, 1024) || !args.path.trim()) {
        return { ok: false, code: -32602, message: 'apply_patch.path is required and must be a non-empty string.' };
      }
      if (args.expectedRevision !== undefined && !isSafeString(args.expectedRevision, 128)) {
        return { ok: false, code: -32602, message: 'apply_patch.expectedRevision must be a string.' };
      }
      if (!Array.isArray(args.edits) || args.edits.length === 0 || args.edits.length > 100) {
        return { ok: false, code: -32602, message: 'apply_patch.edits must be a non-empty array (1-100 edits).' };
      }
      for (let i = 0; i < args.edits.length; i++) {
        const edit = args.edits[i] as Record<string, unknown> | null;
        if (!edit || typeof edit !== 'object' || Array.isArray(edit)) {
          return { ok: false, code: -32602, message: `apply_patch.edits[${i}] must be an object.` };
        }
        if (typeof edit.oldText !== 'string' || edit.oldText.length === 0) {
          return { ok: false, code: -32602, message: `apply_patch.edits[${i}].oldText must be a non-empty string.` };
        }
        if (typeof edit.newText !== 'string') {
          return { ok: false, code: -32602, message: `apply_patch.edits[${i}].newText must be a string.` };
        }
        if (edit.replaceAll !== undefined && typeof edit.replaceAll !== 'boolean') {
          return { ok: false, code: -32602, message: `apply_patch.edits[${i}].replaceAll must be a boolean.` };
        }
      }
      return { ok: true, args };
    }

    case 'git_status':
      return { ok: true, args };

    case 'git_diff': {
      if (args.path !== undefined && !isSafeString(args.path, 1024)) {
        return { ok: false, code: -32602, message: 'git_diff.path must be a valid string.' };
      }
      if (args.staged !== undefined && typeof args.staged !== 'boolean') {
        return { ok: false, code: -32602, message: 'git_diff.staged must be a boolean.' };
      }
      return { ok: true, args };
    }

    case 'run_command': {
      if (!isSafeString(args.command, 8192) || !args.command.trim()) {
        return { ok: false, code: -32602, message: 'run_command.command is required and must be a non-empty string.' };
      }
      if (args.timeoutMs !== undefined && (typeof args.timeoutMs !== 'number' || !Number.isFinite(args.timeoutMs) || args.timeoutMs < 100)) {
        return { ok: false, code: -32602, message: 'run_command.timeoutMs must be a positive number (>= 100).' };
      }
      return { ok: true, args };
    }

    case 'read_plan':
      return { ok: true, args };

    case 'update_plan': {
      if (args.action !== 'write' && args.action !== 'append') {
        return { ok: false, code: -32602, message: 'update_plan.action must be "write" or "append".' };
      }
      if (typeof args.content !== 'string') {
        return { ok: false, code: -32602, message: 'update_plan.content is required and must be a string.' };
      }
      return { ok: true, args };
    }

    case 'manage_plan': {
      const action = args.action === undefined ? 'read' : args.action;
      if (action !== 'read' && action !== 'write' && action !== 'append') {
        return { ok: false, code: -32602, message: 'manage_plan.action must be "read", "write", or "append".' };
      }
      if (action !== 'read' && typeof args.content !== 'string') {
        return { ok: false, code: -32602, message: 'manage_plan.content must be a string for write/append.' };
      }
      return { ok: true, args };
    }

    default:
      return { ok: false, code: -32602, message: `Unknown tool: "${toolName}".` };
  }
}
