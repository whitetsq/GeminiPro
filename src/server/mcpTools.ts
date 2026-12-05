import type { McpToolSpec, SecurityPolicy } from '../shared/types.ts';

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
      'Read a text file inside the authorized workspace with 1-indexed line numbers. Supports line ranges for large files.',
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
      'Create a new file or overwrite an existing file inside the authorized workspace. Returns a unified diff summary.',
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
      'Apply guarded exact search-and-replace edits to a file. Fails safely without modifying the file if oldText is missing or ambiguous.',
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

export function getActiveMcpTools(policy: SecurityPolicy) {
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
    const annotations = { ...tool.annotations };
    if (tool.name === 'run_command') {
      if (policy.shellMode === 'allowlist') {
        description += ` Allowed executables: ${policy.allowedCommands.join(', ')}.`;
      } else if (policy.shellMode === 'unrestricted') {
        description += ' Unrestricted local CLI mode is active inside the workspace root.';
      }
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
      return 'Workspace is currently in Read-Only mode. Disable Read-Only in GeminiPro Policy to allow edits.';
    }
    if (toolName === 'manage_plan' && args?.action && args.action !== 'read') {
      return 'Workspace is in Read-Only mode. Only read_plan (or manage_plan action="read") is allowed.';
    }
  }

  if (toolName === 'run_command' && policy.shellMode === 'disabled') {
    return 'Local CLI command execution is currently disabled (--no-bash). Enable Allowlist or Unrestricted CLI mode to run commands.';
  }

  return null;
}
