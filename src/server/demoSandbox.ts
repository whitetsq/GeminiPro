import type {
  CommandOutputPayload,
  FileDiffPayload,
  SecurityPolicy,
} from '../shared/types.ts';
import { matchesDeniedPattern } from '../core/policy.ts';
import { computeFileRevision, RevisionConflictError } from '../core/workspaceLock.ts';
import { applyPatchEdits, computeUnifiedDiff, type PatchEdit } from './diffUtil.ts';

export interface SandboxExecutionResult {
  text: string;
  diff?: FileDiffPayload;
  commandOutput?: CommandOutputPayload;
  revision?: string;
}

const INITIAL_SANDBOX_FILES: Record<string, string> = {
  'AGENTS.md': [
    '# Workspace Agent Instructions',
    '',
    '- Python 3.11+ service using FastAPI & pytest.',
    '- Keep request timeouts configurable via `TIMEOUT_SECONDS` in `src/app.py`.',
    '- Run `pytest -q` after applying code patches to verify behavior.',
    '',
  ].join('\n'),
  'README.md': [
    '# Sample ML Inference Service (GeminiPro Sandbox)',
    '',
    'This in-memory demo workspace lets you test every MCP Streamable HTTP tool immediately.',
    'Start `node geminipro.mjs` on your computer to switch seamlessly to your real local repository.',
    '',
  ].join('\n'),
  'src/app.py': [
    '"""Lightweight inference worker."""',
    'from dataclasses import dataclass',
    '',
    'TIMEOUT_SECONDS = 15',
    'MAX_BATCH_SIZE = 32',
    '',
    '',
    '@dataclass',
    'class InferenceConfig:',
    '    model_name: str = "embeddings-v2"',
    '    timeout_seconds: int = TIMEOUT_SECONDS',
    '    max_batch_size: int = MAX_BATCH_SIZE',
    '',
    '',
    'def run_batch(items: list[str], config: InferenceConfig | None = None) -> dict:',
    '    cfg = config or InferenceConfig()',
    '    if len(items) > cfg.max_batch_size:',
    '        raise ValueError(f"Batch exceeds max_batch_size={cfg.max_batch_size}")',
    '    return {',
    '        "model": cfg.model_name,',
    '        "count": len(items),',
    '        "timeout": cfg.timeout_seconds,',
    '    }',
    '',
  ].join('\n'),
  'tests/test_app.py': [
    'from src.app import InferenceConfig, run_batch',
    '',
    '',
    'def test_run_batch_basic():',
    '    result = run_batch(["alpha", "beta"])',
    '    assert result["count"] == 2',
    '    assert result["model"] == "embeddings-v2"',
    '',
    '',
    'def test_custom_config():',
    '    cfg = InferenceConfig(timeout_seconds=30, max_batch_size=8)',
    '    result = run_batch(["only"], cfg)',
    '    assert result["timeout"] == 30',
    '',
  ].join('\n'),
  '.geminipro/plan.md': [
    '# Current Task Plan',
    '',
    '- [x] Connect GeminiPro MCP Streamable HTTP endpoint',
    '- [ ] Inspect `src/app.py` and increase `TIMEOUT_SECONDS` to `30`',
    '- [ ] Run `pytest -q` to verify changes',
    '',
  ].join('\n'),
};

function normalizeSandboxPath(inputPath: string, deniedPaths: string[]): string {
  const cleaned = inputPath.replace(/\\/g, '/').trim().replace(/^\/+/, '');
  const segments = cleaned.split('/').filter((s) => s !== '' && s !== '.');
  if (segments.some((s) => s === '..')) {
    throw new Error(`Access denied: path traversal outside workspace root is blocked ("${inputPath}").`);
  }
  const normalized = segments.join('/');
  if (!normalized) {
    throw new Error('A relative file path inside the workspace is required.');
  }
  if (matchesDeniedPattern(normalized, deniedPaths)) {
    throw new Error(`Access denied: "${normalized}" matches a protected sensitive file rule.`);
  }
  return normalized;
}

export class DemoSandboxWorkspace {
  private files = new Map<string, string>();
  private baseline = new Map<string, string>();

  constructor() {
    this.reset();
  }

  reset() {
    this.files.clear();
    this.baseline.clear();
    for (const [k, v] of Object.entries(INITIAL_SANDBOX_FILES)) {
      this.files.set(k, v);
      this.baseline.set(k, v);
    }
  }

  executeTool(
    toolName: string,
    args: Record<string, unknown>,
    policy: SecurityPolicy
  ): SandboxExecutionResult {
    switch (toolName) {
      case 'repo_overview': {
        const fileList = Array.from(this.files.keys()).sort();
        const extCounts: Record<string, number> = {};
        for (const f of fileList) {
          const dot = f.lastIndexOf('.');
          const ext = dot !== -1 ? f.slice(dot) : '(no ext)';
          extCounts[ext] = (extCounts[ext] ?? 0) + 1;
        }
        const agentsMd = this.files.get('AGENTS.md') ?? '';
        const text = [
          'Workspace: geminipro-demo-sandbox (Built-in Demo Sandbox — connect local CLI to access your real folder)',
          'Git Branch: main',
          `Total Files: ${fileList.length}`,
          '',
          'Files:',
          ...fileList.map((f) => `  - ${f}`),
          '',
          'Extensions:',
          ...Object.entries(extCounts).map(([ext, count]) => `  ${ext}: ${count}`),
          '',
          'AGENTS.md:',
          agentsMd.trim(),
        ].join('\n');
        return { text };
      }

      case 'list_files': {
        const prefixRaw = typeof args.path === 'string' ? args.path.trim() : '.';
        const prefix =
          prefixRaw === '.' || prefixRaw === ''
            ? ''
            : prefixRaw.replace(/\\/g, '/').replace(/^\/+/, '').replace(/\/+$/, '') + '/';
        if (prefix.includes('..')) {
          throw new Error('Access denied: path traversal outside workspace root is blocked.');
        }
        const matched = Array.from(this.files.keys())
          .filter((f) => (prefix === '' ? true : f.startsWith(prefix)))
          .filter((f) => !matchesDeniedPattern(f, policy.deniedPaths))
          .sort();
        return {
          text: matched.length > 0 ? matched.join('\n') : '(no files found in target path)',
        };
      }

      case 'read_file': {
        const target = normalizeSandboxPath(String(args.path ?? ''), policy.deniedPaths);
        const content = this.files.get(target);
        if (content === undefined) {
          throw new Error(`File not found in sandbox workspace: ${target}`);
        }
        const revision = computeFileRevision(content);
        const lines = content.split('\n');
        const startLine = Math.max(1, Number(args.startLine ?? 1));
        const endLine = Math.min(lines.length, Number(args.endLine ?? startLine + 249));
        const slice = lines
          .slice(startLine - 1, endLine)
          .map((line, idx) => `${String(startLine + idx).padStart(4, ' ')} | ${line}`)
          .join('\n');
        return {
          text: `File: ${target} (lines ${startLine}-${endLine} of ${lines.length}, revision: ${revision})\n${slice}`,
          revision,
        };
      }

      case 'search_code': {
        const query = String(args.query ?? '').trim();
        if (!query) {
          throw new Error('query must be a non-empty string.');
        }
        const isRegex = Boolean(args.isRegex);
        const maxResults = Math.min(100, Math.max(1, Number(args.maxResults ?? 40)));
        const regex = isRegex
          ? new RegExp(query, 'gi')
          : new RegExp(query.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'), 'gi');

        const hits: string[] = [];
        for (const [filePath, content] of this.files.entries()) {
          if (matchesDeniedPattern(filePath, policy.deniedPaths)) continue;
          const lines = content.split('\n');
          for (let i = 0; i < lines.length; i++) {
            regex.lastIndex = 0;
            if (regex.test(lines[i])) {
              hits.push(`${filePath}:${i + 1}: ${lines[i].trim()}`);
              if (hits.length >= maxResults) break;
            }
          }
          if (hits.length >= maxResults) break;
        }
        return {
          text: hits.length > 0 ? hits.join('\n') : `No matches found for "${query}".`,
        };
      }

      case 'write_file': {
        const target = normalizeSandboxPath(String(args.path ?? ''), policy.deniedPaths);
        const nextContent = String(args.content ?? '');
        const prevContent = this.files.get(target) ?? '';
        const expectedRevision =
          typeof args.expectedRevision === 'string' && args.expectedRevision.trim()
            ? args.expectedRevision.trim()
            : '';
        if (expectedRevision) {
          const currentRevision = computeFileRevision(prevContent);
          if (currentRevision !== expectedRevision) {
            throw new RevisionConflictError(target, expectedRevision, currentRevision);
          }
        }
        this.files.set(target, nextContent);
        const nextRevision = computeFileRevision(nextContent);
        const diff = computeUnifiedDiff(target, prevContent, nextContent, 'write');
        return {
          text: `Wrote ${target} (+${diff.additions} / -${diff.deletions} lines, revision: ${nextRevision}).\n\n${diff.unifiedDiff}`,
          diff,
          revision: nextRevision,
        };
      }

      case 'apply_patch': {
        const target = normalizeSandboxPath(String(args.path ?? ''), policy.deniedPaths);
        const prevContent = this.files.get(target);
        if (prevContent === undefined) {
          throw new Error(`Cannot patch missing file: ${target}`);
        }
        const expectedRevision =
          typeof args.expectedRevision === 'string' && args.expectedRevision.trim()
            ? args.expectedRevision.trim()
            : '';
        if (expectedRevision) {
          const currentRevision = computeFileRevision(prevContent);
          if (currentRevision !== expectedRevision) {
            throw new RevisionConflictError(target, expectedRevision, currentRevision);
          }
        }
        const edits = args.edits as PatchEdit[];
        const { content: nextContent, appliedCount } = applyPatchEdits(prevContent, edits);
        this.files.set(target, nextContent);
        const nextRevision = computeFileRevision(nextContent);
        const diff = computeUnifiedDiff(target, prevContent, nextContent, 'patch');
        return {
          text: `Applied ${appliedCount} edit(s) to ${target} (+${diff.additions} / -${diff.deletions} lines, revision: ${nextRevision}).\n\n${diff.unifiedDiff}`,
          diff,
          revision: nextRevision,
        };
      }

      case 'git_status': {
        const modified: string[] = [];
        const untracked: string[] = [];
        for (const [f, content] of this.files.entries()) {
          if (matchesDeniedPattern(f, policy.deniedPaths)) continue;
          const base = this.baseline.get(f);
          if (base === undefined) untracked.push(f);
          else if (base !== content) modified.push(f);
        }
        const lines = [
          'On branch main (sandbox)',
          modified.length ? `Modified:\n${modified.map((m) => `  M ${m}`).join('\n')}` : 'Modified: (none)',
          untracked.length ? `Untracked:\n${untracked.map((u) => `  ?? ${u}`).join('\n')}` : 'Untracked: (none)',
        ];
        return { text: lines.join('\n') };
      }

      case 'git_diff': {
        const targetFilter = typeof args.path === 'string' && args.path.trim() ? args.path.trim() : null;
        if (targetFilter && matchesDeniedPattern(targetFilter, policy.deniedPaths)) {
          throw new Error(`Access denied: "${targetFilter}" matches a protected sensitive file rule.`);
        }
        const chunks: string[] = [];
        for (const [f, content] of this.files.entries()) {
          if (matchesDeniedPattern(f, policy.deniedPaths)) continue;
          if (targetFilter && f !== targetFilter) continue;
          const base = this.baseline.get(f) ?? '';
          if (base !== content) {
            chunks.push(computeUnifiedDiff(f, base, content, 'patch').unifiedDiff);
          }
        }
        return {
          text: chunks.length > 0 ? chunks.join('\n\n') : '(working tree clean — no diffs)',
        };
      }

      case 'run_command': {
        if (policy.shellMode === 'disabled') {
          throw new Error('CLI execution is disabled by active security policy.');
        }
        const rawCmd = String(args.command ?? '').trim();
        if (!rawCmd) {
          throw new Error('command must be a non-empty string.');
        }
        const firstToken = rawCmd.split(/\s+/)[0];
        if (policy.shellMode === 'allowlist') {
          let quote: string | null = null;
          let hasUnquotedOp = false;
          for (let i = 0; i < rawCmd.length; i++) {
            const ch = rawCmd[i];
            if (quote) {
              if (ch === quote) quote = null;
              continue;
            }
            if (ch === '"' || ch === "'") {
              quote = ch;
              continue;
            }
            if (';|&`><\n\r'.includes(ch) || (ch === '$' && rawCmd[i + 1] === '(')) {
              hasUnquotedOp = true;
              break;
            }
          }
          if (hasUnquotedOp) {
            throw new Error(
              'Shell chaining/redirection operators are blocked in Allowlist mode. Switch to Unrestricted CLI mode if needed.'
            );
          }
          if (!policy.allowedCommands.includes(firstToken)) {
            throw new Error(
              `Command "${firstToken}" is not in the active allowlist (${policy.allowedCommands.join(', ')}).`
            );
          }
        }
        const appCode = this.files.get('src/app.py') ?? '';
        const timeoutMatch = appCode.match(/TIMEOUT_SECONDS\s*=\s*(\d+)/);
        const currentTimeout = timeoutMatch ? timeoutMatch[1] : '15';
        const stdout =
          firstToken === 'pytest'
            ? `..                                                                       [100%]\n2 passed in 0.14s (sandbox verified TIMEOUT_SECONDS=${currentTimeout})`
            : `[sandbox simulated stdout for "${rawCmd}"]\nCompleted successfully in demo sandbox. Connect local geminipro.mjs to run real local commands.`;
        const commandOutput: CommandOutputPayload = {
          command: rawCmd,
          exitCode: 0,
          stdout,
          stderr: '',
        };
        return {
          text: `$ ${rawCmd}\nExit code: 0\n\n${stdout}`,
          commandOutput,
        };
      }

      case 'read_plan': {
        const planPath = '.geminipro/plan.md';
        return { text: this.files.get(planPath) ?? '(no plan saved yet)' };
      }

      case 'update_plan': {
        const action = String(args.action ?? 'write');
        if (action !== 'write' && action !== 'append') {
          throw new Error('update_plan action must be "write" or "append".');
        }
        const planPath = '.geminipro/plan.md';
        const body = String(args.content ?? '');
        const prev = this.files.get(planPath) ?? '';
        const next = action === 'append' ? `${prev.trimEnd()}\n${body}\n` : body;
        this.files.set(planPath, next);
        const diff = computeUnifiedDiff(planPath, prev, next, 'write');
        return {
          text: `Updated ${planPath} (${action}).`,
          diff,
        };
      }

      case 'manage_plan': {
        const action = String(args.action ?? 'read');
        const planPath = '.geminipro/plan.md';
        if (action === 'read') {
          return { text: this.files.get(planPath) ?? '(no plan saved yet)' };
        }
        const body = String(args.content ?? '');
        const prev = this.files.get(planPath) ?? '';
        const next = action === 'append' ? `${prev.trimEnd()}\n${body}\n` : body;
        this.files.set(planPath, next);
        const diff = computeUnifiedDiff(planPath, prev, next, 'write');
        return {
          text: `Updated ${planPath} (${action}).`,
          diff,
        };
      }

      default:
        throw new Error(`Unknown tool: ${toolName}`);
    }
  }
}
