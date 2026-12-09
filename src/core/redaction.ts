import crypto from 'node:crypto';
import type {
  CommandOutputPayload,
  FileDiffPayload,
  InvocationLog,
  LogSensitivity,
} from '../shared/types.ts';
import { DEFAULT_DENIED_PATHS, matchesDeniedPattern } from './policy.ts';

const MAX_AUDIT_RESULT_CHARS = 16_384;
const MAX_AUDIT_DIFF_CHARS = 12_288;
const MAX_AUDIT_CMD_CHARS = 8_192;
const MAX_AUDIT_STRING_ARG_CHARS = 240;

const SENSITIVE_KEY_RE =
  /(?:pass(?:word|phrase|code)?|secret|token|api[_-]?key|auth(?:orization)?|cookie|private[_-]?key|credential|sync[_-]?key)/i;

interface SecretPattern {
  regex: RegExp;
  replacement: string;
}

const SECRET_PATTERNS: SecretPattern[] = [
  {
    regex: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g,
    replacement: '[REDACTED:PRIVATE_KEY]',
  },
  {
    regex: /Bearer\s+[A-Za-z0-9._~+/=-]{8,}/gi,
    replacement: 'Bearer [REDACTED:TOKEN]',
  },
  {
    regex: /\bgp_(?:tok|at|at1|rt|rt1|sec|sec1|code|sid1)[._-][A-Za-z0-9._-]{6,}/g,
    replacement: '[REDACTED:GP_TOKEN]',
  },
  {
    regex: /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g,
    replacement: '[REDACTED:JWT]',
  },
  {
    regex: /\b(?:sk|pk|rk)-(?:proj-|live-|test-)?[A-Za-z0-9_-]{16,}\b/g,
    replacement: '[REDACTED:API_KEY]',
  },
  {
    regex: /\b(?:ghp|gho|ghu|ghs|ghr|glpat|AIza|xoxb|xoxp|AKIA)[A-Za-z0-9_-]{12,}\b/g,
    replacement: '[REDACTED:API_KEY]',
  },
  {
    regex: /((?:api[_-]?key|secret|password|passwd|token|access[_-]?token|refresh[_-]?token)\s*[:=]\s*["']?)([^\s"',;]{6,})(["']?)/gi,
    replacement: '$1[REDACTED:SECRET]$3',
  },
];

export function redactPathForLog(pathname: string): string {
  return String(pathname || '/').replace(/^(\/mcp\/)[^/]+(\/?)$/, '$1***$2');
}

export function redactSecretStrings(text: string): { text: string; count: number } {
  let out = String(text ?? '');
  let count = 0;
  for (const { regex, replacement } of SECRET_PATTERNS) {
    regex.lastIndex = 0;
    out = out.replace(regex, (...args) => {
      count += 1;
      if (replacement.includes('$1')) {
        const prefix = String(args[1] ?? '');
        const suffix = String(args[3] ?? '');
        return `${prefix}[REDACTED:SECRET]${suffix}`;
      }
      return replacement;
    });
  }
  return { text: out, count };
}

export function summarizeToolArgsForLog(toolName: string, rawArgs: unknown): string {
  if (!rawArgs || typeof rawArgs !== 'object' || Array.isArray(rawArgs)) return '{}';
  const summary: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(rawArgs as Record<string, unknown>)) {
    if (k === 'content' && typeof v === 'string') {
      summary[k] = `<${v.length} chars>`;
    } else if (k === 'edits' && Array.isArray(v)) {
      summary[k] = `<${v.length} edit(s)>`;
    } else if (SENSITIVE_KEY_RE.test(k)) {
      summary[k] = '[REDACTED]';
    } else if (typeof v === 'string') {
      const cleaned = redactSecretStrings(v).text;
      summary[k] = cleaned.length > 80 ? cleaned.slice(0, 77) + '...' : cleaned;
    } else if (typeof v === 'number' || typeof v === 'boolean') {
      summary[k] = v;
    } else if (Array.isArray(v)) {
      summary[k] = `<${v.length} item(s)>`;
    } else if (v && typeof v === 'object') {
      summary[k] = '<object>';
    }
  }
  const serialized = JSON.stringify(summary);
  return serialized.length > 160 ? serialized.slice(0, 157) + '...' : serialized;
}

export interface RawInvocationLogInput {
  id: string;
  timestamp: string;
  source: 'mcp-http' | 'inspector';
  target: 'local-agent' | 'demo-sandbox' | 'server';
  method: string;
  toolName?: string;
  arguments?: Record<string, unknown>;
  status: 'ok' | 'error' | 'blocked';
  durationMs: number;
  resultPreview: string;
  fullResult?: unknown;
  errorMessage?: string;
  diff?: FileDiffPayload;
  commandOutput?: CommandOutputPayload;
  policyVersion?: number;
}

function sha256Short(input: string): string {
  return crypto.createHash('sha256').update(input, 'utf8').digest('hex').slice(0, 12);
}

function sanitizeArgsForAudit(
  toolName: string | undefined,
  rawArgs: Record<string, unknown> | undefined,
  deniedPaths: string[]
): {
  args: Record<string, unknown> | undefined;
  redactedFields: number;
  restricted: boolean;
} {
  if (!rawArgs || Object.keys(rawArgs).length === 0) {
    return { args: undefined, redactedFields: 0, restricted: false };
  }

  let redactedFields = 0;
  let restricted = false;
  const out: Record<string, unknown> = {};

  for (const [key, val] of Object.entries(rawArgs)) {
    if (key === 'path' && typeof val === 'string') {
      if (matchesDeniedPattern(val, deniedPaths)) {
        restricted = true;
      }
      const res = redactSecretStrings(val);
      redactedFields += res.count;
      out[key] = res.text;
      continue;
    }

    if (
      key === 'content' &&
      typeof val === 'string' &&
      (toolName === 'write_file' || toolName === 'update_plan' || toolName === 'manage_plan')
    ) {
      restricted = true;
      redactedFields += 1;
      out[key] = {
        _redacted: true,
        kind: 'file-content',
        chars: val.length,
        lines: val === '' ? 0 : val.split(/\r?\n/).length,
        sha256: sha256Short(val),
      };
      continue;
    }

    if (key === 'edits' && Array.isArray(val) && toolName === 'apply_patch') {
      restricted = true;
      redactedFields += val.length;
      out[key] = {
        _redacted: true,
        kind: 'patch-edits',
        count: val.length,
      };
      continue;
    }

    if (SENSITIVE_KEY_RE.test(key)) {
      redactedFields += 1;
      out[key] = '[REDACTED:SENSITIVE_FIELD]';
      continue;
    }

    if (typeof val === 'string') {
      const res = redactSecretStrings(val);
      redactedFields += res.count;
      out[key] =
        res.text.length > MAX_AUDIT_STRING_ARG_CHARS
          ? `${res.text.slice(0, MAX_AUDIT_STRING_ARG_CHARS)}... <${val.length} chars>`
          : res.text;
    } else if (typeof val === 'number' || typeof val === 'boolean' || val === null) {
      out[key] = val;
    } else if (Array.isArray(val)) {
      out[key] = `[Array(${val.length})]`;
    } else if (typeof val === 'object') {
      out[key] = '[Object]';
    }
  }

  return { args: out, redactedFields, restricted };
}

function sanitizeDiffForAudit(diff: FileDiffPayload | undefined, deniedPaths: string[]): {
  diff: FileDiffPayload | undefined;
  redactedFields: number;
  restricted: boolean;
} {
  if (!diff) return { diff: undefined, redactedFields: 0, restricted: false };
  if (matchesDeniedPattern(diff.path, deniedPaths)) {
    return {
      diff: {
        ...diff,
        unifiedDiff: `[RESTRICTED: diff for protected path "${diff.path}" omitted]`,
      },
      redactedFields: 1,
      restricted: true,
    };
  }
  const clean = redactSecretStrings(diff.unifiedDiff);
  if (clean.count > 0) {
    return {
      diff: {
        ...diff,
        unifiedDiff: `[RESTRICTED: diff for "${diff.path}" omitted because content contained ${clean.count} sensitive credential(s)]`,
      },
      redactedFields: clean.count,
      restricted: true,
    };
  }
  const truncated =
    clean.text.length > MAX_AUDIT_DIFF_CHARS
      ? `${clean.text.slice(0, MAX_AUDIT_DIFF_CHARS)}\n... [truncated ${clean.text.length - MAX_AUDIT_DIFF_CHARS} chars]`
      : clean.text;
  return {
    diff: {
      ...diff,
      unifiedDiff: truncated,
    },
    redactedFields: clean.count,
    restricted: false,
  };
}

function sanitizeCommandOutputForAudit(cmd: CommandOutputPayload | undefined): {
  commandOutput: CommandOutputPayload | undefined;
  redactedFields: number;
} {
  if (!cmd) return { commandOutput: undefined, redactedFields: 0 };
  const c = redactSecretStrings(cmd.command);
  const o = redactSecretStrings(cmd.stdout);
  const e = redactSecretStrings(cmd.stderr);
  return {
    commandOutput: {
      command: c.text,
      exitCode: cmd.exitCode,
      stdout:
        o.text.length > MAX_AUDIT_CMD_CHARS
          ? `${o.text.slice(0, MAX_AUDIT_CMD_CHARS)}\n... [truncated]`
          : o.text,
      stderr:
        e.text.length > MAX_AUDIT_CMD_CHARS
          ? `${e.text.slice(0, MAX_AUDIT_CMD_CHARS)}\n... [truncated]`
          : e.text,
      timedOut: cmd.timedOut,
    },
    redactedFields: c.count + o.count + e.count,
  };
}

export function sanitizeAuditLog(
  raw: RawInvocationLogInput,
  deniedPaths: string[] = DEFAULT_DENIED_PATHS
): InvocationLog {
  const argsRes = sanitizeArgsForAudit(raw.toolName, raw.arguments, deniedPaths);
  const diffRes = sanitizeDiffForAudit(raw.diff, deniedPaths);
  const cmdRes = sanitizeCommandOutputForAudit(raw.commandOutput);

  const previewRes = redactSecretStrings(raw.resultPreview || '');
  const errRes = raw.errorMessage ? redactSecretStrings(raw.errorMessage) : { text: undefined, count: 0 };

  let fullResult: unknown = raw.fullResult;
  let fullResultRedactions = 0;
  let restricted = argsRes.restricted || diffRes.restricted;

  if (typeof raw.fullResult === 'string') {
    const cleaned = redactSecretStrings(raw.fullResult);
    fullResultRedactions += cleaned.count;
    if (
      (argsRes.restricted && raw.toolName === 'read_file') ||
      diffRes.restricted ||
      (argsRes.restricted && cleaned.count > 0)
    ) {
      fullResult = '[RESTRICTED: sensitive file or write output omitted from audit log]';
      fullResultRedactions += 1;
      restricted = true;
    } else if (cleaned.text.length > MAX_AUDIT_RESULT_CHARS) {
      fullResult = `${cleaned.text.slice(0, MAX_AUDIT_RESULT_CHARS)}\n... [audit preview truncated, total ${cleaned.text.length} chars]`;
    } else {
      fullResult = cleaned.text;
    }
  } else if (raw.fullResult !== undefined) {
    try {
      const serialized = JSON.stringify(raw.fullResult);
      const cleaned = redactSecretStrings(serialized);
      fullResultRedactions += cleaned.count;
      if (diffRes.restricted || (argsRes.restricted && cleaned.count > 0)) {
        fullResult = '[RESTRICTED: sensitive write result omitted from audit log]';
        restricted = true;
      } else {
        fullResult = cleaned.count > 0 ? JSON.parse(cleaned.text) : raw.fullResult;
      }
    } catch {
      fullResult = '[Audit summary unavailable]';
    }
  }

  const totalRedactedFields =
    argsRes.redactedFields +
    diffRes.redactedFields +
    cmdRes.redactedFields +
    previewRes.count +
    errRes.count +
    fullResultRedactions;

  const sensitivity: LogSensitivity = restricted
    ? 'restricted'
    : totalRedactedFields > 0
      ? 'redacted'
      : 'public';

  return {
    id: raw.id,
    timestamp: raw.timestamp,
    source: raw.source,
    target: raw.target,
    method: raw.method,
    toolName: raw.toolName,
    arguments: argsRes.args,
    status: raw.status,
    durationMs: raw.durationMs,
    resultPreview: previewRes.text.slice(0, 220),
    fullResult,
    errorMessage: errRes.text,
    diff: diffRes.diff,
    commandOutput: cmdRes.commandOutput,
    sensitivity,
    redactedFields: totalRedactedFields,
    policyVersion: raw.policyVersion,
  };
}
