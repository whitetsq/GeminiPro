import type { SecurityPolicy } from '../shared/types.ts';
import { redactSecretStrings } from '../core/redaction.ts';
import {
  detectProjectVerifyCommands,
  loadProjectConfig,
  type ProjectVerifyCommand,
} from './projectConfig.ts';
import { runCommandSafe } from './workspaceTools.ts';

export interface VerificationCheckResult {
  name: string;
  command: string;
  status: 'passed' | 'failed' | 'blocked';
  exitCode: number | null;
  timedOut: boolean;
  durationMs: number;
  outputExcerpt: string;
  error?: string;
}

export interface WorkspaceVerificationReport {
  timestamp: string;
  passed: boolean;
  blocked: boolean;
  shellMode: SecurityPolicy['shellMode'];
  summary: string;
  checks: VerificationCheckResult[];
}

export async function runWorkspaceVerification(
  workspaceRoot: string,
  policy: SecurityPolicy,
  options?: {
    commands?: ProjectVerifyCommand[];
    timeoutMs?: number;
  }
): Promise<WorkspaceVerificationReport> {
  const timestamp = new Date().toISOString();
  const projectCfg = loadProjectConfig(workspaceRoot).config;
  const commands =
    options?.commands && options.commands.length > 0
      ? options.commands
      : projectCfg?.verifyCommands && projectCfg.verifyCommands.length > 0
        ? projectCfg.verifyCommands
        : detectProjectVerifyCommands(workspaceRoot);

  if (commands.length === 0) {
    return {
      timestamp,
      passed: true,
      blocked: false,
      shellMode: policy.shellMode,
      summary: 'No verification commands discovered. Configure verifyCommands in .geminipro/project.json or add package.json scripts.',
      checks: [],
    };
  }

  if (policy.shellMode === 'disabled') {
    const blockedChecks: VerificationCheckResult[] = commands.map((cmd) => ({
      name: cmd.name,
      command: cmd.command,
      status: 'blocked',
      exitCode: null,
      timedOut: false,
      durationMs: 0,
      outputExcerpt: '',
      error: 'Command execution is disabled by default. Re-run with --allowlist-cli to execute verification checks.',
    }));
    return {
      timestamp,
      passed: false,
      blocked: true,
      shellMode: policy.shellMode,
      summary: `Verification blocked by default policy (shellMode=disabled). ${commands.length} check(s) ready — re-run with --allowlist-cli.`,
      checks: blockedChecks,
    };
  }

  const results: VerificationCheckResult[] = [];
  let failedCount = 0;

  for (const item of commands) {
    const started = Date.now();
    try {
      const execRes = await runCommandSafe(workspaceRoot, item.command, policy, options?.timeoutMs);
      const combined = [execRes.stdout, execRes.stderr].filter(Boolean).join('\n').trim();
      const redacted = redactSecretStrings(combined).text.slice(0, 1200);
      const ok = !execRes.timedOut && execRes.exitCode === 0;
      if (!ok) failedCount += 1;

      results.push({
        name: item.name,
        command: item.command,
        status: ok ? 'passed' : 'failed',
        exitCode: execRes.exitCode,
        timedOut: execRes.timedOut,
        durationMs: execRes.durationMs,
        outputExcerpt: redacted,
        error: execRes.timedOut
          ? `Timed out after ${execRes.durationMs}ms`
          : ok
            ? undefined
            : `Exited with code ${execRes.exitCode}`,
      });
    } catch (err) {
      failedCount += 1;
      results.push({
        name: item.name,
        command: item.command,
        status: 'failed',
        exitCode: null,
        timedOut: false,
        durationMs: Date.now() - started,
        outputExcerpt: '',
        error: redactSecretStrings(err instanceof Error ? err.message : String(err)).text,
      });
    }
  }

  const passed = failedCount === 0;
  return {
    timestamp,
    passed,
    blocked: false,
    shellMode: policy.shellMode,
    summary: passed
      ? `All ${results.length} verification check(s) passed.`
      : `${failedCount} of ${results.length} verification check(s) failed.`,
    checks: results,
  };
}
