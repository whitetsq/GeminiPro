import fs from 'node:fs';
import { GEMINIPRO_VERSION } from '../core/version.ts';
import {
  getOAuthStatePath,
  getStateDir,
  getUserConfigPath,
  type ResolvedRuntimeConfig,
} from './args.ts';
import { analyzeWorkspace } from './contextEngine.ts';
import { initProjectWorkspace, loadProjectConfig } from './projectConfig.ts';
import { listModelProviders } from './provider.ts';
import { LocalTaskEngine } from './taskEngine.ts';
import { isBinaryAvailable } from './tunnels.ts';
import { runWorkspaceVerification } from './verificationEngine.ts';
import { getGitBranch, getSafeGitDiff, getSafeGitStatus } from './workspaceTools.ts';

function emitOutput(asJson: boolean, payload: unknown, humanRenderer: () => void): void {
  if (asJson) {
    console.log(JSON.stringify(payload, null, 2));
  } else {
    humanRenderer();
  }
}

export function runInitCommand(runtime: ResolvedRuntimeConfig): number {
  const { workspaceRoot, parsed, effectivePolicy } = runtime;
  const res = initProjectWorkspace(workspaceRoot, {
    force: parsed.force,
    allowWrite: parsed.allowWrite === true,
    shellMode: parsed.shellMode ?? 'disabled',
    provider: runtime.providerId,
  });

  emitOutput(
    parsed.json,
    {
      ok: true,
      workspaceRoot,
      configPath: res.configPath,
      created: res.created,
      updatedGitignore: res.updatedGitignore,
      config: res.config,
    },
    () => {
      console.log(
        res.created
          ? `[GeminiPro] Initialized workspace config: ${res.configPath}`
          : `[GeminiPro] Workspace already initialized: ${res.configPath} (pass --force to overwrite)`
      );
      console.log(
        `  Default Policy : readOnly=${res.config.policy.readOnly} | shellMode=${res.config.policy.shellMode}`
      );
      console.log(`  Provider       : ${res.config.provider}`);
      console.log(
        `  Verify Checks  : ${
          res.config.verifyCommands.length > 0
            ? res.config.verifyCommands.map((v) => `${v.name} (${v.command})`).join(', ')
            : 'none detected'
        }`
      );
      if (res.updatedGitignore) {
        console.log('  .gitignore     : added .geminipro/');
      }
      if (effectivePolicy.readOnly) {
        console.log('  Tip            : Run "geminipro doctor" or "geminipro analyze" next.');
      }
    }
  );
  return 0;
}

export async function runDoctorCommand(runtime: ResolvedRuntimeConfig): Promise<number> {
  const { workspaceRoot, parsed, effectivePolicy } = runtime;
  const nodeMajor = Number(process.versions.node.split('.')[0] || 0);
  const gitBranch = getGitBranch(workspaceRoot);
  const projectCfg = loadProjectConfig(workspaceRoot);
  const stateDir = getStateDir();
  const oauthPath = getOAuthStatePath();
  const userCfgPath = getUserConfigPath();

  const [hasNgrok, hasCloudflared] = await Promise.all([
    isBinaryAvailable('ngrok'),
    isBinaryAvailable('cloudflared'),
  ]);

  let oauthPermOk = true;
  if (process.platform !== 'win32' && fs.existsSync(oauthPath)) {
    try {
      const mode = fs.statSync(oauthPath).mode & 0o777;
      oauthPermOk = (mode & 0o077) === 0;
    } catch {
      oauthPermOk = false;
    }
  }

  const checks = [
    {
      name: 'Node.js Runtime',
      ok: nodeMajor >= 20,
      detail: `${process.version} (requires >=20.0.0)`,
    },
    {
      name: 'Workspace Directory',
      ok: true,
      detail: workspaceRoot,
    },
    {
      name: 'Git Repository',
      ok: gitBranch !== 'not-a-git-repo',
      detail: gitBranch === 'not-a-git-repo' ? 'Not a Git repository (diff/status limited)' : `Branch: ${gitBranch}`,
    },
    {
      name: 'Project Config (.geminipro/project.json)',
      ok: Boolean(projectCfg.config),
      detail: projectCfg.config
        ? `Loaded v${projectCfg.config.version} (${projectCfg.config.verifyCommands.length} verify check(s))`
        : 'Not initialized yet (run "geminipro init")',
    },
    {
      name: 'Default Security Baseline',
      ok: true,
      detail: `readOnly=${effectivePolicy.readOnly} | shellMode=${effectivePolicy.shellMode} | deniedPaths=${effectivePolicy.deniedPaths.length}`,
    },
    {
      name: 'Private State Permissions',
      ok: oauthPermOk,
      detail: fs.existsSync(oauthPath)
        ? oauthPermOk
          ? `0600 private (${stateDir})`
          : `Loose permissions on ${oauthPath} (expected 0600)`
        : `State dir: ${stateDir} (config=${fs.existsSync(userCfgPath) ? 'present' : 'default'})`,
    },
    {
      name: 'Optional Public Tunnels',
      ok: true,
      detail: `ngrok=${hasNgrok ? 'installed' : 'not found'} | cloudflared=${hasCloudflared ? 'installed' : 'not found'}`,
    },
  ];

  const healthy = nodeMajor >= 20 && oauthPermOk;
  const payload = {
    ok: healthy,
    version: GEMINIPRO_VERSION,
    providers: listModelProviders(),
    checks,
  };

  emitOutput(parsed.json, payload, () => {
    console.log(`GeminiPro Doctor v${GEMINIPRO_VERSION}`);
    console.log('------------------------------------------------------------------');
    for (const c of checks) {
      const icon = c.ok ? '[OK]  ' : '[WARN]';
      console.log(`  ${icon} ${c.name}: ${c.detail}`);
    }
    console.log('------------------------------------------------------------------');
    console.log(
      `  Providers: ${listModelProviders()
        .map((p) => `${p.id} (${p.mode})`)
        .join(', ')}`
    );
  });

  return healthy ? 0 : 1;
}

export function runAnalyzeCommand(runtime: ResolvedRuntimeConfig): number {
  const { workspaceRoot, parsed, effectivePolicy } = runtime;
  const analysis = analyzeWorkspace(workspaceRoot, effectivePolicy);

  emitOutput(parsed.json, analysis, () => {
    console.log(`Workspace Analysis: ${analysis.workspaceName}`);
    console.log('------------------------------------------------------------------');
    console.log(`  Root        : ${analysis.workspaceRoot}`);
    console.log(`  Initialized : ${analysis.initialized ? 'yes (.geminipro/project.json)' : 'no (run geminipro init)'}`);
    console.log(
      `  Git         : ${
        analysis.git.isGitRepo
          ? `${analysis.git.branch} (${analysis.git.dirtyCount} changed file(s))`
          : 'not a git repository'
      }`
    );
    console.log(`  Stacks      : ${analysis.detectedStacks.join(', ') || 'General'}`);
    console.log(
      `  Inventory   : ${analysis.stats.totalFiles} files across ${analysis.stats.totalDirs} directories`
    );
    if (analysis.stats.topExtensions.length > 0) {
      console.log(
        `  Extensions  : ${analysis.stats.topExtensions.map((e) => `${e.ext}:${e.count}`).join('  ')}`
      );
    }
    console.log(`  Key Files   : ${analysis.keyFiles.join(', ') || 'none'}`);
    console.log(
      `  Verify Cmds : ${
        analysis.verifyCommands.length > 0
          ? analysis.verifyCommands.map((v) => `${v.name} -> ${v.command}`).join(' | ')
          : 'none detected'
      }`
    );
    console.log(
      `  Policy      : readOnly=${analysis.policySummary.readOnly} | shellMode=${analysis.policySummary.shellMode}`
    );
  });
  return 0;
}

export async function runTaskCommand(runtime: ResolvedRuntimeConfig): Promise<number> {
  const { workspaceRoot, parsed, effectivePolicy, providerId } = runtime;
  const engine = new LocalTaskEngine(workspaceRoot);
  const sub = (parsed.positionals[0] || 'list').toLowerCase();

  if (sub === 'run' || sub === 'create') {
    const goal = parsed.positionals.slice(1).join(' ').trim();
    if (!goal) {
      throw new Error('Missing task goal. Usage: geminipro task run "<goal description>"');
    }
    const task = await engine.createAndPlanTask(goal, effectivePolicy, { providerId });
    emitOutput(parsed.json, task, () => {
      console.log(`Task Created: ${task.id}`);
      console.log(`  Goal     : ${task.goal}`);
      console.log(`  Status   : ${task.status} (risk=${task.riskLevel}, provider=${task.providerId})`);
      console.log(`  Summary  : ${task.summary}`);
      console.log('  Plan Steps:');
      for (const step of task.planSteps) {
        console.log(`    - [${step.status.toUpperCase()}] ${step.title} — ${step.detail}`);
      }
      if (task.suggestedFiles.length > 0) {
        console.log(`  Files    : ${task.suggestedFiles.join(', ')}`);
      }
      if (task.status === 'awaiting_approval') {
        console.log(
          `  Next     : Review plan, then resume with: geminipro task resume ${task.id} --allow-write --allowlist-cli`
        );
      }
    });
    return 0;
  }

  if (sub === 'list' || sub === 'ls') {
    const tasks = engine.listTasks();
    emitOutput(parsed.json, { count: tasks.length, tasks }, () => {
      if (tasks.length === 0) {
        console.log('No persisted local tasks yet. Run: geminipro task run "<goal>"');
        return;
      }
      console.log(`Local Tasks (${tasks.length}):`);
      console.log('------------------------------------------------------------------');
      for (const t of tasks) {
        console.log(`  ${t.id}  [${t.status}]  ${t.goal}  (${t.updatedAt})`);
      }
    });
    return 0;
  }

  if (sub === 'show' || sub === 'inspect') {
    const taskId = parsed.positionals[1] || parsed.taskId;
    if (!taskId) {
      throw new Error('Missing task ID. Usage: geminipro task show <task-id>');
    }
    const task = engine.getTask(taskId);
    if (!task) {
      throw new Error(`Task "${taskId}" not found.`);
    }
    emitOutput(parsed.json, task, () => {
      console.log(`Task ${task.id} [${task.status}]`);
      console.log(`  Goal        : ${task.goal}`);
      console.log(`  Provider    : ${task.providerId} | Risk: ${task.riskLevel}`);
      console.log(`  Updated     : ${task.updatedAt}`);
      console.log('  Steps:');
      for (const s of task.planSteps) {
        console.log(`    - [${s.status.toUpperCase()}] ${s.title}: ${s.detail}`);
      }
      console.log(`  Checkpoints : ${task.checkpoints.length}`);
      for (const cp of task.checkpoints.slice(-5)) {
        console.log(`    * ${cp.timestamp} [${cp.status}] ${cp.note}`);
      }
      if (task.verificationRuns.length > 0) {
        const last = task.verificationRuns[task.verificationRuns.length - 1];
        console.log(
          `  Last Verify : passed=${last.passed} blocked=${last.blocked} (${last.summary})`
        );
      }
    });
    return 0;
  }

  if (sub === 'resume') {
    const taskId = parsed.positionals[1] || parsed.taskId;
    if (!taskId) {
      throw new Error('Missing task ID. Usage: geminipro task resume <task-id> [--allow-write]');
    }
    const task = engine.resumeTask(taskId, effectivePolicy);
    emitOutput(parsed.json, task, () => {
      console.log(`Resumed Task ${task.id} -> status: ${task.status}`);
      for (const s of task.planSteps) {
        console.log(`  - [${s.status.toUpperCase()}] ${s.title}: ${s.detail}`);
      }
    });
    return 0;
  }

  throw new Error(`Unknown task subcommand "${sub}". Use: run, list, show, or resume.`);
}

export function runDiffCommand(runtime: ResolvedRuntimeConfig): number {
  const { workspaceRoot, parsed, effectivePolicy } = runtime;
  const targetPath = parsed.positionals[0] || undefined;
  const status = getSafeGitStatus(workspaceRoot, effectivePolicy.deniedPaths);

  if (!status.isGitRepo) {
    emitOutput(
      parsed.json,
      { isGitRepo: false, empty: true, diff: '', redactedFiles: 0 },
      () => console.log('Workspace is not a Git repository. No Git diff available.')
    );
    return 0;
  }

  const diffRes = getSafeGitDiff(workspaceRoot, effectivePolicy.deniedPaths, {
    path: targetPath,
    staged: parsed.staged,
  });

  emitOutput(
    parsed.json,
    {
      isGitRepo: true,
      branch: status.branch,
      staged: parsed.staged,
      changedEntries: status.entries,
      statusRedactedCount: status.redactedCount,
      ...diffRes,
    },
    () => {
      console.log(
        `Git Diff (branch: ${status.branch}${parsed.staged ? ', staged' : ''}, ${status.entries.length} changed file(s))`
      );
      if (diffRes.redactedFiles > 0 || status.redactedCount > 0) {
        console.log(
          `  [Security] Redacted ${Math.max(diffRes.redactedFiles, status.redactedCount)} file(s) matching deniedPaths policy.`
        );
      }
      if (diffRes.empty) {
        console.log('  (no diff output)');
      } else {
        console.log(diffRes.diff);
      }
    }
  );
  return 0;
}

export async function runVerifyCommand(runtime: ResolvedRuntimeConfig): Promise<number> {
  const { workspaceRoot, parsed, effectivePolicy } = runtime;
  const customCommands = parsed.verifyCmd
    ? [{ name: 'custom', command: parsed.verifyCmd }]
    : undefined;

  const report = await runWorkspaceVerification(workspaceRoot, effectivePolicy, {
    commands: customCommands,
  });

  if (parsed.taskId) {
    const engine = new LocalTaskEngine(workspaceRoot);
    engine.recordVerificationRun(parsed.taskId, {
      timestamp: report.timestamp,
      passed: report.passed,
      blocked: report.blocked,
      summary: report.summary,
      checksRun: report.checks.length,
      failedChecks: report.checks.filter((c) => c.status === 'failed').length,
    });
  }

  emitOutput(parsed.json, report, () => {
    console.log(`Workspace Verification (${report.shellMode})`);
    console.log('------------------------------------------------------------------');
    for (const c of report.checks) {
      const badge =
        c.status === 'passed' ? '[PASS]' : c.status === 'blocked' ? '[LOCK]' : '[FAIL]';
      console.log(`  ${badge} ${c.name}: ${c.command} (${c.durationMs}ms)`);
      if (c.error) {
        console.log(`         ${c.error}`);
      }
    }
    console.log('------------------------------------------------------------------');
    console.log(`  Summary: ${report.summary}`);
  });

  if (report.blocked) return 2;
  return report.passed ? 0 : 1;
}
