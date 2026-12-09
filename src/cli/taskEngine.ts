import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import type { SecurityPolicy } from '../shared/types.ts';
import { ensurePrivateDir, readJsonWithRecovery, writePrivateJsonAtomic } from '../core/storage.ts';
import { analyzeWorkspace } from './contextEngine.ts';
import {
  getModelProvider,
  type ProviderPlanStep,
} from './provider.ts';

export type TaskStatus =
  | 'created'
  | 'planned'
  | 'awaiting_approval'
  | 'running'
  | 'verifying'
  | 'completed'
  | 'failed';

export interface TaskCheckpoint {
  timestamp: string;
  status: TaskStatus;
  note: string;
}

export interface TaskVerificationRecord {
  timestamp: string;
  passed: boolean;
  blocked: boolean;
  summary: string;
  checksRun: number;
  failedChecks: number;
}

export interface LocalTaskRecord {
  version: 2;
  id: string;
  goal: string;
  status: TaskStatus;
  providerId: string;
  riskLevel: 'low' | 'medium' | 'high';
  readOnlyAtCreation: boolean;
  createdAt: string;
  updatedAt: string;
  summary: string;
  suggestedFiles: string[];
  recommendedCommands: string[];
  planSteps: ProviderPlanStep[];
  checkpoints: TaskCheckpoint[];
  verificationRuns: TaskVerificationRecord[];
}

export class LocalTaskEngine {
  private readonly workspaceRoot: string;
  private readonly tasksDir: string;

  constructor(workspaceRoot: string) {
    this.workspaceRoot = workspaceRoot;
    this.tasksDir = path.join(workspaceRoot, '.geminipro', 'tasks');
  }

  private getTaskFilePath(taskId: string): string {
    const safeId = taskId.replace(/[^a-zA-Z0-9_-]/g, '');
    if (!safeId) {
      throw new Error(`Invalid task ID: "${taskId}".`);
    }
    return path.join(this.tasksDir, `${safeId}.json`);
  }

  private saveTask(task: LocalTaskRecord): void {
    ensurePrivateDir(this.tasksDir);
    task.updatedAt = new Date().toISOString();
    writePrivateJsonAtomic(this.getTaskFilePath(task.id), task);
  }

  getTask(taskId: string): LocalTaskRecord | null {
    const filePath = this.getTaskFilePath(taskId);
    const { data } = readJsonWithRecovery<LocalTaskRecord>(filePath, {
      validate: (parsed) => {
        if (!parsed || typeof parsed !== 'object') return false;
        const obj = parsed as Record<string, unknown>;
        return obj.version === 2 && typeof obj.id === 'string' && typeof obj.goal === 'string';
      },
    });
    return data;
  }

  listTasks(): LocalTaskRecord[] {
    if (!fs.existsSync(this.tasksDir)) return [];
    let files: string[];
    try {
      files = fs.readdirSync(this.tasksDir).filter((f) => f.endsWith('.json') && !f.includes('.corrupt.'));
    } catch {
      return [];
    }
    const records: LocalTaskRecord[] = [];
    for (const file of files) {
      const taskId = file.replace(/\.json$/, '');
      const rec = this.getTask(taskId);
      if (rec) records.push(rec);
    }
    return records.sort((a, b) => b.updatedAt.localeCompare(a.updatedAt));
  }

  async createAndPlanTask(
    goal: string,
    policy: SecurityPolicy,
    options?: { providerId?: string }
  ): Promise<LocalTaskRecord> {
    const cleanGoal = String(goal || '').trim();
    if (!cleanGoal) {
      throw new Error('Task goal description cannot be empty.');
    }

    const now = new Date().toISOString();
    const id = `tsk_${Date.now().toString(36)}_${crypto.randomBytes(3).toString('hex')}`;
    const analysis = analyzeWorkspace(this.workspaceRoot, policy);
    const provider = getModelProvider(options?.providerId);
    const plan = await provider.planTask({
      goal: cleanGoal,
      workspaceName: analysis.workspaceName,
      context: analysis,
      policy,
    });

    const hasBlockedStep = plan.steps.some((s) => s.status === 'blocked');
    const initialStatus: TaskStatus = hasBlockedStep ? 'awaiting_approval' : 'planned';

    const record: LocalTaskRecord = {
      version: 2,
      id,
      goal: cleanGoal,
      status: initialStatus,
      providerId: plan.providerId,
      riskLevel: plan.riskLevel,
      readOnlyAtCreation: policy.readOnly,
      createdAt: now,
      updatedAt: now,
      summary: plan.summary,
      suggestedFiles: plan.suggestedFiles,
      recommendedCommands: plan.recommendedCommands,
      planSteps: plan.steps,
      checkpoints: [
        {
          timestamp: now,
          status: 'created',
          note: `Task created under policy (readOnly=${policy.readOnly}, shellMode=${policy.shellMode}).`,
        },
        {
          timestamp: now,
          status: initialStatus,
          note: plan.summary,
        },
      ],
      verificationRuns: [],
    };

    this.saveTask(record);
    return record;
  }

  resumeTask(taskId: string, policy: SecurityPolicy): LocalTaskRecord {
    const task = this.getTask(taskId);
    if (!task) {
      throw new Error(`Task "${taskId}" was not found in ${this.tasksDir}.`);
    }

    const now = new Date().toISOString();
    let unlockedCount = 0;

    for (const step of task.planSteps) {
      if (step.status === 'blocked') {
        if (step.requiresWrite && !policy.readOnly) {
          step.status = 'pending';
          step.detail = 'Write permission unlocked via --allow-write; ready to execute.';
          unlockedCount += 1;
        }
        if (step.requiresShell && policy.shellMode !== 'disabled') {
          step.status = 'pending';
          step.detail = `Command execution unlocked via shellMode=${policy.shellMode}; ready to verify.`;
          unlockedCount += 1;
        }
      }
    }

    const stillBlocked = task.planSteps.some((s) => s.status === 'blocked');
    const allCompleted = task.planSteps.every((s) => s.status === 'completed' || s.status === 'skipped');
    const nextStatus: TaskStatus = allCompleted
      ? 'completed'
      : stillBlocked
        ? 'awaiting_approval'
        : 'running';

    task.status = nextStatus;
    task.checkpoints.push({
      timestamp: now,
      status: nextStatus,
      note:
        unlockedCount > 0
          ? `Resumed task and unlocked ${unlockedCount} step(s) with current policy (readOnly=${policy.readOnly}, shellMode=${policy.shellMode}).`
          : `Resumed task inspection (status=${nextStatus}, readOnly=${policy.readOnly}, shellMode=${policy.shellMode}).`,
    });

    this.saveTask(task);
    return task;
  }

  recordVerificationRun(
    taskId: string,
    verification: TaskVerificationRecord
  ): LocalTaskRecord | null {
    const task = this.getTask(taskId);
    if (!task) return null;

    task.verificationRuns.push(verification);
    const verifyStep = task.planSteps.find((s) => s.kind === 'verify');
    if (verifyStep) {
      verifyStep.status = verification.blocked
        ? 'blocked'
        : verification.passed
          ? 'completed'
          : 'pending';
      verifyStep.detail = verification.summary;
    }

    if (verification.blocked) {
      task.status = 'awaiting_approval';
    } else if (verification.passed) {
      task.status = task.planSteps.some((s) => s.status === 'blocked')
        ? 'awaiting_approval'
        : 'completed';
    } else {
      task.status = 'failed';
    }

    task.checkpoints.push({
      timestamp: verification.timestamp,
      status: task.status,
      note: `Verification run: ${verification.summary}`,
    });

    this.saveTask(task);
    return task;
  }
}
