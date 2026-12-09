import crypto from 'node:crypto';
import type { WorkspaceLockStatus } from '../shared/types.ts';

export class RevisionConflictError extends Error {
  readonly code = 'REVISION_CONFLICT';
  readonly filePath: string;
  readonly expectedRevision: string;
  readonly actualRevision: string;

  constructor(filePath: string, expectedRevision: string, actualRevision: string) {
    super(
      `Revision conflict on "${filePath}": expected "${expectedRevision}", but current revision is "${actualRevision}". Re-read the file before retrying.`
    );
    this.name = 'RevisionConflictError';
    this.filePath = filePath;
    this.expectedRevision = expectedRevision;
    this.actualRevision = actualRevision;
  }
}

export class WorkspaceLockTimeoutError extends Error {
  readonly code = 'LOCK_TIMEOUT';

  constructor(toolName: string, waitMs: number) {
    super(`Workspace lock timed out after ${waitMs}ms while waiting to execute "${toolName}".`);
    this.name = 'WorkspaceLockTimeoutError';
  }
}

export function computeFileRevision(content: string | Buffer): string {
  const digest = crypto
    .createHash('sha256')
    .update(typeof content === 'string' ? Buffer.from(content, 'utf8') : content)
    .digest('hex')
    .slice(0, 16);
  return `rev_${digest}`;
}

export function isWriteTool(toolName: string, args?: Record<string, unknown>): boolean {
  if (
    toolName === 'write_file' ||
    toolName === 'apply_patch' ||
    toolName === 'update_plan' ||
    toolName === 'run_command'
  ) {
    return true;
  }
  if (toolName === 'manage_plan') {
    const action = typeof args?.action === 'string' ? args.action : 'read';
    return action !== 'read';
  }
  return false;
}

interface QueuedWaiter {
  kind: 'read' | 'write';
  toolName: string;
  targetPath?: string;
  grant: () => void;
  reject: (err: Error) => void;
  timer?: NodeJS.Timeout;
}

export class WorkspaceLockCoordinator {
  private activeReaders = 0;
  private activeWriter: { toolName: string; targetPath?: string; startedAt: string } | null = null;
  private waitQueue: QueuedWaiter[] = [];
  private lastConflict: WorkspaceLockStatus['lastConflict'] = null;
  private readonly defaultWaitTimeoutMs: number;
  private readonly onStatusChange?: (status: WorkspaceLockStatus) => void;

  constructor(options?: {
    defaultWaitTimeoutMs?: number;
    onStatusChange?: (status: WorkspaceLockStatus) => void;
  }) {
    this.defaultWaitTimeoutMs = options?.defaultWaitTimeoutMs ?? 30_000;
    this.onStatusChange = options?.onStatusChange;
  }

  getStatus(): WorkspaceLockStatus {
    const queuedWriters = this.waitQueue.filter((w) => w.kind === 'write').length;
    const mode: WorkspaceLockStatus['mode'] = this.activeWriter
      ? 'writing'
      : this.activeReaders > 0
        ? 'reading'
        : 'idle';
    return {
      mode,
      activeReaders: this.activeReaders,
      activeWriter: this.activeWriter ? { ...this.activeWriter } : null,
      queuedWriters,
      lastConflict: this.lastConflict ? { ...this.lastConflict } : null,
    };
  }

  private emitStatus(): void {
    if (this.onStatusChange) {
      this.onStatusChange(this.getStatus());
    }
  }

  recordConflict(toolName: string, targetPath: string | undefined, reason: string): void {
    this.lastConflict = {
      timestamp: new Date().toISOString(),
      toolName,
      path: targetPath,
      reason,
    };
    this.emitStatus();
  }

  private drainQueue(): void {
    while (this.waitQueue.length > 0) {
      const head = this.waitQueue[0];
      if (head.kind === 'read') {
        if (this.activeWriter) break;
        this.waitQueue.shift();
        if (head.timer) clearTimeout(head.timer);
        this.activeReaders += 1;
        this.emitStatus();
        head.grant();
      } else {
        if (this.activeWriter || this.activeReaders > 0) break;
        this.waitQueue.shift();
        if (head.timer) clearTimeout(head.timer);
        this.activeWriter = {
          toolName: head.toolName,
          targetPath: head.targetPath,
          startedAt: new Date().toISOString(),
        };
        this.emitStatus();
        head.grant();
        break;
      }
    }
  }

  private acquire(
    kind: 'read' | 'write',
    toolName: string,
    targetPath?: string,
    waitTimeoutMs?: number
  ): Promise<() => void> {
    const timeout = waitTimeoutMs ?? this.defaultWaitTimeoutMs;

    const makeRelease = (): (() => void) => {
      let released = false;
      return () => {
        if (released) return;
        released = true;
        if (kind === 'read') {
          this.activeReaders = Math.max(0, this.activeReaders - 1);
        } else {
          this.activeWriter = null;
        }
        this.emitStatus();
        this.drainQueue();
      };
    };

    // Fast path: grant immediately when no conflicting holders or waiting writers exist
    if (kind === 'read' && !this.activeWriter && !this.waitQueue.some((w) => w.kind === 'write')) {
      this.activeReaders += 1;
      this.emitStatus();
      return Promise.resolve(makeRelease());
    }

    if (kind === 'write' && !this.activeWriter && this.activeReaders === 0 && this.waitQueue.length === 0) {
      this.activeWriter = {
        toolName,
        targetPath,
        startedAt: new Date().toISOString(),
      };
      this.emitStatus();
      return Promise.resolve(makeRelease());
    }

    return new Promise((resolve, reject) => {
      const waiter: QueuedWaiter = {
        kind,
        toolName,
        targetPath,
        grant: () => resolve(makeRelease()),
        reject,
      };
      if (timeout > 0) {
        waiter.timer = setTimeout(() => {
          const idx = this.waitQueue.indexOf(waiter);
          if (idx !== -1) {
            this.waitQueue.splice(idx, 1);
            this.emitStatus();
            this.drainQueue();
            reject(new WorkspaceLockTimeoutError(toolName, timeout));
          }
        }, timeout);
        waiter.timer.unref?.();
      }
      this.waitQueue.push(waiter);
      this.emitStatus();
    });
  }

  async runRead<T>(toolName: string, fn: () => Promise<T> | T, waitTimeoutMs?: number): Promise<T> {
    const release = await this.acquire('read', toolName, undefined, waitTimeoutMs);
    try {
      return await fn();
    } finally {
      release();
    }
  }

  async runWrite<T>(
    toolName: string,
    targetPath: string | undefined,
    fn: () => Promise<T> | T,
    waitTimeoutMs?: number
  ): Promise<T> {
    const release = await this.acquire('write', toolName, targetPath, waitTimeoutMs);
    try {
      return await fn();
    } catch (err) {
      if (err instanceof RevisionConflictError) {
        this.recordConflict(toolName, err.filePath, err.message);
      }
      throw err;
    } finally {
      release();
    }
  }

  async runTool<T>(
    toolName: string,
    args: Record<string, unknown> | undefined,
    fn: () => Promise<T> | T,
    waitTimeoutMs?: number
  ): Promise<T> {
    if (isWriteTool(toolName, args)) {
      const targetPath = typeof args?.path === 'string' ? args.path : undefined;
      return this.runWrite(toolName, targetPath, fn, waitTimeoutMs);
    }
    return this.runRead(toolName, fn, waitTimeoutMs);
  }
}
