import fs from 'node:fs';
import path from 'node:path';
import type { SecurityPolicy } from '../shared/types.ts';
import {
  detectProjectVerifyCommands,
  loadProjectConfig,
  type ProjectVerifyCommand,
} from './projectConfig.ts';
import {
  getGitBranch,
  getSafeGitStatus,
  resolveSafePath,
  walkFiles,
} from './workspaceTools.ts';

export interface WorkspaceAnalysis {
  workspaceName: string;
  workspaceRoot: string;
  initialized: boolean;
  git: {
    isGitRepo: boolean;
    branch: string;
    dirtyCount: number;
    changedFiles: string[];
    redactedCount: number;
  };
  stats: {
    totalFiles: number;
    totalDirs: number;
    topExtensions: Array<{ ext: string; count: number }>;
  };
  detectedStacks: string[];
  keyFiles: string[];
  verifyCommands: ProjectVerifyCommand[];
  policySummary: {
    readOnly: boolean;
    shellMode: SecurityPolicy['shellMode'];
  };
  sampleFiles: string[];
}

export function analyzeWorkspace(
  workspaceRoot: string,
  policy: SecurityPolicy,
  options?: { maxDepth?: number }
): WorkspaceAnalysis {
  const maxDepth = Math.min(6, Math.max(1, options?.maxDepth ?? 4));
  const entries = walkFiles(workspaceRoot, workspaceRoot, maxDepth, policy.deniedPaths, 1200);
  const files = entries.filter((e) => e.type === 'file');
  const dirs = entries.filter((e) => e.type === 'dir');

  const extCounts = new Map<string, number>();
  for (const f of files) {
    const ext = path.extname(f.path).toLowerCase() || '(no-ext)';
    extCounts.set(ext, (extCounts.get(ext) || 0) + 1);
  }
  const topExtensions = Array.from(extCounts.entries())
    .sort((a, b) => b[1] - a[1])
    .slice(0, 8)
    .map(([ext, count]) => ({ ext, count }));

  const detectedStacks: string[] = [];
  const fileSet = new Set(files.map((f) => f.path));
  const hasFile = (name: string) => fileSet.has(name) || fs.existsSync(path.join(workspaceRoot, name));

  if (hasFile('package.json')) detectedStacks.push('Node.js / JavaScript');
  if (hasFile('tsconfig.json')) detectedStacks.push('TypeScript');
  if (hasFile('vite.config.ts') || hasFile('vite.config.js')) detectedStacks.push('Vite');
  if (hasFile('pyproject.toml') || hasFile('requirements.txt')) detectedStacks.push('Python');
  if (hasFile('Cargo.toml')) detectedStacks.push('Rust');
  if (hasFile('go.mod')) detectedStacks.push('Go');
  if (hasFile('CMakeLists.txt') || hasFile('Makefile')) detectedStacks.push('C/C++');

  const candidateKeyFiles = [
    'README.md',
    'AGENTS.md',
    'package.json',
    'tsconfig.json',
    'server.ts',
    'src/App.tsx',
    'src/index.ts',
    'pyproject.toml',
    'Cargo.toml',
    'go.mod',
  ];
  const keyFiles: string[] = [];
  for (const rel of candidateKeyFiles) {
    try {
      const { full } = resolveSafePath(workspaceRoot, rel, policy.deniedPaths);
      if (fs.existsSync(full) && fs.statSync(full).isFile()) {
        keyFiles.push(rel);
      }
    } catch {
      // skip denied paths
    }
  }

  const projectCfg = loadProjectConfig(workspaceRoot).config;
  const verifyCommands =
    projectCfg?.verifyCommands && projectCfg.verifyCommands.length > 0
      ? projectCfg.verifyCommands
      : detectProjectVerifyCommands(workspaceRoot);

  const gitStatus = getSafeGitStatus(workspaceRoot, policy.deniedPaths);
  const branch = gitStatus.isGitRepo ? gitStatus.branch : getGitBranch(workspaceRoot);

  return {
    workspaceName: path.basename(workspaceRoot),
    workspaceRoot,
    initialized: Boolean(projectCfg),
    git: {
      isGitRepo: gitStatus.isGitRepo,
      branch,
      dirtyCount: gitStatus.entries.length,
      changedFiles: gitStatus.entries.slice(0, 20).map((e) => `${e.status} ${e.path}`),
      redactedCount: gitStatus.redactedCount,
    },
    stats: {
      totalFiles: files.length,
      totalDirs: dirs.length,
      topExtensions,
    },
    detectedStacks,
    keyFiles,
    verifyCommands,
    policySummary: {
      readOnly: policy.readOnly,
      shellMode: policy.shellMode,
    },
    sampleFiles: files.slice(0, 120).map((f) => f.path),
  };
}
