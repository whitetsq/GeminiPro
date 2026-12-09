import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import type { SecurityPolicy } from '../shared/types.ts';

export interface CliGeneratorOptions {
  defaultRelayUrl: string;
  defaultToken: string;
  policy: SecurityPolicy;
}

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT_DIR = path.resolve(__dirname, '..', '..');
const DIST_CLI_PATH = path.join(ROOT_DIR, 'dist', 'geminipro.mjs');
const BUILD_SCRIPT_PATH = path.join(ROOT_DIR, 'scripts', 'build-cli.ts');

let cachedBundle: { mtimeMs: number; content: string } | null = null;

function ensureCliBundleExists(): void {
  if (fs.existsSync(DIST_CLI_PATH)) return;

  const tsxBin = path.join(
    ROOT_DIR,
    'node_modules',
    '.bin',
    process.platform === 'win32' ? 'tsx.cmd' : 'tsx'
  );
  if (!fs.existsSync(BUILD_SCRIPT_PATH) || !fs.existsSync(tsxBin)) {
    throw new Error(
      `Standalone CLI bundle not found at ${DIST_CLI_PATH}. Run "npm run build:cli" to build it.`
    );
  }

  execFileSync(tsxBin, [BUILD_SCRIPT_PATH], {
    cwd: ROOT_DIR,
    stdio: 'pipe',
    timeout: 60_000,
  });

  if (!fs.existsSync(DIST_CLI_PATH)) {
    throw new Error(`CLI build completed without producing ${DIST_CLI_PATH}.`);
  }
}

/**
 * Returns the compiled zero-dependency single-file CLI artifact (dist/geminipro.mjs).
 * The artifact is built from modular TypeScript sources under src/cli/* sharing src/core/*,
 * ensuring zero drift between server and local CLI and never embedding cloud tokens into downloads.
 */
export function generateLocalCliScript(_options?: CliGeneratorOptions): string {
  ensureCliBundleExists();
  const stat = fs.statSync(DIST_CLI_PATH);
  if (cachedBundle && cachedBundle.mtimeMs === stat.mtimeMs) {
    return cachedBundle.content;
  }
  const content = fs.readFileSync(DIST_CLI_PATH, 'utf8');
  cachedBundle = { mtimeMs: stat.mtimeMs, content };
  return content;
}
