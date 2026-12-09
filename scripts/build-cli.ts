import fs from 'node:fs';
import { builtinModules } from 'node:module';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { build } from 'vite';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT_DIR = path.resolve(__dirname, '..');
const ENTRY_FILE = path.join(ROOT_DIR, 'src', 'cli', 'index.ts');
const OUT_DIR = path.join(ROOT_DIR, 'dist');
const OUT_FILE = path.join(OUT_DIR, 'geminipro.mjs');

const NODE_BUILTINS = new Set<string>([
  ...builtinModules,
  ...builtinModules.map((m) => `node:${m}`),
]);

async function buildSingleFileCli(): Promise<void> {
  await build({
    configFile: false,
    root: ROOT_DIR,
    logLevel: 'warn',
    ssr: {
      target: 'node',
      noExternal: true,
    },
    build: {
      ssr: ENTRY_FILE,
      outDir: OUT_DIR,
      emptyOutDir: false,
      target: 'node20',
      minify: false,
      sourcemap: false,
      rollupOptions: {
        external: (id) => NODE_BUILTINS.has(id) || id.startsWith('node:'),
        output: {
          format: 'es',
          entryFileNames: 'geminipro.mjs',
          inlineDynamicImports: true,
        },
      },
    },
  });

  if (!fs.existsSync(OUT_FILE)) {
    throw new Error(`Expected CLI bundle at ${OUT_FILE}, but file was not emitted.`);
  }

  let code = fs.readFileSync(OUT_FILE, 'utf8');
  if (!code.startsWith('#!/usr/bin/env node\n')) {
    code = `#!/usr/bin/env node\n${code}`;
    fs.writeFileSync(OUT_FILE, code, 'utf8');
  }

  // Verify zero external non-node:* imports exist in the emitted standalone file
  const importRegex = /^\s*import\s+(?:[^'"]+\s+from\s+)?['"]([^'"]+)['"]/gm;
  const externalImports: string[] = [];
  let match: RegExpExecArray | null;
  while ((match = importRegex.exec(code)) !== null) {
    const specifier = match[1];
    if (!NODE_BUILTINS.has(specifier) && !specifier.startsWith('node:')) {
      externalImports.push(specifier);
    }
  }
  if (externalImports.length > 0) {
    throw new Error(
      `Standalone CLI bundle must have zero third-party runtime dependencies, found: ${externalImports.join(', ')}`
    );
  }

  try {
    fs.chmodSync(OUT_FILE, 0o755);
  } catch {
    // ignore on Windows
  }

  const sizeKb = (fs.statSync(OUT_FILE).size / 1024).toFixed(1);
  console.log(`[build:cli] Emitted zero-dependency single-file CLI: ${OUT_FILE} (${sizeKb} KB)`);
}

buildSingleFileCli().catch((err) => {
  console.error('[build:cli] Failed:', err instanceof Error ? err.message : String(err));
  process.exit(1);
});
