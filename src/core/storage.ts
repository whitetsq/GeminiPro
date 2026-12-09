import fs from 'node:fs';
import path from 'node:path';

export interface JsonRecoveryResult<T> {
  data: T | null;
  recoveredFromCorruption: boolean;
  backupPath?: string;
}

export function ensurePrivateDir(dirPath: string): void {
  fs.mkdirSync(dirPath, { recursive: true, mode: 0o700 });
  try {
    fs.chmodSync(dirPath, 0o700);
  } catch {
    // Windows or restricted filesystems may ignore POSIX chmod
  }
}

export function writePrivateJsonAtomic(filePath: string, data: unknown): void {
  ensurePrivateDir(path.dirname(filePath));
  const tmpPath = `${filePath}.tmp.${process.pid}.${Date.now()}.${Math.random().toString(36).slice(2, 8)}`;
  const serialized = JSON.stringify(data, null, 2) + '\n';
  fs.writeFileSync(tmpPath, serialized, { encoding: 'utf8', mode: 0o600 });
  try {
    fs.chmodSync(tmpPath, 0o600);
  } catch {
    // ignore on Windows
  }
  fs.renameSync(tmpPath, filePath);
  try {
    fs.chmodSync(filePath, 0o600);
  } catch {
    // ignore on Windows
  }
}

export function readJsonWithRecovery<T = Record<string, unknown>>(
  filePath: string,
  options?: {
    validate?: (parsed: unknown) => boolean;
    backupOnCorruption?: boolean;
  }
): JsonRecoveryResult<T> {
  if (!fs.existsSync(filePath)) {
    return { data: null, recoveredFromCorruption: false };
  }

  let raw: string;
  try {
    raw = fs.readFileSync(filePath, 'utf8');
  } catch {
    return { data: null, recoveredFromCorruption: false };
  }

  try {
    const parsed: unknown = JSON.parse(raw);
    const isValidObject = parsed !== null && typeof parsed === 'object' && !Array.isArray(parsed);
    const passesValidator = options?.validate ? options.validate(parsed) : isValidObject;
    if (isValidObject && passesValidator) {
      return { data: parsed as T, recoveredFromCorruption: false };
    }
  } catch {
    // Fall through to corruption backup & recovery
  }

  let backupPath: string | undefined;
  if (options?.backupOnCorruption !== false) {
    backupPath = `${filePath}.corrupt.${Date.now()}`;
    try {
      fs.renameSync(filePath, backupPath);
    } catch {
      try {
        fs.copyFileSync(filePath, backupPath);
        fs.unlinkSync(filePath);
      } catch {
        backupPath = undefined;
      }
    }
  }

  return {
    data: null,
    recoveredFromCorruption: true,
    backupPath,
  };
}
