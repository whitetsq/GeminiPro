import fs from 'node:fs';
import { readJsonWithRecovery, writePrivateJsonAtomic } from './storage.ts';

export interface OAuthClientRecord {
  clientId: string;
  clientSecret?: string;
  clientName: string;
  redirectUris: string[];
  tokenEndpointAuthMethod: 'none' | 'client_secret_post' | 'client_secret_basic';
  isStaticBuiltin?: boolean;
  createdAt: number;
}

export interface AccessTokenRecord {
  token: string;
  clientId: string;
  scope: string;
  resource: string;
  expiresAt: number;
}

export interface RefreshTokenRecord {
  token: string;
  clientId: string;
  scope: string;
  resource: string;
  jti?: string;
  expiresAt: number;
}

export interface PersistedOAuthSnapshot {
  version: number;
  clients: OAuthClientRecord[];
  accessTokens: AccessTokenRecord[];
  refreshTokens: RefreshTokenRecord[];
  revokedJtis: Array<[string, number]>;
}

export interface OAuthStoreLoadResult {
  snapshot: PersistedOAuthSnapshot | null;
  recoveredFromCorruption: boolean;
  backupPath?: string;
}

export interface OAuthStore {
  readonly kind: 'file' | 'memory';
  readonly location?: string;
  load(): OAuthStoreLoadResult;
  save(snapshot: PersistedOAuthSnapshot): void;
  clear(): void;
}

function isValidPersistedOAuthObject(parsed: unknown): boolean {
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return false;
  const obj = parsed as Record<string, unknown>;
  if (obj.version !== undefined && typeof obj.version !== 'number') return false;
  if (obj.clients !== undefined && !Array.isArray(obj.clients)) return false;
  if (obj.accessTokens !== undefined && !Array.isArray(obj.accessTokens)) return false;
  if (obj.refreshTokens !== undefined && !Array.isArray(obj.refreshTokens)) return false;
  if (obj.revokedJtis !== undefined && !Array.isArray(obj.revokedJtis)) return false;
  return true;
}

export class MemoryOAuthStore implements OAuthStore {
  readonly kind = 'memory' as const;
  private snapshot: PersistedOAuthSnapshot | null = null;

  load(): OAuthStoreLoadResult {
    return {
      snapshot: this.snapshot ? structuredClone(this.snapshot) : null,
      recoveredFromCorruption: false,
    };
  }

  save(snapshot: PersistedOAuthSnapshot): void {
    this.snapshot = structuredClone(snapshot);
  }

  clear(): void {
    this.snapshot = null;
  }
}

export class FileOAuthStore implements OAuthStore {
  readonly kind = 'file' as const;
  readonly location: string;

  constructor(filePath: string) {
    this.location = filePath;
  }

  load(): OAuthStoreLoadResult {
    const recovered = readJsonWithRecovery<Partial<PersistedOAuthSnapshot>>(this.location, {
      validate: isValidPersistedOAuthObject,
      backupOnCorruption: true,
    });
    if (!recovered.data) {
      return {
        snapshot: null,
        recoveredFromCorruption: recovered.recoveredFromCorruption,
        backupPath: recovered.backupPath,
      };
    }

    const raw = recovered.data;
    const migrated: PersistedOAuthSnapshot = {
      version: 2,
      clients: Array.isArray(raw.clients) ? raw.clients : [],
      accessTokens: Array.isArray(raw.accessTokens) ? raw.accessTokens : [],
      refreshTokens: Array.isArray(raw.refreshTokens) ? raw.refreshTokens : [],
      revokedJtis: Array.isArray(raw.revokedJtis) ? raw.revokedJtis : [],
    };
    return {
      snapshot: migrated,
      recoveredFromCorruption: false,
    };
  }

  save(snapshot: PersistedOAuthSnapshot): void {
    writePrivateJsonAtomic(this.location, {
      ...snapshot,
      version: 2,
    });
  }

  clear(): void {
    try {
      if (fs.existsSync(this.location)) {
        fs.unlinkSync(this.location);
      }
    } catch {
      // ignore if already removed
    }
  }
}
