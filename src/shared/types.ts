export type BridgeMode = 'local-direct' | 'cloud-relay';

export type ShellMode = 'disabled' | 'allowlist' | 'unrestricted';

export type LogSensitivity = 'public' | 'redacted' | 'restricted';

export interface SecurityPolicy {
  readOnly: boolean;
  shellMode: ShellMode;
  allowUrlToken: boolean;
  allowedCommands: string[];
  deniedPaths: string[];
  maxCommandTimeoutMs: number;
  maxOutputBytes: number;
}

export interface AgentMetadata {
  connected: boolean;
  agentId?: string;
  workspaceName?: string;
  rootPath?: string;
  gitBranch?: string;
  platform?: string;
  nodeVersion?: string;
  cliVersion?: string;
  protocolVersion?: string;
  capabilities?: string[];
  connectedAt?: string;
  lastHeartbeat?: string;
  localShellMode?: ShellMode;
  localReadOnly?: boolean;
}

export interface WorkspaceLockStatus {
  mode: 'idle' | 'reading' | 'writing';
  activeReaders: number;
  activeWriter: {
    toolName: string;
    targetPath?: string;
    startedAt: string;
  } | null;
  queuedWriters: number;
  lastConflict: {
    timestamp: string;
    toolName: string;
    path?: string;
    reason: string;
  } | null;
}

export interface FileDiffPayload {
  path: string;
  action: 'write' | 'patch';
  unifiedDiff: string;
  additions: number;
  deletions: number;
}

export interface CommandOutputPayload {
  command: string;
  exitCode: number | null;
  stdout: string;
  stderr: string;
  timedOut?: boolean;
}

export interface InvocationLog {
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
  sensitivity: LogSensitivity;
  redactedFields: number;
  policyVersion?: number;
}

export interface McpToolAnnotations {
  title?: string;
  readOnlyHint: boolean;
  destructiveHint: boolean;
  idempotentHint: boolean;
  openWorldHint: boolean;
}

export interface McpToolSpec {
  name: string;
  category: 'files' | 'patch' | 'git' | 'cli' | 'plan';
  access: 'read' | 'write' | 'cli';
  description: string;
  annotations: McpToolAnnotations;
  inputSchema: {
    type: 'object';
    properties: Record<string, Record<string, unknown>>;
    required?: string[];
  };
  sampleArgs: Record<string, unknown>;
}

export interface BridgeStateSnapshot {
  version: string;
  relayProtocolVersion: string;
  policyVersion: number;
  token: string;
  mcpUrlPathAuth: string;
  mcpUrlHeaderAuth: string;
  wsAgentUrl: string;
  publicBaseUrl: string;
  agent: AgentMetadata;
  policy: SecurityPolicy;
  workspaceLock: WorkspaceLockStatus;
  logs: InvocationLog[];
  demoSandboxEnabled: boolean;
  activeMcpSessions: number;
  serverStartedAt: string;
}

export interface ConsoleAuthStatus {
  mode: 'open' | 'locked';
  authenticated: boolean;
  envLocked?: boolean;
}

export interface InspectorResponse {
  httpStatus: number;
  headers: Record<string, string>;
  durationMs: number;
  body: unknown;
}
