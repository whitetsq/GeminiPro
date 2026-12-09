import type { SecurityPolicy } from '../shared/types.ts';
import type { WorkspaceAnalysis } from './contextEngine.ts';

export type TaskStepKind = 'analyze' | 'edit' | 'verify' | 'review';
export type TaskStepStatus = 'pending' | 'completed' | 'blocked' | 'skipped';

export interface ProviderPlanStep {
  id: string;
  title: string;
  kind: TaskStepKind;
  status: TaskStepStatus;
  detail: string;
  requiresWrite?: boolean;
  requiresShell?: boolean;
}

export interface ProviderPlanRequest {
  goal: string;
  workspaceName: string;
  context: WorkspaceAnalysis;
  policy: SecurityPolicy;
}

export interface ProviderPlanResponse {
  providerId: string;
  summary: string;
  riskLevel: 'low' | 'medium' | 'high';
  steps: ProviderPlanStep[];
  recommendedCommands: string[];
  suggestedFiles: string[];
}

/**
 * Vendor-neutral ModelProvider contract.
 * Implementations can run purely offline (LocalRuleProvider) or bridge to
 * Gemini, OpenAI-compatible endpoints, or local Ollama without changing the runtime.
 */
export interface ModelProvider {
  readonly id: string;
  readonly name: string;
  readonly mode: 'local-offline' | 'remote-api' | 'local-llm';
  planTask(request: ProviderPlanRequest): Promise<ProviderPlanResponse>;
}

function extractGoalKeywords(goal: string): string[] {
  return goal
    .toLowerCase()
    .split(/[^a-z0-9_\u4e00-\u9fa5-]+/)
    .filter((tok) => tok.length >= 2)
    .slice(0, 12);
}

const READ_ONLY_GOAL_RE = /(analy|audit|inspect|review|check|explain|list|diff|查看|分析|检查|审计|说明)/i;

export class LocalRuleProvider implements ModelProvider {
  readonly id = 'local-rule';
  readonly name = 'Local Deterministic Planner (Offline)';
  readonly mode = 'local-offline' as const;

  async planTask(request: ProviderPlanRequest): Promise<ProviderPlanResponse> {
    const { goal, context, policy } = request;
    const keywords = extractGoalKeywords(goal);

    const matchedFiles = context.sampleFiles
      .filter((rel) => {
        const lower = rel.toLowerCase();
        return keywords.some((kw) => lower.includes(kw));
      })
      .slice(0, 8);

    const suggestedFiles =
      matchedFiles.length > 0 ? matchedFiles : context.keyFiles.slice(0, 6);

    const likelyNeedsEdit = !READ_ONLY_GOAL_RE.test(goal);
    const recommendedCommands = context.verifyCommands.map((v) => v.command);

    const steps: ProviderPlanStep[] = [
      {
        id: 'step-1',
        title: 'Inspect workspace context & target files',
        kind: 'analyze',
        status: 'completed',
        detail: `Scanned ${context.stats.totalFiles} files (${context.detectedStacks.join(', ') || 'general workspace'}); matched ${suggestedFiles.length} candidate file(s).`,
      },
    ];

    if (likelyNeedsEdit) {
      steps.push({
        id: 'step-2',
        title: 'Prepare guarded edits with revision checks',
        kind: 'edit',
        status: policy.readOnly ? 'blocked' : 'pending',
        requiresWrite: true,
        detail: policy.readOnly
          ? 'Blocked by global default read-only policy. Re-run with --allow-write or attach a writable MCP/Provider session to apply edits.'
          : `Workspace writes unlocked. Target candidate files: ${suggestedFiles.join(', ') || 'inspect via search_code'}.`,
      });
    }

    steps.push({
      id: `step-${steps.length + 1}`,
      title: 'Review workspace diff & security boundaries',
      kind: 'review',
      status: 'pending',
      detail: context.git.isGitRepo
        ? `Git branch "${context.git.branch}" currently has ${context.git.dirtyCount} changed file(s). Run "geminipro diff" to review.`
        : 'Non-Git workspace. Review modified files and revision hashes before finalizing.',
    });

    if (recommendedCommands.length > 0) {
      steps.push({
        id: `step-${steps.length + 1}`,
        title: 'Run local verification checks',
        kind: 'verify',
        status: policy.shellMode === 'disabled' ? 'blocked' : 'pending',
        requiresShell: true,
        detail:
          policy.shellMode === 'disabled'
            ? `Discovered ${recommendedCommands.length} verification check(s) (${recommendedCommands.join(', ')}), currently blocked until --allowlist-cli is enabled.`
            : `Ready to execute: ${recommendedCommands.join(', ')}.`,
      });
    }

    const riskLevel: ProviderPlanResponse['riskLevel'] =
      !policy.readOnly && policy.shellMode === 'unrestricted'
        ? 'high'
        : likelyNeedsEdit
          ? 'medium'
          : 'low';

    const summary = policy.readOnly && likelyNeedsEdit
      ? `Planned "${goal}" in read-only safe mode (${steps.length} steps; edit step awaits --allow-write approval).`
      : `Planned "${goal}" with ${steps.length} structured steps across ${context.workspaceName}.`;

    return {
      providerId: this.id,
      summary,
      riskLevel,
      steps,
      recommendedCommands,
      suggestedFiles,
    };
  }
}

const providerRegistry = new Map<string, ModelProvider>();
const defaultProvider = new LocalRuleProvider();
providerRegistry.set(defaultProvider.id, defaultProvider);

export function registerModelProvider(provider: ModelProvider): void {
  providerRegistry.set(provider.id, provider);
}

export function getModelProvider(id?: string): ModelProvider {
  if (!id) return defaultProvider;
  return providerRegistry.get(id) ?? defaultProvider;
}

export function listModelProviders(): Array<{
  id: string;
  name: string;
  mode: ModelProvider['mode'];
}> {
  return Array.from(providerRegistry.values()).map((p) => ({
    id: p.id,
    name: p.name,
    mode: p.mode,
  }));
}
