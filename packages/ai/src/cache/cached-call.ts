import {
  canonicalJson, sha256Hex, verdictCacheKey,
  type AiCallLog, type AiCallRecord, type AiProvider, type Clock, type Logger, type Redactor, type SnippetBundle,
  type TenantId, type VerdictCache,
} from '@cvecatcher/contracts';
import { validateAgainstSchema, type LoadedPrompt } from '../prompts/index.js';
import { AiBudgetGuard, estimateTokens, type TenantAiBudget } from './budget.js';

/** Everything an AI-backed analyzer needs injected. `provider` null or key "disabled" means AI is off for the tenant. */
export interface AiCallDeps {
  provider: AiProvider | null;
  redactor: Redactor;
  cache: VerdictCache;
  callLog: AiCallLog;
  budget: TenantAiBudget;
  clock: Clock;
}

/** What the cache stores: the schema-valid model output plus provenance. Never prompt text or model input. */
export interface CachedAnswer<O> {
  output: O;
  modelId: string;
  promptHash: string;
}

export interface CachedAiCallSpec {
  tenantId: TenantId;
  purpose: AiCallRecord['purpose'];
  findingId?: string;
  logger: Logger;
  prompt: LoadedPrompt;
  /** Unredacted bundle; it is redacted here and only the redacted form is hashed or sent. */
  bundle: SnippetBundle;
  limits: { maxFiles: number; maxBytes: number };
  /** Subject of the question; with the redacted-content hash, prompt version and model id it forms the cache key. */
  subject: { advisoryId: string; purlOrCpe: string };
  maxOutputTokens: number;
}

export type CachedAiOutcome<O> =
  | { status: 'cached' | 'called'; answer: CachedAnswer<O>; inputHash: string; redactedPaths: string[] }
  | { status: 'invalid_output'; errors: string[]; modelId: string; promptHash: string; inputHash: string }
  | { status: 'disabled' }
  | { status: 'redaction_failed'; reason: string }
  | { status: 'over_budget'; reason: 'ai_disabled' | 'budget_exhausted'; inputHash: string };

export function isAiEnabled(provider: AiProvider | null): provider is AiProvider {
  return provider !== null && provider.key !== 'disabled';
}

/**
 * The single AI call path: redact -> hash -> cache -> budget -> call -> record -> validate -> cache.
 * The cache holds the schema-valid model answer, so callers' thresholds/mapping apply on hits too.
 * - Redaction failure: nothing is sent.
 * - Same redacted input + prompt version + model id: served from the cache, zero provider calls.
 * - Every cache hit and every provider call is recorded in the AiCallLog (hashes and token counts only).
 * Provider errors propagate (the activity is retried by Temporal); nothing is recorded for them.
 */
export async function runCachedAiCall<O>(deps: AiCallDeps, spec: CachedAiCallSpec): Promise<CachedAiOutcome<O>> {
  const log = spec.logger.child({ component: `ai-${spec.purpose}`, prompt_version: spec.prompt.promptVersion });
  const provider = deps.provider;
  if (!isAiEnabled(provider)) {
    log.debug('ai disabled for tenant');
    return { status: 'disabled' };
  }

  const redaction = await deps.redactor.redact(spec.bundle, spec.limits);
  if (!redaction.ok) {
    // The reason comes from the redactor and describes limits/patterns, never content.
    log.warn('ai input redaction failed; not sending', { reason: redaction.reason });
    return { status: 'redaction_failed', reason: redaction.reason };
  }
  const redacted = redaction.bundle;
  const content = canonicalJson({ files: redacted.files, notes: redacted.notes });
  const codeHash = sha256Hex(content);
  const inputHash = sha256Hex(canonicalJson({ purpose: spec.purpose, subject: spec.subject, codeHash, promptVersion: spec.prompt.promptVersion }));
  const cacheKey = verdictCacheKey({ ...spec.subject, codeHash, promptVersion: spec.prompt.promptVersion, modelId: provider.modelId });
  const at = deps.clock.now().toISOString();
  const baseRecord = {
    tenantId: spec.tenantId,
    purpose: spec.purpose,
    ...(spec.findingId !== undefined ? { findingId: spec.findingId } : {}),
    provider: provider.key,
    promptVersion: spec.prompt.promptVersion,
    inputHash,
    at,
  };

  const redactedPaths = [...new Set(redacted.files.map((f) => f.path))].sort();

  const hit = await deps.cache.get<CachedAnswer<O>>(spec.tenantId, cacheKey);
  if (hit !== null) {
    await deps.callLog.record({ ...baseRecord, modelId: hit.modelId, promptHash: hit.promptHash, inputTokens: 0, outputTokens: 0, cacheHit: true });
    log.info('ai cache hit', { input_hash: inputHash });
    return { status: 'cached', answer: hit, inputHash, redactedPaths };
  }

  const estimate = estimateTokens(spec.prompt.system + content, spec.maxOutputTokens);
  const budget = await new AiBudgetGuard(deps.budget, deps.callLog).check(spec.tenantId, at, estimate);
  if (!budget.ok) {
    log.warn('ai budget does not allow call', { reason: budget.reason, used: budget.used, budget: budget.budget, estimate });
    return { status: 'over_budget', reason: budget.reason, inputHash };
  }

  const res = await provider.complete<unknown>({
    tenantId: spec.tenantId,
    purpose: spec.purpose,
    promptVersion: spec.prompt.promptVersion,
    system: spec.prompt.system,
    input: redacted,
    outputSchema: spec.prompt.outputSchema,
    maxOutputTokens: spec.maxOutputTokens,
  });
  await deps.callLog.record({ ...baseRecord, modelId: res.modelId, promptHash: res.promptHash, inputTokens: res.inputTokens, outputTokens: res.outputTokens, cacheHit: false });

  const valid = validateAgainstSchema(res.output, spec.prompt.outputSchema);
  if (!valid.ok) {
    // Not cached: a malformed answer is not an answer. The call is still recorded (tokens were spent).
    log.warn('ai output failed schema validation', { input_hash: inputHash, errors: valid.errors.length });
    return { status: 'invalid_output', errors: valid.errors, modelId: res.modelId, promptHash: res.promptHash, inputHash };
  }
  const answer: CachedAnswer<O> = { output: res.output as O, modelId: res.modelId, promptHash: res.promptHash };
  await deps.cache.put(spec.tenantId, cacheKey, answer);
  log.info('ai call completed', { input_hash: inputHash, input_tokens: res.inputTokens, output_tokens: res.outputTokens });
  return { status: 'called', answer, inputHash, redactedPaths };
}
