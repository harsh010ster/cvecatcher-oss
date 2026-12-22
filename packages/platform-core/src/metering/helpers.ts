/**
 * Instrumentation helpers for AI tokens and checkout bytes. Labels are model families and source classes, never
 * model prompts, repository names or URLs.
 */
import type { AiCallLog, AiCallRecord, Meter, Product, TenantId, UsageRecord } from '@cvecatcher/contracts';
import { sanitizeLabel } from './meter.js';
import { currentUsageScope } from './scope.js';

/**
 * Model family label: provider plus the model id without version / date suffixes, e.g.
 * ("anthropic", "claude-sonnet-4-5-20250929") -> "anthropic.claude-sonnet".
 */
export function modelFamily(provider: string, modelId: string): string {
  const base = modelId
    .toLowerCase()
    .replace(/:\d+$/, '') // Bedrock revision suffix ":0"
    .replace(/^.*\//, '') // path prefixes such as "models/..."
    .replace(/^([a-z]+\.)+/, '') // vendor prefixes such as "us.anthropic."
    .split(/[-_.@]/)
    .filter((part) => part && !/\d/.test(part) && part !== 'latest' && part !== 'v')
    .slice(0, 3)
    .join('-');
  return sanitizeLabel(`${provider.toLowerCase()}.${base || 'model'}`);
}

/** Which product pays for an AI call, by purpose. */
export const AI_PURPOSE_PRODUCT: Readonly<Record<AiCallRecord['purpose'], Product>> = {
  reachability: 'detect',
  'release-risk': 'fix',
  patch: 'fix',
};

function safe(meter: Meter, rec: UsageRecord): void {
  try {
    meter.record(rec);
  } catch {
    /* never break the caller */
  }
}

export function recordAiTokens(meter: Meter, rec: { tenantId: TenantId | 'platform'; product: Product | 'platform'; provider: string; modelId: string; inputTokens: number; outputTokens: number }): void {
  const amount = (Number.isFinite(rec.inputTokens) ? rec.inputTokens : 0) + (Number.isFinite(rec.outputTokens) ? rec.outputTokens : 0);
  if (amount <= 0) return;
  safe(meter, { tenantId: rec.tenantId, product: rec.product, kind: 'ai_tokens', label: modelFamily(rec.provider, rec.modelId), amount });
}

/** AiCallLog decorator: every recorded call also meters its tokens (cache hits with zero tokens cost nothing). */
export class MeteredAiCallLog implements AiCallLog {
  constructor(
    private readonly inner: AiCallLog,
    private readonly meter: Meter,
    private readonly productOf: (purpose: AiCallRecord['purpose']) => Product = (p) => AI_PURPOSE_PRODUCT[p] ?? 'detect',
  ) {}

  async record(rec: AiCallRecord): Promise<void> {
    await this.inner.record(rec);
    if (rec.cacheHit) return;
    recordAiTokens(this.meter, { tenantId: rec.tenantId, product: this.productOf(rec.purpose), provider: rec.provider, modelId: rec.modelId, inputTokens: rec.inputTokens, outputTokens: rec.outputTokens });
  }

  tokensUsedThisMonth(tenantId: TenantId, at: string): Promise<number> {
    return this.inner.tokensUsedThisMonth(tenantId, at);
  }
}

/**
 * Bytes downloaded by a repository checkout / archive fetch. `source` is a class such as "github", "gitlab",
 * "registry.npm" (never a repository name); tenant and product default to the current usage scope.
 */
export function recordCheckoutBytes(meter: Meter, rec: { bytes: number; source: string; tenantId?: TenantId | 'platform'; product?: Product | 'platform' }): void {
  if (!Number.isFinite(rec.bytes) || rec.bytes <= 0) return;
  const scope = currentUsageScope();
  safe(meter, { tenantId: rec.tenantId ?? scope.tenantId, product: rec.product ?? scope.product, kind: 'bytes_fetched', label: sanitizeLabel(`checkout.${rec.source}`), amount: Math.round(rec.bytes) });
}
