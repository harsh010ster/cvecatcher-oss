import type { AiCallLog, TenantId, TenantRepository } from '@cvecatcher/contracts';

/** Source of a tenant's monthly AI token budget (Tenant.aiTokenBudget; 0 = AI disabled). */
export interface TenantAiBudget {
  monthlyTokens(tenantId: TenantId): Promise<number>;
}

/** Reads the budget from the tenant record. Unknown tenant = 0 (fail closed). */
export function tenantRepositoryBudget(tenants: TenantRepository): TenantAiBudget {
  return { monthlyTokens: async (tenantId) => (await tenants.get(tenantId))?.aiTokenBudget ?? 0 };
}

/** Fixed budget for every tenant (tests, single-tenant installs). */
export function staticBudget(tokens: number): TenantAiBudget {
  return { monthlyTokens: async () => tokens };
}

export type BudgetDecision =
  | { ok: true; used: number; budget: number }
  | { ok: false; used: number; budget: number; reason: 'ai_disabled' | 'budget_exhausted' };

/**
 * Pre-call budget check: allows the call only if used + estimate fits in the monthly budget.
 * Token usage comes from the call log, so the log is the single source of truth.
 */
export class AiBudgetGuard {
  constructor(private readonly budget: TenantAiBudget, private readonly callLog: AiCallLog) {}

  async check(tenantId: TenantId, at: string, estimatedTokens: number): Promise<BudgetDecision> {
    const budget = Math.max(0, await this.budget.monthlyTokens(tenantId));
    if (budget <= 0) return { ok: false, used: 0, budget, reason: 'ai_disabled' };
    const used = await this.callLog.tokensUsedThisMonth(tenantId, at);
    if (used + Math.max(0, estimatedTokens) > budget) return { ok: false, used, budget, reason: 'budget_exhausted' };
    return { ok: true, used, budget };
  }
}

/** Rough pre-call estimate (~4 bytes per token) plus the output allowance. Deliberately pessimistic. */
export function estimateTokens(inputText: string, maxOutputTokens: number): number {
  return Math.ceil(new TextEncoder().encode(inputText).length / 4) + maxOutputTokens;
}
