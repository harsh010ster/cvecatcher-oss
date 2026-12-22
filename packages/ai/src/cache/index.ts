// Verdict cache, AI call log, tenant budget and the shared cached-call flow.
import { fileURLToPath } from 'node:url';

export { PgVerdictCache } from './pg-verdict-cache.js';
export { PgAiCallLog, utcMonthWindow } from './pg-ai-call-log.js';
export {
  AiBudgetGuard, estimateTokens, staticBudget, tenantRepositoryBudget,
  type BudgetDecision, type TenantAiBudget,
} from './budget.js';
export {
  isAiEnabled, runCachedAiCall,
  type AiCallDeps, type CachedAiCallSpec, type CachedAiOutcome, type CachedAnswer,
} from './cached-call.js';

/** Directory holding this package's migrations (ai_0100_ai.sql); pass to platform-core `migrate`. */
export const AI_MIGRATIONS_DIR: string = fileURLToPath(new URL('../../migrations', import.meta.url));
