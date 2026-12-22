import type { AiCallLog, AiCallRecord, TenantId } from '@cvecatcher/contracts';
import type { Db } from '@cvecatcher/platform-core';

/** [start, end) of the UTC calendar month containing `at`. */
export function utcMonthWindow(at: string): { start: string; end: string } {
  const d = new Date(at);
  if (Number.isNaN(d.getTime())) throw new Error(`invalid timestamp: ${at}`);
  const y = d.getUTCFullYear(), m = d.getUTCMonth();
  return { start: new Date(Date.UTC(y, m, 1)).toISOString(), end: new Date(Date.UTC(y, m + 1, 1)).toISOString() };
}

/**
 * Append-only AI call log (table `ai_calls`, RLS per tenant). Stores hashes, ids and token counts only;
 * prompt text, model input and model output are never persisted here.
 */
export class PgAiCallLog implements AiCallLog {
  constructor(private readonly db: Db) {}

  async record(rec: AiCallRecord): Promise<void> {
    await this.db.withTenant(rec.tenantId, (sql) =>
      sql.query(
        `INSERT INTO ai_calls (tenant_id, purpose, finding_id, provider, model_id, prompt_version, prompt_hash, input_hash,
                               input_tokens, output_tokens, cache_hit, at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)`,
        [rec.tenantId, rec.purpose, rec.findingId ?? null, rec.provider, rec.modelId, rec.promptVersion, rec.promptHash,
          rec.inputHash, rec.inputTokens, rec.outputTokens, rec.cacheHit, rec.at],
      ),
    );
  }

  async tokensUsedThisMonth(tenantId: TenantId, at: string): Promise<number> {
    const { start, end } = utcMonthWindow(at);
    const { rows } = await this.db.withTenant(tenantId, (sql) =>
      sql.query<{ used: string | number | bigint }>(
        `SELECT COALESCE(SUM(input_tokens::int8 + output_tokens::int8), 0)::text AS used
           FROM ai_calls WHERE tenant_id = $1 AND at >= $2 AND at < $3`,
        [tenantId, start, end],
      ),
    );
    return Number(rows[0]?.used ?? 0);
  }
}
