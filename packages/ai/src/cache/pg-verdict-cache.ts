import type { TenantId, VerdictCache } from '@cvecatcher/contracts';
import type { Db } from '@cvecatcher/platform-core';

/**
 * Cross-run verdict cache (table `verdict_cache`, RLS per tenant).
 * Values are typed results only (Verdict / ReleaseRisk); prompt text and model input are never stored.
 */
export class PgVerdictCache implements VerdictCache {
  constructor(private readonly db: Db) {}

  async get<T>(tenantId: TenantId, key: string): Promise<T | null> {
    const { rows } = await this.db.withTenant(tenantId, (sql) =>
      sql.query<{ value: T }>(`SELECT value FROM verdict_cache WHERE tenant_id = $1 AND cache_key = $2`, [tenantId, key]),
    );
    return rows[0]?.value ?? null;
  }

  async put<T>(tenantId: TenantId, key: string, value: T): Promise<void> {
    await this.db.withTenant(tenantId, (sql) =>
      sql.query(
        `INSERT INTO verdict_cache (tenant_id, cache_key, value) VALUES ($1, $2, $3::jsonb)
         ON CONFLICT (tenant_id, cache_key) DO UPDATE SET value = EXCLUDED.value, updated_at = now()`,
        [tenantId, key, JSON.stringify(value)],
      ),
    );
  }
}
