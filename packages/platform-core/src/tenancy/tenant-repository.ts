import type { AiProviderKey, Region, RetentionPolicy, Tenant, TenantId, TenantRepository } from '@cvecatcher/contracts';
import type { Db } from '../runtime/db.js';
import { readEntitlements, writeEntitlement } from './entitlements.js';
import { requireIso, toIso } from './time.js';

interface TenantRow {
  id: string;
  name: string;
  region: Region;
  ai_provider: AiProviderKey;
  ai_token_budget: number;
  retention: RetentionPolicy | string;
  created_at: Date | string;
}

const REGIONS: readonly Region[] = ['eu', 'us'];
const AI_PROVIDERS: readonly AiProviderKey[] = ['anthropic-api', 'bedrock-eu', 'vertex-eu', 'disabled'];

/** A tenant's region pin is immutable: its data plane, database and AI calls stay in that region. */
export class TenantRegionChangeError extends Error {
  constructor(readonly tenantId: TenantId, readonly from: Region, readonly to: Region) {
    super(`Tenant region is pinned (${from}); refusing to change it to ${to}`);
    this.name = 'TenantRegionChangeError';
  }
}

/**
 * Postgres TenantRepository.
 * - `tenants` is not RLS-protected and not granted to vc_app; it is read/written via db.admin().
 * - `Tenant.entitlements` live in the RLS-protected `entitlements` table and are read/written via
 *   db.withTenant(tenant.id), so the repository works even when the admin role is not a superuser.
 * - upsert() replaces the entitlement set with `tenant.entitlements`. `createdAt` and `region` are
 *   immutable after the first insert (region change throws TenantRegionChangeError).
 * - The tenant row and its entitlements are written in two transactions (admin, then tenant-scoped);
 *   upsert() is idempotent, so a retry after a partial failure converges.
 */
export class PgTenantRepository implements TenantRepository {
  constructor(private readonly db: Db) {}

  async get(tenantId: TenantId): Promise<Tenant | null> {
    const { rows } = await this.db.admin((sql) =>
      sql.query<TenantRow>(`SELECT id, name, region, ai_provider, ai_token_budget, retention, created_at FROM tenants WHERE id = $1`, [tenantId]),
    );
    const row = rows[0];
    return row ? this.hydrate(row) : null;
  }

  async list(): Promise<Tenant[]> {
    const { rows } = await this.db.admin((sql) =>
      sql.query<TenantRow>(`SELECT id, name, region, ai_provider, ai_token_budget, retention, created_at FROM tenants ORDER BY id`),
    );
    const out: Tenant[] = [];
    for (const row of rows) out.push(await this.hydrate(row));
    return out;
  }

  async upsert(tenant: Tenant): Promise<void> {
    if (!tenant.id) throw new RangeError('tenant.id required');
    if (!REGIONS.includes(tenant.region)) throw new RangeError(`unknown region: ${String(tenant.region)}`);
    if (!AI_PROVIDERS.includes(tenant.aiProvider)) throw new RangeError(`unknown aiProvider: ${String(tenant.aiProvider)}`);
    if (!Number.isInteger(tenant.aiTokenBudget) || tenant.aiTokenBudget < 0) throw new RangeError('aiTokenBudget must be a non-negative integer');
    const createdAt = requireIso(tenant.createdAt, 'createdAt');
    const products = tenant.entitlements.map((e) => e.product);
    if (new Set(products).size !== products.length) throw new RangeError('duplicate product in tenant.entitlements');

    const { rows } = await this.db.admin((sql) =>
      sql.query<{ region: Region }>(
        `INSERT INTO tenants (id, name, region, ai_provider, ai_token_budget, retention, created_at)
         VALUES ($1, $2, $3, $4, $5, $6::jsonb, $7::timestamptz)
         ON CONFLICT (id) DO UPDATE SET name = EXCLUDED.name, ai_provider = EXCLUDED.ai_provider,
           ai_token_budget = EXCLUDED.ai_token_budget, retention = EXCLUDED.retention
         WHERE tenants.region = EXCLUDED.region
         RETURNING region`,
        [tenant.id, tenant.name, tenant.region, tenant.aiProvider, tenant.aiTokenBudget, JSON.stringify(tenant.retention), createdAt],
      ),
    );
    if (rows.length === 0) {
      const existing = await this.db.admin((sql) => sql.query<{ region: Region }>(`SELECT region FROM tenants WHERE id = $1`, [tenant.id]));
      throw new TenantRegionChangeError(tenant.id, existing.rows[0]?.region ?? tenant.region, tenant.region);
    }

    await this.db.withTenant(tenant.id, async (sql) => {
      await sql.query(`DELETE FROM entitlements WHERE tenant_id = $1 AND NOT (product = ANY($2::text[]))`, [tenant.id, products]);
      for (const e of tenant.entitlements) await writeEntitlement(sql, tenant.id, e);
    });
  }

  private async hydrate(row: TenantRow): Promise<Tenant> {
    const entitlements = await this.db.withTenant(row.id, readEntitlements);
    return {
      id: row.id,
      name: row.name,
      region: row.region,
      entitlements,
      aiProvider: row.ai_provider,
      aiTokenBudget: Number(row.ai_token_budget),
      retention: typeof row.retention === 'string' ? (JSON.parse(row.retention) as RetentionPolicy) : row.retention,
      createdAt: toIso(row.created_at),
    };
  }
}
