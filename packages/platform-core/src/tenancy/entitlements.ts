import { PRODUCTS, type Entitlement, type EntitlementService, type Product, type TenantId } from '@cvecatcher/contracts';
import type { Db, Sql } from '../runtime/db.js';
import { requireIso, toIso } from './time.js';

interface EntitlementRow {
  product: Product;
  expires_at: Date | string | null;
  trial: boolean;
}

function toEntitlement(r: EntitlementRow): Entitlement {
  const e: Entitlement = { product: r.product };
  if (r.expires_at !== null) e.expiresAt = toIso(r.expires_at);
  if (r.trial) e.trial = true;
  return e;
}

function assertProduct(p: string): asserts p is Product {
  if (!(PRODUCTS as readonly string[]).includes(p)) throw new RangeError(`unknown product: ${p}`);
}

/** Reads entitlements inside an already tenant-scoped transaction. Sorted by product for determinism. */
export async function readEntitlements(sql: Sql): Promise<Entitlement[]> {
  const { rows } = await sql.query<EntitlementRow>(`SELECT product, expires_at, trial FROM entitlements ORDER BY product`);
  return rows.map(toEntitlement);
}

/** Upserts one entitlement inside an already tenant-scoped transaction. */
export async function writeEntitlement(sql: Sql, tenantId: TenantId, e: Entitlement): Promise<void> {
  assertProduct(e.product);
  const expiresAt = e.expiresAt === undefined ? null : requireIso(e.expiresAt, 'expiresAt');
  await sql.query(
    `INSERT INTO entitlements (tenant_id, product, expires_at, trial) VALUES ($1, $2, $3::timestamptz, $4)
     ON CONFLICT (tenant_id, product) DO UPDATE SET expires_at = EXCLUDED.expires_at, trial = EXCLUDED.trial`,
    [tenantId, e.product, expiresAt, e.trial === true],
  );
}

/**
 * Postgres EntitlementService. All access goes through db.withTenant (RLS).
 * `has()` compares expiry against the caller-supplied `at` (workflow time), never the wall clock,
 * so it is deterministic for a given `at`. An entitlement expiring exactly at `at` is no longer valid.
 * `grant()` requires the tenant row to exist (FK to tenants).
 */
export class PgEntitlementService implements EntitlementService {
  constructor(private readonly db: Db) {}

  async has(tenantId: TenantId, product: Product, at: string): Promise<boolean> {
    assertProduct(product);
    const when = requireIso(at, 'at');
    const { rows } = await this.db.withTenant(tenantId, (sql) =>
      sql.query(
        `SELECT 1 FROM entitlements WHERE tenant_id = $1 AND product = $2 AND (expires_at IS NULL OR expires_at > $3::timestamptz)`,
        [tenantId, product, when],
      ),
    );
    return rows.length > 0;
  }

  list(tenantId: TenantId): Promise<Entitlement[]> {
    return this.db.withTenant(tenantId, readEntitlements);
  }

  async grant(tenantId: TenantId, entitlement: Entitlement): Promise<void> {
    await this.db.withTenant(tenantId, (sql) => writeEntitlement(sql, tenantId, entitlement));
  }

  async revoke(tenantId: TenantId, product: Product): Promise<void> {
    assertProduct(product);
    await this.db.withTenant(tenantId, (sql) => sql.query(`DELETE FROM entitlements WHERE tenant_id = $1 AND product = $2`, [tenantId, product]));
  }
}
