/**
 * Each workspace sets its own due dates per priority ("Due dates" in Settings).
 *
 * A due policy is the number of days from first seen (or the KEV date, when later) until a finding is due, per
 * priority; null = no due date for that priority. Exploited findings always have one. A workspace without a row uses
 * the deployment's default (apps/api DEFAULT_DUE_DAYS). Changes apply to every finding at once: due dates are computed
 * on each request, never stored.
 *
 * Storage: `due_policies` (platform_core_1030_due_policy.sql), one row per workspace, RLS. Numbers only, so no field
 * encryption.
 */
import type { TenantContext } from '@cvecatcher/contracts';
import type { Db } from '../runtime/db.js';

export interface DuePolicy {
  exploited: number;
  critical: number | null;
  high: number | null;
  medium: number | null;
  low: number | null;
}

export const DUE_POLICY_KEYS = ['exploited', 'critical', 'high', 'medium', 'low'] as const;
export const MIN_DUE_DAYS = 1;
export const MAX_DUE_DAYS = 3650;

const isDays = (v: unknown): v is number => typeof v === 'number' && Number.isInteger(v) && v >= MIN_DUE_DAYS && v <= MAX_DUE_DAYS;

/** Throws RangeError unless every value is a whole number of days in 1..3650 (or null, except exploited). */
export function assertDuePolicy(p: DuePolicy): void {
  if (!isDays(p.exploited)) throw new RangeError(`exploited must be a whole number of days (${MIN_DUE_DAYS}..${MAX_DUE_DAYS})`);
  for (const k of ['critical', 'high', 'medium', 'low'] as const) {
    if (p[k] !== null && !isDays(p[k])) throw new RangeError(`${k} must be a whole number of days (${MIN_DUE_DAYS}..${MAX_DUE_DAYS}) or null`);
  }
}

interface Row {
  exploited_days: number;
  critical_days: number | null;
  high_days: number | null;
  medium_days: number | null;
  low_days: number | null;
}

export class PgDuePolicyRepository {
  constructor(private readonly db: Db) {}

  /** The workspace's policy, or null when it never set one (use the default). */
  async get(ctx: TenantContext): Promise<DuePolicy | null> {
    const { rows } = await this.db.withTenant(ctx.tenantId, (sql) =>
      sql.query<Row>(`SELECT exploited_days, critical_days, high_days, medium_days, low_days FROM due_policies WHERE tenant_id = $1`, [ctx.tenantId]),
    );
    const r = rows[0];
    if (!r) return null;
    const n = (v: number | null) => (v === null ? null : Number(v));
    return { exploited: Number(r.exploited_days), critical: n(r.critical_days), high: n(r.high_days), medium: n(r.medium_days), low: n(r.low_days) };
  }

  /** Insert or replace the workspace's policy. */
  async set(ctx: TenantContext, policy: DuePolicy): Promise<void> {
    assertDuePolicy(policy);
    await this.db.withTenant(ctx.tenantId, (sql) =>
      sql.query(
        `INSERT INTO due_policies (tenant_id, exploited_days, critical_days, high_days, medium_days, low_days, updated_at)
         VALUES ($1, $2, $3, $4, $5, $6, now())
         ON CONFLICT (tenant_id) DO UPDATE SET exploited_days = EXCLUDED.exploited_days, critical_days = EXCLUDED.critical_days,
           high_days = EXCLUDED.high_days, medium_days = EXCLUDED.medium_days, low_days = EXCLUDED.low_days, updated_at = EXCLUDED.updated_at`,
        [ctx.tenantId, policy.exploited, policy.critical, policy.high, policy.medium, policy.low],
      ),
    );
  }
}
