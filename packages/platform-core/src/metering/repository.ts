/**
 * Read side of `usage_daily`. Tenant reads go through db.withTenant (RLS); the platform-wide view (every tenant plus
 * the "platform" pseudo-tenant) is an operator task and goes through db.admin().
 */
import type { TenantId, UsageKind, UsageRecord } from '@cvecatcher/contracts';
import type { Db } from '../runtime/db.js';

/** Inclusive day range, "YYYY-MM-DD". */
export interface DayRange {
  from: string;
  to: string;
}

export interface UsageTotal {
  product: UsageRecord['product'];
  kind: UsageKind;
  amount: number;
  events: number;
}

export interface UsageDailyRow extends UsageTotal {
  day: string;
}

export interface TenantUsage {
  tenantId: UsageRecord['tenantId'];
  range: DayRange;
  /** Per (product, kind), sorted by product then kind. */
  totals: UsageTotal[];
  /** Per (day, product, kind), sorted by day then product then kind. */
  daily: UsageDailyRow[];
}

export interface PlatformUsage {
  range: DayRange;
  /** Per tenant (including "platform") and kind, sorted by tenant then kind. */
  tenants: { tenantId: UsageRecord['tenantId']; kind: UsageKind; amount: number; events: number }[];
  /** Top labels per kind across all tenants, by amount desc then label. */
  topLabels: { kind: UsageKind; label: string; amount: number; events: number }[];
}

export interface UsageReader {
  tenantUsage(tenantId: TenantId | 'platform', range: DayRange): Promise<TenantUsage>;
  platformUsage(range: DayRange, opts?: { topLabelsPerKind?: number }): Promise<PlatformUsage>;
}

const DAY = /^\d{4}-\d{2}-\d{2}$/;

function checkRange(range: DayRange): void {
  if (!DAY.test(range.from) || !DAY.test(range.to) || range.from > range.to) throw new RangeError('invalid day range');
}

/** Last `days` UTC days ending at `at` (inclusive). */
export function lastDays(at: Date | string, days: number): DayRange {
  const end = new Date(at);
  if (Number.isNaN(end.getTime())) throw new RangeError('invalid date');
  const n = Math.max(1, Math.floor(days));
  const start = new Date(Date.UTC(end.getUTCFullYear(), end.getUTCMonth(), end.getUTCDate() - (n - 1)));
  return { from: start.toISOString().slice(0, 10), to: end.toISOString().slice(0, 10) };
}

export class PgUsageRepository implements UsageReader {
  constructor(private readonly db: Db) {}

  async tenantUsage(tenantId: TenantId | 'platform', range: DayRange): Promise<TenantUsage> {
    checkRange(range);
    return this.db.withTenant(tenantId, async (sql) => {
      const { rows } = await sql.query<{ day: string; product: UsageRecord['product']; kind: UsageKind; amount: number; events: number }>(
        `SELECT to_char(day, 'YYYY-MM-DD') AS day, product, kind, SUM(amount)::float8 AS amount, SUM(events)::float8 AS events
           FROM usage_daily
          WHERE tenant_id = $1 AND day BETWEEN $2::date AND $3::date
          GROUP BY day, product, kind
          ORDER BY day, product COLLATE "C", kind COLLATE "C"`,
        [tenantId, range.from, range.to],
      );
      const totals = new Map<string, UsageTotal>();
      for (const r of rows) {
        const k = `${r.product}|${r.kind}`;
        const t = totals.get(k) ?? { product: r.product, kind: r.kind, amount: 0, events: 0 };
        t.amount += Number(r.amount);
        t.events += Number(r.events);
        totals.set(k, t);
      }
      return {
        tenantId,
        range,
        totals: [...totals.values()].sort((a, b) => cmp(a.product, b.product) || cmp(a.kind, b.kind)),
        daily: rows.map((r) => ({ day: r.day, product: r.product, kind: r.kind, amount: Number(r.amount), events: Number(r.events) })),
      };
    });
  }

  async platformUsage(range: DayRange, opts: { topLabelsPerKind?: number } = {}): Promise<PlatformUsage> {
    checkRange(range);
    const top = Math.min(Math.max(Math.floor(opts.topLabelsPerKind ?? 10), 1), 100);
    return this.db.admin(async (sql) => {
      const tenants = await sql.query<{ tenant_id: string; kind: UsageKind; amount: number; events: number }>(
        `SELECT tenant_id, kind, SUM(amount)::float8 AS amount, SUM(events)::float8 AS events
           FROM usage_daily WHERE day BETWEEN $1::date AND $2::date
          GROUP BY tenant_id, kind ORDER BY tenant_id COLLATE "C", kind COLLATE "C"`,
        [range.from, range.to],
      );
      const labels = await sql.query<{ kind: UsageKind; label: string; amount: number; events: number }>(
        `SELECT kind, label, amount, events FROM (
           SELECT kind, label, SUM(amount)::float8 AS amount, SUM(events)::float8 AS events,
                  row_number() OVER (PARTITION BY kind ORDER BY SUM(amount) DESC, label COLLATE "C") AS rank
             FROM usage_daily WHERE day BETWEEN $1::date AND $2::date
            GROUP BY kind, label) ranked
          WHERE rank <= $3
          ORDER BY kind COLLATE "C", amount DESC, label COLLATE "C"`,
        [range.from, range.to, top],
      );
      return {
        range,
        tenants: tenants.rows.map((r) => ({ tenantId: r.tenant_id, kind: r.kind, amount: Number(r.amount), events: Number(r.events) })),
        topLabels: labels.rows.map((r) => ({ kind: r.kind, label: r.label, amount: Number(r.amount), events: Number(r.events) })),
      };
    });
  }
}

function cmp(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}
