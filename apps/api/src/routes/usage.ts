/**
 * WP-78 usage API.
 * - GET /v1/usage        tenant admin: the tenant's own usage per product and kind (default: last 30 days).
 * - GET /v1/admin/usage  platform admin: per-tenant totals and top labels across all tenants.
 *
 * Registration: `new Router([...ROUTES, ...usageRoutes({ usage: new PgUsageRepository(db), isPlatformAdmin })])`.
 * Permission: `entitlements.read` (tenant-admin only) until rbac.ts has a dedicated `usage.read`; the admin view
 * additionally requires `isPlatformAdmin(principal)`, which defaults to "nobody" (fail closed).
 */
import type { TenantId, UsageKind, UsageRecord } from '@cvecatcher/contracts';
import type { Principal } from '../auth/principal.js';
import { HttpError, intParam } from '../http.js';
import type { Permission, Role } from '../rbac.js';
import type { Route } from '../router.js';

// TODO(WP-78): switch to a dedicated 'usage.read' / 'platform.usage.read' permission once rbac.ts has them.
export const USAGE_PERMISSION: Permission = 'entitlements.read';
export const MAX_USAGE_DAYS = 90;

// TODO(WP-78): import `UsageReader` and `lastDays` from '@cvecatcher/platform-core' once its barrel exports
// './metering/index.js'. Until then they are mirrored structurally here; PgUsageRepository satisfies this interface.
type DayRange = { from: string; to: string };
type Amounts = { amount: number; events: number };
export interface UsageReader {
  tenantUsage(tenantId: TenantId | 'platform', range: DayRange): Promise<{
    range: DayRange;
    totals: ({ product: UsageRecord['product']; kind: UsageKind } & Amounts)[];
    daily: ({ day: string; product: UsageRecord['product']; kind: UsageKind } & Amounts)[];
  }>;
  platformUsage(range: DayRange, opts?: { topLabelsPerKind?: number }): Promise<{
    range: DayRange;
    tenants: ({ tenantId: UsageRecord['tenantId']; kind: UsageKind } & Amounts)[];
    topLabels: ({ kind: UsageKind; label: string } & Amounts)[];
  }>;
}

/** Last `days` UTC days ending at `at`, inclusive (same as platform-core's lastDays). */
export function usageRange(at: string, days: number): DayRange {
  const end = new Date(at);
  const start = new Date(Date.UTC(end.getUTCFullYear(), end.getUTCMonth(), end.getUTCDate() - (days - 1)));
  return { from: start.toISOString().slice(0, 10), to: end.toISOString().slice(0, 10) };
}

export interface UsageRouteOptions {
  usage: UsageReader;
  /** Who may see every tenant's usage. Default: nobody. */
  isPlatformAdmin?: (principal: Principal) => boolean;
  /** Default window in days. Default 30. */
  defaultDays?: number;
}

/** Platform admins: principals of the operator's own tenant(s) holding `role` (default tenant-admin). */
export function platformAdminsOf(operatorTenants: readonly TenantId[], role: Role = 'tenant-admin'): (p: Principal) => boolean {
  const set = new Set(operatorTenants);
  return (p) => set.has(p.tenantId) && p.roles.includes(role);
}

export function usageRoutes(opts: UsageRouteOptions): Route[] {
  const dflt = opts.defaultDays ?? 30;
  return [
    {
      method: 'GET',
      path: '/v1/usage',
      permission: USAGE_PERMISSION,
      async handler(ctx) {
        const days = intParam(ctx.url, 'days', dflt, 1, MAX_USAGE_DAYS);
        const u = await opts.usage.tenantUsage(ctx.tenant.tenantId, usageRange(ctx.now(), days));
        return { json: { tenantId: ctx.tenant.tenantId, range: u.range, totals: u.totals, daily: u.daily } };
      },
    },
    {
      method: 'GET',
      path: '/v1/admin/usage',
      // Operators only: the platform-admin role (rbac.ts) holds coverage.admin, which also gates cross-tenant usage.
      permission: 'coverage.admin',
      async handler(ctx) {
        if (!opts.isPlatformAdmin?.(ctx.principal)) throw new HttpError(403, 'platform admin only');
        const days = intParam(ctx.url, 'days', dflt, 1, MAX_USAGE_DAYS);
        const top = intParam(ctx.url, 'top', 10, 1, 100);
        const p = await opts.usage.platformUsage(usageRange(ctx.now(), days), { topLabelsPerKind: top });
        const tenants = new Map<string, Partial<Record<UsageKind, number>>>();
        for (const r of p.tenants) {
          const t = tenants.get(r.tenantId) ?? {};
          t[r.kind] = (t[r.kind] ?? 0) + r.amount;
          tenants.set(r.tenantId, t);
        }
        return {
          json: {
            range: p.range,
            tenants: [...tenants.entries()].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)).map(([tenantId, totals]) => ({ tenantId, totals })),
            topLabels: p.topLabels,
          },
        };
      },
    },
  ];
}
