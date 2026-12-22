/**
 * WP-71 coverage-gap telemetry.
 * - GET /v1/coverage: the tenant's current coverage per target and ecosystem, and its trend over the last scans.
 * - GET /v1/admin/coverage-gaps: platform admins only: gap kinds and file basenames aggregated across tenants, with
 *   tenant counts, never tenant ids. Picks the reader backlog from real scans.
 *
 * The routes are not in ROUTES yet: the integrator adds `...coverageRoutes({ stats, isPlatformAdmin })` in
 * server.ts, with `stats` = detect's PgCoverageStatsStore (see the WP-71 PR).
 */
import type { TenantContext } from '@cvecatcher/contracts';
import type { Principal } from '../auth/principal.js';
import { HttpError, intParam } from '../http.js';
import type { Route } from '../router.js';

// TODO(contract-change): these mirror @cvecatcher/detect's CoverageStatsStore types (products/detect/src/coverage-stats);
// they belong in @cvecatcher/contracts so the API does not depend on detect. Structural, so detect's
// PgCoverageStatsStore satisfies CoverageReader as is.
export interface CoverageGapView {
  kind: string;
  ecosystem: string | null;
  basename: string | null;
  entries: number;
  components: number;
}
export interface CoverageScanView {
  targetId: string;
  scanId: string;
  recordedAt: string;
  total: number;
  checked: number;
  byEcosystem: { key: string; total: number; checked: number }[];
  gaps: CoverageGapView[];
}
export interface CoverageTrendView {
  targetId: string;
  scanId: string;
  recordedAt: string;
  total: number;
  checked: number;
  gapEntries: number;
}
export interface PlatformGapView {
  kind: string;
  ecosystem: string | null;
  basename: string | null;
  tenants: number;
  targets: number;
  entries: number;
  components: number;
}

/** The read side of detect's CoverageStatsStore. */
export interface CoverageReader {
  current(ctx: TenantContext, q?: { targetId?: string }): Promise<CoverageScanView[]>;
  trend(ctx: TenantContext, q?: { targetId?: string; limit?: number }): Promise<CoverageTrendView[]>;
  platformGaps(opts?: { minTenants?: number }): Promise<PlatformGapView[]>;
}

export interface CoverageRouteOptions {
  stats: CoverageReader;
  /**
   * Platform-admin check for /v1/admin/coverage-gaps (cvecatcher operators, not tenant admins).
   * Default: nobody, so the route fails closed until the integrator wires a platform-admin role.
   */
  isPlatformAdmin?: (p: Principal) => boolean;
  /** Basenames seen in fewer tenants are collapsed into '*'. Callers can raise it, never lower it. Default 2. */
  minTenants?: number;
}

export const DEFAULT_COVERAGE_TREND = 30;
export const MAX_COVERAGE_TREND = 200;
const TARGET_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._:@-]{0,199}$/;

const ratio = (checked: number, total: number) => (total > 0 ? Math.round((checked / total) * 10_000) / 10_000 : 1);

export function coverageRoutes(opts: CoverageRouteOptions): Route[] {
  const floor = Math.max(1, Math.trunc(opts.minTenants ?? 2));
  const isPlatformAdmin = opts.isPlatformAdmin ?? ((p: Principal) => p.roles.includes('platform-admin'));
  return [
    {
      method: 'GET',
      path: '/v1/coverage',
      permission: 'findings.read',
      async handler(ctx) {
        // Coverage is tenant-wide (targets are not team-owned): team-scoped principals do not get it.
        if (ctx.principal.findingScope.kind !== 'tenant') throw new HttpError(403, 'coverage requires tenant-wide read access');
        const targetId = ctx.url.searchParams.get('targetId') ?? undefined;
        if (targetId !== undefined && !TARGET_ID_RE.test(targetId)) throw new HttpError(400, 'targetId is invalid');
        const limit = intParam(ctx.url, 'limit', DEFAULT_COVERAGE_TREND, 1, MAX_COVERAGE_TREND);
        const q = targetId !== undefined ? { targetId } : {};
        const [current, trend] = await Promise.all([opts.stats.current(ctx.tenant, q), opts.stats.trend(ctx.tenant, { ...q, limit })]);
        const byTarget = new Map<string, CoverageTrendView[]>();
        for (const p of trend) byTarget.set(p.targetId, [...(byTarget.get(p.targetId) ?? []), p]);
        let total = 0, checked = 0;
        const targets = current.map((s) => {
          total += s.total;
          checked += s.checked;
          return {
            ...s,
            ratio: ratio(s.checked, s.total),
            byEcosystem: s.byEcosystem.map((e) => ({ ...e, ratio: ratio(e.checked, e.total) })),
            trend: (byTarget.get(s.targetId) ?? []).map(({ targetId: _t, ...p }) => ({ ...p, ratio: ratio(p.checked, p.total) })),
          };
        });
        return { json: { summary: { targets: targets.length, total, checked, ratio: ratio(checked, total) }, trendLimit: limit, targets } };
      },
    },
    {
      method: 'GET',
      path: '/v1/admin/coverage-gaps',
      // Only the platform-admin role holds coverage.admin; isPlatformAdmin is a second, independent check.
      permission: 'coverage.admin',
      async handler(ctx) {
        if (!isPlatformAdmin(ctx.principal)) throw new HttpError(403, 'platform admins only');
        const minTenants = Math.max(floor, intParam(ctx.url, 'minTenants', floor, 1, 1000));
        const gaps = await opts.stats.platformGaps({ minTenants });
        // A cross-tenant read is always on the caller's audit trail (counts only, no tenant data in it).
        await ctx.audit('coverage.platform_gaps_read', { type: 'platform', id: 'coverage-gaps' }, { minTenants, rows: gaps.length });
        const byKind = new Map<string, { kind: string; entries: number; components: number }>();
        for (const g of gaps) {
          const k = byKind.get(g.kind) ?? { kind: g.kind, entries: 0, components: 0 };
          k.entries += g.entries;
          k.components += g.components;
          byKind.set(g.kind, k);
        }
        return {
          json: {
            minTenants,
            byKind: [...byKind.values()].sort((a, b) => b.components - a.components || (a.kind < b.kind ? -1 : 1)),
            gaps,
          },
        };
      },
    },
  ];
}
