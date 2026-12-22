/**
 * WP-106 insights for cvecatcher operators.
 * - GET /v1/admin/insights?weeks=12: activation funnel and time to first report, weekly active workspaces and retention
 *   cohorts, scan health, quality (false-positive candidates, fix PR outcomes), feedback themes and cost. Aggregates
 *   only: every cell has at least 3 workspaces behind it (suppressed otherwise) and no workspace id is ever returned.
 *
 * The scoped insights key (auth/insights-key.ts, VC_INSIGHTS_KEY_SHA256) is the one other allowed caller. Its
 * reads are audited with the system actor "insights-key" (never the key).
 *
 * Registration: `...insightsRoutes({ insights: new InsightsService({ store, coverage, usage, cost }) })`
 * from @cvecatcher/telemetry. The port is structural so apps/api does not need the dependency until then.
 */
import { INSIGHTS_KEY_ACTOR } from '../auth/insights-key.js';
import type { Principal } from '../auth/principal.js';
import { HttpError, intParam } from '../http.js';
import type { Route } from '../router.js';

// TODO(contract-change): InsightsReport belongs in @cvecatcher/contracts; mirrored minimally here.
export interface InsightsReportView {
  generatedAt: string;
  window: { from: string; to: string; weeks: number };
  minWorkspaces: number;
  suppressedCells: number;
  [section: string]: unknown;
}

/** @cvecatcher/telemetry's InsightsService satisfies this. */
export interface InsightsSource {
  report(q: { now: string; weeks?: number }): Promise<InsightsReportView>;
}

export interface InsightsRouteOptions {
  insights: InsightsSource;
  /** Second, independent platform-admin check. Default: the platform-admin role. */
  isPlatformAdmin?: (p: Principal) => boolean;
}

export const DEFAULT_INSIGHTS_WEEKS = 12;
export const MAX_INSIGHTS_WEEKS = 26;
export const MIN_INSIGHTS_WORKSPACES = 3;

export function insightsRoutes(opts: InsightsRouteOptions): Route[] {
  const isPlatformAdmin = opts.isPlatformAdmin ?? ((p: Principal) => p.roles.includes('platform-admin'));
  return [
    {
      method: 'GET',
      path: '/v1/admin/insights',
      // Only the platform-admin role holds coverage.admin (cross-tenant aggregates); isPlatformAdmin is a second check.
      permission: 'coverage.admin',
      async handler(ctx) {
        const viaKey = ctx.principal.keyScope === 'insights.read' && !ctx.principal.session && ctx.principal.roles.length === 0;
        if (!viaKey && !isPlatformAdmin(ctx.principal)) throw new HttpError(403, 'platform admins only');
        const weeks = intParam(ctx.url, 'weeks', DEFAULT_INSIGHTS_WEEKS, 1, MAX_INSIGHTS_WEEKS);
        const report = await opts.insights.report({ now: ctx.now(), weeks });
        // Defence in depth: a source that ever returned smaller cells is a bug, never a response.
        if (report.minWorkspaces < MIN_INSIGHTS_WORKSPACES) {
          ctx.logger.error('insights source returned cells below the workspace minimum', { minWorkspaces: report.minWorkspaces });
          throw new HttpError(500, 'insights unavailable');
        }
        const subject = { type: 'platform', id: 'insights' };
        const data = { weeks, suppressedCells: report.suppressedCells };
        if (viaKey) {
          await ctx.deps.audit.append({ tenantId: ctx.principal.tenantId, actor: { type: 'system', ref: INSIGHTS_KEY_ACTOR }, action: 'insights.read', subject, data: { ...data, via: 'insights-key', requestId: ctx.requestId } });
        } else {
          await ctx.audit('insights.read', subject, data);
        }
        return { json: { ...report }, headers: { 'Cache-Control': 'no-store' } };
      },
    },
  ];
}
