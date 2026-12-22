/**
 * Saved scan reports ("Findings is the working list; everything else is information"). Every
 * completed scan of a repository saved one (worker, platform-core's PgScanReportRepository); these routes read them.
 *
 *   GET /v1/reports/scans?repo=<targetId>&limit=50&before=<scannedAt>   newest first: repository, time, revision,
 *                                                                       coverage line and counts (no finding rows)
 *   GET /v1/reports/scans?view=latest                                   the newest report of each repository
 *   GET /v1/reports/scans/:id                                           one report: header, counts, the findings as
 *                                                                       they were, what could not be checked
 *
 * Tenant: ctx.tenant (RLS in the store). Permission findings.read. A team-scoped principal sees only the rows of its
 * teams (counts recomputed from them) and no coverage or gaps (tenant-wide data, as in /v1/reports/summary); a report
 * with none of its teams' rows answers 404 like one that does not exist.
 */
import type { PriorityTier, TenantContext } from '@cvecatcher/contracts';
import type { FindingScope } from '../auth/principal.js';
import { HttpError, intParam } from '../http.js';
import type { Route } from '../router.js';

/** The store as the routes read it (platform-core's PgScanReportRepository, structurally). */
export interface ScanReportReader {
  list(ctx: TenantContext, q?: { targetId?: string; limit?: number; before?: string }): Promise<StoredScanReport[]>;
  latestPerTarget(ctx: TenantContext): Promise<StoredScanReport[]>;
  get(ctx: TenantContext, id: string): Promise<StoredScanReport | null>;
}

type Status = 'open' | 'not-affected' | 'snoozed' | 'accepted' | 'fixed';
export interface StoredScanReport {
  id: string;
  tenantId: string;
  targetId: string;
  targetRef: string;
  checkId: string;
  scannedAt: string;
  revision: string | null;
  coverage: { checked: number; total: number } | null;
  counts: { found: number; open: number; snoozed: number; accepted: number; notAffected: number; fixed: number; openByTier: Record<PriorityTier, number>; exploitedOpen: number; notChecked: number };
  findings: {
    advisoryId: string; aliases: string[]; packageName: string; version: string; ecosystem: string | null; files: string[]; tier: PriorityTier;
    exploited: boolean; fixVersion: string | null; status: Status; teamIds: string[]; findingIds: string[];
  }[];
  gaps: { kind: string; entries: number; components: number; files: string[]; ecosystems: string[] }[];
  missing: number;
}

export const DEFAULT_SCAN_REPORTS_LIMIT = 50;
export const MAX_SCAN_REPORTS_LIMIT = 200;
const TARGET_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._:@-]{0,199}$/;
const REPORT_ID_RE = /^rpt_[a-f0-9]{24}$/;
const TIERS: readonly PriorityTier[] = ['critical', 'high', 'medium', 'low'];

/** The report as this principal may see it, or null when none of it is theirs. */
export function scopedReport(r: StoredScanReport, scope: FindingScope): StoredScanReport | null {
  if (scope.kind === 'tenant') return r;
  const mine = new Set(scope.teamIds);
  const findings = r.findings.filter((f) => f.teamIds.some((t) => mine.has(t)));
  if (!findings.length) return null;
  const open = findings.filter((f) => f.status === 'open');
  const by = (s: Status) => findings.filter((f) => f.status === s).length;
  return {
    ...r, coverage: null, gaps: [], missing: 0, findings,
    counts: {
      found: findings.length, open: open.length, snoozed: by('snoozed'), accepted: by('accepted'), notAffected: by('not-affected'), fixed: by('fixed'),
      openByTier: Object.fromEntries(TIERS.map((t) => [t, open.filter((f) => f.tier === t).length])) as Record<PriorityTier, number>,
      exploitedOpen: open.filter((f) => f.exploited).length, notChecked: 0,
    },
  };
}

/** A list entry: everything but the rows and the gaps. */
export function reportHead(r: StoredScanReport) {
  return { id: r.id, targetId: r.targetId, targetRef: r.targetRef, scannedAt: r.scannedAt, revision: r.revision, coverage: r.coverage, counts: r.counts, missing: r.missing };
}

function reportView(r: StoredScanReport) {
  return { ...reportHead(r), findings: r.findings, gaps: r.gaps };
}

export function scanReportRoutes(opts: { reports?: ScanReportReader }): Route[] {
  const store = (): ScanReportReader => {
    if (!opts.reports) throw new HttpError(503, 'scan reports not configured');
    return opts.reports;
  };
  return [
    {
      method: 'GET', path: '/v1/reports/scans', permission: 'findings.read',
      handler: async (ctx) => {
        const scope = ctx.principal.findingScope;
        const view = ctx.url.searchParams.get('view');
        if (view !== null && view !== 'latest') throw new HttpError(400, 'view must be latest');
        if (view === 'latest') {
          const items = (await store().latestPerTarget(ctx.tenant)).flatMap((r) => {
            const s = scopedReport(r, scope);
            return s ? [reportHead(s)] : [];
          });
          return { json: { items } };
        }
        const repo = ctx.url.searchParams.get('repo');
        if (repo !== null && !TARGET_ID_RE.test(repo)) throw new HttpError(400, 'repo is invalid');
        const before = ctx.url.searchParams.get('before');
        if (before !== null && Number.isNaN(Date.parse(before))) throw new HttpError(400, 'before must be an ISO date');
        const limit = intParam(ctx.url, 'limit', DEFAULT_SCAN_REPORTS_LIMIT, 1, MAX_SCAN_REPORTS_LIMIT);
        const page = await store().list(ctx.tenant, { limit, ...(repo ? { targetId: repo } : {}), ...(before ? { before } : {}) });
        const items = page.flatMap((r) => {
          const s = scopedReport(r, scope);
          return s ? [reportHead(s)] : [];
        });
        return { json: { items, ...(page.length === limit ? { nextBefore: page.at(-1)!.scannedAt } : {}) } };
      },
    },
    {
      method: 'GET', path: '/v1/reports/scans/:id', permission: 'findings.read',
      handler: async (ctx) => {
        const id = ctx.params['id'] ?? '';
        if (!REPORT_ID_RE.test(id)) throw new HttpError(404, 'report not found');
        const r = await store().get(ctx.tenant, id);
        const s = r ? scopedReport(r, ctx.principal.findingScope) : null;
        if (!s) throw new HttpError(404, 'report not found');
        return { json: reportView(s) };
      },
    },
  ];
}
