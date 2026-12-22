/**
 * WP-123 repository timeline: one entry per check of one repository
 * (date, revision, counts, what changed), newest first, for the living report page /repos/<repo>.
 *
 *   GET /v1/repos/:repo/timeline?limit=30
 *
 * WP-124, exact mode: when the check history (contracts v0.12 CheckHistoryRepository, written by detect after every scan
 * and daily re-match, quiet ones included) has records for the repository, the entries are those records (`exact:
 * true`): the scanned revision, the kind of check, quiet checks, findings that are "back again" (new in a check after
 * an earlier check of the window fixed them) and escalations ("got more urgent"). nextCheckAt comes from the history's
 * schedule when it knows it.
 *
 * Fallback (no record yet, or no history wired): built from the scan history the API already has (detect's coverage
 * store: CoverageReader.trend, one point per scan) and the findings' own dates: an entry's "new" are the findings first seen after the previous check and up to
 * this one, its "fixed" the findings fixed in that window, its counts the findings open right after it. That is a
 * reconstruction (`exact: false`): it cannot know the scanned revision, a finding that was fixed and came back between
 * two checks, or a daily re-match that recorded no coverage point. The PR proposes the contract change (a stored
 * check record per check) that makes it exact.
 *
 * Tenant: ctx.tenant. Permission findings.read. The scan history is tenant-wide data (as in /v1/reports): a
 * team-scoped principal gets the repository (when it sees findings of it) with no entries. A repository the caller
 * cannot see answers 404 like one that does not exist.
 *
 * Registration: `...timelineRoutes({ coverage: deps.coverageStats, targets, checks })` next to reportRoutes,
 * `checks` = platform-core's PgCheckHistoryRepository.
 */
import type { CheckHistoryRepository, CheckRecord, Finding, Target, TenantContext } from '@cvecatcher/contracts';
import { collectFindings } from '../findings-query.js';
import { HttpError, intParam } from '../http.js';
import type { RequestContext, Route } from '../router.js';
import type { CoverageReader } from './coverage.js';
import { DAY_MS } from './reports.js';

export interface TimelineRouteOptions {
  coverage?: Pick<CoverageReader, 'trend'>;
  targets?: { list(ctx: TenantContext): Promise<Target[]> };
  /** Days between daily checks (next check). Default 1. */
  checkIntervalDays?: number;
  /** The stored check history. With records for the repository, the timeline is exact. */
  checks?: Pick<CheckHistoryRepository, 'list'> & Partial<Pick<CheckHistoryRepository, 'nextCheckAt'>>;
}

/** Older checks read in exact mode beyond `limit`, to tell "back again" findings (fixed earlier, matched again). */
export const BACK_AGAIN_WINDOW = 200;
/** The history store's own page bound (platform-core MAX_CHECK_LIST_LIMIT). */
const MAX_HISTORY_READ = 500;

export const DEFAULT_TIMELINE_LIMIT = 30;
export const MAX_TIMELINE_LIMIT = 200;
export const MAX_IDS_PER_ENTRY = 100;
const TARGET_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._:@-]{0,199}$/;

export interface CheckEntry {
  checkId: string;
  checkedAt: string;
  revision: string | null;
  first: boolean;
  counts: { open: number; exploited: number };
  newCount: number;
  fixedCount: number;
  newFindingIds: string[];
  fixedFindingIds: string[];
  quiet: boolean;
  /** Exact mode only. */
  kind?: CheckRecord['kind'];
  escalatedCount?: number;
  escalatedFindingIds?: string[];
  backAgainCount?: number;
  backAgainFindingIds?: string[];
}

/**
 * Exact mode, pure: CheckRecords (any order) to entries, newest first. `complete` = the records reach back to
 * the repository's first check (the oldest is then `first`). A finding new in a check is "back again" when an older
 * record of the window had fixed it.
 */
export function entriesFromRecords(records: readonly CheckRecord[], opts: { limit: number; complete: boolean }): CheckEntry[] {
  const sorted = [...records].sort((a, b) => (a.checkedAt < b.checkedAt ? -1 : a.checkedAt > b.checkedAt ? 1 : a.checkId < b.checkId ? -1 : a.checkId > b.checkId ? 1 : 0));
  const fixedBefore = new Set<string>();
  const out: CheckEntry[] = [];
  const ids = (xs: readonly string[]) => [...new Set(xs)].sort().slice(0, MAX_IDS_PER_ENTRY);
  sorted.forEach((r, i) => {
    const first = opts.complete && i === 0;
    const newIds = first ? [] : [...new Set(r.newFindingIds)];
    const backAgain = newIds.filter((id) => fixedBefore.has(id));
    const fixed = [...new Set(r.fixedFindingIds)];
    const escalated = [...new Set(r.escalatedFindingIds)];
    out.push({
      checkId: r.checkId,
      checkedAt: r.checkedAt,
      revision: r.revision ?? null,
      first,
      counts: { open: r.counts.open, exploited: r.counts.exploited },
      newCount: newIds.length,
      fixedCount: fixed.length,
      newFindingIds: ids(newIds),
      fixedFindingIds: ids(fixed),
      quiet: !first && newIds.length === 0 && fixed.length === 0 && escalated.length === 0,
      kind: r.kind,
      escalatedCount: escalated.length,
      escalatedFindingIds: ids(escalated),
      backAgainCount: backAgain.length,
      backAgainFindingIds: ids(backAgain),
    });
    for (const id of fixed) fixedBefore.add(id);
  });
  return out.reverse().slice(0, Math.max(0, opts.limit));
}

type TimelineFinding = Pick<Finding, 'id' | 'state' | 'fixedAt' | 'updatedAt' | 'createdAt' | 'priority'>;

const closedAtMs = (f: TimelineFinding): number | null =>
  f.state === 'FIXED' ? Date.parse(f.fixedAt ?? f.updatedAt) : f.state === 'NOT_AFFECTED' ? Date.parse(f.updatedAt) : null;

export function openAt(f: TimelineFinding, atMs: number): boolean {
  if (Date.parse(f.createdAt) > atMs) return false;
  const c = closedAtMs(f);
  return c === null || c > atMs;
}

/**
 * Pure: entries newest first. Mirrors apps/web/src/client/report/checks.ts `buildCheckTimeline` (same fixture in
 * both test suites).
 */
export function buildCheckTimeline(findings: readonly TimelineFinding[], checks: readonly { checkId: string; checkedAt: string; revision?: string | null }[]): CheckEntry[] {
  const sorted = [...checks].sort((a, b) => (a.checkedAt < b.checkedAt ? -1 : a.checkedAt > b.checkedAt ? 1 : 0));
  const out: CheckEntry[] = [];
  let prevMs = -Infinity;
  for (const c of sorted) {
    const at = Date.parse(c.checkedAt);
    const opened = findings.filter((f) => {
      const t = Date.parse(f.createdAt);
      return t > prevMs && t <= at;
    });
    const fixed = findings.filter((f) => {
      const t = f.state === 'FIXED' ? closedAtMs(f) : null;
      return t !== null && t > prevMs && t <= at;
    });
    const open = findings.filter((f) => openAt(f, at));
    const ids = (xs: readonly TimelineFinding[]) => xs.map((f) => f.id).sort().slice(0, MAX_IDS_PER_ENTRY);
    const first = prevMs === -Infinity;
    out.push({
      checkId: c.checkId,
      checkedAt: c.checkedAt,
      revision: c.revision ?? null,
      first,
      counts: { open: open.length, exploited: open.filter((f) => f.priority.factors.kev).length },
      newCount: first ? 0 : opened.length,
      fixedCount: fixed.length,
      newFindingIds: first ? [] : ids(opened),
      fixedFindingIds: ids(fixed),
      quiet: !first && opened.length === 0 && fixed.length === 0,
    });
    prevMs = at;
  }
  return out.reverse();
}

async function timeline(ctx: RequestContext, opts: TimelineRouteOptions) {
  const repo = ctx.params['repo'] ?? '';
  if (!TARGET_ID_RE.test(repo)) throw new HttpError(400, 'repo is invalid');
  const limit = intParam(ctx.url, 'limit', DEFAULT_TIMELINE_LIMIT, 1, MAX_TIMELINE_LIMIT);
  const tenantWide = ctx.principal.findingScope.kind === 'tenant';
  const [all, targets] = await Promise.all([
    collectFindings(ctx.deps.findings, ctx.tenant, ctx.principal.findingScope),
    opts.targets ? opts.targets.list(ctx.tenant) : Promise.resolve([] as Target[]),
  ]);
  const findings = all.filter((f) => f.asset.location.targetId === repo);
  const target = targets.find((t) => t.id === repo && t.tenantId === ctx.tenant.tenantId && t.active !== false);
  // Team-scoped principals only learn about repositories they see findings of.
  const ref = target && tenantWide ? target.ref : findings[0]?.targetRef;
  if (ref === undefined) throw new HttpError(404, 'repo not found');

  // WP-124 exact mode. The history is tenant-wide data, like the coverage trend: team-scoped principals get no entries.
  const want = Math.min(MAX_HISTORY_READ, limit + BACK_AGAIN_WINDOW);
  const records = opts.checks && tenantWide ? (await opts.checks.list(ctx.tenant, repo, { limit: want })).filter((r) => r.targetId === repo && r.tenantId === ctx.tenant.tenantId) : [];
  if (records.length) {
    const entries = entriesFromRecords(records, { limit, complete: records.length < want });
    const scheduled = opts.checks?.nextCheckAt ? await opts.checks.nextCheckAt(ctx.tenant, repo) : null;
    return {
      generatedAt: ctx.now(),
      repo: { targetId: repo, ref },
      entries,
      nextCheckAt: scheduled ?? guessNextCheck(entries[0]?.checkedAt, ctx.now(), opts.checkIntervalDays),
      exact: true,
    };
  }

  // One more point than asked, so the oldest returned entry is still compared with its predecessor.
  const history = opts.coverage && tenantWide ? await opts.coverage.trend(ctx.tenant, { targetId: repo, limit: limit + 1 }) : [];
  const checks = history.filter((p) => p.targetId === repo).map((p) => ({ checkId: p.scanId, checkedAt: p.recordedAt }));
  let entries = buildCheckTimeline(findings, checks);
  // The oldest point of a cut history is not the repository's first check: it only anchors the comparison.
  if (history.length > limit) entries = entries.slice(0, limit);
  return {
    generatedAt: ctx.now(),
    repo: { targetId: repo, ref },
    entries,
    nextCheckAt: guessNextCheck(entries[0]?.checkedAt, ctx.now(), opts.checkIntervalDays),
    exact: false,
  };
}

/** Last check plus the daily interval, rolled forward past now (no schedule known). */
function guessNextCheck(last: string | undefined, now: string, checkIntervalDays: number | undefined): string | null {
  const intervalMs = Math.max(1, checkIntervalDays ?? 1) * DAY_MS;
  let next: number | null = last ? Date.parse(last) + intervalMs : null;
  const nowMs = Date.parse(now);
  while (next !== null && next < nowMs) next += intervalMs;
  return next === null ? null : new Date(next).toISOString();
}

export function timelineRoutes(opts: TimelineRouteOptions = {}): Route[] {
  return [{ method: 'GET', path: '/v1/repos/:repo/timeline', permission: 'findings.read', handler: async (ctx) => ({ json: await timeline(ctx, opts) }) }];
}
