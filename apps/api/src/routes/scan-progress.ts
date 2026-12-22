/**
 * GET /v1/scan-progress?targets=<id>,<id> — where each repository's scan is, for the scan tracker.
 *
 * Reads @cvecatcher/inventory's ScanProgressStore (written by the worker: fetching, reading N of M dependency files,
 * matching P packages; detect marks done; a failed scan carries its plain reason). Real counts only, never a made-up
 * percentage. A target without a row is `unknown` (scan started before WP-128, or the store is not wired).
 *
 * The match stage runs in the tenant's detect loop, which records no failure: a scan "matching" for longer than its
 * budget (scanBudget(packages).matchMs) is shown as failed with "Matching ... took too long" instead of forever.
 *
 * Mounted in server.ts ROUTES; the store is ApiDeps.scanProgress (RepoRouteDeps).
 */
import { scanBudget, ScanStageTimeoutError, type ScanProgressRecord, type ScanProgressStore } from '@cvecatcher/inventory';
import type { ApiDeps } from '../deps.js';
import type { RequestContext, Route } from '../router.js';
import { apiError } from './connections.js';
import { REPOS_READ } from './repos.js';

/** What the route reads from ApiDeps (RepoRouteDeps.scanProgress). */
export type ScanProgressRouteDeps = Pick<ApiDeps, 'scanProgress'>;

/** The web tracker's stages (apps/web ScanStage) plus `failed`. `reading` is shown as the fetching step. */
export type ScanProgressStageView = 'queued' | 'fetching' | 'matching' | 'writing' | 'done' | 'failed' | 'unknown';

export interface ScanProgressView {
  targetId: string;
  stage: ScanProgressStageView;
  /** One line for the current step, e.g. "Reading 312 of 901 dependency files", "Matching 12,000 packages". */
  detail: string | null;
  /** Dependency files read / to read (fetching step), when known. */
  done: number | null;
  total: number | null;
  packages: number | null;
  /** Dependency files left out as test fixtures (coverage note). */
  skippedFixtures: number | null;
  /** failed: the plain reason. */
  reason: string | null;
  /**
   * Failed: a stable cause code (too_many_files, took_too_long, github_access_lost, repo_not_found,
   * rate_limited, internal, ...) when the worker stored one (WP-141 adds it to the record); null otherwise. The web
   * app shows its own plain sentence per code and falls back to `reason`.
   */
  cause: string | null;
  updatedAt: string | null;
}

const CAUSE = /^[a-z][a-z0-9_]{0,40}$/;
/** The record's cause code, if it carries a well-formed one (the field arrives with WP-141). */
function causeOf(r: ScanProgressRecord): string | null {
  const c = (r as ScanProgressRecord & { cause?: unknown }).cause;
  return typeof c === 'string' && CAUSE.test(c) ? c : null;
}

export const MAX_TARGETS_PER_REQUEST = 100;
const TARGET_ID = /^(repo|upload)-[0-9a-f]{12}$/;
const fmt = (n: number) => n.toLocaleString('en-US');
const plural = (n: number, one: string, many: string) => `${fmt(n)} ${n === 1 ? one : many}`;

/** The tracker line for a record. Pure. */
export function scanDetail(r: ScanProgressRecord): string | null {
  switch (r.stage) {
    case 'queued': return 'Waiting for a free scanner';
    case 'fetching': return 'Fetching the dependency files';
    case 'reading':
      return r.total !== undefined
        ? `Reading ${fmt(Math.min(r.done ?? 0, r.total))} of ${plural(r.total, 'dependency file', 'dependency files')}`
        : 'Reading the dependency files';
    case 'matching': return r.packages !== undefined ? `Matching ${plural(r.packages, 'package', 'packages')}` : 'Matching packages';
    case 'done': return r.packages !== undefined ? `Checked ${plural(r.packages, 'package', 'packages')}` : null;
    case 'failed': return r.reason ?? null;
  }
}

/** A stored record as the tracker sees it at `now` (stale matching becomes failed). Pure. */
export function scanProgressView(targetId: string, r: ScanProgressRecord | undefined, now: Date): ScanProgressView {
  const empty: ScanProgressView = { targetId, stage: 'unknown', detail: null, done: null, total: null, packages: null, skippedFixtures: null, reason: null, cause: null, updatedAt: null };
  if (!r) return empty;
  let rec = r;
  if (r.stage === 'matching') {
    const budget = scanBudget({ packages: r.packages ?? 0 }).matchMs;
    if (now.getTime() - Date.parse(r.updatedAt) > budget) rec = { ...r, stage: 'failed', reason: new ScanStageTimeoutError('match', budget).message };
  }
  const stage: ScanProgressStageView = rec.stage === 'reading' ? 'fetching' : rec.stage;
  return {
    targetId, stage, detail: scanDetail(rec),
    done: rec.stage === 'reading' ? rec.done ?? null : null,
    total: rec.stage === 'reading' ? rec.total ?? null : null,
    packages: rec.packages ?? null,
    skippedFixtures: rec.skippedFixtures ?? null,
    reason: rec.stage === 'failed' ? rec.reason ?? null : null,
    cause: rec.stage === 'failed' ? (rec === r ? causeOf(r) : 'took_too_long') : null,
    updatedAt: rec.updatedAt,
  };
}

/** `?targets=a,b` (or repeated `targets=`): distinct, valid ids, at most MAX_TARGETS_PER_REQUEST. */
export function parseTargets(url: URL): string[] {
  const ids = [...new Set(url.searchParams.getAll('targets').flatMap((v) => v.split(',')).map((s) => s.trim()).filter(Boolean))];
  if (!ids.length) throw apiError(400, 'invalid_request', 'targets is required (comma-separated repository ids)');
  if (ids.length > MAX_TARGETS_PER_REQUEST) throw apiError(400, 'invalid_request', `at most ${MAX_TARGETS_PER_REQUEST} targets per request`);
  const bad = ids.find((id) => !TARGET_ID.test(id));
  if (bad !== undefined) throw apiError(400, 'invalid_request', 'targets contains an invalid repository id');
  return ids.sort();
}

const store = (ctx: RequestContext): ScanProgressStore | undefined => (ctx.deps as ApiDeps).scanProgress;

export const scanProgressRoutes: Route[] = [
  {
    method: 'GET',
    path: '/v1/scan-progress',
    permission: REPOS_READ,
    async handler(ctx) {
      const ids = parseTargets(ctx.url);
      const s = store(ctx);
      // Not wired: every scan is `unknown` (the tracker then shows "in progress" without claiming a step).
      const rows = s ? await s.list(ctx.tenant, ids) : [];
      const byId = new Map(rows.map((r) => [r.targetId, r]));
      const now = new Date(ctx.now());
      return { json: { items: ids.map((id) => scanProgressView(id, byId.get(id), now)) } };
    },
  },
];

/** Alias in the routes-module convention. */
export const routes: Route[] = scanProgressRoutes;
