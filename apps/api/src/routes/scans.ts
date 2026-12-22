/**
 * Why a scan stopped, and "retry now".
 *
 *   GET  /v1/scans?targets=<id>,<id>   the WP-128 scan tracker view of each repository plus, for a failed scan, a stable
 *                                      `cause` code (@cvecatcher/inventory SCAN_FAILURE_CAUSES: too_many_files,
 *                                      took_too_long, stopped_responding, github_access_lost, repo_not_found,
 *                                      rate_limited, internal), the plain sentence (`reason`), whether the person must
 *                                      change something on GitHub first (`needsAction`) and whether "retry now" is
 *                                      allowed now (`retry`).
 *   POST /v1/scans/:targetId/retry     starts the repository's scan now (202). Refused while a scan of it runs (409
 *                                      scan_running) and within RETRY_COOLDOWN_MS of the last update (429
 *                                      retry_too_soon). Records who pressed it for the "scan done" e-mail.
 *
 * The cause is derived from the stored sentence (scan_progress.reason), so rows from before WP-141 get a code too.
 * Mounted by the hosted composition (apps/api/src/hosted/compose.ts) on the deps the repo routes already use.
 */
import { NEEDS_ACTION_CAUSES, scanFailureCause, type ScanFailureCause, type ScanProgressRecord } from '@cvecatcher/inventory';
import { HttpError } from '../http.js';
import type { RequestContext, Route } from '../router.js';
import type { ApiDeps } from '../deps.js';
import { recordScanRequests, REPOS_READ, REPOS_WRITE } from './repos.js';
import { parseTargets, scanProgressView, type ScanProgressView } from './scan-progress.js';

/** A scan in a running stage that has not moved for this long is considered stopped (retry allowed). */
export const STALE_RUNNING_MS = 15 * 60_000;
/** At most one retry per repository in this window. */
export const RETRY_COOLDOWN_MS = 2 * 60_000;
/** A scan that stopped can be started again almost at once: a short pause only against double clicks. */
export const FAILED_RETRY_COOLDOWN_MS = 10_000;

export interface ScanStatusView extends ScanProgressView {
  /** failed only: the stable cause code. */
  cause: ScanFailureCause | null;
  /** failed only: true when a retry cannot help until the person changes something on GitHub. */
  needsAction: boolean;
  retry: { allowed: boolean; reason: 'scan_running' | 'retry_too_soon' | null; retryAfterSeconds: number | null };
}

const RUNNING = new Set(['queued', 'fetching', 'reading', 'matching']);

/** Whether "retry now" is allowed for a stored record at `now`. Pure. */
export function retryState(r: ScanProgressRecord | undefined, now: Date): ScanStatusView['retry'] {
  if (!r) return { allowed: true, reason: null, retryAfterSeconds: null };
  const age = now.getTime() - Date.parse(r.updatedAt);
  if (RUNNING.has(r.stage) && age < STALE_RUNNING_MS) return { allowed: false, reason: 'scan_running', retryAfterSeconds: null };
  const cooldown = r.stage === 'failed' ? FAILED_RETRY_COOLDOWN_MS : RETRY_COOLDOWN_MS;
  if (age < cooldown) return { allowed: false, reason: 'retry_too_soon', retryAfterSeconds: Math.ceil((cooldown - age) / 1000) };
  return { allowed: true, reason: null, retryAfterSeconds: null };
}

/** The status of one repository's scan at `now`. Pure. */
export function scanStatusView(targetId: string, r: ScanProgressRecord | undefined, now: Date): ScanStatusView {
  const base = scanProgressView(targetId, r, now);
  const cause = base.stage === 'failed' ? scanFailureCause(base.reason) : null;
  return { ...base, cause, needsAction: cause !== null && NEEDS_ACTION_CAUSES.has(cause), retry: retryState(r, now) };
}

const deps = (ctx: RequestContext) => ctx.deps as ApiDeps;
const TARGET_ID = /^(repo|upload)-[0-9a-f]{12}$/;

export function scanRoutes(): Route[] {
  return [
    {
      method: 'GET',
      path: '/v1/scans',
      permission: REPOS_READ,
      async handler(ctx) {
        const ids = parseTargets(ctx.url);
        const store = deps(ctx).scanProgress;
        const rows = store ? await store.list(ctx.tenant, ids) : [];
        const byId = new Map(rows.map((r) => [r.targetId, r]));
        const now = new Date(ctx.now());
        return { json: { items: ids.map((id) => scanStatusView(id, byId.get(id), now)) } };
      },
    },
    {
      method: 'POST',
      path: '/v1/scans/:targetId/retry',
      permission: REPOS_WRITE,
      async handler(ctx) {
        const targetId = ctx.params['targetId'] ?? '';
        if (!TARGET_ID.test(targetId)) throw new HttpError(404, 'repository not found', { code: 'not_found' });
        const d = deps(ctx);
        if (!d.repoTargets || !d.scans) throw new HttpError(503, 'scans are not configured', { code: 'not_configured' });
        const target = await d.repoTargets.get(ctx.tenant, targetId);
        if (!target) throw new HttpError(404, 'repository not found', { code: 'not_found' });
        const [current] = d.scanProgress ? await d.scanProgress.list(ctx.tenant, [targetId]) : [];
        const now = new Date(ctx.now());
        const state = retryState(current, now);
        if (state.reason === 'scan_running') throw new HttpError(409, 'This repository is being scanned right now.', { code: 'scan_running' });
        if (state.reason === 'retry_too_soon') {
          throw new HttpError(429, 'Please wait a moment before retrying this scan.', { code: 'retry_too_soon', retryAfterSeconds: state.retryAfterSeconds });
        }
        const askedAt = ctx.now();
        const status = await d.scans.startScan(ctx.tenant, [targetId]);
        if (status === 'already_started') throw new HttpError(409, 'This repository is being scanned right now.', { code: 'scan_running' });
        try {
          await d.scanProgress?.put(ctx.tenant, { targetId, stage: 'queued', updatedAt: ctx.now() });
        } catch (e) {
          ctx.logger.warn('scan progress not stored', { error: e instanceof Error ? e.name : 'unknown' });
        }
        // The person who pressed "Try again" gets the "scan done" e-mail when this scan finishes.
        await recordScanRequests(ctx, [targetId], 'retry', askedAt);
        await ctx.audit('repo.scan-retried', { type: 'target', id: targetId }, { previousCause: current?.stage === 'failed' ? scanFailureCause(current.reason) : null });
        return { status: 202, json: { targetId, status: 'started' } };
      },
    },
  ];
}
