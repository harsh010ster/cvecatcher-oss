import {
  ActivityFailure, ApplicationFailure, condition, continueAsNew, getExternalWorkflowHandle, log, ParentClosePolicy, patched,
  proxyActivities, setHandler, startChild,
} from '@temporalio/workflow';
import { encodeAdvisoryCursor, findingId, NON_RETRYABLE, workflowIds } from '@cvecatcher/contracts';
import type { MatchCandidate } from '@cvecatcher/contracts';
import { signals, WORKFLOWS, type DetectInput, type LifecycleInput } from '@cvecatcher/contracts/temporal';
import {
  advisory, DEFAULT_ACTIVITY_OPTIONS, detect, detectPaging, inventory, mapBounded, sortedUnique, type Duration, isAlreadyStarted, workflowNow,
} from './shared.js';
import { DEFAULT_MATCH_PAGE_SIZE, PAGED_MATCH_PATCH, type MatchPage } from './paging.js';
import {
  CHECK_HISTORY_PATCH, checkIdFor, DEFAULT_DAILY_CHECK_HOURS, type CheckedFinding, type CheckHistoryActivities, type RecordCheckInput,
} from './checks.js';
import {
  AFFECTED_TARGETS_PATCH, DELTA_MATCH_PATCH, detectStatus, MAX_PENDING_DELTAS_PER_TARGET, targetsChanged,
  type DeltaMatchPage, type IncrementalDetectActivities,
} from './signals.js';

/**
 * WP-75 activities. A worker that does not register them (older worker, testkit's fake world) answers NotFoundError:
 * not retried, and the workflow falls back to the pre-WP-75 behaviour (every target / the whole target).
 */
const incremental = proxyActivities<IncrementalDetectActivities>({
  ...DEFAULT_ACTIVITY_OPTIONS,
  retry: { ...DEFAULT_ACTIVITY_OPTIONS.retry, nonRetryableErrorTypes: [...NON_RETRYABLE, 'NotFoundError'] },
});

/**
 * RecordCheck. A worker without it answers NotFoundError (not retried); the daemon then goes on without a record.
 * Bounded retries: a check record must never hold the daemon up for long.
 */
const checks = proxyActivities<CheckHistoryActivities>({
  ...DEFAULT_ACTIVITY_OPTIONS,
  startToCloseTimeout: '10 minutes',
  retry: { ...DEFAULT_ACTIVITY_OPTIONS.retry, maximumAttempts: 5, nonRetryableErrorTypes: [...NON_RETRYABLE, 'NotFoundError'] },
});

/** Optional knobs on top of the contract input. */
export interface DetectOptions {
  /** Wait between rounds when caught up (cut short by a targetsChanged signal). Default 1 hour. */
  pollInterval?: Duration;
  /** Advisories per listAdvisoriesModifiedSince page. Default 200. */
  advisoryPageSize?: number;
  /** Candidates processed in parallel. Default 8. */
  concurrency?: number;
  /** Candidates per matchTargetPage result (keeps activity payloads small). Default 100. */
  matchPageSize?: number;
  /** Return after the first caught-up round instead of polling (Schedule-driven runs, tests). */
  once?: boolean;
  /** Counters carried over continueAsNew. */
  stats?: { rounds: number; candidates: number };
  /**
   * WP-75, carried over continueAsNew: targets to match only through these InventoryDelta ids (targetId -> delta ids).
   * A target also in `targetIds` is matched in full instead.
   */
  pendingDeltas?: Record<string, string[]>;
  /** Hours between daily re-matches of every target. Default 24. */
  dailyCheckHours?: number;
  /** WP-124, carried over continueAsNew: when the last daily re-match of every target started. */
  lastDailyCheckAt?: string;
}

export interface DetectResult {
  advisoryCursor: string | null;
  rounds: number;
  candidates: number;
}

const DEFAULTS = { pollInterval: '1 hour' as Duration, advisoryPageSize: 200, concurrency: 8, matchPageSize: DEFAULT_MATCH_PAGE_SIZE };

/**
 * Per-tenant detect loop (id workflowIds.detect(tenantId), task queue vc-detect), unattended:
 *   1. targets named in the input or a targetsChanged signal are re-matched against all advisories; when the signal
 *      names an InventoryDelta (`deltas`), only that delta's added/changed assets are (WP-75, patch wp75-delta-match);
 *   2. advisories modified since the cursor (keyset (modified,id)) are matched against the targets whose latest SBOM
 *      uses one of their packages, targetsAffectedBy (WP-75, patch wp75-affected-targets; before: every target);
 *   3. per candidate: resolveOwner -> scoreCandidate -> signal-with-start findingLifecycleWorkflow
 *      (id workflowIds.lifecycle(findingId(tenant, advisory, asset, team))).
 * A brand-new daemon (null cursor, no stats) reads the advisory head cursor FIRST, then matches every target
 * against all advisories, then continues from the head: the historical corpus is covered by the full match
 * instead of being walked page by page (dogfood: 277k advisories = ~1,400 rounds). Reading the head first
 * means advisories written during the full match are picked up by the next round, never skipped.
 * The advisory cursor and the pending targets live in workflow state and are carried over with continueAsNew
 * after every round, so history stays small.
 *
 * WP-124 (patch wp124-check-history): every target matched in step 1 gets one CheckRecord (recordCheck): kind 'scan'
 * for targets that came from inventory (or the first full match), 'daily-match' for the daily re-match: once every
 * `dailyCheckHours` (default 24) every target is re-matched against all advisories, so quiet days are recorded too and
 * the daily-check e-mail rules apply. Advisory rounds (step 2) record nothing: their findings show up as "new" in the
 * next check of the target.
 */
export async function detectWorkflow(input: DetectInput & DetectOptions): Promise<DetectResult> {
  const opts = { ...DEFAULTS, ...stripUndefined(input) };
  let cursor = input.advisoryCursor;
  const pending = new Set<string>(input.targetIds);
  const stats = { rounds: input.stats?.rounds ?? 0, candidates: input.stats?.candidates ?? 0 };
  // Which pending targets were asked for in full, and the deltas of the others. Pure state (no commands), so
  // the handler stays replay-compatible; step 1 consults it only under patched(DELTA_MATCH_PATCH).
  const full = new Set<string>(input.targetIds);
  const deltas = new Map<string, Set<string>>();
  for (const [targetId, ids] of Object.entries(input.pendingDeltas ?? {})) {
    pending.add(targetId);
    if (!full.has(targetId)) deltas.set(targetId, new Set(ids));
  }

  setHandler(targetsChanged, (s) => {
    for (const id of s.targetIds) {
      pending.add(id);
      const deltaId = s.deltas?.[id];
      if (!deltaId || full.has(id)) {
        full.add(id);
        deltas.delete(id);
        continue;
      }
      const set = deltas.get(id) ?? new Set<string>();
      set.add(deltaId);
      if (set.size > MAX_PENDING_DELTAS_PER_TARGET) {
        full.add(id);
        deltas.delete(id);
      } else deltas.set(id, set);
    }
  });
  setHandler(detectStatus, () => ({ advisoryCursor: cursor, pendingTargetIds: sortedUnique([...pending]), ...stats }));

  if (cursor === null && !input.stats) {
    cursor = (await advisory.advisoryHeadCursor()) ?? null;
    for (const t of await inventory.listTargets(input.tenantId, [])) {
      pending.add(t.id);
      full.add(t.id);
      deltas.delete(t.id);
    }
  }

  // The daily re-match. Targets already pending (inventory changed them) are scans; the rest daily matches.
  const recordChecks = patched(CHECK_HISTORY_PATCH);
  let lastDailyCheckAt = input.lastDailyCheckAt;
  const daily = new Set<string>();
  if (recordChecks) {
    const nowIso = workflowNow();
    const now = Date.parse(nowIso);
    const dailyMs = Math.max(1, input.dailyCheckHours ?? DEFAULT_DAILY_CHECK_HOURS) * 3_600_000;
    if (lastDailyCheckAt === undefined) lastDailyCheckAt = nowIso; // first daily check one interval from now
    else if (now - Date.parse(lastDailyCheckAt) >= dailyMs) {
      lastDailyCheckAt = nowIso;
      for (const t of await inventory.listTargets(input.tenantId, [])) {
        if (pending.has(t.id)) continue;
        daily.add(t.id);
        pending.add(t.id);
        full.add(t.id);
      }
    }
  }

  // 1. changed targets against every advisory: only what their delta added or changed, else everything
  if (pending.size) {
    const batch = sortedUnique([...pending]);
    const batchDeltas = new Map([...deltas].filter(([id]) => !full.has(id)).map(([id, set]) => [id, sortedUnique([...set])] as const));
    pending.clear();
    full.clear();
    deltas.clear();
    // Histories from before WP-75 (or with no delta in this batch) take the full path for every target.
    const useDeltas = batchDeltas.size > 0 && patched(DELTA_MATCH_PATCH);
    for (const targetId of batch) {
      const ids = useDeltas ? batchDeltas.get(targetId) : undefined;
      const r = ids ? await matchDeltaAndProcess(input.tenantId, targetId, ids, opts) : await matchAndProcess(input.tenantId, targetId, 'all', opts);
      stats.candidates += r.matched.length;
      if (recordChecks) {
        const checkedAt = workflowNow();
        const kind = daily.has(targetId) ? 'daily-match' : 'scan';
        await recordCheck(input.tenantId, {
          targetId, checkId: checkIdFor(targetId, checkedAt, kind), checkedAt, kind, scope: r.scope, matched: r.matched,
          ...(r.scope === 'delta' && ids ? { deltaIds: ids } : {}),
        });
      }
    }
  }

  // 2. advisories modified since the cursor, against the targets that use their packages (WP-75; before: every target)
  const page = await advisory.listAdvisoriesModifiedSince(cursor ?? '', opts.advisoryPageSize);
  const last = page.advisories.at(-1);
  if (last) {
    const ids = sortedUnique(page.advisories.map((a) => a.id));
    const targetIds = patched(AFFECTED_TARGETS_PATCH) ? await affectedTargets(input.tenantId, ids) : null;
    const targets = targetIds ?? (await inventory.listTargets(input.tenantId, [])).map((t) => t.id);
    for (const targetId of sortedUnique(targets)) {
      stats.candidates += (await matchAndProcess(input.tenantId, targetId, ids, opts)).matched.length;
    }
    cursor = encodeAdvisoryCursor(last.modified, last.id);
  }
  stats.rounds++;

  const caughtUp = page.advisories.length < opts.advisoryPageSize;
  if (caughtUp && !pending.size) {
    if (opts.once) return { advisoryCursor: cursor, ...stats };
    await condition(() => pending.size > 0, opts.pollInterval);
  }
  // One round per run keeps history bounded regardless of how many candidates a round produced.
  const carryDeltas = Object.fromEntries([...deltas].filter(([id]) => !full.has(id)).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)).map(([id, set]) => [id, sortedUnique([...set])]));
  return continueAsNew<typeof detectWorkflow>({
    ...input, targetIds: sortedUnique([...pending].filter((id) => !(id in carryDeltas))), advisoryCursor: cursor, stats,
    ...(Object.keys(carryDeltas).length ? { pendingDeltas: carryDeltas } : { pendingDeltas: undefined }),
    ...(lastDailyCheckAt !== undefined ? { lastDailyCheckAt } : {}),
  });
}

/** One CheckRecord. Never fails the daemon: a check that cannot be recorded is logged and skipped. */
async function recordCheck(tenantId: string, input: RecordCheckInput): Promise<void> {
  try {
    await checks.recordCheck(tenantId, input);
  } catch (err) {
    log.warn('check not recorded', { target_id: input.targetId, kind: input.kind, error: err instanceof Error ? err.name : 'Error', not_registered: isNotRegistered(err) });
  }
}

/** What matching one target produced: the findings matched, and whether that was the whole target or a delta. */
interface TargetMatch {
  matched: CheckedFinding[];
  scope: 'full' | 'delta';
}

/** targetsAffectedBy, or null (= every target) when the worker does not provide it. */
async function affectedTargets(tenantId: string, advisoryIds: string[]): Promise<string[] | null> {
  try {
    return await incremental.targetsAffectedBy(tenantId, advisoryIds);
  } catch (err) {
    if (isNotRegistered(err)) return null;
    throw err;
  }
}

/** Matches only the deltas' added/changed assets (paged like matchAndProcess); the whole target if the worker cannot. */
async function matchDeltaAndProcess(tenantId: string, targetId: string, deltaIds: string[], opts: { concurrency: number; matchPageSize: number }): Promise<TargetMatch> {
  const matched: CheckedFinding[] = [];
  let scope: TargetMatch['scope'] = 'delta';
  let after: string | null = null;
  do {
    let page: DeltaMatchPage;
    try {
      page = await incremental.matchDeltaPage(tenantId, targetId, deltaIds, { after, size: opts.matchPageSize });
    } catch (err) {
      if (after === null && isNotRegistered(err)) return matchAndProcess(tenantId, targetId, 'all', opts);
      throw err;
    }
    if (page.scope === 'full') scope = 'full';
    matched.push(...(await processCandidates(tenantId, page.candidates, opts.concurrency)));
    after = page.next;
  } while (after !== null);
  return { matched, scope };
}

/** The activity is not registered on the worker that picked it up (Temporal's NotFoundError). */
function isNotRegistered(err: unknown): boolean {
  return err instanceof ActivityFailure && err.cause instanceof ApplicationFailure && err.cause.type === 'NotFoundError';
}

/**
 * Matches one target and processes its candidates page by page (one matchTarget result reached ~800 KB on
 * large repos). Histories from before the change replay the single-result path (patched()).
 */
async function matchAndProcess(tenantId: string, targetId: string, advisoryIds: string[] | 'all', opts: { concurrency: number; matchPageSize: number }): Promise<TargetMatch> {
  if (!patched(PAGED_MATCH_PATCH)) return { matched: await processCandidates(tenantId, await detect.matchTarget(tenantId, targetId, advisoryIds), opts.concurrency), scope: 'full' };
  const matched: CheckedFinding[] = [];
  let after: string | null = null;
  do {
    const page: MatchPage = await detectPaging.matchTargetPage(tenantId, targetId, advisoryIds, { after, size: opts.matchPageSize });
    matched.push(...(await processCandidates(tenantId, page.candidates, opts.concurrency)));
    after = page.next;
  } while (after !== null);
  return { matched, scope: 'full' };
}

/**
 * Dedupes by (advisory, asset), resolves owner + priority and signal-with-starts each lifecycle. Returns the findings
 * processed (id, exploited, EPSS), in candidate order: the check record's input.
 */
async function processCandidates(tenantId: string, candidates: MatchCandidate[], concurrency: number): Promise<CheckedFinding[]> {
  const byKey = new Map<string, MatchCandidate>();
  for (const c of candidates) {
    const key = `${c.advisoryId}\u0000${c.asset.id}`;
    const prev = byKey.get(key);
    if (!prev || c.affectedIndex < prev.affectedIndex) byKey.set(key, c);
  }
  const unique = [...byKey.entries()].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)).map(([, c]) => c);
  return mapBounded(unique, concurrency, async (candidate): Promise<CheckedFinding> => {
    const owner = await detect.resolveOwner(tenantId, candidate.asset, candidate.asset.location.targetId);
    const priority = await detect.scoreCandidate(tenantId, candidate);
    const fid = findingId(tenantId, candidate.advisoryId, candidate.asset.id, owner.teamId);
    await signalWithStartLifecycle({ tenantId, findingId: fid, candidate, owner, priority });
    return {
      findingId: fid,
      exploited: priority.factors.kev || priority.factors.malicious,
      ...(typeof priority.factors.epss === 'number' ? { epss: priority.factors.epss } : {}),
    };
  });
}

/**
 * Workflow code has no signalWithStart: signal `reobserved` to the running lifecycle; if none is running, start it
 * (abandoned, same task queue) with the candidate; if a concurrent start won the race, signal again.
 */
export async function signalWithStartLifecycle(input: LifecycleInput): Promise<'signalled' | 'started'> {
  const workflowId = workflowIds.lifecycle(input.findingId);
  try {
    await getExternalWorkflowHandle(workflowId).signal(signals.reobserved, { priority: input.priority });
    return 'signalled';
  } catch {
    // not running: start below
  }
  try {
    await startChild(WORKFLOWS.lifecycle, { workflowId, args: [input], parentClosePolicy: ParentClosePolicy.ABANDON });
    return 'started';
  } catch (err) {
    if (!isAlreadyStarted(err)) throw err;
    await getExternalWorkflowHandle(workflowId).signal(signals.reobserved, { priority: input.priority });
    return 'signalled';
  }
}

function stripUndefined<T extends object>(o: T): Partial<T> {
  return Object.fromEntries(Object.entries(o).filter(([, v]) => v !== undefined)) as Partial<T>;
}
