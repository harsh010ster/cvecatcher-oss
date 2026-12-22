/**
 * packageWatchWorkflow (WP-77, contracts v0.7): the tenant's single package-watch daemon
 * (id workflowIds.packageWatch(tenantId), task queue vc-watch). Watch packages, not findings:
 *
 *   rounds, each one batch of up to `concurrency` packages:
 *     1. event packages first: packagesReleased signals (registry webhooks, new AFFECTED findings) fill a deduplicated,
 *        sorted backlog;
 *     2. then the periodic sweep (default every 24 h) over watchedPackages (distinct packages of AFFECTED findings);
 *   per package: checkPackageFixes = ONE registry lookup, then the fix for every AFFECTED finding on it;
 *   per finding with a fix: classifyReleaseRisk -> AFFECTED -> FIX_AVAILABLE -> audit -> notify (as fixWatchWorkflow)
 *     -> start the finding's lifecycle with LifecycleInput.fix (when the tenant holds Fix) so remediation runs.
 *   idle: durable timer until the next sweep, cut short by packagesReleased.
 *   continueAsNew after `continueAsNewAfter` package checks (or when Temporal suggests it), carrying the backlog.
 *
 * A finding without a fix holds no workflow at all: it is a Postgres row the daemon finds through watchedPackages.
 * Deterministic: imports only @temporalio/workflow and @cvecatcher/contracts. All I/O is in activities.
 */
import {
  allHandlersFinished,
  condition,
  continueAsNew,
  getExternalWorkflowHandle,
  log,
  ParentClosePolicy,
  patched,
  proxyActivities,
  setHandler,
  startChild,
  workflowInfo,
  type RetryPolicy,
} from '@temporalio/workflow';
import { ECOSYSTEMS, NON_RETRYABLE, workflowIds } from '@cvecatcher/contracts';
import type { Ecosystem, Finding, FixCandidate, MatchCandidate, Product, ReleaseRisk } from '@cvecatcher/contracts';
import {
  signals,
  TASK_QUEUES,
  WORKFLOWS,
  type LifecycleInput,
  type NotifyActivities,
  type PackagesReleasedSignal,
  type PlatformActivities,
  type WatchActivities,
  type WatchedPackage,
} from '@cvecatcher/contracts/temporal';
import {
  DEFAULT_FIX_BATCH_LIMIT,
  DEFAULT_PACKAGE_CHECKS_PER_RUN,
  DEFAULT_PACKAGE_CONCURRENCY,
  DEFAULT_SWEEP_INTERVAL_HOURS,
  emptyTotals,
  ENTITLEMENT_TTL_MS,
  FREE_FIX_ADVICE_PATCH,
  packageKey,
  packageWatchStatusQuery,
  sortPackages,
  type HandoverResult,
  type PackageWatchHandoverActivities,
  type PackageWatchStatus,
  type PackageWatchWorkflowInput,
} from './package-watch-status.js';

export * from './package-watch-status.js';


const RETRY: RetryPolicy = {
  initialInterval: '30 seconds',
  backoffCoefficient: 2,
  maximumInterval: '30 minutes',
  nonRetryableErrorTypes: [...NON_RETRYABLE],
};

/**
 * Registry lookups: retried with backoff, but bounded: a package that keeps failing must not hold a concurrency slot
 * forever. It is checked again by the next sweep (or the next release event).
 */
const registry = proxyActivities<Required<Pick<WatchActivities, 'checkPackageFixes' | 'watchedPackages'>>>({
  startToCloseTimeout: '15 minutes',
  retry: { ...RETRY, maximumAttempts: 6 },
});
const watch = proxyActivities<Pick<WatchActivities, 'classifyReleaseRisk'>>({ startToCloseTimeout: '5 minutes', retry: RETRY });
const platform = proxyActivities<PlatformActivities>({ startToCloseTimeout: '1 minute', retry: { ...RETRY, maximumAttempts: 10 } });
const notify = proxyActivities<NotifyActivities>({ startToCloseTimeout: '2 minutes', retry: { ...RETRY, maximumAttempts: 10 } });
const handover = proxyActivities<PackageWatchHandoverActivities>({ startToCloseTimeout: '1 hour', retry: { ...RETRY, maximumAttempts: 5 } });

const ACTOR = { type: 'system' as const, ref: 'packageWatchWorkflow' };

function workflowNow(): string {
  return new Date().toISOString(); // workflow clock: deterministic on replay, time-skipped in tests
}

function positive(n: number | undefined, fallback: number, max = Number.MAX_SAFE_INTEGER): number {
  return typeof n === 'number' && Number.isFinite(n) && n > 0 ? Math.min(n, max) : fallback;
}

function isEcosystem(v: unknown): v is Ecosystem {
  return typeof v === 'string' && (ECOSYSTEMS as readonly string[]).includes(v);
}

export async function packageWatchWorkflow(input: PackageWatchWorkflowInput): Promise<never> {
  const { tenantId } = input;
  const sweepMs = Math.round(positive(input.sweepIntervalHours, DEFAULT_SWEEP_INTERVAL_HOURS, 24 * 30) * 3600 * 1000);
  const concurrency = Math.floor(positive(input.concurrency, DEFAULT_PACKAGE_CONCURRENCY, 64));
  const canAfter = Math.floor(positive(input.continueAsNewAfter, DEFAULT_PACKAGE_CHECKS_PER_RUN));
  const fixBatchLimit = Math.floor(positive(input.fixBatchLimit, DEFAULT_FIX_BATCH_LIMIT));

  /** Event-driven packages (deduplicated by key; consumed in sorted order). */
  const backlog = new Map<string, WatchedPackage>();
  /** Remaining packages of the running sweep, sorted. */
  let sweepQueue: WatchedPackage[] = [];
  /** Packages already checked since the current sweep started (an event check makes the sweep skip it). */
  let checkedThisSweep = new Set<string>();
  let lastSweepAt: string | null = input.lastSweepAt ?? null;
  const entitlement = new Map<Product, { ok: boolean; at: number }>();

  const status: PackageWatchStatus = {
    phase: 'starting',
    backlog: 0,
    sweepRemaining: 0,
    lastSweepAt,
    lastCheckedAt: null,
    checksThisRun: 0,
    totals: { ...emptyTotals(), ...input.totalsBefore },
  };
  const sync = () => {
    status.backlog = backlog.size;
    status.sweepRemaining = sweepQueue.length;
    status.lastSweepAt = lastSweepAt;
  };

  const enqueue = (ps: readonly Partial<WatchedPackage>[]) => {
    for (const p of ps) {
      if (!isEcosystem(p.ecosystem) || typeof p.packageName !== 'string' || !p.packageName || p.packageName.length > 512) continue;
      const pkg = { ecosystem: p.ecosystem, packageName: p.packageName };
      backlog.set(packageKey(pkg), pkg);
    }
    sync();
  };

  // Handlers first, so signals delivered with the first workflow task are never dropped.
  setHandler(packageWatchStatusQuery, () => status);
  setHandler(signals.packagesReleased, (s: PackagesReleasedSignal) => {
    status.totals.releaseSignals++;
    enqueue(Array.isArray(s?.packages) ? s.packages : []);
  });
  enqueue(input.pending ?? []);

  for (;;) {
    // ---- bound history; carry the backlog and the unchecked rest of the sweep
    if (status.checksThisRun >= canAfter || workflowInfo().continueAsNewSuggested) {
      await condition(allHandlersFinished);
      const next: PackageWatchWorkflowInput = {
        ...input,
        pending: sortPackages([...backlog.values(), ...sweepQueue.filter((p) => !backlog.has(packageKey(p)))]),
        totalsBefore: status.totals,
      };
      if (lastSweepAt) next.lastSweepAt = lastSweepAt;
      else delete next.lastSweepAt;
      log.info('package-watch continuing as new', { pending: next.pending?.length ?? 0, checks: status.totals.checks });
      return await continueAsNew<typeof packageWatchWorkflow>(next);
    }

    const nowMs = Date.now(); // workflow clock
    const sweepDue = lastSweepAt === null || nowMs - Date.parse(lastSweepAt) >= sweepMs;
    if (backlog.size === 0 && sweepQueue.length === 0 && !sweepDue) {
      status.phase = 'idle';
      const waitMs = Math.max(1000, Date.parse(lastSweepAt!) + sweepMs - nowMs);
      await condition(() => backlog.size > 0, waitMs);
      continue;
    }

    if (!patched(FREE_FIX_ADVICE_PATCH) && !(await entitled('watch'))) {
      // No Watch (before WP-124): nothing is checked. Drop the work and look again at the next sweep time (or the next event).
      status.phase = 'not_entitled';
      backlog.clear();
      sweepQueue = [];
      lastSweepAt = workflowNow();
      sync();
      continue;
    }

    if (sweepDue && sweepQueue.length === 0 && backlog.size === 0) {
      lastSweepAt = workflowNow();
      sweepQueue = sortPackages(await registry.watchedPackages(tenantId));
      checkedThisSweep = new Set();
      status.totals.sweeps++;
      sync();
      log.info('package-watch sweep started', { packages: sweepQueue.length });
      continue;
    }

    // ---- one round: event packages first, then the sweep
    const batch: WatchedPackage[] = [];
    for (const [key, pkg] of [...backlog.entries()].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))) {
      if (batch.length >= concurrency) break;
      backlog.delete(key);
      batch.push(pkg);
    }
    while (batch.length < concurrency && sweepQueue.length > 0) {
      const pkg = sweepQueue.shift()!;
      if (checkedThisSweep.has(packageKey(pkg))) continue;
      batch.push(pkg);
    }
    sync();
    if (batch.length === 0) continue;
    status.phase = 'checking';
    await Promise.all(batch.map((pkg) => checkPackage(pkg)));
    sync();
  }

  // ------------------------------------------------------------ helpers
  async function entitled(product: Product): Promise<boolean> {
    const now = Date.now();
    const cached = entitlement.get(product);
    if (cached && now - cached.at < ENTITLEMENT_TTL_MS) return cached.ok;
    const ok = await platform.hasEntitlement(tenantId, product, workflowNow());
    entitlement.set(product, { ok, at: now });
    return ok;
  }

  async function checkPackage(pkg: WatchedPackage): Promise<void> {
    checkedThisSweep.add(packageKey(pkg));
    const at = workflowNow();
    let found: { findingId: string; fix: FixCandidate }[];
    try {
      found = await registry.checkPackageFixes(tenantId, pkg, at);
    } catch (err) {
      status.totals.failedChecks++;
      log.warn('package check failed; retried by the next sweep', { ecosystem: pkg.ecosystem, error: err instanceof Error ? err.name : 'Error' });
      return;
    } finally {
      status.totals.checks++;
      status.checksThisRun++;
      status.lastCheckedAt = at;
    }
    for (const r of found) {
      try {
        await fixFound(r.findingId, r.fix);
      } catch (err) {
        // One finding must not stop the daemon; it is still AFFECTED and found again by the next check.
        log.warn('could not record fix for finding', { finding_id: r.findingId, error: err instanceof Error ? err.name : 'Error' });
      }
    }
    // A full result means checkPackageFixes stopped early: more findings on this package may have a fix.
    if (found.length >= fixBatchLimit) enqueue([pkg]);
  }

  /** As fixWatchWorkflow does at the end of its watch, then hand the finding to its lifecycle for remediation. */
  async function fixFound(findingId: string, fix: FixCandidate): Promise<void> {
    const current = await platform.getFinding(tenantId, findingId);
    // Only AFFECTED -> FIX_AVAILABLE, exactly once: a finding already moved on (or closed) is left alone.
    if (!current || current.state !== 'AFFECTED') return;
    // Without Watch the advice is recorded, but nothing paid runs (no release-risk AI, no alert).
    const paid = !patched(FREE_FIX_ADVICE_PATCH) || (await entitled('watch'));
    const risk: ReleaseRisk | null = paid ? await watch.classifyReleaseRisk(tenantId, findingId, fix) : null;
    const withRisk: FixCandidate = risk ? { ...fix, risk } : fix;
    const aiDerived = risk?.source === 'ai';
    const updated: Finding = await platform.transitionFinding(tenantId, findingId, 'FIX_AVAILABLE', { fix: withRisk, updatedAt: workflowNow() });
    status.totals.fixesFound++;
    await platform.audit(
      tenantId,
      'watch.fix_available',
      { type: 'finding', id: findingId },
      {
        from: current.state,
        to: 'FIX_AVAILABLE',
        currentVersion: withRisk.currentVersion,
        targetVersion: withRisk.targetVersion,
        bump: withRisk.bump,
        withinConstraint: withRisk.withinConstraint,
        remainingAdvisories: withRisk.remainingAdvisories,
        ...(withRisk.parent ? { parent: withRisk.parent } : {}),
        ...(risk ? { risk: { source: risk.source, breaking: risk.breaking, confidence: risk.confidence, areas: risk.areas } } : {}),
        aiDerived,
        via: 'packageWatch',
        ...(paid ? {} : { advice: 'free' }),
      },
      ACTOR,
    );
    if (paid) await notify.notifyOwner(tenantId, { kind: 'state_changed', finding: updated, actions: [], aiDerived, mentionOnCall: false });
    if (await entitled('fix')) {
      await startLifecycleWithFix(updated, withRisk);
      status.totals.lifecyclesStarted++;
    }
  }
}

/** The lifecycle input for an existing finding (createFinding is skipped for it; the candidate only fills the contract). */
export function lifecycleInputFor(f: Finding, fix: FixCandidate): LifecycleInput {
  const candidate: MatchCandidate = {
    tenantId: f.tenantId,
    advisoryId: f.advisoryId,
    asset: f.asset,
    matchedBy: f.asset.purl ? 'purl' : 'name+ecosystem',
    affectedIndex: 0,
  };
  return { tenantId: f.tenantId, findingId: f.id, candidate, owner: f.owner, priority: f.priority, fix };
}

/**
 * Starts the finding's lifecycle (abandoned child on vc-detect) with the fix, so it goes straight to remediation.
 * If a lifecycle is still running (pre-WP-77 workflows), nudge it with `reobserved` (same priority): it re-reads the
 * finding, sees FIX_AVAILABLE + fix and remediates. Either way remediation starts once: the lifecycle owns it.
 */
async function startLifecycleWithFix(f: Finding, fix: FixCandidate): Promise<'started' | 'signalled'> {
  const workflowId = workflowIds.lifecycle(f.id);
  try {
    await startChild(WORKFLOWS.lifecycle, {
      workflowId,
      taskQueue: TASK_QUEUES.detect,
      args: [lifecycleInputFor(f, fix)],
      parentClosePolicy: ParentClosePolicy.ABANDON,
    });
    return 'started';
  } catch (err) {
    if (!(err instanceof Error && err.name === 'WorkflowExecutionAlreadyStartedError')) throw err;
  }
  await getExternalWorkflowHandle(workflowId).signal(signals.reobserved, { priority: f.priority });
  return 'signalled';
}

/**
 * Signals the tenant's daemon with `packages` (empty = just "be alive"), or starts it if it is not running.
 * Schedules suffix their workflow ids, so a Schedule runs packageWatchKeepaliveWorkflow, never the daemon itself.
 */
async function ensureDaemon(tenantId: string, packages: WatchedPackage[]): Promise<'signalled' | 'started'> {
  const workflowId = workflowIds.packageWatch(tenantId);
  const signal = () => getExternalWorkflowHandle(workflowId).signal(signals.packagesReleased, { packages });
  try {
    await signal();
    return 'signalled';
  } catch {
    // not running: start below
  }
  try {
    await startChild(WORKFLOWS.packageWatch, {
      workflowId,
      taskQueue: TASK_QUEUES.watch,
      args: [{ tenantId, ...(packages.length ? { pending: sortPackages(packages) } : {}) }],
      parentClosePolicy: ParentClosePolicy.ABANDON,
    });
    return 'started';
  } catch (err) {
    if (!(err instanceof Error && err.name === 'WorkflowExecutionAlreadyStartedError')) throw err;
    await signal();
    return 'signalled';
  }
}

/** What the package-watch Schedule runs (e.g. hourly per tenant): keeps the daemon alive, never watches itself. */
export async function packageWatchKeepaliveWorkflow(input: { tenantId: string }): Promise<'signalled' | 'started'> {
  return ensureDaemon(input.tenantId, []);
}

/**
 * One-shot migration per tenant: make sure the daemon runs, then hand every running fixWatchWorkflow whose package the
 * daemon watches over to it (the package is signalled first, then the fix-watch is cancelled). Idempotent.
 */
export async function packageWatchHandoverWorkflow(input: { tenantId: string }): Promise<HandoverResult> {
  await ensureDaemon(input.tenantId, []);
  return handover.handOverFixWatches(input.tenantId, workflowNow());
}
