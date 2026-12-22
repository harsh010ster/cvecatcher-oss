/**
 * fixWatchWorkflow (Watch): "is there a fix yet, which version should we take, and will it break us?", unattended.
 *
 * Deterministic workflow code: imports only @temporalio/workflow and @cvecatcher/contracts (domain/state/temporal).
 * All I/O happens in activities. `new Date()` inside a workflow is Temporal's replay-safe workflow clock.
 *
 *   loop:
 *     checkFixAvailability(at = workflow time)
 *     fix found?  -> break
 *     otherwise   -> durable timer of intervalHours, cut short by a registryReleased signal for this package
 *     every N iterations (or when Temporal suggests it) -> continueAsNew to bound history
 *   classifyReleaseRisk -> AFFECTED -> FIX_AVAILABLE with the FixCandidate (+ risk) -> audit -> notify owner -> return
 */
import {
  ApplicationFailure,
  condition,
  continueAsNew,
  log,
  proxyActivities,
  setHandler,
  workflowInfo,
  type RetryPolicy,
} from '@temporalio/workflow';
import { canTransition, NON_RETRYABLE } from '@cvecatcher/contracts';
import type { Finding, FixCandidate, ReleaseRisk } from '@cvecatcher/contracts';
import {
  signals,
  type FixWatchInput,
  type FixWatchResult,
  type NotifyActivities,
  type PlatformActivities,
  type RegistryReleasedSignal,
  type WatchActivities,
} from '@cvecatcher/contracts/temporal';
import {
  DEFAULT_CONTINUE_AS_NEW_AFTER,
  DEFAULT_INTERVAL_HOURS,
  fixWatchStatusQuery,
  MAX_INTERVAL_HOURS,
  samePackage,
  type FixWatchStatus,
  type FixWatchWorkflowInput,
} from './status.js';

export * from './status.js';

const RETRY: RetryPolicy = {
  initialInterval: '30 seconds',
  backoffCoefficient: 2,
  maximumInterval: '30 minutes',
  nonRetryableErrorTypes: [...NON_RETRYABLE],
};

/** Registry + AI calls: slower, retried with backoff (a registry outage must not fail the watch). */
const watch = proxyActivities<WatchActivities>({ startToCloseTimeout: '5 minutes', retry: RETRY });
const platform = proxyActivities<PlatformActivities>({ startToCloseTimeout: '1 minute', retry: RETRY });
const notify = proxyActivities<NotifyActivities>({ startToCloseTimeout: '2 minutes', retry: RETRY });

function intervalMs(hours: number): number {
  const h = Number.isFinite(hours) && hours > 0 ? Math.min(hours, MAX_INTERVAL_HOURS) : DEFAULT_INTERVAL_HOURS;
  return Math.round(h * 3600 * 1000);
}

function workflowNow(): string {
  return new Date().toISOString(); // workflow time: deterministic on replay, time-skipped in tests
}

export async function fixWatchWorkflow(input: FixWatchWorkflowInput): Promise<FixWatchResult> {
  const { tenantId, findingId } = input;
  const waitMs = intervalMs(input.intervalHours);
  const canAfter = Math.max(1, Math.floor(input.continueAsNewAfter ?? DEFAULT_CONTINUE_AS_NEW_AFTER));

  const status: FixWatchStatus = {
    phase: 'starting',
    checks: input.checksBefore ?? 0,
    checksThisRun: 0,
    lastCheckedAt: null,
    releaseSignals: 0,
    fix: null,
  };
  let packageName: string | undefined;
  let released = false;

  // Handlers first, so signals delivered with the first workflow task are never dropped.
  setHandler(fixWatchStatusQuery, () => status);
  setHandler(signals.registryReleased, (s: RegistryReleasedSignal) => {
    // Before the finding is loaded we cannot filter; a spurious early re-check is harmless.
    if (packageName !== undefined && !samePackage(s.packageName, packageName)) return;
    released = true;
    status.releaseSignals++;
  });

  const finding = await platform.getFinding(tenantId, findingId);
  if (!finding) throw ApplicationFailure.nonRetryable(`Finding not found: ${findingId}`, 'FindingNotFoundError');
  packageName = finding.asset.name;

  // Idempotent re-run (e.g. the parent restarted the child): the fix is already recorded.
  if (finding.state === 'FIX_AVAILABLE' && finding.fix) {
    status.phase = 'done';
    status.fix = finding.fix;
    return { fix: finding.fix };
  }

  let fix: FixCandidate | null = null;
  for (;;) {
    // Bound history. Never continue-as-new with an unconsumed release signal: the next check must see it.
    if (!released && (status.checksThisRun >= canAfter || workflowInfo().continueAsNewSuggested)) {
      log.info('fix-watch continuing as new', { checks: status.checks });
      const next: FixWatchWorkflowInput = { ...input, checksBefore: status.checks };
      return await continueAsNew<typeof fixWatchWorkflow>(next);
    }

    released = false; // a signal arriving during the check below makes the next wait return at once
    status.phase = 'checking';
    const at = workflowNow();
    fix = await watch.checkFixAvailability(tenantId, findingId, at);
    status.checks++;
    status.checksThisRun++;
    status.lastCheckedAt = at;
    if (fix) break;

    status.phase = 'waiting';
    // Durable timer; returns early (true) when registryReleased arrives for this package.
    const cutShort = await condition(() => released, waitMs);
    if (cutShort) log.info('fix-watch timer cut short by registry release', { checks: status.checks });
  }

  status.phase = 'classifying';
  const risk: ReleaseRisk = await watch.classifyReleaseRisk(tenantId, findingId, fix);
  const withRisk: FixCandidate = { ...fix, risk };
  status.fix = withRisk;

  // Re-read: the finding may have changed during a long watch (human verdict, inventory confirmed FIXED, ...).
  const current = (await platform.getFinding(tenantId, findingId)) ?? finding;
  const aiDerived = risk.source === 'ai';
  if (canTransition(current.state, 'FIX_AVAILABLE')) {
    const updated: Finding = await platform.transitionFinding(tenantId, findingId, 'FIX_AVAILABLE', { fix: withRisk, updatedAt: workflowNow() });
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
        risk: { source: risk.source, breaking: risk.breaking, confidence: risk.confidence, areas: risk.areas },
        aiDerived,
      },
      { type: 'system', ref: 'fixWatchWorkflow' },
    );
    await notify.notifyOwner(tenantId, { kind: 'state_changed', finding: updated, actions: [], aiDerived, mentionOnCall: false });
  } else {
    // Not transitionable (already FIX_AVAILABLE/PR_OPEN, or closed meanwhile): report the fix, change nothing.
    log.info('fix found but finding not in a watchable state; not transitioning', { state: current.state });
  }

  status.phase = 'done';
  return { fix: withRisk };
}
