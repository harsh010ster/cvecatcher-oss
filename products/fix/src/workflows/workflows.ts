/**
 * cvecatcher Fix: remediationWorkflow (Stage 3).
 *
 * Workflow code: deterministic. No I/O, no clock, no randomness; every side effect is an activity.
 * Imports only @temporalio/workflow, @cvecatcher/contracts (pure modules) and the pure ./options.js.
 */
import { ActivityFailure, ApplicationFailure, condition, log, proxyActivities, setHandler } from '@temporalio/workflow';
import {
  assertTransition,
  NON_RETRYABLE,
  type AutoMergeDecision,
  type CiResult,
  type Finding,
  type FindingState,
  type FixCandidate,
  type NotificationEvent,
  type RemediationRef,
} from '@cvecatcher/contracts';
import {
  queries,
  signals,
  type FixActivities,
  type MergedSignal,
  type NotifyActivities,
  type PlatformActivities,
  type RemediationInput,
  type RemediationResult,
} from '@cvecatcher/contracts/temporal';
import { DEFAULT_CI_TIMEOUT, FIX_NON_RETRYABLE, type RemediationWorkflowOptions } from './options.js';

const nonRetryableErrorTypes = [...NON_RETRYABLE, ...FIX_NON_RETRYABLE];

const platform = proxyActivities<PlatformActivities>({
  startToCloseTimeout: '1 minute',
  retry: { maximumAttempts: 10, nonRetryableErrorTypes },
});
const notify = proxyActivities<NotifyActivities>({
  startToCloseTimeout: '1 minute',
  retry: { maximumAttempts: 5, nonRetryableErrorTypes },
});
/** Renovate runs can take a while; the remediator is idempotent (it updates the existing branch/PR). */
const propose = proxyActivities<Pick<FixActivities, 'proposeRemediation'>>({
  startToCloseTimeout: '30 minutes',
  retry: { maximumAttempts: 3, initialInterval: '1 minute', nonRetryableErrorTypes },
});
const fix = proxyActivities<Pick<FixActivities, 'attemptAiPatch' | 'evaluateAutoMerge' | 'mergeRemediation'>>({
  startToCloseTimeout: '5 minutes',
  retry: { maximumAttempts: 5, nonRetryableErrorTypes },
});

const AI_REVIEW_REASON = 'ai-authored change requires human review';

/** True if any code in the change came from AI. Such a change is never auto-merged, whatever the policy says. */
function isAiAuthored(r: RemediationRef): boolean {
  return r.aiAuthored || r.remediator === 'ai-patch';
}

function failureType(err: unknown): string | undefined {
  if (err instanceof ActivityFailure && err.cause instanceof ApplicationFailure) return err.cause.type ?? undefined;
  return undefined;
}

/**
 * remediationWorkflow(RemediationInput) -> RemediationResult
 *
 * FIX_AVAILABLE --propose--> noop: FIXED
 *                       \--> PR_OPEN --ciResult (or timeout)--> [failure + breaking risk: ai-patch once, wait CI again]
 *                              --evaluateAutoMerge--> merge: AUTO_MERGED
 *                                                 \-> AWAITING_REVIEW + notify owner, wait for `merged`
 * No remediator for the target: stays FIX_AVAILABLE (returned as such).
 * Re-running for a finding already in PR_OPEN / AWAITING_REVIEW resumes at the matching wait.
 */
export async function remediationWorkflow(input: RemediationInput, opts: RemediationWorkflowOptions = {}): Promise<RemediationResult> {
  const { tenantId, findingId } = input;
  const candidate: FixCandidate = input.fix;
  const ciTimeout = opts.ciTimeout ?? DEFAULT_CI_TIMEOUT;

  let finding: Finding | null = null;
  let state: FindingState = 'FIX_AVAILABLE';
  /** Latest CI result per PR id, buffered until the workflow waits for it (webhooks can beat the workflow). */
  const ciResults = new Map<string, CiResult>();
  const merges = new Map<string, MergedSignal>();

  setHandler(queries.state, () => state);
  setHandler(queries.finding, () => finding);
  setHandler(signals.ciResult, ({ prId, ...ci }) => {
    ciResults.set(prId, ci);
  });
  setHandler(signals.merged, (s) => {
    merges.set(s.prId, s);
  });

  const transition = async (to: FindingState, patch?: Partial<Finding>): Promise<Finding> => {
    assertTransition(state, to);
    finding = await platform.transitionFinding(tenantId, findingId, to, patch);
    state = finding.state;
    return finding;
  };
  const audit = (action: string, data: Record<string, unknown>, actor?: { type: 'system' | 'ai' | 'human'; ref: string }) =>
    platform.audit(tenantId, action, { type: 'finding', id: findingId }, data, actor ?? { type: 'system', ref: 'remediationWorkflow' });

  const waitForCi = async (prId: string): Promise<CiResult | 'merged'> => {
    const got = await condition(() => ciResults.has(prId) || merges.has(prId), ciTimeout);
    if (merges.has(prId)) return 'merged';
    if (!got) return { status: 'timeout', summary: `no CI result within ${String(ciTimeout)}` };
    const ci = ciResults.get(prId)!;
    ciResults.delete(prId);
    return ci;
  };

  const recordMerge = async (remediation: RemediationRef) => {
    const m = merges.get(remediation.id);
    await audit('pr.merged', { prId: remediation.id, url: remediation.url }, m?.actorRef ? { type: 'human', ref: m.actorRef } : undefined);
  };

  /** AWAITING_REVIEW: notify the owning team, then wait for a human to merge. */
  const awaitReview = async (remediation: RemediationRef, decision: AutoMergeDecision): Promise<RemediationResult> => {
    if (state !== 'AWAITING_REVIEW') {
      const f = await transition('AWAITING_REVIEW', { remediation });
      await audit('remediation.awaiting_review', { prId: remediation.id, reasons: decision.reasons, aiAuthored: isAiAuthored(remediation) });
      const event: NotificationEvent = {
        kind: 'awaiting_review',
        finding: f,
        actions: ['take_it'],
        aiDerived: isAiAuthored(remediation) || f.fix?.risk?.source === 'ai' || f.verdict?.source === 'ai',
        mentionOnCall: f.priority.tier === 'critical' || f.priority.factors.kev,
      };
      try {
        await notify.notifyOwner(tenantId, event);
      } catch (err) {
        // A broken notifier must not lose the remediation; the dashboard still lists AWAITING_REVIEW findings.
        log.warn('notifyOwner failed', { findingId, type: failureType(err) ?? 'unknown' });
      }
    }
    let merged = true;
    if (opts.reviewTimeout === undefined) await condition(() => merges.has(remediation.id));
    else merged = await condition(() => merges.has(remediation.id), opts.reviewTimeout);
    if (merged) await recordMerge(remediation);
    return { state: 'AWAITING_REVIEW', remediation, decision };
  };

  /** A human merged before the workflow decided: hand over, nothing left to automate. */
  const humanMergedEarly = async (remediation: RemediationRef): Promise<RemediationResult> => {
    const decision: AutoMergeDecision = { merge: false, reasons: ['merged by a human before the auto-merge decision'] };
    await transition('AWAITING_REVIEW', { remediation });
    await recordMerge(remediation);
    return { state: 'AWAITING_REVIEW', remediation, decision };
  };

  // ---------------------------------------------------------------- load
  finding = await platform.getFinding(tenantId, findingId);
  if (!finding) throw ApplicationFailure.nonRetryable(`finding not found: ${findingId}`, 'FindingNotFoundError');
  state = finding.state;

  let remediation: RemediationRef;
  if (state === 'AWAITING_REVIEW' && finding.remediation) {
    return awaitReview(finding.remediation, { merge: false, reasons: ['resumed while awaiting review'] });
  } else if (state === 'PR_OPEN' && finding.remediation) {
    remediation = finding.remediation;
  } else if (state === 'FIX_AVAILABLE') {
    // ---------------------------------------------------------------- propose
    let outcome;
    try {
      outcome = await propose.proposeRemediation(tenantId, findingId, candidate);
    } catch (err) {
      if (failureType(err) !== 'NoRemediatorError') throw err;
      await audit('remediation.unsupported', { reason: 'no remediator supports this target' });
      return { state: 'FIX_AVAILABLE' };
    }
    if (outcome.kind === 'noop') {
      await transition('FIXED', { fix: candidate });
      await audit('remediation.noop', { reason: outcome.reason });
      return { state: 'FIXED' };
    }
    remediation = outcome;
    await transition('PR_OPEN', { fix: candidate, remediation });
    await audit('remediation.opened', { kind: remediation.kind, prId: remediation.id, url: remediation.url, remediator: remediation.remediator });
  } else {
    throw ApplicationFailure.nonRetryable(`cannot remediate a finding in state ${state}`, 'InvalidTransitionError');
  }

  // ---------------------------------------------------------------- CI
  // Tickets have no CI: the policy rejects non-PR remediations, so they go straight to review.
  let ci: CiResult | 'merged' = remediation.kind === 'pr' ? await waitForCi(remediation.id) : { status: 'timeout', summary: 'not a pull request' };
  if (ci === 'merged') return humanMergedEarly(remediation);

  const breaking = candidate.risk?.breaking === true;
  if (ci.status === 'failure' && breaking && !isAiAuthored(remediation)) {
    let patched: RemediationRef | null = null;
    try {
      patched = await fix.attemptAiPatch(tenantId, findingId, remediation, ci);
    } catch (err) {
      // ai-patch is best effort: without it the red PR simply goes to human review.
      log.warn('ai-patch failed; routing to review', { findingId, type: failureType(err) ?? 'unknown' });
    }
    if (patched) {
      // Whatever the activity returned, the change now contains AI-written code.
      remediation = { ...patched, aiAuthored: true };
      // Results that arrived while the patch was being dispatched belong to the pre-patch commit.
      ciResults.delete(remediation.id);
      await audit('remediation.ai_patch', { prId: remediation.id, branch: remediation.branch ?? null, ciSummary: ci.summary ?? null }, { type: 'ai', ref: 'ai-patch' });
      if (finding) await platform.upsertFinding(tenantId, { ...finding, remediation });
      ci = await waitForCi(remediation.id);
      if (ci === 'merged') return humanMergedEarly(remediation);
    }
  }

  // ---------------------------------------------------------------- policy
  let decision = await fix.evaluateAutoMerge(tenantId, candidate, remediation, ci);
  if (decision.merge && isAiAuthored(remediation)) {
    // Defence in depth: the policy already refuses this; the workflow refuses it again.
    decision = { merge: false, reasons: [AI_REVIEW_REASON] };
  }

  if (decision.merge) {
    try {
      await fix.mergeRemediation(tenantId, remediation);
    } catch (err) {
      log.warn('auto-merge failed; routing to review', { findingId, type: failureType(err) ?? 'unknown' });
      decision = { merge: false, reasons: [`auto-merge failed: ${failureType(err) ?? 'error'}`] };
    }
  }

  if (decision.merge) {
    await transition('AUTO_MERGED', { remediation });
    await audit('pr.auto_merged', { prId: remediation.id, url: remediation.url, reasons: decision.reasons });
    return { state: 'AUTO_MERGED', remediation, decision };
  }

  return awaitReview(remediation, decision);
}
