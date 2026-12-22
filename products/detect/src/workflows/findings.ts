/**
 * Finding helpers shared by triage and lifecycle: audited transitions with workflow time, human verdicts,
 * notification events. Deterministic (workflow-safe).
 */
import { ApplicationFailure } from '@temporalio/workflow';
import { canonicalJson, canTransition, sha256Hex } from '@cvecatcher/contracts';
import type { AuditActor, Finding, FindingState, NotificationEvent, NotificationKind, Verdict } from '@cvecatcher/contracts';
import type { HumanVerdictSignal } from '@cvecatcher/contracts/temporal';
import { platform, workflowNow } from './shared.js';

export const SYSTEM_ACTOR = (component: string): AuditActor => ({ type: 'system', ref: component });

/** The actor to audit a verdict-driven change under (AI results are labelled as AI). */
export function verdictActor(v: Verdict, component: string): AuditActor {
  if (v.source === 'human' && v.actorRef) return { type: 'human', ref: v.actorRef };
  if (v.source === 'ai') return { type: 'ai', ref: v.analyzer };
  return SYSTEM_ACTOR(component);
}

/**
 * Validates with the contract state machine, persists through PlatformActivities.transitionFinding with workflow
 * time as updatedAt, and appends a `finding.transition` audit event. Throws a non-retryable failure on an invalid move.
 */
export async function transitionAudited(
  finding: Finding,
  to: FindingState,
  opts: { patch?: Partial<Finding>; actor: AuditActor; reason: string },
): Promise<Finding> {
  const from = finding.state;
  if (!canTransition(from, to)) {
    throw ApplicationFailure.nonRetryable(`Invalid finding transition ${from} -> ${to}`, 'InvalidTransitionError');
  }
  const updatedAt = workflowNow();
  const next = await platform.transitionFinding(finding.tenantId, finding.id, to, { ...opts.patch, updatedAt });
  await platform.audit(
    finding.tenantId,
    'finding.transition',
    { type: 'finding', id: finding.id },
    {
      from, to, reason: opts.reason, at: updatedAt,
      ...(opts.patch?.verdict ? { verdict: opts.patch.verdict.verdict, verdictSource: opts.patch.verdict.source, analyzer: opts.patch.verdict.analyzer, aiDerived: opts.patch.verdict.source === 'ai' } : {}),
    },
    opts.actor,
  );
  return next;
}

/** Turns a humanVerdict signal into a contract Verdict. The free-text note is never stored (may hold personal data). */
export function humanVerdict(findingId: string, s: HumanVerdictSignal): Verdict {
  const verdict = s.verdict;
  return {
    verdict,
    ...(verdict === 'not_affected' ? { justification: s.justification ?? 'vulnerable_code_not_in_execute_path' } : {}),
    confidence: 1,
    evidence: [{ kind: 'note', detail: `verdict set by a human reviewer` }],
    source: 'human',
    analyzer: 'human-review',
    inputHash: sha256Hex(canonicalJson({ findingId, verdict, justification: s.justification ?? null, actorRef: s.actorRef })),
    actorRef: s.actorRef,
  };
}

export function notificationEvent(kind: NotificationKind, finding: Finding): NotificationEvent {
  const open = kind === 'affected' || kind === 'needs_human';
  return {
    kind,
    finding,
    actions: open ? ['not_affected', 'take_it'] : [],
    aiDerived: finding.verdict?.source === 'ai',
    mentionOnCall: open && (finding.priority.factors.kev || finding.priority.tier === 'critical'),
  };
}
