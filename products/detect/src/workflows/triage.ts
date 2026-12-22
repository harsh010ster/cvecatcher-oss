import { ApplicationFailure, condition, setHandler } from '@temporalio/workflow';
import type { Finding, FindingState, Verdict } from '@cvecatcher/contracts';
import { queries, signals, type HumanVerdictSignal, type TriageInput, type TriageResult } from '@cvecatcher/contracts/temporal';
import { notify, platform, triage, workflowNow, type Duration } from './shared.js';
import { humanVerdict, notificationEvent, SYSTEM_ACTOR, transitionAudited, verdictActor } from './findings.js';

const COMPONENT = 'detect.triage';

/** Optional knobs on top of the contract input. */
export interface TriageOptions {
  /** Re-notify the owner if no human verdict arrived within this long (repeats). Default: never. */
  humanReminderInterval?: Duration;
}

/**
 * Detect's triage child (one per finding, id workflowIds.triage(findingId)):
 *   NEW -> analyzeReachability (deterministic chain, then AI when enabled and in budget)
 *     affected     -> AFFECTED, notify the owner
 *     not_affected -> NOT_AFFECTED, push OpenVEX to Dependency-Track
 *     needs_human  -> NEEDS_HUMAN, notify the owner, wait for the humanVerdict signal -> AFFECTED | NOT_AFFECTED
 * A humanVerdict received at any point wins over the analyzers. Every transition is audited and uses workflow time.
 * Idempotent: a finding that is already AFFECTED / NOT_AFFECTED returns its stored verdict.
 */
export async function triageWorkflow(input: TriageInput & TriageOptions): Promise<TriageResult> {
  // Mutated by the signal handler; kept in an object so control-flow narrowing does not assume it stays null.
  const inbox: { human: HumanVerdictSignal | null } = { human: null };
  let finding: Finding | null = null;
  setHandler(signals.humanVerdict, (s) => {
    inbox.human = s;
  });
  setHandler(queries.state, (): FindingState => finding?.state ?? 'NEW');
  setHandler(queries.finding, () => finding);

  finding = await platform.getFinding(input.tenantId, input.findingId);
  if (!finding) throw ApplicationFailure.nonRetryable(`Finding not found: ${input.findingId}`, 'FindingNotFoundError');
  if ((finding.state === 'AFFECTED' || finding.state === 'NOT_AFFECTED') && finding.verdict) {
    return { state: finding.state, verdict: finding.verdict };
  }
  if (finding.state !== 'NEW' && finding.state !== 'NEEDS_HUMAN') {
    throw ApplicationFailure.nonRetryable(`Cannot triage a finding in state ${finding.state}`, 'InvalidTransitionError');
  }

  let verdict: Verdict | null = null;
  if (finding.state === 'NEW') {
    const analyzed = await triage.analyzeReachability(input.tenantId, input.findingId);
    await platform.audit(
      input.tenantId,
      'triage.verdict',
      { type: 'finding', id: input.findingId },
      { verdict: analyzed.verdict, source: analyzed.source, analyzer: analyzed.analyzer, confidence: analyzed.confidence, inputHash: analyzed.inputHash, aiDerived: analyzed.source === 'ai', at: workflowNow() },
      verdictActor(analyzed, COMPONENT),
    );
    if (analyzed.verdict !== 'needs_human') verdict = analyzed;
    else if (!inbox.human) {
      finding = await transitionAudited(finding, 'NEEDS_HUMAN', { patch: { verdict: analyzed }, actor: verdictActor(analyzed, COMPONENT), reason: 'reachability inconclusive' });
      await notify.notifyOwner(input.tenantId, notificationEvent('needs_human', finding));
    }
  }

  if (inbox.human) verdict = humanVerdict(input.findingId, inbox.human);
  while (!verdict) {
    const reminder = input.humanReminderInterval;
    if (reminder === undefined) await condition(() => inbox.human !== null);
    else if (!(await condition(() => inbox.human !== null, reminder))) {
      await notify.notifyOwner(input.tenantId, notificationEvent('needs_human', finding));
      continue;
    }
    if (inbox.human) verdict = humanVerdict(input.findingId, inbox.human);
  }

  const fromHuman = finding.state === 'NEEDS_HUMAN';
  const to = verdict.verdict === 'affected' ? 'AFFECTED' : 'NOT_AFFECTED';
  finding = await transitionAudited(finding, to, {
    patch: { verdict },
    actor: verdict.source === 'deterministic' ? SYSTEM_ACTOR(COMPONENT) : verdictActor(verdict, COMPONENT),
    reason: `triage: ${verdict.source} verdict ${verdict.verdict}`,
  });
  if (to === 'NOT_AFFECTED') {
    await triage.pushVex(input.tenantId, input.findingId);
    if (fromHuman) await notify.notifyOwner(input.tenantId, notificationEvent('state_changed', finding));
  } else {
    await notify.notifyOwner(input.tenantId, notificationEvent(fromHuman ? 'state_changed' : 'affected', finding));
  }
  return { state: to, verdict };
}
