import {
  allHandlersFinished, CancellationScope, condition, continueAsNew, executeChild, getExternalWorkflowHandle, isCancellation,
  log, patched, proxyActivities, setHandler, startChild, workflowInfo, type ChildWorkflowHandle,
} from '@temporalio/workflow';
import { canTransition, NON_RETRYABLE, TERMINAL_STATES } from '@cvecatcher/contracts';
import type { Finding, FindingState, FixCandidate, Priority, Product } from '@cvecatcher/contracts';
import {
  queries, signals, TASK_QUEUES, WORKFLOWS,
  type FixWatchInput, type FixWatchResult, type HumanVerdictSignal, type InventoryConfirmedSignal, type LifecycleInput,
  type RemediationInput, type RemediationResult, type TriageInput, type TriageResult, type WatchActivities,
} from '@cvecatcher/contracts/temporal';
import { workflowIds } from '@cvecatcher/contracts';
import { humanVerdict, notificationEvent, SYSTEM_ACTOR, transitionAudited, verdictActor } from './findings.js';
import { advisory, inventory, notify, platform, triage, workflowNow, type Duration } from './shared.js';
import { FREE_FIX_ADVICE_PATCH } from './checks.js';

/**
 * WP-124 (fix advice is free on every plan): Watch's fix computation (FixCandidate with its
 * recipe), run on the Watch worker for findings of workspaces without Watch. Bounded: a deployment without a Watch
 * worker times out waiting to start (no worker polls vc-watch) and the finding simply stays AFFECTED without advice.
 */
const fixAdvice = proxyActivities<Pick<WatchActivities, 'checkFixAvailability'>>({
  taskQueue: TASK_QUEUES.watch,
  scheduleToStartTimeout: '1 hour',
  startToCloseTimeout: '15 minutes',
  retry: { initialInterval: '30 seconds', backoffCoefficient: 2, maximumInterval: '10 minutes', maximumAttempts: 3, nonRetryableErrorTypes: [...NON_RETRYABLE, 'NotFoundError'] },
});

const COMPONENT = 'detect.lifecycle';

/**
 * WP-77 (watch packages, not findings). New code paths are versioned; histories recorded before them replay unchanged.
 * - PACKAGE_WATCH: an AFFECTED finding without a fix is handed to the tenant's package-watch daemon (signal
 *   packagesReleased for its package) and the lifecycle COMPLETES; the finding waits as a Postgres row. Only when the
 *   daemon is running (the signal is delivered): otherwise the pre-WP-77 fix-watch child runs, so no fix is lost
 *   while tenants migrate.
 * - FIX_INPUT: a lifecycle (re)started by the daemon with LifecycleInput.fix goes straight to remediation.
 */
export const LIFECYCLE_PATCHES = { packageWatch: 'wp77-package-watch', fixInput: 'wp77-lifecycle-fix-input' } as const;

/** Progress carried over continueAsNew. */
export interface LifecycleCarry {
  /** Fix found by fix-watch (Watch), waiting for or handed to remediation (Fix). */
  fix?: FixCandidate;
  /** remediationWorkflow returned; now waiting for inventory to confirm the vulnerable version is gone. */
  remediationDone: boolean;
  /** When the free fix advice was last looked for (workspaces without Watch). */
  adviceCheckedAt?: string;
}

/** Optional knobs on top of the contract input. */
export interface LifecycleOptions {
  carry?: LifecycleCarry;
  /** Terminal (NOT_AFFECTED / FIXED) with no signal for this long: complete. A later detect match restarts it. Default 30 days. */
  idleTimeout?: Duration;
  /** While blocked (no entitlement, failed child): re-check this often (entitlements can expire). Default 1 day. */
  recheckInterval?: Duration;
  /** After remediation: poll assetPresent this often unless inventoryConfirmed arrives first. Default 1 day. */
  confirmPollInterval?: Duration;
  /** Passed to fixWatchWorkflow. Default 6. */
  fixWatchIntervalHours?: number;
  /** Without Watch, look for the free fix advice at most this often (hours). Default 24. */
  fixAdviceIntervalHours?: number;
}

const DEFAULTS = { idleTimeout: '30 days' as Duration, recheckInterval: '1 day' as Duration, confirmPollInterval: '1 day' as Duration, fixWatchIntervalHours: 6, fixAdviceIntervalHours: 24 };

type ChildProduct = Extract<Product, 'watch' | 'fix'>;

/**
 * One long-running workflow per finding (id workflowIds.lifecycle(findingId)). A thin parent:
 *  - triage (Detect): runs triageWorkflow while the finding is NEW / NEEDS_HUMAN;
 *  - fix-watch (Watch): AFFECTED and no fix -> WP-77: handed to the tenant's package-watch daemon and the lifecycle
 *    completes (see LIFECYCLE_PATCHES); without a running daemon (and in old histories): the tenant holds "watch" ->
 *    fixWatchWorkflow (by name, vc-watch);
 *  - remediation (Fix): a fix was found and the tenant holds "fix" -> remediationWorkflow (by name, vc-fix);
 *  - close: after remediation, inventoryConfirmed (or polling assetPresent) moves the finding to FIXED.
 * Entitlements are checked with PlatformActivities.hasEntitlement at workflow time; entitlementChanged re-checks
 * (granting "watch" later starts fix-watch for an already-AFFECTED finding without re-triage; revoking cancels
 * the running child). reobserved refreshes priority (and re-opens a FIXED finding); humanVerdict is forwarded to
 * the running triage, or overrides an AFFECTED finding to NOT_AFFECTED.
 */
export async function findingLifecycleWorkflow(input: LifecycleInput & LifecycleOptions): Promise<FindingState> {
  const opts = { ...DEFAULTS, ...definedOnly(input) };
  const { tenantId, findingId } = input;
  const carry: LifecycleCarry = { remediationDone: false, ...input.carry };

  let finding: Finding | null = null;
  const state = (): FindingState => finding?.state ?? 'NEW';
  const inbox = {
    priority: null as Priority | null,
    reobserved: false,
    confirm: null as InventoryConfirmedSignal | null,
    human: null as HumanVerdictSignal | null,
    assign: null as string | null,
    entitlementsChanged: false,
    revoked: new Set<ChildProduct>(),
  };
  let triageHandle: ChildWorkflowHandle<(i: TriageInput) => Promise<TriageResult>> | null = null;

  setHandler(queries.state, state);
  setHandler(queries.finding, () => finding);
  setHandler(signals.reobserved, ({ priority }) => {
    inbox.priority = priority;
    inbox.reobserved = true;
  });
  setHandler(signals.inventoryConfirmed, (s) => {
    inbox.confirm = s;
  });
  setHandler(signals.assign, ({ actorRef }) => {
    inbox.assign = actorRef;
  });
  setHandler(signals.entitlementChanged, ({ product, granted }) => {
    inbox.entitlementsChanged = true;
    if (product === 'watch' || product === 'fix') {
      if (granted) inbox.revoked.delete(product);
      else inbox.revoked.add(product);
    }
  });
  setHandler(signals.humanVerdict, async (s) => {
    if (!triageHandle) {
      inbox.human = s;
      return;
    }
    try {
      await triageHandle.signal(signals.humanVerdict, s);
    } catch {
      inbox.human = s; // triage closed meanwhile: apply it as an override
    }
  });

  /** Signals that drain() applies (entitlementChanged is handled where entitlements are checked). */
  const hasSignals = () => inbox.reobserved || inbox.confirm !== null || inbox.human !== null || inbox.assign !== null;
  const hasWork = () =>
    inbox.reobserved || inbox.confirm !== null || inbox.human !== null || inbox.assign !== null || inbox.entitlementsChanged;
  /** A pending signal that must interrupt a running watch/fix child. */
  const interruptFor = (product: ChildProduct) => () =>
    inbox.revoked.has(product) ||
    (inbox.confirm !== null && !inbox.confirm.assetStillPresent) ||
    (inbox.human?.verdict === 'not_affected');

  // ---------------------------------------------------------------- init
  finding = await platform.getFinding(tenantId, findingId);
  if (!finding) {
    finding = await createFinding(input);
  } else if (!input.carry) {
    if (finding.state === 'FIXED') {
      finding = await reopen(finding, 'asset re-observed after FIXED');
      delete carry.fix;
      carry.remediationDone = false;
    } else {
      finding = await refreshPriority(finding, input.priority);
    }
  }
  // Started by the package-watch daemon with the fix it recorded: remediate it (entitlement checked below as always).
  if (input.fix && !input.carry && finding.state === 'FIX_AVAILABLE' && patched(LIFECYCLE_PATCHES.fixInput)) {
    carry.fix = finding.fix ?? input.fix;
  }

  // ---------------------------------------------------------------- main loop
  for (;;) {
    finding = await drain(finding);
    const s = finding.state;

    if (s === 'NEW' || s === 'NEEDS_HUMAN') {
      finding = await runTriage(finding);
      continue;
    }

    if (TERMINAL_STATES.includes(s)) {
      if (!(await condition(hasWork, opts.idleTimeout))) {
        await condition(allHandlersFinished);
        return s;
      }
      continue;
    }

    // Open: AFFECTED / FIX_AVAILABLE / PR_OPEN / AWAITING_REVIEW / AUTO_MERGED
    const fix = carry.fix ?? finding.fix;
    if (!carry.remediationDone && !fix) {
      if (s === 'AFFECTED' && patched(LIFECYCLE_PATCHES.packageWatch) && (await handToPackageWatch(finding))) {
        // The daemon watches the package now. Re-read: it may have recorded a fix in the meantime.
        finding = (await platform.getFinding(tenantId, findingId)) ?? finding;
        if (finding.state === 'AFFECTED' && !finding.fix && !hasSignals()) {
          await condition(allHandlersFinished);
          return 'AFFECTED'; // passive: no workflow while waiting; the daemon restarts the lifecycle with the fix
        }
        continue;
      }
      if (s === 'AFFECTED' && (await entitled('watch'))) {
        const res = await runChild('watch', () =>
          executeChild<(i: FixWatchInput) => Promise<FixWatchResult>>(WORKFLOWS.fixWatch, {
            workflowId: workflowIds.fixWatch(findingId),
            taskQueue: TASK_QUEUES.watch,
            args: [{ tenantId, findingId, intervalHours: opts.fixWatchIntervalHours }],
          }),
        );
        if (res.status === 'done') carry.fix = res.value.fix;
        finding = (await platform.getFinding(tenantId, findingId)) ?? finding;
        if (res.status === 'failed') await waitBlocked();
        continue;
      }
      // No Watch: still compute the fix advice (target version, command, file and line), without any alert.
      if (s === 'AFFECTED' && patched(FREE_FIX_ADVICE_PATCH) && adviceDue()) {
        finding = await freeFixAdvice(finding);
        if (finding.state !== 'AFFECTED') continue;
      }
      await waitBlocked();
      continue;
    }

    if (!carry.remediationDone && fix) {
      if (await entitled('fix')) {
        const res = await runChild('fix', () =>
          executeChild<(i: RemediationInput) => Promise<RemediationResult>>(WORKFLOWS.remediation, {
            workflowId: workflowIds.remediation(findingId),
            taskQueue: TASK_QUEUES.fix,
            args: [{ tenantId, findingId, fix }],
          }),
        );
        if (res.status === 'done') carry.remediationDone = true;
        finding = (await platform.getFinding(tenantId, findingId)) ?? finding;
        if (res.status === 'failed') await waitBlocked();
        continue;
      }
      await waitBlocked();
      continue;
    }

    // Remediated (or nothing more to run): wait for inventory to confirm the vulnerable version is gone.
    if (!(await condition(hasWork, opts.confirmPollInterval))) {
      const present = await inventory.assetPresent(tenantId, finding.asset.location.targetId, finding.asset.id);
      inbox.confirm = { sbomId: present.sbomId, assetStillPresent: present.present };
    }
    await checkpoint();
  }

  // ---------------------------------------------------------------- helpers (closures over the workflow state)
  async function entitled(product: ChildProduct): Promise<boolean> {
    inbox.entitlementsChanged = false;
    const ok = await platform.hasEntitlement(tenantId, product, workflowNow());
    if (ok) inbox.revoked.delete(product);
    return ok;
  }

  /**
   * Tells the tenant's package-watch daemon to check this finding's package now. true = delivered (the daemon
   * runs and watches the package from here on); false = no daemon (or no ecosystem to watch by): keep the old path.
   */
  async function handToPackageWatch(f: Finding): Promise<boolean> {
    const ecosystem = f.asset.ecosystem;
    if (!ecosystem) return false;
    try {
      await getExternalWorkflowHandle(workflowIds.packageWatch(tenantId)).signal(signals.packagesReleased, { packages: [{ ecosystem, packageName: f.asset.name }] });
      return true;
    } catch {
      return false;
    }
  }

  function adviceDue(): boolean {
    if (!carry.adviceCheckedAt) return true;
    return Date.parse(workflowNow()) - Date.parse(carry.adviceCheckedAt) >= Math.max(1, opts.fixAdviceIntervalHours) * 3_600_000;
  }

  /**
   * Watch's checkFixAvailability for a workspace without Watch. A fix found moves the finding to FIX_AVAILABLE
   * with the FixCandidate and its recipe (audited, no notification: alerts when a fix ships stay with Watch). No release
   * risk is classified (that is AI, and only remediation, a Fix feature, needs it).
   */
  async function freeFixAdvice(f: Finding): Promise<Finding> {
    const at = workflowNow();
    carry.adviceCheckedAt = at;
    let fix: FixCandidate | null;
    try {
      fix = await fixAdvice.checkFixAvailability(tenantId, findingId, at);
    } catch (err) {
      log.info('fix advice unavailable; looked for again later', { finding_id: findingId, error: err instanceof Error ? err.name : 'Error' });
      return f;
    }
    if (!fix) return (await platform.getFinding(tenantId, findingId)) ?? f;
    const current = (await platform.getFinding(tenantId, findingId)) ?? f;
    if (current.state !== 'AFFECTED') return current;
    return transitionAudited(current, 'FIX_AVAILABLE', { patch: { fix }, actor: SYSTEM_ACTOR(COMPONENT), reason: 'fix advice (free on every plan)' });
  }

  /** Nothing to run right now: wait for a signal (or re-check later), keeping history bounded. */
  async function waitBlocked(): Promise<void> {
    await condition(hasWork, opts.recheckInterval);
    await checkpoint();
  }

  async function checkpoint(): Promise<void> {
    if (!workflowInfo().continueAsNewSuggested || hasWork()) return;
    await condition(allHandlersFinished);
    const current = finding!;
    await continueAsNew<typeof findingLifecycleWorkflow>({ ...input, priority: current.priority, owner: current.owner, carry });
  }

  async function runTriage(f: Finding): Promise<Finding> {
    const handle = await startChild<(i: TriageInput) => Promise<TriageResult>>(WORKFLOWS.triage, {
      workflowId: workflowIds.triage(findingId),
      args: [{ tenantId, findingId }],
    });
    triageHandle = handle;
    try {
      if (inbox.human) {
        const h = inbox.human;
        inbox.human = null;
        await handle.signal(signals.humanVerdict, h);
      }
      await handle.result();
    } finally {
      triageHandle = null;
    }
    return (await platform.getFinding(tenantId, findingId)) ?? f;
  }

  /** Runs a watch/fix child until it completes, or cancels it when an interrupting signal arrives. */
  async function runChild<R>(
    product: ChildProduct,
    start: () => Promise<R>,
  ): Promise<{ status: 'done'; value: R } | { status: 'interrupted' } | { status: 'failed' }> {
    const childScope = new CancellationScope();
    const waitScope = new CancellationScope();
    const childP = childScope.run(start);
    const waitP = waitScope.run(() => condition(interruptFor(product)));
    try {
      const first = await Promise.race([
        childP.then((value) => ({ status: 'done' as const, value })),
        waitP.then(() => ({ status: 'interrupted' as const })),
      ]);
      if (first.status === 'interrupted') {
        childScope.cancel();
        await childP.catch((err: unknown) => {
          if (!isCancellation(err)) throw err;
        });
        await platform.audit(tenantId, 'lifecycle.child_cancelled', { type: 'finding', id: findingId }, { product, at: workflowNow() }, SYSTEM_ACTOR(COMPONENT));
      }
      return first;
    } catch (err) {
      if (isCancellation(err) && CancellationScope.current().consideredCancelled) throw err;
      await platform.audit(
        tenantId, 'lifecycle.child_failed', { type: 'finding', id: findingId },
        { product, error: err instanceof Error ? err.name : 'Error', at: workflowNow() }, SYSTEM_ACTOR(COMPONENT),
      );
      return { status: 'failed' };
    } finally {
      waitScope.cancel();
      waitP.catch(() => undefined);
    }
  }

  /** Applies queued signals. Always re-reads the finding first so we never overwrite a child's transition. */
  async function drain(f: Finding): Promise<Finding> {
    if (!(inbox.reobserved || inbox.confirm || inbox.human || inbox.assign)) return f;
    let cur = (await platform.getFinding(tenantId, findingId)) ?? f;

    if (inbox.reobserved) {
      const priority = inbox.priority;
      inbox.reobserved = false;
      inbox.priority = null;
      if (cur.state === 'FIXED') {
        cur = await reopen(cur, 'asset re-observed after FIXED');
        delete carry.fix;
        carry.remediationDone = false;
      }
      if (priority) cur = await refreshPriority(cur, priority);
    }

    if (inbox.assign) {
      const actorRef = inbox.assign;
      inbox.assign = null;
      await platform.upsertFinding(tenantId, { ...cur, assigneeRef: actorRef, updatedAt: workflowNow() });
      await platform.audit(tenantId, 'finding.assigned', { type: 'finding', id: findingId }, { at: workflowNow() }, { type: 'human', ref: actorRef });
      cur = (await platform.getFinding(tenantId, findingId)) ?? cur;
    }

    if (inbox.human) {
      const h = inbox.human;
      inbox.human = null;
      cur = await applyHumanOverride(cur, h);
    }

    if (inbox.confirm) {
      const c = inbox.confirm;
      inbox.confirm = null;
      if (!c.assetStillPresent && canTransition(cur.state, 'FIXED')) {
        cur = await transitionAudited(cur, 'FIXED', { actor: SYSTEM_ACTOR(COMPONENT), reason: `inventory ${c.sbomId}: vulnerable asset no longer present` });
        await notify.notifyOwner(tenantId, notificationEvent('fixed', cur));
      } else {
        await platform.audit(
          tenantId, 'lifecycle.inventory_confirmed', { type: 'finding', id: findingId },
          { sbomId: c.sbomId, assetStillPresent: c.assetStillPresent, state: cur.state, at: workflowNow() }, SYSTEM_ACTOR(COMPONENT),
        );
      }
    }
    return cur;
  }

  /** Human verdict outside triage: "not affected" closes an open finding; "affected" re-opens a NOT_AFFECTED one. */
  async function applyHumanOverride(cur: Finding, h: HumanVerdictSignal): Promise<Finding> {
    const verdict = humanVerdict(findingId, h);
    const actor = verdictActor(verdict, COMPONENT);
    if (h.verdict === 'not_affected' && canTransition(cur.state, 'NOT_AFFECTED')) {
      const next = await transitionAudited(cur, 'NOT_AFFECTED', { patch: { verdict }, actor, reason: 'human override: not affected' });
      await triage.pushVex(tenantId, findingId);
      await notify.notifyOwner(tenantId, notificationEvent('state_changed', next));
      return next;
    }
    if (h.verdict === 'affected' && cur.state === 'NOT_AFFECTED') {
      const reopened = await transitionAudited(cur, 'NEW', { actor, reason: 'human override: affected' });
      const next = await transitionAudited(reopened, 'AFFECTED', { patch: { verdict }, actor, reason: 'human override: affected' });
      await notify.notifyOwner(tenantId, notificationEvent('affected', next));
      return next;
    }
    await platform.audit(tenantId, 'lifecycle.human_verdict_ignored', { type: 'finding', id: findingId }, { verdict: h.verdict, state: cur.state, at: workflowNow() }, actor);
    return cur;
  }
}

async function createFinding(input: LifecycleInput): Promise<Finding> {
  const now = workflowNow();
  const adv = await advisory.getAdvisory(input.candidate.advisoryId);
  const [target] = await inventory.listTargets(input.tenantId, [input.candidate.asset.location.targetId]);
  const finding: Finding = {
    id: input.findingId,
    tenantId: input.tenantId,
    advisoryId: input.candidate.advisoryId,
    aliases: [...new Set(adv?.aliases ?? [])].filter((a) => a !== input.candidate.advisoryId).sort(),
    asset: input.candidate.asset,
    targetRef: target?.ref ?? input.candidate.asset.location.targetId,
    owner: input.owner,
    state: 'NEW',
    priority: input.priority,
    createdAt: now,
    updatedAt: now,
  };
  await platform.upsertFinding(input.tenantId, finding);
  await platform.audit(
    input.tenantId, 'finding.created', { type: 'finding', id: finding.id },
    { advisoryId: finding.advisoryId, assetId: finding.asset.id, teamId: finding.owner.teamId, resolvedBy: finding.owner.resolvedBy, priority: finding.priority.score, tier: finding.priority.tier, matchedBy: input.candidate.matchedBy, at: now },
    SYSTEM_ACTOR(COMPONENT),
  );
  return finding;
}

async function reopen(f: Finding, reason: string): Promise<Finding> {
  return transitionAudited(f, 'NEW', { actor: SYSTEM_ACTOR(COMPONENT), reason });
}

async function refreshPriority(f: Finding, priority: Priority): Promise<Finding> {
  if (f.priority.score === priority.score && f.priority.tier === priority.tier) return f;
  const now = workflowNow();
  const next: Finding = { ...f, priority, updatedAt: now };
  await platform.upsertFinding(f.tenantId, next);
  await platform.audit(f.tenantId, 'finding.reprioritized', { type: 'finding', id: f.id }, { from: f.priority.score, to: priority.score, tier: priority.tier, at: now }, SYSTEM_ACTOR(COMPONENT));
  return next;
}

function definedOnly<T extends object>(o: T): Partial<T> {
  return Object.fromEntries(Object.entries(o).filter(([, v]) => v !== undefined)) as Partial<T>;
}
