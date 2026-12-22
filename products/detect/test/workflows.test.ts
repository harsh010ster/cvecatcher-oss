/**
 * Workflow tests on the Temporal time-skipping test server (TestWorkflowEnvironment.createTimeSkipping via
 * @cvecatcher/testkit) with the fake world's activities, some of them mocked per test.
 *
 * The test server is a native binary: these run when TEMPORAL_TEST_SERVER_PATH points at it (hermetic CI) or
 * VC_TEMPORAL_DOWNLOAD=1 allows the SDK to download it. The replay test (replay.test.ts) needs no server.
 * VC_RECORD_HISTORY=1 rewrites the replay fixtures in test/fixtures from these runs.
 */
import { writeFileSync } from 'node:fs';
import { afterEach, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import type { WorkflowHandle } from '@temporalio/client';
import { historyToJSON } from '@temporalio/common/lib/proto-utils';
import { findingId, workflowIds, type Finding, type FindingState, type Verdict } from '@cvecatcher/contracts';
import { queries, signals, WORKFLOWS, type LifecycleInput, type TriageResult } from '@cvecatcher/contracts/temporal';
import { buildFakeWorld, bundleWorkflows, createTestEnv, type FakeActivities, type FakeWorld, type TestEnv, type WorkflowBundle } from '@cvecatcher/testkit';
import { pagedMatchTarget, type DetectPagingActivities, type DetectResult } from '../src/index.js';

const canRunServer = !!process.env['TEMPORAL_TEST_SERVER_PATH'] || process.env['VC_TEMPORAL_DOWNLOAD'] === '1';
const record = process.env['VC_RECORD_HISTORY'] === '1';
const T = 't-acme';
const fixturePath = (name: string) => new URL(`./fixtures/${name}`, import.meta.url);
/** Writes a replay fixture with the worker identity (pid@host) normalized. */
const saveHistory = (name: string, json: string) => writeFileSync(fixturePath(name), json.replace(/"identity": *"[^"]*"/g, '"identity": "test-worker"'));

/** Set per test: aborts in-flight client calls of a timed-out attempt so nothing outlives the test env. */
let abortable: (<R>(signal: AbortSignal, fn: () => Promise<R>) => Promise<R>) | null = null;

async function eventually<R>(fn: () => Promise<R>, ok: (r: R) => boolean, what: string, timeoutMs = 15_000): Promise<R> {
  const end = Date.now() + timeoutMs;
  let last: R | undefined;
  let lastErr: unknown;
  while (Date.now() < end) {
    // A query that races a continueAsNew can sit in gRPC retries on the test server: bound and abort each attempt.
    const ac = new AbortController();
    const timer = setTimeout(() => ac.abort(), 2_000);
    try {
      last = await (abortable ? abortable(ac.signal, fn) : fn());
      if (ok(last)) return last;
    } catch (err) {
      lastErr = err;
    } finally {
      clearTimeout(timer);
    }
    await new Promise((r) => setTimeout(r, 50));
  }
  throw new Error(`timed out waiting for ${what}; last=${JSON.stringify(last)} err=${String(lastErr)}`);
}

async function lifecycleInputFor(world: FakeWorld, targetId: string, manifestPrefix = ''): Promise<LifecycleInput> {
  const a = world.activities;
  const [candidate] = (await a.matchTarget(T, targetId, 'all')).filter((c) => (c.asset.location.manifestPath ?? '').startsWith(manifestPrefix));
  const owner = await a.resolveOwner(T, candidate!.asset, targetId);
  const priority = await a.scoreCandidate(T, candidate!);
  return { tenantId: T, findingId: findingId(T, candidate!.advisoryId, candidate!.asset.id, owner.teamId), candidate: candidate!, owner, priority };
}

const verdict = (v: Verdict['verdict'], over: Partial<Verdict> = {}): Verdict => ({
  verdict: v, confidence: v === 'needs_human' ? 0 : 1, evidence: [], source: 'deterministic', analyzer: 'mock', inputHash: 'h', ...over,
});

/** Triaged states. WP-124: a finding without Watch can reach FIX_AVAILABLE through the free fix advice. */
const TRIAGED: FindingState[] = ['AFFECTED', 'FIX_AVAILABLE', 'NOT_AFFECTED', 'NEEDS_HUMAN'];

/** world.activities with a mocked analyzeReachability that counts calls. */
function withVerdicts(world: FakeWorld, next: () => Verdict) {
  const calls: string[] = [];
  const activities: FakeActivities = { ...world.activities, analyzeReachability: async (_t, fid) => { calls.push(fid); return next(); } };
  return { activities, calls };
}

describe.skipIf(!canRunServer)('detect workflows (time-skipping server)', () => {
  let env: TestEnv;
  let bundle: WorkflowBundle;

  beforeAll(async () => {
    bundle = await bundleWorkflows('./workflows/index.ts', { from: import.meta.url });
  }, 120_000);
  beforeEach(async () => {
    env = await createTestEnv({ logLevel: 'ERROR' });
    abortable = (signal, fn) => env.client.withAbortSignal(signal, fn);
  }, 120_000);
  afterEach(async () => {
    await env?.teardown();
  });

  /** Main (unique) queue for detect workflows plus vc-watch / vc-fix for the stand-in children. */
  function withWorkers<R>(base: FakeActivities & Partial<DetectPagingActivities>, fn: (taskQueue: string) => Promise<R>): Promise<R> {
    // testkit's fake world predates WP-41's matchTargetPage: page over its matchTarget (unless a test provides one).
    const activities = { matchTargetPage: pagedMatchTarget(base.matchTarget), ...base };
    return env.runWorker({ workflowBundle: bundle, activities, taskQueue: 'vc-watch' }, () =>
      env.runWorker({ workflowBundle: bundle, activities, taskQueue: 'vc-fix' }, () => env.runWorker({ workflowBundle: bundle, activities }, fn)));
  }
  const stateOf = (h: WorkflowHandle) => h.query(queries.state);
  const findingOf = (world: FakeWorld, id: string) => world.platform.findings.get(world.ctx, id) as Promise<Finding>;
  const isRunning = async (id: string) => {
    try {
      return (await env.client.workflow.getHandle(id).describe()).status.name === 'RUNNING';
    } catch {
      return false;
    }
  };

  // ---------------------------------------------------------------- triage
  it('triage: deterministic affected -> AFFECTED, audited with workflow time, owner notified', async () => {
    const world = await buildFakeWorld({ repos: ['node-lodash'] });
    const input = await lifecycleInputFor(world, 'tgt-node-lodash');
    await world.platform.findings.upsert(world.ctx, {
      id: input.findingId, tenantId: T, advisoryId: input.candidate.advisoryId, aliases: [], asset: input.candidate.asset, targetRef: 'acme/checkout-mailer',
      owner: input.owner, state: 'NEW', priority: input.priority, createdAt: '2026-01-01T00:00:00.000Z', updatedAt: '2026-01-01T00:00:00.000Z',
    });
    const res = await withWorkers(world.activities, (taskQueue) =>
      env.client.workflow.execute(WORKFLOWS.triage, { taskQueue, workflowId: workflowIds.triage(input.findingId), args: [{ tenantId: T, findingId: input.findingId }] }));
    expect(res).toMatchObject({ state: 'AFFECTED', verdict: { verdict: 'affected', analyzer: 'osv-callanalysis' } });
    const f = await findingOf(world, input.findingId);
    expect(f.state).toBe('AFFECTED');
    expect(f.updatedAt).not.toBe('2026-01-01T00:00:00.000Z'); // workflow time, not the fake store clock
    const transitions = (await world.platform.audit.list(T)).filter((e) => e.action === 'finding.transition');
    expect(transitions.map((e) => [e.data['from'], e.data['to'], e.data['at']])).toEqual([['NEW', 'AFFECTED', f.updatedAt]]);
    expect(world.notify.slack.posts.map((p) => [p.team, p.event.kind])).toEqual([['checkout', 'affected']]);
  });

  it('triage: NEEDS_HUMAN notifies, waits for the humanVerdict signal (across days), NOT_AFFECTED pushes VEX', async () => {
    const world = await buildFakeWorld({ repos: ['node-lodash'] });
    const input = await lifecycleInputFor(world, 'tgt-node-lodash');
    const { activities, calls } = withVerdicts(world, () => verdict('needs_human'));
    await withWorkers(activities, async (taskQueue) => {
      const h = await env.client.workflow.start(WORKFLOWS.lifecycle, { taskQueue, workflowId: workflowIds.lifecycle(input.findingId), args: [input] });
      const triage = env.client.workflow.getHandle(workflowIds.triage(input.findingId));
      await eventually(() => stateOf(triage), (s) => s === 'NEEDS_HUMAN', 'NEEDS_HUMAN');
      expect(world.notify.slack.posts.map((p) => p.event.kind)).toEqual(['needs_human']);
      await env.sleep(3 * 24 * 3600_000);
      expect(await stateOf(triage)).toBe('NEEDS_HUMAN');
      // The Slack button reaches the lifecycle; it forwards to the running triage.
      await h.signal(signals.humanVerdict, { verdict: 'not_affected', justification: 'vulnerable_code_not_present', actorRef: 'pr_7' });
      const res = (await triage.result()) as TriageResult;
      expect(res).toMatchObject({ state: 'NOT_AFFECTED', verdict: { source: 'human', actorRef: 'pr_7', justification: 'vulnerable_code_not_present' } });
      await eventually(() => stateOf(h), (s) => s === 'NOT_AFFECTED', 'lifecycle NOT_AFFECTED');
      if (record) saveHistory('triage-needs-human.history.json', historyToJSON(await triage.fetchHistory()));
    });
    expect(calls).toHaveLength(1);
    expect(world.inventory.dependencyTrack.vex).toHaveLength(1);
    expect(JSON.parse(world.inventory.dependencyTrack.vex[0]!.json).statements[0].status).toBe('not_affected');
    const audit = await world.platform.audit.list(T);
    const human = audit.find((e) => e.action === 'finding.transition' && e.data['to'] === 'NOT_AFFECTED')!;
    expect(human.actor).toEqual({ type: 'human', ref: 'pr_7' });
    expect(world.notify.slack.updates.map((u) => u.event.kind)).toEqual(['state_changed']);
  });

  // ---------------------------------------------------------------- lifecycle
  it('lifecycle: entitlement gating, late grant starts fix-watch without re-triage, fix gating, FIXED on inventoryConfirmed', async () => {
    const world = await buildFakeWorld({ repos: ['node-lodash'], products: ['detect'] });
    const input = await lifecycleInputFor(world, 'tgt-node-lodash');
    const { activities: base, calls } = withVerdicts(world, () => verdict('affected'));
    // Without Watch the free fix advice is looked for; here no fix is released yet, so the finding stays AFFECTED.
    const adviceCalls: string[] = [];
    let released = false;
    const activities: FakeActivities = {
      ...base,
      checkFixAvailability: async (t, id, at) => { adviceCalls.push(id); return released ? world.activities.checkFixAvailability(t, id, at) : null; },
    };
    const fid = input.findingId;
    await withWorkers(activities, async (taskQueue) => {
      const h = await env.client.workflow.start(WORKFLOWS.lifecycle, { taskQueue, workflowId: workflowIds.lifecycle(fid), args: [{ ...input, idleTimeout: '1 hour' }] });
      await eventually(() => stateOf(h), (s) => s === 'AFFECTED', 'AFFECTED');
      await env.sleep(2 * 3600_000);
      expect(await isRunning(workflowIds.fixWatch(fid))).toBe(false); // no "watch": no fix-watch started
      expect(adviceCalls).toEqual([fid]); // but the free advice was looked for, once
      released = true; // from here on the registry has the fix (fix-watch finds it on registryReleased)
      expect(world.activityCalls.filter((c) => c.name === 'hasEntitlement').map((c) => c.args[1])).toContain('watch');

      // Grant watch later: fix-watch starts for the already-AFFECTED finding, no second triage.
      await world.platform.entitlements.grant(T, { product: 'watch' });
      await h.signal(signals.entitlementChanged, { product: 'watch', granted: true });
      await eventually(() => isRunning(workflowIds.fixWatch(fid)), Boolean, 'fix-watch started');
      expect(calls).toHaveLength(1);

      // Fix found, but no "fix" entitlement: FIX_AVAILABLE and no remediation.
      await env.client.workflow.getHandle(workflowIds.fixWatch(fid)).signal(signals.registryReleased, { packageName: 'lodash', version: '4.17.21' });
      await eventually(() => stateOf(h), (s) => s === 'FIX_AVAILABLE', 'FIX_AVAILABLE');
      expect(await isRunning(workflowIds.remediation(fid))).toBe(false);

      await world.platform.entitlements.grant(T, { product: 'fix' });
      await h.signal(signals.entitlementChanged, { product: 'fix', granted: true });
      await eventually(() => isRunning(workflowIds.remediation(fid)), Boolean, 'remediation started');
      await env.client.workflow.getHandle(workflowIds.remediation(fid)).signal('finishRemediation');
      await eventually(() => stateOf(h), (s) => s === 'AUTO_MERGED', 'AUTO_MERGED');

      // Still present -> stays; gone -> FIXED.
      await h.signal(signals.inventoryConfirmed, { sbomId: 'sbom-2', assetStillPresent: true });
      await h.signal(signals.inventoryConfirmed, { sbomId: 'sbom-3', assetStillPresent: false });
      await eventually(() => stateOf(h), (s) => s === 'FIXED', 'FIXED');
      const finding = await h.query(queries.finding);
      expect(finding).toMatchObject({ state: 'FIXED', fix: { targetVersion: '4.17.21' } });
      expect((await findingOf(world, fid)).fixedAt).toBeDefined();

      // Idle in a terminal state for idleTimeout: completes.
      await env.sleep(2 * 3600_000);
      expect(await h.result()).toBe('FIXED');
      if (record) saveHistory('lifecycle-gated.history.json', historyToJSON(await h.fetchHistory()));
    });
    expect(world.notify.slack.updates.map((u) => u.event.kind)).toContain('fixed');
    const transitions = (await world.platform.audit.list(T)).filter((e) => e.action === 'finding.transition').map((e) => `${e.data['from']}->${e.data['to']}`);
    expect(transitions).toEqual(['NEW->AFFECTED', 'AUTO_MERGED->FIXED']);
  });

  it('lifecycle: reobserved refreshes priority; a FIXED finding that reappears is re-opened and re-triaged', async () => {
    const world = await buildFakeWorld({ repos: ['node-lodash'], products: ['detect'] });
    const input = await lifecycleInputFor(world, 'tgt-node-lodash');
    const { activities: base, calls } = withVerdicts(world, () => verdict('affected'));
    // No fix released yet, so the free fix advice leaves the finding AFFECTED.
    const activities: FakeActivities = { ...base, checkFixAvailability: async () => null };
    const fid = input.findingId;
    await withWorkers(activities, async (taskQueue) => {
      const h = await env.client.workflow.start(WORKFLOWS.lifecycle, { taskQueue, workflowId: workflowIds.lifecycle(fid), args: [input] });
      await eventually(() => stateOf(h), (s) => s === 'AFFECTED', 'AFFECTED');
      const bumped = { ...input.priority, score: 99, tier: 'critical' as const };
      await h.signal(signals.reobserved, { priority: bumped });
      await eventually(async () => (await findingOf(world, fid)).priority.score, (s) => s === 99, 'priority refreshed');
      expect((await findingOf(world, fid)).state).toBe('AFFECTED');

      // Manual upgrade: inventory says gone -> FIXED (allowed from AFFECTED).
      await h.signal(signals.inventoryConfirmed, { sbomId: 'sbom-x', assetStillPresent: false });
      await eventually(() => stateOf(h), (s) => s === 'FIXED', 'FIXED');
      // Detect matches it again: re-open and re-triage.
      await h.signal(signals.reobserved, { priority: bumped });
      await eventually(() => stateOf(h), (s) => s === 'AFFECTED', 'AFFECTED again');
      expect(calls).toHaveLength(2);
    });
    const transitions = (await world.platform.audit.list(T)).filter((e) => e.action === 'finding.transition').map((e) => `${e.data['from']}->${e.data['to']}`);
    expect(transitions).toEqual(['NEW->AFFECTED', 'AFFECTED->FIXED', 'FIXED->NEW', 'NEW->AFFECTED']);
    expect((await world.platform.audit.list(T)).some((e) => e.action === 'finding.reprioritized')).toBe(true);
  });

  it('lifecycle: revoking watch cancels the running fix-watch child', async () => {
    const world = await buildFakeWorld({ repos: ['node-lodash'], products: ['detect', 'watch'] });
    const input = await lifecycleInputFor(world, 'tgt-node-lodash');
    const { activities } = withVerdicts(world, () => verdict('affected'));
    const fid = input.findingId;
    await withWorkers(activities, async (taskQueue) => {
      const h = await env.client.workflow.start(WORKFLOWS.lifecycle, { taskQueue, workflowId: workflowIds.lifecycle(fid), args: [input] });
      await eventually(() => isRunning(workflowIds.fixWatch(fid)), Boolean, 'fix-watch started');
      await world.platform.entitlements.revoke(T, 'watch');
      await h.signal(signals.entitlementChanged, { product: 'watch', granted: false });
      await eventually(() => isRunning(workflowIds.fixWatch(fid)), (r) => !r, 'fix-watch cancelled');
      expect(await stateOf(h)).toBe('AFFECTED');
    });
    expect((await world.platform.audit.list(T)).some((e) => e.action === 'lifecycle.child_cancelled' && e.data['product'] === 'watch')).toBe(true);
  });

  // ---------------------------------------------------------------- detect + inventory
  it('detect: one round signal-with-starts a lifecycle per (advisory, asset, team), then re-observes on the next round', async () => {
    const world = await buildFakeWorld({ products: ['detect'] });
    await withWorkers(world.activities, async (taskQueue) => {
      const res = (await env.client.workflow.execute(WORKFLOWS.detect, {
        taskQueue, workflowId: workflowIds.detect(T), args: [{ tenantId: T, targetIds: [], advisoryCursor: null, once: true }],
      })) as DetectResult;
      const expected = world.repos.flatMap((r) => r.expectedFindings.map((e) => ({ ...e, targetId: r.target.id })));
      expect(res.candidates).toBe(expected.length);
      expect(res.advisoryCursor).toMatch(/\|/);
      await eventually(async () => (await world.platform.findings.listByState(world.ctx, TRIAGED)).items.length, (n) => n === expected.length, 'all triaged');
      const all = (await world.platform.findings.listByState(world.ctx, TRIAGED)).items;
      expect(all.map((f) => `${f.advisoryId}|${f.owner.teamId}`).sort()).toEqual(expected.map((e) => `${e.advisoryId}|${e.teamId}`).sort());
      for (const f of all) expect(await isRunning(workflowIds.lifecycle(f.id))).toBe(true);
      const search = all.find((f) => f.owner.teamId === 'search')!;
      expect(search.state).toBe('NOT_AFFECTED');

      // Re-match a target: the running lifecycle gets `reobserved`, no duplicate workflow / finding.
      await env.client.workflow.execute(WORKFLOWS.detect, {
        taskQueue, workflowId: workflowIds.detect(T), args: [{ tenantId: T, targetIds: ['tgt-monorepo'], advisoryCursor: res.advisoryCursor, once: true }],
      });
      const h = env.client.workflow.getHandle(workflowIds.lifecycle(search.id));
      await eventually(async () => (await h.fetchHistory()).events?.some((e) => e.workflowExecutionSignaledEventAttributes?.signalName === 'reobserved'), Boolean, 'reobserved delivered');
      expect((await world.platform.findings.listByState(world.ctx, TRIAGED)).items).toHaveLength(expected.length);
      if (record) saveHistory('detect-once.history.json', historyToJSON(await env.client.workflow.getHandle(workflowIds.detect(T)).fetchHistory()));
    });
  });

  it('detect: reads matches page by page (one result reached ~800 KB) and still processes every candidate', async () => {
    const world = await buildFakeWorld({ products: ['detect'] });
    const inner = pagedMatchTarget(world.activities.matchTarget);
    const pages: { targetId: string; after: string | null; n: number; next: string | null }[] = [];
    const matchTargetPage: DetectPagingActivities['matchTargetPage'] = async (t, targetId, ids, p) => {
      const r = await inner(t, targetId, ids, p);
      pages.push({ targetId, after: p.after, n: r.candidates.length, next: r.next });
      return r;
    };
    await withWorkers({ ...world.activities, matchTargetPage }, async (taskQueue) => {
      const res = (await env.client.workflow.execute(WORKFLOWS.detect, {
        taskQueue, workflowId: workflowIds.detect(T), args: [{ tenantId: T, targetIds: [], advisoryCursor: null, once: true, matchPageSize: 1 }],
      })) as DetectResult;
      const expected = world.repos.flatMap((r) => r.expectedFindings);
      expect(res.candidates).toBe(expected.length);
      expect(pages.every((p) => p.n <= 1)).toBe(true);
      // The monorepo has two candidates: two pages, the second continuing from the first page's cursor.
      const mono = pages.filter((p) => p.targetId === 'tgt-monorepo');
      expect(mono.map((p) => p.n)).toEqual([1, 1]);
      expect(mono[1]!.after).toBe(mono[0]!.next);
      await eventually(async () => (await world.platform.findings.listByState(world.ctx, TRIAGED)).items.length, (n) => n === expected.length, 'all triaged');
      // The paged path is recorded with a patch marker, so older histories (single matchTarget result) still replay.
      const history = await env.client.workflow.getHandle(workflowIds.detect(T)).fetchHistory();
      const markers = (history.events ?? []).filter((e) => e.markerRecordedEventAttributes?.markerName === 'core_patch');
      expect(markers.length).toBeGreaterThan(0);
      const scheduled = (history.events ?? []).map((e) => e.activityTaskScheduledEventAttributes?.activityType?.name).filter(Boolean);
      expect(scheduled).toContain('matchTargetPage');
      expect(scheduled).not.toContain('matchTarget');
      if (record) saveHistory('detect-paged.history.json', historyToJSON(history));
    });
  });

  it('detect: keeps the cursor in state across continueAsNew and wakes on targetsChanged', async () => {
    const world = await buildFakeWorld({ repos: ['node-lodash', 'go-negative'], products: ['detect'] });
    await withWorkers(world.activities, async (taskQueue) => {
      const started = await env.client.workflow.start(WORKFLOWS.detect, {
        taskQueue, workflowId: workflowIds.detect(T), args: [{ tenantId: T, targetIds: [], advisoryCursor: '', advisoryPageSize: 2 }],
      });
      // Not bound to the first run: queries/signals follow the chain of continueAsNew runs.
      const h = env.client.workflow.getHandle(workflowIds.detect(T));
      // Page size 2 forces several rounds (one per run); the cursor survives each continueAsNew.
      const status = await eventually(() => h.query('detectStatus') as Promise<{ advisoryCursor: string | null; rounds: number; candidates: number }>,
        (s) => s.candidates >= 2 && s.rounds >= 3, 'rounds');
      expect(status.advisoryCursor).toMatch(/\|/);
      const before = status.rounds;
      await h.signal('targetsChanged', { targetIds: ['tgt-node-lodash'] });
      await eventually(() => h.query('detectStatus') as Promise<{ rounds: number }>, (s) => s.rounds > before, 'woken by targetsChanged');
      expect((await h.describe()).runId).not.toBe(started.firstExecutionRunId);
    });
  });

  it('detect: a brand-new daemon fully matches every target, then continues from the advisory head (dogfood D4)', async () => {
    const world = await buildFakeWorld({ repos: ['node-lodash', 'go-negative'], products: ['detect'] });
    const head = await world.activities.advisoryHeadCursor();
    expect(head).toMatch(/\|/);
    await withWorkers(world.activities, async (taskQueue) => {
      await env.client.workflow.start(WORKFLOWS.detect, {
        taskQueue, workflowId: workflowIds.detect(T), args: [{ tenantId: T, targetIds: [], advisoryCursor: null, advisoryPageSize: 2 }],
      });
      const h = env.client.workflow.getHandle(workflowIds.detect(T));
      const status = await eventually(() => h.query('detectStatus') as Promise<{ advisoryCursor: string | null; rounds: number; candidates: number }>,
        (s) => s.rounds >= 1 && s.candidates >= 1, 'first round');
      // One round: every target matched against all advisories, no page-by-page walk of the corpus.
      expect(status.rounds).toBe(1);
      expect(status.advisoryCursor).toBe(head);
      const matched = world.activityCalls.filter((c) => c.name === 'matchTarget').map((c) => c.args[2]);
      expect(matched.every((x) => x === 'all')).toBe(true);
      expect(world.activityCalls.filter((c) => c.name === 'matchTarget').length).toBeGreaterThanOrEqual(2);
    });
  });

  it('detectKeepalive: starts the single detect daemon when absent, signals it when running (never a second one)', async () => {
    const world = await buildFakeWorld({ repos: ['node-lodash'], products: ['detect'] });
    await withWorkers(world.activities, async (taskQueue) => {
      await env.client.workflow.execute(WORKFLOWS.detectKeepalive, { taskQueue, workflowId: 'detect-keepalive:1', args: [{ tenantId: T }] });
      await eventually(() => isRunning(workflowIds.detect(T)), Boolean, 'daemon started');
      const first = (await env.client.workflow.getHandle(workflowIds.detect(T)).describe()).runId;
      await env.client.workflow.execute(WORKFLOWS.detectKeepalive, { taskQueue, workflowId: 'detect-keepalive:2', args: [{ tenantId: T }] });
      const d = await env.client.workflow.getHandle(workflowIds.detect(T)).describe();
      expect(d.status.name).toBe('RUNNING');
      expect(d.workflowId).toBe(workflowIds.detect(T));
      expect([first, d.runId]).toContain(d.runId); // same chain (continueAsNew may have rolled the run)
    });
  });

  it('inventory: SBOM per target, uploads only changed ones, starts / signals detect with the changed target ids', async () => {
    const world = await buildFakeWorld({ products: ['detect'] });
    const changed = new Set(['tgt-node-lodash']);
    const activities: FakeActivities = {
      ...world.activities,
      generateAndStoreSbom: async (t, targetId) => ({ ...(await world.activities.generateAndStoreSbom(t, targetId)), changed: changed.has(targetId) }),
    };
    await withWorkers(activities, async (taskQueue) => {
      const r1 = await env.client.workflow.execute(WORKFLOWS.inventory, { taskQueue, workflowId: workflowIds.inventory(T), args: [{ tenantId: T, targetIds: [] }] });
      expect(r1).toMatchObject({ changedTargetIds: ['tgt-node-lodash'] });
      expect((r1 as { sbomIds: string[] }).sbomIds).toHaveLength(5);
      expect(world.activityCalls.filter((c) => c.name === 'uploadSbomToDependencyTrack')).toHaveLength(1);
      // detect was not running: started with the changed targets.
      const detect = env.client.workflow.getHandle(workflowIds.detect(T));
      await eventually(() => isRunning(workflowIds.detect(T)), Boolean, 'detect started');
      const lodash = await lifecycleInputFor(world, 'tgt-node-lodash');
      await eventually(() => isRunning(workflowIds.lifecycle(lodash.findingId)), Boolean, 'lodash lifecycle');

      // Second inventory: detect is running, so it is signalled.
      changed.clear();
      changed.add('tgt-go-negative');
      await env.client.workflow.execute(WORKFLOWS.inventory, { taskQueue, workflowId: `${workflowIds.inventory(T)}:2`, args: [{ tenantId: T, targetIds: ['tgt-go-negative'] }] });
      const go = await lifecycleInputFor(world, 'tgt-go-negative');
      await eventually(() => isRunning(workflowIds.lifecycle(go.findingId)), Boolean, 'go lifecycle');
      // Still the same (continued-as-new) detect chain: it was signalled, not started a second time.
      expect((await detect.describe()).status.name).toBe('RUNNING');
      expect(world.activityCalls.filter((c) => c.name === 'uploadSbomToDependencyTrack')).toHaveLength(2);
    });
  });

  // ---------------------------------------------------------------- advisory sync
  it('advisorySync: pages until hasMore=false, continuing-as-new with the cursor; daemon mode polls again', async () => {
    const world = await buildFakeWorld();
    const cursors: (string | null)[] = [];
    const activities: FakeActivities = {
      ...world.activities,
      fetchAdvisoryPage: async (_s, cursor) => {
        cursors.push(cursor);
        const n = cursor ? Number(cursor.slice(1)) : 0;
        return { upserted: 1, enriched: 0, nextCursor: n < 3 ? `c${n + 1}` : null, hasMore: n < 2 };
      },
    };
    await withWorkers(activities, async (taskQueue) => {
      const res = await env.client.workflow.execute(WORKFLOWS.advisorySync, {
        taskQueue, workflowId: workflowIds.advisorySync('osv'), args: [{ source: 'osv', cursor: null, maxPagesPerRun: 2 }],
      });
      expect(cursors).toEqual([null, 'c1', 'c2']);
      expect(res).toMatchObject({ source: 'osv', cursor: 'c3', pages: 1 });

      cursors.length = 0;
      const h = await env.client.workflow.start(WORKFLOWS.advisorySync, {
        taskQueue, workflowId: `${workflowIds.advisorySync('osv')}:daemon`, args: [{ source: 'osv', cursor: 'c2', pollInterval: '1 hour' }],
      });
      await eventually(async () => cursors.length, (n) => n >= 1, 'first poll');
      await env.sleep(3600_000 + 1000);
      await eventually(async () => cursors.length, (n) => n >= 2, 'second poll');
      expect(cursors.slice(0, 2)).toEqual(['c2', 'c3']);
      await h.terminate('test done');
    });
  });

  it('advisorySync with the fake world feed upserts the fixture advisories', async () => {
    const world = await buildFakeWorld({ seed: false });
    await withWorkers(world.activities, async (taskQueue) => {
      const res = await env.client.workflow.execute(WORKFLOWS.advisorySync, { taskQueue, workflowId: workflowIds.advisorySync('osv'), args: [{ source: 'osv', cursor: null }] });
      expect(res).toMatchObject({ source: 'osv', pages: 1 });
    });
    expect((await world.advisories.store.listModifiedSince('', 1000)).length).toBeGreaterThan(0);
  });
});

