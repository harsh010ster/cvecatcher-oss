/**
 * remediationWorkflow on the Temporal time-skipping test server, with the real FixActivities wired onto buildFakeWorld.
 *
 * The test server is a native binary: set TEMPORAL_TEST_SERVER_PATH (hermetic CI) or VC_TEMPORAL_DOWNLOAD=1
 * (SDK cached download), like packages/testkit. The committed-history replay test needs no server.
 */
import { existsSync, mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { historyToJSON } from '@temporalio/common/lib/proto-utils';
import { Worker } from '@temporalio/worker';
import { FactoryRegistry, findingId as makeFindingId, type Finding, type FixCandidate, type Remediator, type RemediatorKey } from '@cvecatcher/contracts';
import { queries, signals, WORKFLOWS, type RemediationInput, type RemediationResult } from '@cvecatcher/contracts/temporal';
import { RecordingRemediator } from '@cvecatcher/contracts/fakes';
import { bundleWorkflows, buildFakeWorld, createTestEnv, FIXTURE_NOW, type FakeWorld, type TestEnv } from '@cvecatcher/testkit';
import { AiPatchRemediator, createFixActivities, WorkflowDispatchError, type WorkflowDispatcher } from '../../src/activities/index.js';
import { fixWorkflowsPath } from '../../src/workflows/index.js';

const HISTORY_FIXTURE = new URL('./fixtures/remediation-ai-patch.history.json', import.meta.url);
const canRunServer = !!process.env['TEMPORAL_TEST_SERVER_PATH'] || process.env['VC_TEMPORAL_DOWNLOAD'] === '1';

class RecordingDispatcher implements WorkflowDispatcher {
  readonly dispatches: { repo: string; ref: string; inputs: Record<string, string> }[] = [];
  constructor(private readonly fail = false) {}
  async dispatchWorkflow(_c: unknown, repo: string, _w: string, ref: string, inputs: Record<string, string>) {
    if (this.fail) throw new WorkflowDispatchError(404, 'Not Found');
    this.dispatches.push({ repo, ref, inputs });
  }
}

interface Scenario {
  world: FakeWorld;
  dispatcher: RecordingDispatcher;
  finding: Finding;
  input: RemediationInput;
  activities: object;
}

/** One lodash finding in FIX_AVAILABLE, the real FixActivities on the fake world's stores. */
async function scenario(opts: { breaking?: boolean; remediators?: Remediator[]; aiProvider?: 'anthropic-api' | 'disabled'; failDispatch?: boolean } = {}): Promise<Scenario> {
  const world = await buildFakeWorld({ repos: ['node-lodash'], ...(opts.aiProvider ? { aiProvider: opts.aiProvider } : {}) });
  const t = world.tenantId;
  const [c] = await world.activities.matchTarget(t, 'tgt-node-lodash', 'all');
  const target = (await world.inventory.targets.get(world.ctx, 'tgt-node-lodash'))!;
  const fix: FixCandidate = {
    currentVersion: c!.asset.version, targetVersion: '4.17.21', bump: 'patch', fixedVersions: ['4.17.21'], remainingAdvisories: [],
    withinConstraint: true, foundAt: FIXTURE_NOW,
    risk: { breaking: opts.breaking ?? false, areas: opts.breaking ? ['template'] : [], confidence: 0.95, source: 'deterministic' },
  };
  const finding: Finding = {
    id: makeFindingId(t, c!.advisoryId, c!.asset.id, 'checkout'), tenantId: t, advisoryId: c!.advisoryId, aliases: [], asset: c!.asset,
    targetRef: target.ref, owner: { teamId: 'checkout', resolvedBy: 'codeowners', matchedRule: '*' }, state: 'FIX_AVAILABLE',
    priority: await world.activities.scoreCandidate(t, c!), fix, createdAt: FIXTURE_NOW, updatedAt: FIXTURE_NOW,
  };
  await world.platform.findings.upsert(world.ctx, finding);

  const dispatcher = new RecordingDispatcher(opts.failDispatch);
  const remediators = opts.remediators
    ? opts.remediators.reduce((r, x) => r.register(x), new FactoryRegistry<RemediatorKey, Remediator>('RemediatorFactory'))
    : world.remediation.remediators;
  const fixActivities = createFixActivities({
    contextFor: async (tenantId) => world.ctxFor(tenantId),
    findings: world.platform.findings,
    targets: world.inventory.targets,
    advisories: world.advisories.store,
    remediators,
    github: world.remediation.github,
    ecosystems: world.ecosystems,
    aiPatch: new AiPatchRemediator({ dispatcher, tenants: world.platform.tenants, redactor: world.ai.redactor, aiCallLog: world.ai.callLog, clock: world.clock }),
  });
  return { world, dispatcher, finding, input: { tenantId: t, findingId: finding.id, fix }, activities: { ...world.activities, ...fixActivities } };
}

async function auditActions(w: FakeWorld): Promise<string[]> {
  return (await w.platform.audit.list(w.tenantId)).map((e) => e.action);
}

async function until(pred: () => Promise<boolean> | boolean, what: string): Promise<void> {
  for (let i = 0; i < 500; i++) {
    if (await pred()) return;
    await new Promise((r) => setTimeout(r, 20));
  }
  throw new Error(`timed out waiting for ${what}`);
}

let seq = 0;
const wfId = (name: string) => `remediation-${name}-${process.pid}-${++seq}`;

describe.skipIf(!canRunServer)('remediationWorkflow (time-skipping)', () => {
  let env: TestEnv;
  beforeAll(async () => {
    env = await createTestEnv({ downloadDir: process.env['TEMPORAL_TEST_SERVER_DOWNLOAD_DIR'] ?? mkdtempSync(join(tmpdir(), 'vc-temporal-')) });
  }, 300_000);
  afterAll(async () => {
    await env?.teardown();
  });

  const run = <T>(s: Scenario, fn: (taskQueue: string) => Promise<T>) =>
    env.runWorker({ workflowsPath: fixWorkflowsPath, activities: s.activities }, fn);

  it('noop outcome -> FIXED without opening a PR', async () => {
    const noop: Remediator = { key: 'renovate', supports: () => true, propose: async () => ({ kind: 'noop', reason: 'lockfile already at 4.17.21' }) };
    const s = await scenario({ remediators: [noop] });
    const result: RemediationResult = await run(s, (taskQueue) =>
      env.client.workflow.execute(WORKFLOWS.remediation, { taskQueue, workflowId: wfId('noop'), args: [s.input] }));
    expect(result).toEqual({ state: 'FIXED' });
    const f = (await s.world.platform.findings.get(s.world.ctx, s.finding.id))!;
    expect(f.state).toBe('FIXED');
    expect(f.fixedAt).toBeDefined();
    expect(await auditActions(s.world)).toEqual(['remediation.noop']);
  }, 120_000);

  it('clean patch with green CI -> AUTO_MERGED', async () => {
    const s = await scenario();
    const result: RemediationResult = await run(s, async (taskQueue) => {
      const h = await env.client.workflow.start(WORKFLOWS.remediation, { taskQueue, workflowId: wfId('clean'), args: [s.input] });
      await until(async () => (await h.query(queries.state)) === 'PR_OPEN', 'PR_OPEN');
      await h.signal(signals.ciResult, { prId: '1', status: 'success', url: 'https://ci.example/run/1' });
      return h.result();
    });
    expect(result.state).toBe('AUTO_MERGED');
    expect(result.decision).toEqual({ merge: true, reasons: ['all policy checks passed'] });
    expect(result.remediation).toMatchObject({ id: '1', aiAuthored: false, remediator: 'renovate' });
    expect(s.world.remediation.github.merges).toEqual([{ repo: s.finding.targetRef, pr: 1 }]);
    expect((await s.world.platform.findings.get(s.world.ctx, s.finding.id))!.state).toBe('AUTO_MERGED');
    expect(await auditActions(s.world)).toEqual(['remediation.opened', 'pr.auto_merged']);
    expect(s.world.notify.slack.posts).toHaveLength(0);
    expect(s.dispatcher.dispatches).toHaveLength(0);
  }, 120_000);

  it('no CI result within the timeout -> ci "timeout" -> AWAITING_REVIEW + owner notified', async () => {
    const s = await scenario();
    const started = await env.env.currentTimeMs();
    const result: RemediationResult = await run(s, (taskQueue) =>
      env.client.workflow.execute(WORKFLOWS.remediation, { taskQueue, workflowId: wfId('timeout'), args: [s.input, { reviewTimeout: '7 days' }] }));
    expect(result.state).toBe('AWAITING_REVIEW');
    expect(result.decision?.merge).toBe(false);
    expect(result.decision?.reasons).toContain('ci timeout');
    expect((await env.env.currentTimeMs()) - started).toBeGreaterThanOrEqual(6 * 3600_000 + 7 * 86400_000);
    expect(s.world.remediation.github.merges).toEqual([]);
    expect(s.world.notify.slack.posts).toHaveLength(1);
    expect(s.world.notify.slack.posts[0]!.event).toMatchObject({ kind: 'awaiting_review', aiDerived: false, actions: ['take_it'] });
    expect((await s.world.platform.findings.get(s.world.ctx, s.finding.id))!.state).toBe('AWAITING_REVIEW');
    expect(await auditActions(s.world)).toEqual(['remediation.opened', 'remediation.awaiting_review']);
  }, 120_000);

  it('red CI on a breaking upgrade -> ai-patch -> green CI -> AWAITING_REVIEW (AI-authored never auto-merges)', async () => {
    const s = await scenario({ breaking: true });
    const run1 = await run(s, async (taskQueue) => {
      const workflowId = wfId('ai-patch');
      const h = await env.client.workflow.start(WORKFLOWS.remediation, { taskQueue, workflowId, args: [s.input] });
      await until(async () => (await h.query(queries.state)) === 'PR_OPEN', 'PR_OPEN');
      await h.signal(signals.ciResult, { prId: '1', status: 'failure', summary: 'TypeError: _.template is not a function' });
      await until(async () => (await auditActions(s.world)).includes('remediation.ai_patch'), 'ai-patch');
      await h.signal(signals.ciResult, { prId: '1', status: 'success' });
      await until(async () => (await h.query(queries.state)) === 'AWAITING_REVIEW', 'AWAITING_REVIEW');
      await h.signal(signals.merged, { prId: '1', actorRef: 'pr_ref_1' });
      const result: RemediationResult = await h.result();
      return { result, history: await h.fetchHistory() };
    });
    const { result } = run1;
    expect(result.state).toBe('AWAITING_REVIEW');
    expect(result.remediation).toMatchObject({ id: '1', aiAuthored: true });
    expect(result.decision?.merge).toBe(false);
    expect(result.decision?.reasons).toContain('ai-authored change requires human review');
    expect(s.world.remediation.github.merges).toEqual([]);

    expect(s.dispatcher.dispatches).toHaveLength(1);
    expect(s.dispatcher.dispatches[0]).toMatchObject({ repo: s.finding.targetRef, ref: 'cvecatcher/lodash-4.17.21' });
    expect(s.dispatcher.dispatches[0]!.inputs['prompt']).toContain('TypeError: _.template is not a function');

    const f = (await s.world.platform.findings.get(s.world.ctx, s.finding.id))!;
    expect(f.state).toBe('AWAITING_REVIEW');
    expect(f.remediation?.aiAuthored).toBe(true);
    expect(s.world.notify.slack.posts).toHaveLength(1);
    expect(s.world.notify.slack.posts[0]!.event.aiDerived).toBe(true);
    const audit = await s.world.platform.audit.list(s.world.tenantId);
    expect(audit.map((e) => e.action)).toEqual(['remediation.opened', 'remediation.ai_patch', 'remediation.awaiting_review', 'pr.merged']);
    expect(audit[1]!.actor).toEqual({ type: 'ai', ref: 'ai-patch' });
    expect(audit[3]!.actor).toEqual({ type: 'human', ref: 'pr_ref_1' });

    // Replay the run we just made against the current workflow code (determinism check).
    await Worker.runReplayHistory({ workflowBundle: await bundleWorkflows(fixWorkflowsPath) }, run1.history);
    if (process.env['UPDATE_REPLAY_FIXTURES'] === '1') writeFileSync(HISTORY_FIXTURE, `${historyToJSON(run1.history)}\n`);
  }, 120_000);

  it('red CI with AI disabled for the tenant -> no ai-patch -> AWAITING_REVIEW', async () => {
    const s = await scenario({ breaking: true, aiProvider: 'disabled' });
    const result: RemediationResult = await run(s, async (taskQueue) => {
      const h = await env.client.workflow.start(WORKFLOWS.remediation, { taskQueue, workflowId: wfId('ai-off'), args: [s.input, { reviewTimeout: '1 day' }] });
      await until(async () => (await h.query(queries.state)) === 'PR_OPEN', 'PR_OPEN');
      await h.signal(signals.ciResult, { prId: '1', status: 'failure', summary: 'tests failed' });
      return h.result();
    });
    expect(result.state).toBe('AWAITING_REVIEW');
    expect(result.remediation?.aiAuthored).toBe(false);
    expect(result.decision?.reasons).toContain('ci failure');
    expect(s.dispatcher.dispatches).toHaveLength(0);
  }, 120_000);

  it('a failing ai-patch dispatch (non-retryable) routes the red PR to review instead of failing the workflow', async () => {
    const s = await scenario({ breaking: true, failDispatch: true });
    const result: RemediationResult = await run(s, async (taskQueue) => {
      const h = await env.client.workflow.start(WORKFLOWS.remediation, { taskQueue, workflowId: wfId('ai-fail'), args: [s.input, { reviewTimeout: '1 day' }] });
      await until(async () => (await h.query(queries.state)) === 'PR_OPEN', 'PR_OPEN');
      await h.signal(signals.ciResult, { prId: '1', status: 'failure', summary: 'tests failed' });
      return h.result();
    });
    expect(result).toMatchObject({ state: 'AWAITING_REVIEW', remediation: { aiAuthored: false }, decision: { merge: false } });
    expect(result.decision?.reasons).toContain('ci failure');
    expect(await auditActions(s.world)).toEqual(['remediation.opened', 'remediation.awaiting_review']);
  }, 120_000);

  it('red CI on a non-breaking upgrade does not call ai-patch', async () => {
    const s = await scenario({ breaking: false });
    const result: RemediationResult = await run(s, async (taskQueue) => {
      const h = await env.client.workflow.start(WORKFLOWS.remediation, { taskQueue, workflowId: wfId('red'), args: [s.input, { reviewTimeout: '1 day' }] });
      await h.signal(signals.ciResult, { prId: '1', status: 'failure' }); // may arrive before the PR is open: buffered
      return h.result();
    });
    expect(result.state).toBe('AWAITING_REVIEW');
    expect(result.decision?.reasons).toEqual(['ci failure']);
    expect(s.dispatcher.dispatches).toHaveLength(0);
  }, 120_000);

  it('a human merge while CI is pending hands the finding over without notifying', async () => {
    const s = await scenario();
    const result: RemediationResult = await run(s, async (taskQueue) => {
      const h = await env.client.workflow.start(WORKFLOWS.remediation, { taskQueue, workflowId: wfId('early'), args: [s.input] });
      await until(async () => (await h.query(queries.state)) === 'PR_OPEN', 'PR_OPEN');
      await h.signal(signals.merged, { prId: '1' });
      return h.result();
    });
    expect(result).toMatchObject({ state: 'AWAITING_REVIEW', decision: { merge: false } });
    expect(s.world.remediation.github.merges).toEqual([]);
    expect(s.world.notify.slack.posts).toHaveLength(0);
    expect(await auditActions(s.world)).toEqual(['remediation.opened', 'pr.merged']);
  }, 120_000);

  it('no remediator for the target -> stays FIX_AVAILABLE', async () => {
    const none: Remediator = new (class extends RecordingRemediator { override supports() { return false; } })('renovate');
    const s = await scenario({ remediators: [none] });
    const result: RemediationResult = await run(s, (taskQueue) =>
      env.client.workflow.execute(WORKFLOWS.remediation, { taskQueue, workflowId: wfId('none'), args: [s.input] }));
    expect(result).toEqual({ state: 'FIX_AVAILABLE' });
    expect((await s.world.platform.findings.get(s.world.ctx, s.finding.id))!.state).toBe('FIX_AVAILABLE');
    expect(await auditActions(s.world)).toEqual(['remediation.unsupported']);
  }, 120_000);
});

describe('remediationWorkflow replay (committed history)', () => {
  it.skipIf(!existsSync(HISTORY_FIXTURE))('replays the recorded red CI -> ai-patch -> review run without non-determinism', async () => {
    const history: unknown = JSON.parse(readFileSync(HISTORY_FIXTURE, 'utf8'));
    await Worker.runReplayHistory({ workflowBundle: await bundleWorkflows(fixWorkflowsPath) }, history);
  }, 120_000);
});
