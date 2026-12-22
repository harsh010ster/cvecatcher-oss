/**
 * WP-124 on the Temporal time-skipping server (gated like workflows.test.ts: TEMPORAL_TEST_SERVER_PATH or
 * VC_TEMPORAL_DOWNLOAD=1):
 *   - detectWorkflow records one CheckRecord per target it matches in step 1 ('scan'), and once a day re-matches every
 *     target ('daily-match'), quiet ones included; a worker without recordCheck does not stop the daemon;
 *   - findingLifecycleWorkflow computes the free fix advice for a workspace without Watch (no alert, no AI risk).
 */
import { afterEach, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { findingId, workflowIds, type Verdict } from '@cvecatcher/contracts';
import { TASK_QUEUES, WORKFLOWS, type LifecycleInput } from '@cvecatcher/contracts/temporal';
import { buildFakeWorld, bundleWorkflows, createTestEnv, type FakeActivities, type FakeWorld, type TestEnv, type WorkflowBundle } from '@cvecatcher/testkit';
import { createDetectActivities, type DetectResult } from '../src/index.js';
import { targetsChanged } from '../src/workflows/signals.js';
import { depsFromWorld } from './helpers.js';
import { InMemoryCheckHistory } from './check-world.js';

const canRunServer = !!process.env['TEMPORAL_TEST_SERVER_PATH'] || process.env['VC_TEMPORAL_DOWNLOAD'] === '1';
const T = 't-acme';
const LONG_AGO = '2000-01-01T00:00:00.000Z';

describe.skipIf(!canRunServer)('detectWorkflow check history', () => {
  let env: TestEnv;
  let bundle: WorkflowBundle;
  beforeAll(async () => { bundle = await bundleWorkflows('./workflows/index.ts', { from: import.meta.url }); }, 120_000);
  beforeEach(async () => { env = await createTestEnv({ logLevel: 'ERROR' }); }, 120_000);
  afterEach(async () => { await env?.teardown(); });

  async function setup(withRecord = true) {
    const world = await buildFakeWorld({ products: ['detect'] });
    const history = new InMemoryCheckHistory();
    const real = createDetectActivities(depsFromWorld(world, { checkHistory: history }));
    const head = (await world.activities.advisoryHeadCursor())!;
    const activities: Record<string, unknown> = { ...world.activities, matchTargetPage: real.matchTargetPage, targetsAffectedBy: real.targetsAffectedBy, matchDeltaPage: real.matchDeltaPage };
    if (withRecord) activities['recordCheck'] = real.recordCheck;
    return { world, history, head, activities: activities as unknown as FakeActivities };
  }

  const run = (s: Awaited<ReturnType<typeof setup>>, input: Record<string, unknown>, signalTargets?: string[]) =>
    env.runWorker({ workflowBundle: bundle, activities: s.activities }, async (taskQueue) => {
      const args = [{ tenantId: T, targetIds: [], advisoryCursor: s.head, stats: { rounds: 0, candidates: 0 }, once: true, ...input }];
      const id = `${workflowIds.detect(T)}:${Math.random().toString(36).slice(2)}`;
      const h = signalTargets
        ? await env.client.workflow.signalWithStart(WORKFLOWS.detect, { taskQueue, workflowId: id, args, signal: targetsChanged, signalArgs: [{ targetIds: signalTargets }] })
        : await env.client.workflow.start(WORKFLOWS.detect, { taskQueue, workflowId: id, args });
      return (await h.result()) as DetectResult;
    });

  it('a changed target gets a scan record; no daily re-match before a day has passed', async () => {
    const s = await setup();
    const target = s.world.repos[0]!.target.id;
    await run(s, { lastDailyCheckAt: new Date().toISOString() }, [target]);
    const recs = s.history.all();
    expect(recs.map((r) => [r.targetId, r.kind])).toEqual([[target, 'scan']]);
    expect(recs[0]!.counts.open).toBe(recs[0]!.state!.open.length);
    expect(recs[0]!.newFindingIds).toEqual([]); // first check of the target
  });

  it('once a day every target is re-matched and recorded; a second day with nothing new records quiet checks', async () => {
    const s = await setup();
    const all = s.world.repos.map((r) => r.target.id).sort();
    await run(s, { lastDailyCheckAt: LONG_AGO });
    expect(s.history.all().map((r) => r.targetId).sort()).toEqual(all);
    expect(s.history.all().every((r) => r.kind === 'daily-match')).toBe(true);
    const firstDay = s.history.all().length;
    await run(s, { lastDailyCheckAt: LONG_AGO });
    const second = s.history.all().slice(firstDay);
    expect(second.map((r) => r.targetId).sort()).toEqual(all);
    for (const r of second) expect([r.newFindingIds, r.fixedFindingIds, r.escalatedFindingIds]).toEqual([[], [], []]);
    expect(second.some((r) => r.counts.open > 0)).toBe(true);
  });

  it('a target that inventory changed in the same round is a scan, not a daily match', async () => {
    const s = await setup();
    const target = s.world.repos[0]!.target.id;
    await run(s, { lastDailyCheckAt: LONG_AGO, targetIds: [target] });
    const kinds = new Map(s.history.all().map((r) => [r.targetId, r.kind]));
    expect(kinds.get(target)).toBe('scan');
    expect([...kinds.values()].filter((k) => k === 'daily-match')).toHaveLength(s.world.repos.length - 1);
  });

  it('a worker without recordCheck (older worker) does not stop the daemon', async () => {
    const s = await setup(false);
    const res = await run(s, { lastDailyCheckAt: LONG_AGO });
    expect(res.rounds).toBe(1);
    expect(s.history.all()).toEqual([]);
  });
});

const affected: Verdict = { verdict: 'affected', confidence: 1, evidence: [], source: 'deterministic', analyzer: 'mock', inputHash: 'h' };

async function lifecycleInput(world: FakeWorld): Promise<LifecycleInput> {
  const a = world.activities;
  const [candidate] = await a.matchTarget(T, 'tgt-node-lodash', 'all');
  const owner = await a.resolveOwner(T, candidate!.asset, 'tgt-node-lodash');
  const priority = await a.scoreCandidate(T, candidate!);
  return { tenantId: T, findingId: findingId(T, candidate!.advisoryId, candidate!.asset.id, owner.teamId), candidate: candidate!, owner, priority };
}

async function eventually<R>(fn: () => Promise<R>, ok: (r: R) => boolean, what: string, timeoutMs = 20_000): Promise<R> {
  const end = Date.now() + timeoutMs;
  let last: R | undefined;
  while (Date.now() < end) {
    last = await fn();
    if (ok(last)) return last;
    await new Promise((r) => setTimeout(r, 50));
  }
  throw new Error(`timed out waiting for ${what}; last=${JSON.stringify(last)}`);
}

describe.skipIf(!canRunServer)('lifecycle: free fix advice without Watch', () => {
  let env: TestEnv;
  let bundle: WorkflowBundle;
  beforeAll(async () => { bundle = await bundleWorkflows('./workflows/index.ts', { from: import.meta.url }); }, 120_000);
  beforeEach(async () => { env = await createTestEnv({ logLevel: 'ERROR' }); }, 120_000);
  afterEach(async () => { await env?.teardown(); });

  it('a Free workspace (detect only) gets the FixCandidate on its finding, with no alert and no AI release risk', async () => {
    const world = await buildFakeWorld({ repos: ['node-lodash'], products: ['detect'] });
    const input = await lifecycleInput(world);
    const fid = input.findingId;
    const activities: FakeActivities = { ...world.activities, analyzeReachability: async () => affected };
    await env.runWorker({ workflowBundle: bundle, activities, taskQueue: TASK_QUEUES.watch }, () =>
      env.runWorker({ workflowBundle: bundle, activities }, async (taskQueue) => {
        const h = await env.client.workflow.start(WORKFLOWS.lifecycle, { taskQueue, workflowId: workflowIds.lifecycle(fid), args: [input] });
        await eventually(async () => (await world.platform.findings.get(world.ctx, fid))?.state, (s) => s === 'FIX_AVAILABLE', 'fix advice');
        await h.terminate();
      }));
    const f = (await world.platform.findings.get(world.ctx, fid))!;
    expect(f.fix).toMatchObject({ currentVersion: f.asset.version });
    expect(f.fix?.risk).toBeUndefined();
    const names = world.activityCalls.map((c) => c.name);
    expect(names).toContain('checkFixAvailability');
    expect(names).not.toContain('classifyReleaseRisk');
    expect(names).not.toContain('proposeRemediation');
    // The only owner notification is the 'affected' one triage sends; nothing for the fix (Watch's alert stays paid).
    const notes = world.activityCalls.filter((c) => c.name === 'notifyOwner').map((c) => (c.args[1] as { kind: string }).kind);
    expect(notes).not.toContain('state_changed');
  });
});
