/**
 * WP-75 detectWorkflow: delta-only step 1 and affected-only step 2, on the Temporal time-skipping server, plus replay
 * of recorded histories for the OLD (pre-WP-75 code) and NEW path, so running daemons keep replaying.
 *
 * The time-skipping server tests run when TEMPORAL_TEST_SERVER_PATH is set or VC_TEMPORAL_DOWNLOAD=1 (see
 * workflows.test.ts); the replay tests need no server. VC_RECORD_HISTORY=1 rewrites incremental-new.history.json.
 * incremental-old.history.json was recorded once from the pre-WP-75 detect.ts (integration 4a9f3bd) with
 * VC_RECORD_OLD_HISTORY=1, which runs only the scenario (the old code ignores deltas, so the assertions do not apply).
 */
import { readFileSync, writeFileSync } from 'node:fs';
import { afterEach, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { Worker } from '@temporalio/worker';
import { historyToJSON } from '@temporalio/common/lib/proto-utils';
import { workflowIds, type Advisory, type InventoryDelta } from '@cvecatcher/contracts';
import { InMemoryInventoryDeltaRepository } from '@cvecatcher/contracts/fakes';
import { WORKFLOWS } from '@cvecatcher/contracts/temporal';
import { buildFakeWorld, bundleWorkflows, createTestEnv, type FakeWorld, type TestEnv, type WorkflowBundle } from '@cvecatcher/testkit';
import { createDetectActivities, type DetectResult } from '../src/index.js';
import { AFFECTED_TARGETS_PATCH, DELTA_MATCH_PATCH, targetsChanged, type TargetsChangedSignal } from '../src/workflows/signals.js';
import { depsFromWorld } from './helpers.js';

const canRunServer = !!process.env['TEMPORAL_TEST_SERVER_PATH'] || process.env['VC_TEMPORAL_DOWNLOAD'] === '1';
const recordNew = process.env['VC_RECORD_HISTORY'] === '1';
const recordOld = process.env['VC_RECORD_OLD_HISTORY'] === '1';
const T = 't-acme';
const fixture = (name: string) => new URL(`./${name}`, import.meta.url);
/** Patch ids recorded in a history (core_patch markers). */
function patchIds(historyJson: string): string[] {
  const h = JSON.parse(historyJson) as { events: { markerRecordedEventAttributes?: { markerName?: string; details?: Record<string, { payloads?: { data?: string }[] }> } }[] };
  return h.events.flatMap((e) => {
    const m = e.markerRecordedEventAttributes;
    if (m?.markerName !== 'core_patch') return [];
    const data = m.details?.['patch-data']?.payloads?.[0]?.data;
    return data ? [(JSON.parse(Buffer.from(data, 'base64').toString()) as { id: string }).id] : [];
  });
}
const saveHistory = (name: string, json: string) => writeFileSync(fixture(name), json.replace(/"identity": *"[^"]*"/g, '"identity": "test-worker"'));

const NEW_ADVISORY: Advisory = {
  id: 'CVE-2099-0075', aliases: [], sources: ['osv'], summary: 'WP-75 test advisory (lodash)', published: '2099-06-01T00:00:00Z', modified: '2099-06-01T00:00:00Z',
  cvss: [{ version: '3.1', score: 9.8, vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H' }],
  affected: [{ ecosystem: 'npm', packageName: 'lodash', ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '99.0.0' }] }] }],
  references: [],
};

interface Scenario {
  world: FakeWorld;
  activities: Record<string, (...args: never[]) => Promise<unknown>>;
  calls: { name: string; args: unknown[] }[];
  head: string;
  deltaTarget: string;
  delta: InventoryDelta;
  lodashUsers: string[];
}

/** Fake world + real detect activities for matching, a stored delta for one target, and one new lodash advisory. */
async function scenario(): Promise<Scenario> {
  const world = await buildFakeWorld({ products: ['detect'] });
  const deltas = new InMemoryInventoryDeltaRepository();
  const real = createDetectActivities(depsFromWorld(world, { inventoryDeltas: deltas }));
  const head = (await world.activities.advisoryHeadCursor())!;
  // The delta target: the one with the most components; its delta "added" one of them.
  const sizes = await Promise.all(world.repos.map(async (r) => ({ id: r.target.id, sbom: (await world.inventory.sboms.latest(world.ctx, r.target.id))! })));
  const { id: deltaTarget, sbom } = sizes.sort((a, b) => b.sbom.components.length - a.sbom.components.length || (a.id < b.id ? -1 : 1))[0]!;
  const delta: InventoryDelta = {
    id: 'delta-wp75', tenantId: T, targetId: deltaTarget, fromSbomId: null, toSbomId: sbom.id, fromRevision: null, toRevision: sbom.sourceRevision,
    createdAt: sbom.generatedAt, added: [sbom.components[0]!], removed: [], changed: [],
  };
  await deltas.put(world.ctx, delta);
  await world.advisories.store.upsert([NEW_ADVISORY]);
  const lodashUsers = world.repos.filter((r) => r.components.some((c) => c.purl?.startsWith('pkg:npm/lodash@'))).map((r) => r.target.id).sort();
  const calls: { name: string; args: unknown[] }[] = [];
  const rec = <A extends unknown[], R>(name: string, fn: (...a: A) => Promise<R>) => async (...a: A) => { calls.push({ name, args: structuredClone(a) }); return fn(...a); };
  const activities = {
    ...world.activities,
    matchTargetPage: rec('matchTargetPage', real.matchTargetPage),
    targetsAffectedBy: rec('targetsAffectedBy', real.targetsAffectedBy),
    matchDeltaPage: rec('matchDeltaPage', real.matchDeltaPage),
  } as unknown as Scenario['activities'];
  return { world, activities, calls, head, deltaTarget, delta, lodashUsers };
}

describe.skipIf(!canRunServer)('detectWorkflow WP-75 (time-skipping server)', () => {
  let env: TestEnv;
  let bundle: WorkflowBundle;
  beforeAll(async () => { bundle = await bundleWorkflows('./workflows/index.ts', { from: import.meta.url }); }, 120_000);
  beforeEach(async () => { env = await createTestEnv({ logLevel: 'ERROR' }); }, 120_000);
  afterEach(async () => { await env?.teardown(); });

  const runOnce = (s: Scenario, input: Record<string, unknown>, signal?: TargetsChangedSignal) =>
    env.runWorker({ workflowBundle: bundle, activities: s.activities }, async (taskQueue) => {
      const args = [{ tenantId: T, targetIds: [], advisoryCursor: s.head, stats: { rounds: 0, candidates: 0 }, once: true, ...input }];
      const h = signal
        ? await env.client.workflow.signalWithStart(WORKFLOWS.detect, { taskQueue, workflowId: workflowIds.detect(T), args, signal: targetsChanged, signalArgs: [signal] })
        : await env.client.workflow.start(WORKFLOWS.detect, { taskQueue, workflowId: workflowIds.detect(T), args });
      const res = (await h.result()) as DetectResult;
      return { res, history: await env.client.workflow.getHandle(workflowIds.detect(T)).fetchHistory() };
    });

  it.skipIf(recordOld)('a targetsChanged delta matches only its assets; a new advisory only the targets using its package', async () => {
    const s = await scenario();
    const { res, history } = await runOnce(s, {}, { targetIds: [s.deltaTarget], deltas: { [s.deltaTarget]: s.delta.id } });
    expect(res.rounds).toBe(1);

    // step 1: the delta, never the whole target
    const deltaCalls = s.calls.filter((c) => c.name === 'matchDeltaPage');
    expect(deltaCalls.map((c) => c.args.slice(1, 3))).toEqual([[s.deltaTarget, [s.delta.id]]]);
    expect(s.calls.some((c) => c.name === 'matchTargetPage' && c.args[2] === 'all')).toBe(false);
    // step 2: the advisory page, only against the lodash users
    expect(s.calls.filter((c) => c.name === 'targetsAffectedBy').map((c) => c.args[1])).toEqual([[NEW_ADVISORY.id]]);
    const step2 = [...new Set(s.calls.filter((c) => c.name === 'matchTargetPage').map((c) => c.args[1] as string))].sort();
    expect(step2).toEqual(s.lodashUsers);
    expect(step2.length).toBeLessThan(s.world.repos.length);
    const scheduled = (history.events ?? []).map((e) => e.activityTaskScheduledEventAttributes?.activityType?.name).filter(Boolean);
    expect(scheduled).not.toContain('listTargets'); // detect never lists every target

    expect(patchIds(historyToJSON(history))).toEqual(expect.arrayContaining([DELTA_MATCH_PATCH, AFFECTED_TARGETS_PATCH]));
    if (recordNew) saveHistory('incremental-new.history.json', historyToJSON(history));
  });

  it.skipIf(recordOld)('deltas carried over continueAsNew (pendingDeltas) are matched as deltas; a full request wins over a delta', async () => {
    const s = await scenario();
    const other = s.world.repos.map((r) => r.target.id).find((id) => id !== s.deltaTarget)!;
    // other: pending in full (input) AND with a delta -> full; deltaTarget: delta only
    await runOnce(s, { targetIds: [other], pendingDeltas: { [s.deltaTarget]: [s.delta.id], [other]: [s.delta.id] } });
    expect(s.calls.filter((c) => c.name === 'matchDeltaPage').map((c) => c.args[1])).toEqual([s.deltaTarget]);
    expect(s.calls.filter((c) => c.name === 'matchTargetPage' && c.args[2] === 'all').map((c) => c.args[1])).toEqual([other]);
  });

  it.skipIf(recordOld)('falls back to the pre-WP-75 behaviour when the worker does not register the new activities', async () => {
    const s = await scenario();
    const { targetsAffectedBy: _a, matchDeltaPage: _b, ...older } = s.activities;
    await env.runWorker({ workflowBundle: bundle, activities: older }, async (taskQueue) => {
      await env.client.workflow.signalWithStart(WORKFLOWS.detect, {
        taskQueue, workflowId: workflowIds.detect(T), signal: targetsChanged, signalArgs: [{ targetIds: [s.deltaTarget], deltas: { [s.deltaTarget]: s.delta.id } }],
        args: [{ tenantId: T, targetIds: [], advisoryCursor: s.head, stats: { rounds: 0, candidates: 0 }, once: true }],
      }).then((h) => h.result());
    });
    // whole delta target, then every target for the advisory page
    const pages = s.calls.filter((c) => c.name === 'matchTargetPage');
    expect(pages.filter((c) => c.args[2] === 'all').map((c) => c.args[1])).toEqual([s.deltaTarget]);
    expect([...new Set(pages.filter((c) => c.args[2] !== 'all').map((c) => c.args[1]))].sort()).toEqual(s.world.repos.map((r) => r.target.id).sort());
  });

  it.runIf(recordOld)('records the OLD-path history (run against the pre-WP-75 detect.ts)', async () => {
    const s = await scenario();
    const { history } = await runOnce(s, {}, { targetIds: [s.deltaTarget], deltas: { [s.deltaTarget]: s.delta.id } });
    saveHistory('incremental-old.history.json', historyToJSON(history));
  });
});

describe('detectWorkflow WP-75 replay (determinism)', () => {
  for (const file of ['incremental-old.history.json', 'incremental-new.history.json']) {
    it.skipIf(recordOld || recordNew)(`replays ${file}`, async () => {
      const history: unknown = JSON.parse(readFileSync(fixture(file), 'utf8'));
      const started = (history as { events: { workflowExecutionStartedEventAttributes?: { workflowType?: { name?: string } } }[] }).events[0];
      expect(started?.workflowExecutionStartedEventAttributes?.workflowType?.name).toBe('detectWorkflow');
      const workflowBundle = await bundleWorkflows('../src/workflows/index.ts', { from: import.meta.url });
      await Worker.runReplayHistory({ workflowBundle }, history, `replay-wp75-${file}`);
    }, 120_000);
  }

  it.skipIf(recordOld || recordNew)('the OLD history has the old shape (whole target + every target, no WP-75 marker); the NEW one the new shape', () => {
    const scheduled = (file: string) => {
      const h = JSON.parse(readFileSync(fixture(file), 'utf8')) as { events: { activityTaskScheduledEventAttributes?: { activityType?: { name?: string } } }[] };
      return h.events.map((e) => e.activityTaskScheduledEventAttributes?.activityType?.name).filter(Boolean);
    };
    const raw = (file: string) => readFileSync(fixture(file), 'utf8');
    expect(scheduled('incremental-old.history.json')).toContain('listTargets');
    expect(scheduled('incremental-old.history.json')).not.toContain('matchDeltaPage');
    expect(patchIds(raw('incremental-old.history.json'))).not.toContain(DELTA_MATCH_PATCH);
    expect(patchIds(raw('incremental-old.history.json'))).not.toContain(AFFECTED_TARGETS_PATCH);
    expect(patchIds(raw('incremental-new.history.json'))).toEqual(expect.arrayContaining([DELTA_MATCH_PATCH, AFFECTED_TARGETS_PATCH]));
    expect(scheduled('incremental-new.history.json')).toEqual(expect.arrayContaining(['matchDeltaPage', 'targetsAffectedBy']));
    expect(scheduled('incremental-new.history.json')).not.toContain('listTargets');
  });
});
