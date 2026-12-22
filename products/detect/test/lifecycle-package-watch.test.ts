/**
 * WP-77 lifecycle paths on the Temporal time-skipping test server (gated like workflows.test.ts:
 * TEMPORAL_TEST_SERVER_PATH or VC_TEMPORAL_DOWNLOAD=1). VC_RECORD_HISTORY=1 rewrites the replay fixtures
 * test/lifecycle-*.history.json that lifecycle-replay.test.ts replays without a server.
 */
import { writeFileSync } from 'node:fs';
import { afterEach, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { historyToJSON } from '@temporalio/common/lib/proto-utils';
import { findingId, workflowIds, type Finding, type FixCandidate, type Verdict } from '@cvecatcher/contracts';
import { queries, signals, TASK_QUEUES, WORKFLOWS, type LifecycleInput } from '@cvecatcher/contracts/temporal';
import { buildFakeWorld, bundleWorkflows, createTestEnv, type FakeActivities, type FakeWorld, type TestEnv, type WorkflowBundle } from '@cvecatcher/testkit';
import { receivedPackagesQuery } from './lifecycle-workflows.js';

const canRunServer = !!process.env['TEMPORAL_TEST_SERVER_PATH'] || process.env['VC_TEMPORAL_DOWNLOAD'] === '1';
const record = process.env['VC_RECORD_HISTORY'] === '1';
const T = 't-acme';
const saveHistory = (name: string, json: string) =>
  writeFileSync(new URL(`./${name}`, import.meta.url), json.replace(/"identity": *"[^"]*"/g, '"identity": "test-worker"'));

const FIX: FixCandidate = {
  currentVersion: '4.17.20', targetVersion: '4.17.21', bump: 'patch', fixedVersions: ['4.17.21'], remainingAdvisories: [],
  withinConstraint: true, foundAt: '2026-01-01T00:00:00.000Z', risk: { breaking: false, areas: [], confidence: 0.9, source: 'deterministic' },
};

async function eventually<R>(fn: () => Promise<R>, ok: (r: R) => boolean, what: string, timeoutMs = 15_000): Promise<R> {
  const end = Date.now() + timeoutMs;
  let last: R | undefined;
  while (Date.now() < end) {
    try {
      last = await fn();
      if (ok(last)) return last;
    } catch {
      // not yet queryable
    }
    await new Promise((r) => setTimeout(r, 50));
  }
  throw new Error(`timed out waiting for ${what}; last=${JSON.stringify(last)}`);
}

async function lifecycleInput(world: FakeWorld): Promise<LifecycleInput> {
  const a = world.activities;
  const [candidate] = await a.matchTarget(T, 'tgt-node-lodash', 'all');
  const owner = await a.resolveOwner(T, candidate!.asset, 'tgt-node-lodash');
  const priority = await a.scoreCandidate(T, candidate!);
  return { tenantId: T, findingId: findingId(T, candidate!.advisoryId, candidate!.asset.id, owner.teamId), candidate: candidate!, owner, priority };
}

const affected: Verdict = { verdict: 'affected', confidence: 1, evidence: [], source: 'deterministic', analyzer: 'mock', inputHash: 'h' };

describe.skipIf(!canRunServer)('lifecycle with the package-watch daemon', () => {
  let env: TestEnv;
  let bundle: WorkflowBundle;
  beforeAll(async () => {
    bundle = await bundleWorkflows('./lifecycle-workflows.ts', { from: import.meta.url });
  }, 120_000);
  beforeEach(async () => { env = await createTestEnv({ logLevel: 'ERROR' }); }, 120_000);
  afterEach(async () => { await env?.teardown(); });

  function withWorkers<R>(world: FakeWorld, fn: (taskQueue: string) => Promise<R>) {
    const triageCalls: string[] = [];
    const activities: FakeActivities = { ...world.activities, analyzeReachability: async (_t, fid) => { triageCalls.push(fid); return affected; } };
    const run = env.runWorker({ workflowBundle: bundle, activities, taskQueue: TASK_QUEUES.watch }, () =>
      env.runWorker({ workflowBundle: bundle, activities, taskQueue: TASK_QUEUES.fix }, () => env.runWorker({ workflowBundle: bundle, activities }, fn)));
    return { run, triageCalls };
  }
  const isRunning = async (id: string) => {
    try {
      return (await env.client.workflow.getHandle(id).describe()).status.name === 'RUNNING';
    } catch {
      return false;
    }
  };

  it('AFFECTED without a fix: hands the package to the running daemon and COMPLETES (no fix-watch, no open workflow)', async () => {
    const world = await buildFakeWorld({ repos: ['node-lodash'], products: ['detect', 'watch', 'fix'] });
    const input = await lifecycleInput(world);
    const fid = input.findingId;
    const { run } = withWorkers(world, async (taskQueue) => {
      const daemon = await env.client.workflow.start(WORKFLOWS.packageWatch, { taskQueue: TASK_QUEUES.watch, workflowId: workflowIds.packageWatch(T), args: [{ tenantId: T }] });
      const h = await env.client.workflow.start(WORKFLOWS.lifecycle, { taskQueue, workflowId: workflowIds.lifecycle(fid), args: [input] });
      expect(await h.result()).toBe('AFFECTED');
      expect(await isRunning(workflowIds.fixWatch(fid))).toBe(false);
      expect(await isRunning(workflowIds.lifecycle(fid))).toBe(false);
      expect(await daemon.query(receivedPackagesQuery)).toEqual([{ ecosystem: 'npm', packageName: 'lodash' }]);
      if (record) saveHistory('lifecycle-passive.history.json', historyToJSON(await h.fetchHistory()));
      await daemon.cancel();
    });
    await run;
    expect((await world.platform.findings.get(world.ctx, fid))?.state).toBe('AFFECTED');
    expect(world.activityCalls.some((c) => c.name === 'hasEntitlement' && c.args[1] === 'watch')).toBe(false);
  });

  it('no daemon running (tenants not migrated yet): the pre-WP-77 fix-watch child still runs', async () => {
    const world = await buildFakeWorld({ repos: ['node-lodash'], products: ['detect', 'watch'] });
    const input = await lifecycleInput(world);
    const fid = input.findingId;
    const { run } = withWorkers(world, async (taskQueue) => {
      const h = await env.client.workflow.start(WORKFLOWS.lifecycle, { taskQueue, workflowId: workflowIds.lifecycle(fid), args: [input] });
      await eventually(() => isRunning(workflowIds.fixWatch(fid)), Boolean, 'fix-watch started');
      expect(await h.query(queries.state)).toBe('AFFECTED');
      await h.terminate();
    });
    await run;
  });

  it('restarted by the daemon with input.fix: straight to remediation (no triage), FIXED on inventoryConfirmed', async () => {
    const world = await buildFakeWorld({ repos: ['node-lodash'], products: ['detect', 'watch', 'fix'] });
    const input = await lifecycleInput(world);
    const fid = input.findingId;
    // What the daemon leaves behind: the passive finding moved AFFECTED -> FIX_AVAILABLE with the fix.
    const now = '2026-01-01T00:00:00.000Z';
    const f: Finding = {
      id: fid, tenantId: T, advisoryId: input.candidate.advisoryId, aliases: [], asset: input.candidate.asset, targetRef: 'acme/node-lodash',
      owner: input.owner, state: 'NEW', priority: input.priority, createdAt: now, updatedAt: now,
    };
    await world.platform.findings.upsert(world.ctx, f);
    await world.platform.findings.transition(world.ctx, fid, 'AFFECTED', { updatedAt: now });
    await world.platform.findings.transition(world.ctx, fid, 'FIX_AVAILABLE', { fix: FIX, updatedAt: now });
    world.activityCalls.length = 0;

    const { run, triageCalls } = withWorkers(world, async (taskQueue) => {
      const h = await env.client.workflow.start(WORKFLOWS.lifecycle, { taskQueue, workflowId: workflowIds.lifecycle(fid), args: [{ ...input, fix: FIX, idleTimeout: '1 hour' }] });
      await eventually(() => isRunning(workflowIds.remediation(fid)), Boolean, 'remediation started');
      await env.client.workflow.getHandle(workflowIds.remediation(fid)).signal('finishRemediation');
      await eventually(() => h.query(queries.state), (s) => s === 'AUTO_MERGED', 'AUTO_MERGED');
      await h.signal(signals.inventoryConfirmed, { sbomId: 'sbom-2', assetStillPresent: false });
      await eventually(() => h.query(queries.state), (s) => s === 'FIXED', 'FIXED');
      await env.sleep(2 * 3600_000);
      expect(await h.result()).toBe('FIXED');
      if (record) saveHistory('lifecycle-fix-input.history.json', historyToJSON(await h.fetchHistory()));
    });
    await run;
    expect(triageCalls).toEqual([]);
    expect(world.activityCalls.filter((c) => c.name === 'hasEntitlement').map((c) => c.args[1])).toEqual(['fix']);
    const stored = await world.platform.findings.get(world.ctx, fid);
    expect(stored).toMatchObject({ state: 'FIXED', fix: { targetVersion: '4.17.21' } });
  });
});
