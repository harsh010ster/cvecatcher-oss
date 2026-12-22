/**
 * packageWatchWorkflow on the Temporal time-skipping test server, over the 1,000-findings / 50-packages world.
 * Gated like workflow.test.ts (TEMPORAL_TEST_SERVER_PATH or VC_TEMPORAL_DOWNLOAD=1). VC_RECORD_HISTORY=1 refreshes
 * test/fixtures/package-watch/*.history.json, replayed by replay-package-watch.test.ts without a server.
 */
import { mkdirSync, mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import type { WorkflowHandle } from '@temporalio/client';
import { historyToJSON } from '@temporalio/common/proto-utils';
import { workflowIds } from '@cvecatcher/contracts';
import { signals, TASK_QUEUES, WORKFLOWS, type LifecycleInput } from '@cvecatcher/contracts/temporal';
import { bundleWorkflows, createTestEnv, type TestEnv, type WorkflowBundle } from '@cvecatcher/testkit';
import { packageWatchStatusQuery, type PackageWatchStatus, type PackageWatchWorkflowInput } from '../src/index.js';
import { packageWatchWorld, statesOf, T, type PackageWatchWorld } from './package-watch-world.js';

const canRunServer = !!process.env['TEMPORAL_TEST_SERVER_PATH'] || process.env['VC_TEMPORAL_DOWNLOAD'] === '1';
const record = process.env['VC_RECORD_HISTORY'] === '1';
const HOUR = 3600_000;

async function saveHistory(h: WorkflowHandle, name: string) {
  if (!record) return;
  const dir = new URL('./fixtures/package-watch/', import.meta.url);
  mkdirSync(dir, { recursive: true });
  writeFileSync(new URL(`${name}.history.json`, dir), historyToJSON(await h.fetchHistory()).replace(/"identity": *"[^"]*"/g, '"identity": "test-worker"') + '\n');
}

async function until(h: WorkflowHandle, pred: (s: PackageWatchStatus) => boolean, what: string): Promise<PackageWatchStatus> {
  let last: PackageWatchStatus | undefined;
  for (let i = 0; i < 600; i++) {
    try {
      last = await h.query(packageWatchStatusQuery);
      if (pred(last)) return last;
    } catch {
      // before the first workflow task, or racing a continueAsNew
    }
    await new Promise((r) => setTimeout(r, 25));
  }
  throw new Error(`timed out waiting for ${what}; last=${JSON.stringify(last)}`);
}

describe.skipIf(!canRunServer)('packageWatchWorkflow (time-skipping server)', () => {
  let env: TestEnv;
  let bundle: WorkflowBundle;
  beforeAll(async () => {
    env = await createTestEnv({ logLevel: 'ERROR', downloadDir: process.env['TEMPORAL_TEST_SERVER_DOWNLOAD_DIR'] ?? mkdtempSync(join(tmpdir(), 'vc-temporal-')) });
    bundle = await bundleWorkflows('./package-watch-workflows.ts', { from: import.meta.url });
  }, 300_000);
  afterAll(async () => { await env?.teardown(); });

  /** Daemon on vc-watch, the lifecycle stand-in on vc-detect; `started` collects every lifecycle start. */
  function run<R>(w: PackageWatchWorld, fn: (started: LifecycleInput[]) => Promise<R>): Promise<R> {
    const started: LifecycleInput[] = [];
    const activities = { ...w.activities, lifecycleStarted: async (i: LifecycleInput) => { started.push(i); } };
    return env.runWorker({ workflowBundle: bundle, activities, taskQueue: TASK_QUEUES.detect }, () =>
      env.runWorker({ workflowBundle: bundle, activities, taskQueue: TASK_QUEUES.watch }, () => fn(started)));
  }
  const start = (tenantId: string, extra: Partial<PackageWatchWorkflowInput> = {}) =>
    env.client.workflow.start(WORKFLOWS.packageWatch, { taskQueue: TASK_QUEUES.watch, workflowId: `${workflowIds.packageWatch(tenantId)}-${Math.random().toString(36).slice(2)}`, args: [{ tenantId, ...extra }] });

  it('1,000 findings / 50 packages: 50 registry lookups per sweep; a release touches only its package; fix -> FIX_AVAILABLE + remediation once', async () => {
    const w = await packageWatchWorld();
    await run(w, async (started) => {
      const h = await start(T, { sweepIntervalHours: 24 });

      // First sweep: 50 packages, 50 lookups (one per package), 1,000 findings checked, no fix anywhere.
      let s = await until(h, (x) => x.totals.sweeps === 1 && x.sweepRemaining === 0 && x.phase === 'idle', 'first sweep');
      expect(s.totals.checks).toBe(50);
      expect(w.registry.count()).toBe(50);
      expect(w.calls.get('checkPackageFixes')).toBe(50);
      expect(w.calls.get('checkFixAvailability')).toBeUndefined();
      expect(started).toEqual([]);

      // The registry publishes a fix for pkg-07; the release event reaches the daemon (dedupe: twice in one signal).
      w.registry.publish('pkg-07');
      await h.signal(signals.packagesReleased, { packages: [{ ecosystem: 'npm', packageName: 'pkg-07', version: '1.1.0' }, { ecosystem: 'npm', packageName: 'pkg-07' }] });
      s = await until(h, (x) => x.totals.fixesFound === 20 && x.phase === 'idle', 'fixes for pkg-07');
      expect(s.totals.checks).toBe(51);
      expect(w.registry.count('pkg-07')).toBe(2);
      expect(w.registry.count()).toBe(51); // nothing else was looked up
      const ids = w.byPackage.get('pkg-07')!;
      expect(await statesOf(w, ids)).toEqual(Array(20).fill('FIX_AVAILABLE'));
      expect(await statesOf(w, w.byPackage.get('pkg-08')!)).toEqual(Array(20).fill('AFFECTED'));
      expect((await w.findings.get(w.ctx, ids[0]!))?.fix).toMatchObject({ targetVersion: '1.1.0', risk: { source: 'deterministic' } });
      expect(w.notifications).toHaveLength(20);
      expect(w.notifications.every((n) => n.kind === 'state_changed' && n.finding.state === 'FIX_AVAILABLE' && !n.aiDerived)).toBe(true);
      const audits = (await w.audit.list(T)).filter((e) => e.action === 'watch.fix_available');
      expect(audits).toHaveLength(20);
      expect(audits[0]).toMatchObject({ actor: { type: 'system', ref: 'packageWatchWorkflow' }, data: { from: 'AFFECTED', to: 'FIX_AVAILABLE', via: 'packageWatch' } });

      // Remediation exactly once per finding: each lifecycle started once, with the fix.
      await until(h, () => started.length === 20, 'lifecycles started');
      expect(started.map((i) => i.findingId).sort()).toEqual(ids);
      expect(started[0]).toMatchObject({ tenantId: T, fix: { targetVersion: '1.1.0' }, candidate: { matchedBy: 'purl', affectedIndex: 0 } });
      // A second release event for the same package finds no AFFECTED finding left: no new work.
      await h.signal(signals.packagesReleased, { packages: [{ ecosystem: 'npm', packageName: 'pkg-07' }] });
      s = await until(h, (x) => x.totals.checks === 52 && x.phase === 'idle', 'second pkg-07 check');
      expect(s.totals.fixesFound).toBe(20);
      expect(started).toHaveLength(20);
      expect(w.registry.count('pkg-07')).toBe(2); // no AFFECTED finding left on it: no lookup at all

      // A day later: the next sweep covers the 49 still-watched packages, one lookup each.
      await env.sleep(24 * HOUR + 1000);
      s = await until(h, (x) => x.totals.sweeps === 2 && x.sweepRemaining === 0 && x.phase === 'idle', 'second sweep');
      expect(s.totals.checks).toBe(52 + 49);
      expect(w.registry.count()).toBe(51 + 49);
      expect(started).toHaveLength(20);
      // No workflow is open for the 980 passive findings: the daemon started lifecycles only for fixed ones.
      expect((await h.describe()).status.name).toBe('RUNNING');
      await saveHistory(h, 'daemon');
      await h.terminate();
    });
  }, 180_000);

  it('continues as new to bound history, carrying the unchecked rest of the sweep (still one lookup per package)', async () => {
    const w = await packageWatchWorld();
    await run(w, async () => {
      const h = await start(T, { continueAsNewAfter: 12, concurrency: 4 });
      const firstRun = (await h.describe()).runId;
      const s = await until(h, (x) => x.totals.checks === 50 && x.phase === 'idle', 'sweep across runs');
      expect(s.totals.sweeps).toBe(1);
      expect(w.registry.count()).toBe(50);
      expect([...w.registry.lookups.values()].every((n) => n === 1)).toBe(true);
      expect((await h.describe()).runId).not.toBe(firstRun);
      await h.terminate();
    });
  }, 120_000);

  it('without Watch (fix advice free) it records FIX_AVAILABLE with no alert and no AI risk; without Fix it starts no remediation', async () => {
    const noWatch = await packageWatchWorld({ findings: 20, packages: 2, products: ['detect'] });
    noWatch.registry.publish('pkg-00');
    await run(noWatch, async (started) => {
      const h = await start(T);
      await until(h, (x) => x.totals.sweeps === 1 && x.totals.fixesFound === 10 && x.phase === 'idle', 'free fixes recorded');
      expect(await statesOf(noWatch, noWatch.byPackage.get('pkg-00')!)).toEqual(Array(10).fill('FIX_AVAILABLE'));
      expect(await statesOf(noWatch, noWatch.byPackage.get('pkg-01')!)).toEqual(Array(10).fill('AFFECTED'));
      expect(noWatch.calls.get('checkPackageFixes')).toBeGreaterThan(0);
      expect(noWatch.calls.get('classifyReleaseRisk')).toBeUndefined();
      expect(noWatch.calls.get('notifyOwner')).toBeUndefined();
      expect(started).toEqual([]);
      const f = await noWatch.findings.get(noWatch.ctx, noWatch.byPackage.get('pkg-00')![0]!);
      expect(f?.fix?.targetVersion).toBeTruthy();
      expect(f?.fix?.risk).toBeUndefined();
      await h.terminate();
    });

    const noFix = await packageWatchWorld({ findings: 20, packages: 2, products: ['detect', 'watch'] });
    noFix.registry.publish('pkg-01');
    await run(noFix, async (started) => {
      const h = await start(T);
      await until(h, (x) => x.totals.sweeps === 1 && x.totals.fixesFound === 10 && x.phase === 'idle', 'fixes recorded');
      expect(await statesOf(noFix, noFix.byPackage.get('pkg-01')!)).toEqual(Array(10).fill('FIX_AVAILABLE'));
      expect(started).toEqual([]);
      await h.terminate();
    });
  }, 120_000);

  it('keepalive starts the single daemon when absent and only signals it when running', async () => {
    const w = await packageWatchWorld({ findings: 4, packages: 2 });
    await run(w, async () => {
      const tenant = `t-keep-${process.pid}`;
      const k1 = await env.client.workflow.execute('packageWatchKeepaliveWorkflow', { taskQueue: TASK_QUEUES.watch, workflowId: `keepalive-1-${tenant}`, args: [{ tenantId: tenant }] });
      expect(k1).toBe('started');
      const daemon = env.client.workflow.getHandle(workflowIds.packageWatch(tenant));
      const runId = (await daemon.describe()).runId;
      const k2 = await env.client.workflow.execute('packageWatchKeepaliveWorkflow', { taskQueue: TASK_QUEUES.watch, workflowId: `keepalive-2-${tenant}`, args: [{ tenantId: tenant }] });
      expect(k2).toBe('signalled');
      expect((await daemon.describe()).runId).toBe(runId);
      await daemon.terminate();
    });
  }, 120_000);

  it('hand-over workflow: ensures the daemon, then runs the hand-over activity', async () => {
    const w = await packageWatchWorld({ findings: 4, packages: 2 });
    const tenant = `t-hand-${process.pid}`;
    const calls: string[] = [];
    w.activities['handOverFixWatches'] = (async (t: string) => {
      calls.push(t);
      return { daemonRunning: true, cancelled: 3, kept: 1, gone: 0, packagesSignalled: 2 };
    }) as never;
    await run(w, async () => {
      const r = await env.client.workflow.execute('packageWatchHandoverWorkflow', { taskQueue: TASK_QUEUES.watch, workflowId: `handover-${tenant}`, args: [{ tenantId: tenant }] });
      expect(r).toEqual({ daemonRunning: true, cancelled: 3, kept: 1, gone: 0, packagesSignalled: 2 });
      expect(calls).toEqual([tenant]);
      const daemon = env.client.workflow.getHandle(workflowIds.packageWatch(tenant));
      expect((await daemon.describe()).status.name).toBe('RUNNING');
      await daemon.terminate();
    });
  }, 120_000);
});
