/**
 * fixWatchWorkflow on the Temporal time-skipping test server (testkit createTestEnv).
 *
 * The server is a native binary: these tests run when TEMPORAL_TEST_SERVER_PATH is set (hermetic CI) or when the
 * SDK's cached download is opted into with VC_TEMPORAL_DOWNLOAD=1, the same gate as testkit's own server test.
 * Set VC_RECORD_HISTORY=1 as well to refresh the replay fixtures in test/fixtures/.
 */
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { WorkflowFailedError, type WorkflowHandle } from '@temporalio/client';
import { historyToJSON } from '@temporalio/common/proto-utils';
import { signals } from '@cvecatcher/contracts/temporal';
import { createTestEnv, type TestEnv } from '@cvecatcher/testkit';
import { fixWatchStatusQuery, watchWorkflowsPath, type FixWatchStatus, type FixWatchWorkflowInput } from '../src/index.js';
import { watchFixture } from './helpers.js';

const canRunServer = !!process.env['TEMPORAL_TEST_SERVER_PATH'] || process.env['VC_TEMPORAL_DOWNLOAD'] === '1';
const record = process.env['VC_RECORD_HISTORY'] === '1';
const HOUR = 3600 * 1000;
let seq = 0;
const wfId = (name: string) => `fix-watch-${name}-${process.pid}-${++seq}`;

async function untilStatus(h: WorkflowHandle, pred: (s: FixWatchStatus) => boolean): Promise<FixWatchStatus> {
  for (let i = 0; i < 200; i++) {
    try {
      const s = await h.query(fixWatchStatusQuery);
      if (pred(s)) return s;
    } catch {
      // query before the first workflow task completes
    }
    await new Promise((r) => setTimeout(r, 25));
  }
  throw new Error('status condition not reached');
}

async function saveHistory(h: WorkflowHandle, name: string) {
  if (!record) return;
  writeFileSync(new URL(`./fixtures/${name}.history.json`, import.meta.url), historyToJSON(await h.fetchHistory()) + '\n');
}

describe.skipIf(!canRunServer)('fixWatchWorkflow (time-skipping server)', () => {
  let env: TestEnv;
  beforeAll(async () => {
    env = await createTestEnv({ downloadDir: process.env['TEMPORAL_TEST_SERVER_DOWNLOAD_DIR'] ?? mkdtempSync(join(tmpdir(), 'vc-temporal-')) });
  }, 300_000);
  afterAll(async () => { await env?.teardown(); });

  it('waits a durable 6h timer between registry checks, then moves AFFECTED -> FIX_AVAILABLE and notifies', async () => {
    const fx = await watchFixture();
    await env.runWorker({ workflowsPath: watchWorkflowsPath, activities: fx.activities }, async (taskQueue) => {
      const input: FixWatchWorkflowInput = { tenantId: fx.w.tenantId, findingId: fx.finding.id, intervalHours: 6 };
      const h = await env.client.workflow.start('fixWatchWorkflow', { taskQueue, workflowId: wfId('timer'), args: [input] });
      const s = await untilStatus(h, (x) => x.phase === 'waiting');
      expect(s).toMatchObject({ checks: 1, fix: null });
      fx.npm.release(); // the registry publishes 4.17.21; the workflow only sees it after the timer fires

      const result = await h.result(); // time-skipping: the 6h timer elapses instantly
      expect(result.fix).toMatchObject({ currentVersion: '4.17.20', targetVersion: '4.17.21', bump: 'patch', remainingAdvisories: [] });
      expect(result.fix.risk).toEqual({ breaking: false, areas: [], confidence: 0.9, source: 'deterministic' });

      expect(fx.npm.calls).toHaveLength(2);
      const [first, second] = fx.npm.calls.map((c) => Date.parse(c.now));
      expect(second! - first!).toBeGreaterThanOrEqual(6 * HOUR);
      expect(second! - first!).toBeLessThan(6 * HOUR + 60_000);

      const stored = await fx.w.platform.findings.get(fx.w.ctx, fx.finding.id);
      expect(stored).toMatchObject({ state: 'FIX_AVAILABLE', fix: { targetVersion: '4.17.21', risk: { source: 'deterministic' } } });

      const names = fx.w.activityCalls.map((c) => c.name);
      expect(names).toEqual(['getFinding', 'getFinding', 'transitionFinding', 'audit', 'notifyOwner']);
      const notifyArgs = fx.w.activityCalls.find((c) => c.name === 'notifyOwner')!.args[1] as { kind: string; aiDerived: boolean; finding: { state: string } };
      expect(notifyArgs).toMatchObject({ kind: 'state_changed', aiDerived: false, finding: { state: 'FIX_AVAILABLE' } });
      const auditArgs = fx.w.activityCalls.find((c) => c.name === 'audit')!.args;
      expect(auditArgs[1]).toBe('watch.fix_available');
      await saveHistory(h, 'timer');
    });
  }, 120_000);

  it('a registryReleased signal for the package cuts the timer short; other packages are ignored', async () => {
    const fx = await watchFixture();
    await env.runWorker({ workflowsPath: watchWorkflowsPath, activities: fx.activities }, async (taskQueue) => {
      const input: FixWatchWorkflowInput = { tenantId: fx.w.tenantId, findingId: fx.finding.id, intervalHours: 6 };
      const h = await env.client.workflow.start('fixWatchWorkflow', { taskQueue, workflowId: wfId('signal'), args: [input] });
      await untilStatus(h, (x) => x.phase === 'waiting');

      await h.signal(signals.registryReleased, { packageName: 'underscore', version: '9.9.9' });
      const after = await untilStatus(h, () => true);
      expect(after).toMatchObject({ phase: 'waiting', checks: 1, releaseSignals: 0 });

      fx.npm.release();
      await h.signal(signals.registryReleased, { packageName: 'Lodash', version: '4.17.21' });
      const done = await untilStatus(h, (x) => x.phase === 'done');
      expect(done).toMatchObject({ checks: 2, releaseSignals: 1, fix: { targetVersion: '4.17.21' } });
      expect((await h.result()).fix.targetVersion).toBe('4.17.21');

      const [first, second] = fx.npm.calls.map((c) => Date.parse(c.now));
      expect(second! - first!).toBeLessThan(HOUR); // not the 6h timer
      await saveHistory(h, 'signal');
    });
  }, 120_000);

  it('continues as new every N checks to bound history, carrying the check count', async () => {
    const fx = await watchFixture();
    fx.npm.releaseOnCall = 5;
    await env.runWorker({ workflowsPath: watchWorkflowsPath, activities: fx.activities }, async (taskQueue) => {
      const input: FixWatchWorkflowInput = { tenantId: fx.w.tenantId, findingId: fx.finding.id, intervalHours: 6, continueAsNewAfter: 2 };
      const workflowId = wfId('can');
      const h = await env.client.workflow.start('fixWatchWorkflow', { taskQueue, workflowId, args: [input] });
      const result = await h.result(); // follows the continueAsNew chain
      expect(result.fix.targetVersion).toBe('4.17.21');
      expect(fx.npm.calls).toHaveLength(5);

      const first = env.client.workflow.getHandle(workflowId, h.firstExecutionRunId);
      const events = (await first.fetchHistory()).events ?? [];
      expect(events.at(-1)?.workflowExecutionContinuedAsNewEventAttributes).toBeTruthy();
      const latest = env.client.workflow.getHandle(workflowId);
      expect((await latest.describe()).runId).not.toBe(h.firstExecutionRunId);
      // 5 checks with N=2: runs of 2, 2 and 1 checks -> the last run started with checksBefore = 4.
      const payload = (await latest.fetchHistory()).events?.[0]?.workflowExecutionStartedEventAttributes?.input?.payloads?.[0];
      const lastInput = JSON.parse(Buffer.from(payload!.data!).toString('utf8')) as FixWatchWorkflowInput;
      expect(lastInput).toMatchObject({ findingId: fx.finding.id, continueAsNewAfter: 2, checksBefore: 4 });
      const stored = await fx.w.platform.findings.get(fx.w.ctx, fx.finding.id);
      expect(stored?.state).toBe('FIX_AVAILABLE');
      expect(fx.w.activityCalls.filter((c) => c.name === 'getFinding')).toHaveLength(3 + 1); // one per run + re-read
    });
  }, 120_000);

  it('returns at once for a finding that already has its fix, and fails non-retryably for a missing one', async () => {
    const fx = await watchFixture({ released: true });
    await fx.w.platform.findings.transition(fx.w.ctx, fx.finding.id, 'FIX_AVAILABLE', {
      fix: { currentVersion: '4.17.20', targetVersion: '4.17.21', bump: 'patch', fixedVersions: ['4.17.21'], remainingAdvisories: [], withinConstraint: true, foundAt: 'earlier' },
    });
    await env.runWorker({ workflowsPath: watchWorkflowsPath, activities: fx.activities }, async (taskQueue) => {
      const ok = await env.client.workflow.execute('fixWatchWorkflow', { taskQueue, workflowId: wfId('done'), args: [{ tenantId: fx.w.tenantId, findingId: fx.finding.id, intervalHours: 6 }] });
      expect(ok.fix.foundAt).toBe('earlier');
      expect(fx.npm.calls).toHaveLength(0);

      const err = await env.client.workflow
        .execute('fixWatchWorkflow', { taskQueue, workflowId: wfId('missing'), args: [{ tenantId: fx.w.tenantId, findingId: 'finding:missing', intervalHours: 6 }] })
        .catch((e: unknown) => e);
      expect(err).toBeInstanceOf(WorkflowFailedError);
      expect((err as WorkflowFailedError).cause).toMatchObject({ type: 'FindingNotFoundError', nonRetryable: true });
    });
  }, 120_000);

  it('does not transition a finding that was closed while the watch waited', async () => {
    const fx = await watchFixture();
    await env.runWorker({ workflowsPath: watchWorkflowsPath, activities: fx.activities }, async (taskQueue) => {
      const h = await env.client.workflow.start('fixWatchWorkflow', { taskQueue, workflowId: wfId('closed'), args: [{ tenantId: fx.w.tenantId, findingId: fx.finding.id, intervalHours: 6 }] });
      await untilStatus(h, (x) => x.phase === 'waiting');
      await fx.w.platform.findings.transition(fx.w.ctx, fx.finding.id, 'NOT_AFFECTED');
      fx.npm.release();
      const r = await h.result();
      expect(r.fix.targetVersion).toBe('4.17.21');
      expect((await fx.w.platform.findings.get(fx.w.ctx, fx.finding.id))?.state).toBe('NOT_AFFECTED');
      expect(fx.w.activityCalls.map((c) => c.name)).not.toContain('transitionFinding');
      expect(fx.w.activityCalls.map((c) => c.name)).not.toContain('notifyOwner');
    });
  }, 120_000);
});
