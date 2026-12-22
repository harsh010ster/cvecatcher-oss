/**
 * WP-128 "no endless scans", workflow side: the SBOM activity heartbeats and is retried 3 times at most (limits never),
 * a failed target gets its plain reason recorded while the others finish, and the workflow then fails with that reason.
 * The workflow function runs with @temporalio/workflow mocked (hermetic); replay of old histories (patch off) is
 * covered by replay.test.ts.
 */
import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { Target } from '@cvecatcher/contracts';
import { sampleTarget } from '@cvecatcher/contracts/fakes';

const h = vi.hoisted(() => ({
  activities: {} as Record<string, (...args: unknown[]) => Promise<unknown>>,
  options: [] as Record<string, unknown>[],
  signals: [] as unknown[],
  patched: true,
}));

class FakeApplicationFailure extends Error {
  constructor(message: string, readonly type: string, readonly nonRetryable: boolean, readonly details: unknown[]) {
    super(message);
    this.name = 'ApplicationFailure';
  }
}

vi.mock('@temporalio/workflow', () => ({
  proxyActivities: (opts: Record<string, unknown>) => {
    h.options.push(opts);
    return new Proxy({}, { get: (_t, name: string) => (...args: unknown[]) => h.activities[name]!(...args) });
  },
  getExternalWorkflowHandle: () => ({ signal: async (_d: unknown, arg: unknown) => { h.signals.push(arg); } }),
  startChild: async () => undefined,
  defineSignal: (name: string) => ({ name, type: 'signal' }),
  defineQuery: (name: string) => ({ name, type: 'query' }),
  ParentClosePolicy: { ABANDON: 'ABANDON' },
  patched: () => h.patched,
  log: { info: () => undefined, warn: () => undefined },
  ApplicationFailure: { nonRetryable: (message: string, type: string, ...details: unknown[]) => new FakeApplicationFailure(message, type, true, details) },
}));

const { inventoryWorkflow } = await import('../src/workflows/inventory.js');
const { SBOM_ACTIVITY_OPTIONS, scanFailureReason, scanFailureSummary } = await import('../src/workflows/scan-failure.js');

const T = 't-acme';
const targets: Target[] = [sampleTarget({ id: 'tgt-a', ref: 'acme/a' }), sampleTarget({ id: 'tgt-big', ref: 'acme/big' })];
const TOO_LARGE = 'This repository is too large for one scan: 45,000 packages; the limit is 30,000.';
/** How Temporal hands a failed activity to the workflow. */
const activityFailure = (cause: Record<string, unknown>) => Object.assign(new Error('Activity task failed'), { name: 'ActivityFailure', cause });

let recorded: { targetId: string; reason: string }[];
beforeEach(() => {
  h.signals.length = 0;
  h.patched = true;
  recorded = [];
  h.activities = {
    listTargets: async () => targets,
    generateAndStoreSbom: async (_t, targetId) => {
      if (targetId === 'tgt-big') throw activityFailure({ name: 'ApplicationFailure', type: 'ScanTooLargeError', message: TOO_LARGE });
      return { sbomId: 's-a', changed: true };
    },
    uploadSbomToDependencyTrack: async () => undefined,
    recordScanFailure: async (_t, targetId, reason) => { recorded.push({ targetId: targetId as string, reason: reason as string }); },
  };
});

describe('inventoryWorkflow: no endless scans', () => {
  it('SBOM activity: heartbeat timeout, 3 attempts, limits never retried', () => {
    expect(SBOM_ACTIVITY_OPTIONS.heartbeatTimeout).toBe('2 minutes');
    expect(SBOM_ACTIVITY_OPTIONS.retry?.maximumAttempts).toBe(3);
    expect(SBOM_ACTIVITY_OPTIONS.retry?.nonRetryableErrorTypes).toEqual(expect.arrayContaining(['ScanTooLargeError', 'ScanStageTimeoutError', 'NotEntitledError']));
    expect(h.options.some((o) => o['heartbeatTimeout'] === '2 minutes')).toBe(true);
  });

  it('a failed target: reason recorded, the other target finishes and reaches detect, then the workflow fails with the reason', async () => {
    const err = await inventoryWorkflow({ tenantId: T, targetIds: [] }).catch((e: unknown) => e) as FakeApplicationFailure;
    expect(err).toBeInstanceOf(FakeApplicationFailure);
    expect(err.message).toBe(TOO_LARGE);
    expect(err.type).toBe('ScanFailed');
    expect(err.nonRetryable).toBe(true);
    expect(recorded).toEqual([{ targetId: 'tgt-big', reason: TOO_LARGE }]);
    expect(h.signals).toEqual([{ targetIds: ['tgt-a'] }]);
  });

  it('a worker that died (heartbeat timeout) reads as "stopped responding"; an older worker without recordScanFailure still fails plainly', async () => {
    h.activities['generateAndStoreSbom'] = async () => { throw activityFailure({ name: 'TimeoutFailure', message: 'activity Heartbeat timeout', timeoutType: 3 }); };
    h.activities['recordScanFailure'] = async () => { throw Object.assign(new Error('not registered'), { name: 'NotFoundError' }); };
    const err = await inventoryWorkflow({ tenantId: T, targetIds: [] }).catch((e: unknown) => e) as Error;
    expect(err.message).toMatch(/^2 repositories could not be scanned: tgt-a: The scanner stopped responding \(it may have run out of memory\)/);
    expect(err.message).toContain('tgt-big: The scanner stopped responding');
  });

  it('all targets fine: same result as before', async () => {
    h.activities['generateAndStoreSbom'] = async () => ({ sbomId: 's-x', changed: false });
    expect(await inventoryWorkflow({ tenantId: T, targetIds: [] })).toEqual({ sbomIds: ['s-x', 's-x'], changedTargetIds: [] });
  });

  it('histories from before the patch keep failing on the first error (no catch, no record)', async () => {
    h.patched = false;
    await expect(inventoryWorkflow({ tenantId: T, targetIds: [] })).rejects.toMatchObject({ name: 'ActivityFailure' });
    expect(recorded).toEqual([]);
  });

  it('reasons: limits verbatim, never a raw error message', () => {
    expect(scanFailureReason(activityFailure({ type: 'ScanStageTimeoutError', name: 'ApplicationFailure', message: 'Fetching the files took too long (more than 10 minutes).' })))
      .toBe('Fetching the files took too long (more than 10 minutes).');
    expect(scanFailureReason(activityFailure({ name: 'ApplicationFailure', type: 'Error', message: 'EACCES /srv/checkouts/x token=abc' })))
      .toBe('The scan stopped before it finished. The next scheduled scan tries again.');
    expect(scanFailureSummary([{ targetId: 'a', reason: 'R.' }])).toBe('R.');
  });
});
