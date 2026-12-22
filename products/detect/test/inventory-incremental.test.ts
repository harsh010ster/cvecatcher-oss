/**
 * InventoryWorkflow carries the stored InventoryDelta ids (targetId -> deltaId) to detect, in the
 * targetsChanged signal and in the DetectInput start path. Runs the workflow function directly with
 * @temporalio/workflow mocked (hermetic, no test server); the time-skipping suite (workflows.test.ts) covers the
 * real runtime when a server is available.
 */
import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { InventoryActivities } from '@cvecatcher/contracts/temporal';
import type { Target } from '@cvecatcher/contracts';
import { sampleTarget } from '@cvecatcher/contracts/fakes';

const h = vi.hoisted(() => ({
  activities: {} as Record<string, (...args: unknown[]) => Promise<unknown>>,
  signals: [] as { workflowId: string; arg: unknown }[],
  starts: [] as { workflowType: string; workflowId: string; args: unknown[] }[],
  detectRunning: true,
  /** patched() ids that answer false (histories from before the patch). */
  unpatched: new Set<string>(),
}));

vi.mock('@temporalio/workflow', () => ({
  proxyActivities: () => new Proxy({}, { get: (_t, name: string) => (...args: unknown[]) => h.activities[name]!(...args) }),
  getExternalWorkflowHandle: (workflowId: string) => ({
    signal: async (_def: unknown, arg: unknown) => {
      if (!h.detectRunning) throw new Error('workflow not found');
      h.signals.push({ workflowId, arg });
    },
  }),
  startChild: async (workflowType: string, opts: { workflowId: string; args: unknown[] }) => {
    h.starts.push({ workflowType, workflowId: opts.workflowId, args: opts.args });
    h.detectRunning = true;
  },
  defineSignal: (name: string) => ({ name, type: 'signal' }),
  defineQuery: (name: string) => ({ name, type: 'query' }),
  ParentClosePolicy: { ABANDON: 'ABANDON' },
  // The scan-budget patch is on for new runs.
  patched: (id: string) => !h.unpatched.has(id),
  log: { info: () => undefined, warn: () => undefined },
  ApplicationFailure: { nonRetryable: (message: string) => new Error(message) },
}));

const { inventoryWorkflow } = await import('../src/workflows/inventory.js');

const T = 't-acme';
const targets: Target[] = [sampleTarget({ id: 'tgt-a', ref: 'acme/a' }), sampleTarget({ id: 'tgt-b', ref: 'acme/b' }), sampleTarget()];

/** Scripted inventory: per target, what generateAndStoreSbom returns. */
function scripted(results: Record<string, Awaited<ReturnType<InventoryActivities['generateAndStoreSbom']>>>) {
  const uploads: string[] = [];
  h.activities = {
    listTargets: async () => targets,
    generateAndStoreSbom: async (_t, targetId) => results[targetId as string],
    uploadSbomToDependencyTrack: async (_t, sbomId) => { uploads.push(sbomId as string); },
  };
  return uploads;
}

beforeEach(() => {
  h.signals.length = 0;
  h.starts.length = 0;
  h.detectRunning = true;
  // These cases pin the changed-only signal of histories before the scan-report patch; the patch has its own cases.
  h.unpatched = new Set(['scan-report-unchanged-targets']);
});

describe('inventoryWorkflow (incremental)', () => {
  it('no change anywhere: no upload, no signal, no detect start', async () => {
    const uploads = scripted({
      'tgt-a': { sbomId: 's-a', changed: false }, 'tgt-b': { sbomId: 's-b', changed: false }, 'tgt-payments': { sbomId: 's-p', changed: false },
    });
    expect(await inventoryWorkflow({ tenantId: T, targetIds: [] })).toEqual({ sbomIds: ['s-a', 's-b', 's-p'], changedTargetIds: [] });
    expect(uploads).toEqual([]);
    expect(h.signals).toEqual([]);
    expect(h.starts).toEqual([]);
  });

  it('a version bump: signals detect with the changed targets and their delta ids', async () => {
    scripted({
      'tgt-a': { sbomId: 's-a2', changed: true, deltaId: 'delta-a' },
      'tgt-b': { sbomId: 's-b', changed: false },
      // A changed target without a delta (activity not wired with a delta store): re-matched in full by detect.
      'tgt-payments': { sbomId: 's-p2', changed: true },
    });
    expect(await inventoryWorkflow({ tenantId: T, targetIds: [] })).toEqual({ sbomIds: ['s-a2', 's-b', 's-p2'], changedTargetIds: ['tgt-a', 'tgt-payments'] });
    expect(h.signals).toEqual([{ workflowId: `detect:${T}`, arg: { targetIds: ['tgt-a', 'tgt-payments'], deltas: { 'tgt-a': 'delta-a' } } }]);
  });

  it('without any delta id the signal keeps its previous shape', async () => {
    scripted({ 'tgt-a': { sbomId: 's-a2', changed: true }, 'tgt-b': { sbomId: 's-b', changed: false }, 'tgt-payments': { sbomId: 's-p', changed: false } });
    await inventoryWorkflow({ tenantId: T, targetIds: [] });
    expect(h.signals).toEqual([{ workflowId: `detect:${T}`, arg: { targetIds: ['tgt-a'] } }]);
  });

  it('detect not running: starts it with the deltas in its input', async () => {
    h.detectRunning = false;
    scripted({ 'tgt-a': { sbomId: 's-a2', changed: true, deltaId: 'delta-a' }, 'tgt-b': { sbomId: 's-b2', changed: true, deltaId: 'delta-b' }, 'tgt-payments': { sbomId: 's-p', changed: false } });
    await inventoryWorkflow({ tenantId: T, targetIds: [] });
    expect(h.signals).toEqual([]);
    expect(h.starts).toEqual([{
      workflowType: 'detectWorkflow', workflowId: `detect:${T}`,
      args: [{ tenantId: T, targetIds: ['tgt-a', 'tgt-b'], advisoryCursor: null, deltas: { 'tgt-a': 'delta-a', 'tgt-b': 'delta-b' } }],
    }]);
  });

  it('scan-report patch: unchanged targets are sent too (no delta, so detect re-matches them and saves a report)', async () => {
    h.unpatched = new Set();
    const uploads = scripted({
      'tgt-a': { sbomId: 's-a2', changed: true, deltaId: 'delta-a' },
      'tgt-b': { sbomId: 's-b', changed: false },
      'tgt-payments': { sbomId: 's-p', changed: false },
    });
    expect(await inventoryWorkflow({ tenantId: T, targetIds: [] })).toEqual({ sbomIds: ['s-a2', 's-b', 's-p'], changedTargetIds: ['tgt-a'] });
    expect(uploads).toEqual(['s-a2']);
    expect(h.signals).toEqual([{ workflowId: `detect:${T}`, arg: { targetIds: ['tgt-a', 'tgt-b', 'tgt-payments'], deltas: { 'tgt-a': 'delta-a' } } }]);
  });

  it('scan-report patch: a rescan with no change still signals detect', async () => {
    h.unpatched = new Set();
    scripted({ 'tgt-a': { sbomId: 's-a', changed: false }, 'tgt-b': { sbomId: 's-b', changed: false }, 'tgt-payments': { sbomId: 's-p', changed: false } });
    await inventoryWorkflow({ tenantId: T, targetIds: [] });
    expect(h.signals).toEqual([{ workflowId: `detect:${T}`, arg: { targetIds: ['tgt-a', 'tgt-b', 'tgt-payments'] } }]);
  });
});
