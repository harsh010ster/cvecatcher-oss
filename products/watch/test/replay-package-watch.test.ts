/**
 * Determinism guard for packageWatchWorkflow (no server): replays the daemon history recorded by
 * package-watch-workflow.test.ts (sweep of 50 packages, release event with 20 fixes + lifecycle starts, second sweep)
 * against the production workflow bundle. Refresh with VC_TEMPORAL_DOWNLOAD=1 VC_RECORD_HISTORY=1.
 */
import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { historyFromJSON } from '@temporalio/common/proto-utils';
import { Worker } from '@temporalio/worker';
import { bundleWorkflows } from '@cvecatcher/testkit';
import { watchWorkflowsPath } from '../src/index.js';

describe('packageWatchWorkflow replay', () => {
  it('bundles the daemon, keepalive and hand-over workflows under the sandbox rules', async () => {
    const bundle = await bundleWorkflows(watchWorkflowsPath);
    for (const name of ['packageWatchWorkflow', 'packageWatchKeepaliveWorkflow', 'packageWatchHandoverWorkflow', 'packagesReleased']) expect(bundle.code).toContain(name);
  }, 120_000);

  it('replays the recorded daemon history deterministically', async () => {
    const json = JSON.parse(readFileSync(new URL('./fixtures/package-watch/daemon.history.json', import.meta.url), 'utf8'));
    const history = historyFromJSON(json);
    const text = JSON.stringify(json);
    expect(text).toContain('checkPackageFixes');
    expect(text).toContain('findingLifecycleWorkflow');
    expect(text).not.toContain('checkFixAvailability');
    await Worker.runReplayHistory({ workflowBundle: await bundleWorkflows(watchWorkflowsPath) }, history, 'replay-package-watch');
  }, 120_000);
});
