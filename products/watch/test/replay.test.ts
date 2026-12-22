/**
 * Determinism guard, no server needed: replays histories recorded from the time-skipping tests
 * (refresh with VC_TEMPORAL_DOWNLOAD=1 VC_RECORD_HISTORY=1 pnpm --filter @cvecatcher/watch test).
 * A change that alters the command sequence of fixWatchWorkflow fails here with a DeterminismViolationError:
 * version it with `patched()` instead of editing in place.
 */
import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { historyFromJSON } from '@temporalio/common/proto-utils';
import { Worker } from '@temporalio/worker';
import { bundleWorkflows } from '@cvecatcher/testkit';
import { watchWorkflowsPath } from '../src/index.js';

const load = (name: string) => historyFromJSON(JSON.parse(readFileSync(new URL(`./fixtures/${name}.history.json`, import.meta.url), 'utf8')));

describe('fixWatchWorkflow replay', () => {
  it('bundles under the workflow sandbox rules (no Node built-ins, contracts only)', async () => {
    const bundle = await bundleWorkflows(watchWorkflowsPath);
    expect(bundle.code).toContain('fixWatchWorkflow');
    expect(bundle.code).toContain('registryReleased');
  }, 120_000);

  for (const name of ['timer', 'signal']) {
    it(`replays the recorded "${name}" history deterministically`, async () => {
      const history = load(name);
      expect(history.events?.length).toBeGreaterThan(10);
      await Worker.runReplayHistory({ workflowBundle: await bundleWorkflows(watchWorkflowsPath) }, history, `replay-${name}`);
    }, 120_000);
  }
});
