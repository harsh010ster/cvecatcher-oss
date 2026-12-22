/**
 * WP-128, staging evidence: every deploy recreates the worker container, and a scan's SBOM activity that was running
 * then sat until its 30-minute start-to-close timeout before Temporal retried it ("Fetching dependency files" for a
 * long time). With the heartbeat timeout (2 minutes, scan-failure.ts SBOM_ACTIVITY_OPTIONS) a cut-off attempt is
 * retried within minutes. Here the first attempt goes silent (no heartbeat, no result: a worker that disappeared) and
 * the second succeeds: the workflow finishes after about 2 minutes of workflow time, far below 30.
 * Runs on the Temporal time-skipping test server (TEMPORAL_TEST_SERVER_PATH or VC_TEMPORAL_DOWNLOAD=1, as workflows.test.ts).
 * It takes about 2 real minutes: the test server does not skip time while an activity is running, and a genuine
 * heartbeat timeout is the point of the test.
 */
import { afterEach, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { WORKFLOWS } from '@cvecatcher/contracts/temporal';
import { sampleTarget } from '@cvecatcher/contracts/fakes';
import { bundleWorkflows, createTestEnv, type TestEnv, type WorkflowBundle } from '@cvecatcher/testkit';

const canRunServer = !!process.env['TEMPORAL_TEST_SERVER_PATH'] || process.env['VC_TEMPORAL_DOWNLOAD'] === '1';
const T = 't-acme';
const MINUTE = 60_000;

describe.skipIf(!canRunServer)('inventoryWorkflow: a scan cut off by a vanished worker is retried within minutes', () => {
  let env: TestEnv;
  let bundle: WorkflowBundle;
  beforeAll(async () => { bundle = await bundleWorkflows('./workflows/index.ts', { from: import.meta.url }); }, 120_000);
  beforeEach(async () => { env = await createTestEnv({ logLevel: 'ERROR' }); }, 120_000);
  afterEach(async () => { await env?.teardown(); });

  it('heartbeat timeout, then a second attempt on a live worker; no 30-minute wait', async () => {
    let attempts = 0;
    let release: () => void = () => undefined;
    const silent = new Promise<void>((r) => { release = r; });
    const activities = {
      listTargets: async () => [sampleTarget({ id: 'tgt-big', ref: 'acme/big' })],
      generateAndStoreSbom: async () => {
        attempts++;
        if (attempts === 1) {
          // The worker "disappears": no heartbeat, no result, until the test lets go.
          await silent;
          throw new Error('stale attempt');
        }
        return { sbomId: 's-big', changed: false };
      },
      uploadSbomToDependencyTrack: async () => undefined,
      recordScanFailure: async () => undefined,
    };
    await env.runWorker({ workflowBundle: bundle, activities }, async (taskQueue) => {
      try {
        const handle = await env.client.workflow.start(WORKFLOWS.inventory, { taskQueue, workflowId: `inventory:${T}:dead-worker`, args: [{ tenantId: T, targetIds: [] }] });
        expect(await handle.result()).toEqual({ sbomIds: ['s-big'], changedTargetIds: [] });
        const d = await handle.describe();
        const took = d.closeTime!.getTime() - d.startTime.getTime();
        expect(attempts).toBe(2);
        expect(took).toBeGreaterThanOrEqual(2 * MINUTE - 1_000);
        expect(took).toBeLessThan(10 * MINUTE);
      } finally {
        release();
      }
    });
  }, 300_000);
});
