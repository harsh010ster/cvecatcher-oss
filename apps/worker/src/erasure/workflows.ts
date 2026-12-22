/** WP-109 erasure sweep (Temporal workflow code: only @temporalio/workflow and ./constants). */
import { proxyActivities } from '@temporalio/workflow';
import type { DeletionSweepResult, ErasureActivities, SourceSweepResult } from './constants.js';

const acts = proxyActivities<ErasureActivities>({
  startToCloseTimeout: '30 minutes',
  retry: { maximumAttempts: 3, initialInterval: '1 minute' },
});

/** Hourly: run due deletions, then the disconnected-source retention. */
export async function erasureSweepWorkflow(): Promise<{ deletions: DeletionSweepResult; sources: SourceSweepResult }> {
  const deletions = await acts.erasureRunDue();
  const sources = await acts.erasureSweepSources();
  return { deletions, sources };
}
