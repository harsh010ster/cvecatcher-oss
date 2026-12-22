/**
 * WP-77 test bundle: the real Watch workflows plus a stand-in for the finding lifecycle (Detect owns the real one; the
 * daemon starts it by name on vc-detect). The stand-in reports its input through an activity and completes.
 */
import { proxyActivities } from '@temporalio/workflow';
import type { LifecycleInput } from '@cvecatcher/contracts/temporal';

export * from '../src/workflows/index.js';

const probe = proxyActivities<{ lifecycleStarted(input: LifecycleInput): Promise<void> }>({ startToCloseTimeout: '1 minute' });

export async function findingLifecycleWorkflow(input: LifecycleInput): Promise<string> {
  await probe.lifecycleStarted(input);
  return 'REMEDIATING';
}
