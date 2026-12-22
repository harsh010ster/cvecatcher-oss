/**
 * Workflow-side helpers shared by the detect workflows.
 * Deterministic: imports only @temporalio/workflow and @cvecatcher/contracts.
 */
import { proxyActivities, type ActivityOptions, type sleep } from '@temporalio/workflow';
import { NON_RETRYABLE } from '@cvecatcher/contracts';
import type {
  AdvisoryActivities, DetectActivities, InventoryActivities, NotifyActivities, PlatformActivities, TriageActivities,
} from '@cvecatcher/contracts/temporal';
import type { DetectPagingActivities } from './paging.js';

/** Default options: bounded retries, contract-listed errors are never retried. */
export const DEFAULT_ACTIVITY_OPTIONS: ActivityOptions = {
  startToCloseTimeout: '5 minutes',
  retry: { initialInterval: '5 seconds', backoffCoefficient: 2, maximumInterval: '10 minutes', maximumAttempts: 10, nonRetryableErrorTypes: [...NON_RETRYABLE] },
};

/** SBOM generation / checkout + reachability tools can take a while. */
export const LONG_ACTIVITY_OPTIONS: ActivityOptions = {
  ...DEFAULT_ACTIVITY_OPTIONS,
  startToCloseTimeout: '30 minutes',
};

export const advisory = proxyActivities<AdvisoryActivities>(DEFAULT_ACTIVITY_OPTIONS);
export const platform = proxyActivities<PlatformActivities>(DEFAULT_ACTIVITY_OPTIONS);
export const inventory = proxyActivities<InventoryActivities>(LONG_ACTIVITY_OPTIONS);
export const detect = proxyActivities<DetectActivities>(DEFAULT_ACTIVITY_OPTIONS);
export const detectPaging = proxyActivities<DetectPagingActivities>(DEFAULT_ACTIVITY_OPTIONS);
export const triage = proxyActivities<TriageActivities>(LONG_ACTIVITY_OPTIONS);
export const notify = proxyActivities<NotifyActivities>(DEFAULT_ACTIVITY_OPTIONS);

/**
 * Current workflow time as ISO-8601. Inside the Temporal workflow sandbox `Date` is replaced by the
 * deterministic workflow clock (time of the current workflow task), so this is replay-safe.
 * Never use this outside workflow code.
 */
export function workflowNow(): string {
  return new Date().toISOString();
}

/** Runs `fn` over `items` with at most `limit` in flight; results keep input order. */
export async function mapBounded<T, R>(items: readonly T[], limit: number, fn: (item: T, index: number) => Promise<R>): Promise<R[]> {
  const out = new Array<R>(items.length);
  let next = 0;
  const worker = async () => {
    while (next < items.length) {
      const i = next++;
      out[i] = await fn(items[i]!, i);
    }
  };
  await Promise.all(Array.from({ length: Math.max(1, Math.min(limit, items.length)) }, worker));
  return out;
}

export function sortedUnique(xs: readonly string[]): string[] {
  return [...new Set(xs)].sort();
}

/** Temporal duration (ms number or "1 hour"-style string). Not re-exported by @temporalio/workflow. */
export type Duration = Parameters<typeof sleep>[0];

/** startChild failed because a workflow with that id is already running (the class lives in @temporalio/common). */
export function isAlreadyStarted(err: unknown): boolean {
  return err instanceof Error && err.name === 'WorkflowExecutionAlreadyStartedError';
}
