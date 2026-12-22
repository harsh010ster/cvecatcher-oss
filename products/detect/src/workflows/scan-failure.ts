/**
 * "no endless scans", workflow side. Deterministic: imports only @temporalio/workflow and contracts.
 *
 * The SBOM activity gets its own options: a heartbeat timeout (the activity heartbeats during fetch and inventory, so
 * a dead or out-of-memory worker is noticed in minutes, not after 30) and 3 attempts instead of 10; the stage-budget
 * and package-limit errors are never retried. A target whose scan still fails gets its plain reason recorded for the
 * scan tracker, the other targets go on, and the workflow then fails with those reasons instead of retrying for hours.
 * Mirrors @cvecatcher/inventory scan-limits.ts (the workflow sandbox may not import it).
 */
import { proxyActivities, type ActivityOptions } from '@temporalio/workflow';
import { NON_RETRYABLE } from '@cvecatcher/contracts';
import type { InventoryActivities } from '@cvecatcher/contracts/temporal';
import { DEFAULT_ACTIVITY_OPTIONS, LONG_ACTIVITY_OPTIONS } from './shared.js';

export const SCAN_BUDGET_PATCH = 'wp128-scan-budgets';

/** Error names of @cvecatcher/inventory scan-limits.ts (SCAN_LIMIT_ERRORS); in contracts NON_RETRYABLE since v0.11. */
export const SCAN_LIMIT_ERRORS = ['ScanTooLargeError', 'ScanStageTimeoutError'] as const;

export const SBOM_ACTIVITY_OPTIONS: ActivityOptions = {
  ...LONG_ACTIVITY_OPTIONS,
  heartbeatTimeout: '2 minutes',
  retry: { ...LONG_ACTIVITY_OPTIONS.retry, maximumAttempts: 3, nonRetryableErrorTypes: [...NON_RETRYABLE] },
};

export const inventoryScan = proxyActivities<Pick<InventoryActivities, 'generateAndStoreSbom'>>(SBOM_ACTIVITY_OPTIONS);

/**
 * contracts v0.11 InventoryActivities.recordScanFailure (optional there). A worker without it answers NotFoundError:
 * not retried, skipped.
 */
export type ScanProgressActivities = Required<Pick<InventoryActivities, 'recordScanFailure'>>;
export const scanProgress = proxyActivities<ScanProgressActivities>({
  ...DEFAULT_ACTIVITY_OPTIONS,
  startToCloseTimeout: '1 minute',
  retry: { ...DEFAULT_ACTIVITY_OPTIONS.retry, maximumAttempts: 3, nonRetryableErrorTypes: [...NON_RETRYABLE, 'NotFoundError'] },
});

const GENERIC = 'The scan stopped before it finished. The next scheduled scan tries again.';
const STOPPED_RESPONDING = 'The scanner stopped responding (it may have run out of memory), so the scan was stopped. The next scheduled scan tries again.';

interface FailureLike { name?: unknown; type?: unknown; message?: unknown; cause?: unknown; timeoutType?: unknown }

/**
 * The plain reason for a failed SBOM activity: our own limit messages verbatim, a heartbeat/start-to-close timeout as
 * "stopped responding", anything else generic (never a raw error message: it could hold paths).
 */
export function scanFailureReason(err: unknown): string {
  for (let e = err as FailureLike | null | undefined, depth = 0; e && depth < 4; e = e.cause as FailureLike | null | undefined, depth++) {
    const type = typeof e.type === 'string' ? e.type : typeof e.name === 'string' ? e.name : '';
    if ((SCAN_LIMIT_ERRORS as readonly string[]).includes(type) && typeof e.message === 'string' && e.message) return e.message;
    if (type === 'TimeoutFailure') return STOPPED_RESPONDING;
  }
  return GENERIC;
}

/** One line for the workflow failure: "<target>: <reason>" per failed target (sorted by the caller). */
export function scanFailureSummary(failures: readonly { targetId: string; reason: string }[]): string {
  if (failures.length === 1) return failures[0]!.reason;
  return `${failures.length} repositories could not be scanned: ${failures.map((f) => `${f.targetId}: ${f.reason}`).join(' ')}`;
}
