/**
 * WP-124 check history (contracts v0.12 CheckRecord), workflow side.
 * Types and patch ids only: workflow code may import siblings, @temporalio/workflow and @cvecatcher/contracts.
 */
import type { TenantId } from '@cvecatcher/contracts';

/** patched() id: the detect daemon records one CheckRecord per scanned target and runs the daily re-match. */
export const CHECK_HISTORY_PATCH = 'wp124-check-history';
/** patched() id: a finding of a workspace without Watch still gets its fix advice (FixCandidate + recipe). */
export const FREE_FIX_ADVICE_PATCH = 'wp124-free-fix-advice';

/** Hours between two daily re-matches of every target. */
export const DEFAULT_DAILY_CHECK_HOURS = 24;

/** One finding a check matched, with what makes it urgent (from its priority factors). */
export interface CheckedFinding {
  findingId: string;
  /** On CISA KEV, or a malicious package. */
  exploited: boolean;
  epss?: number;
}

export interface RecordCheckInput {
  targetId: string;
  /** Deterministic per check (workflow time + target), so a retried activity rewrites the same row. */
  checkId: string;
  checkedAt: string;
  kind: 'scan' | 'daily-match';
  /**
   * 'full': `matched` is everything the target matches now. 'delta': only the assets these InventoryDeltas added or
   * changed were matched; the rest carries over from the previous check.
   */
  scope: 'full' | 'delta';
  deltaIds?: string[];
  matched: CheckedFinding[];
}

export interface RecordCheckResult {
  checkId: string;
  newCount: number;
  fixedCount: number;
  escalatedCount: number;
  /** Which e-mail the check caused (daily re-matches only; scans answer 'none'). */
  email: 'none' | 'alert' | 'digest';
}

/** Activities the detect daemon calls for the check history. Registered by createDetectActivities. */
export interface CheckHistoryActivities {
  recordCheck(tenantId: TenantId, input: RecordCheckInput): Promise<RecordCheckResult>;
}

/** Stable check id: one per (target, workflow time). */
export function checkIdFor(targetId: string, checkedAt: string, kind: RecordCheckInput['kind']): string {
  return `${kind}:${checkedAt}:${targetId}`;
}
