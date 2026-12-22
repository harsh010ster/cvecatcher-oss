/** Watch workflow types, constants and the status query. No side effects: safe to import outside the workflow sandbox. */
import { defineQuery } from '@temporalio/workflow';
import type { FixCandidate } from '@cvecatcher/contracts';
import type { FixWatchInput } from '@cvecatcher/contracts/temporal';

export const DEFAULT_INTERVAL_HOURS = 6;
/** Iterations per run before continueAsNew. One iteration is ~1 activity + 1 timer (~10-12 history events). */
export const DEFAULT_CONTINUE_AS_NEW_AFTER = 100;
export const MAX_INTERVAL_HOURS = 24 * 30;

/**
 * FixWatchInput plus optional, Watch-internal fields. The lifecycle parent passes a plain FixWatchInput;
 * the extra fields are carried across continueAsNew (and let tests use a small N).
 */
export interface FixWatchWorkflowInput extends FixWatchInput {
  /** continueAsNew after this many registry checks in one run (default DEFAULT_CONTINUE_AS_NEW_AFTER). */
  continueAsNewAfter?: number;
  /** Registry checks done by earlier runs of this workflow id (set by continueAsNew; for the status query). */
  checksBefore?: number;
}

export type FixWatchPhase = 'starting' | 'checking' | 'waiting' | 'classifying' | 'done';

export interface FixWatchStatus {
  phase: FixWatchPhase;
  /** Registry checks across all runs of this workflow id. */
  checks: number;
  /** Checks in the current run (resets after continueAsNew). */
  checksThisRun: number;
  /** Workflow time of the last registry check. */
  lastCheckedAt: string | null;
  /** Times a registryReleased signal for this package cut the timer short. */
  releaseSignals: number;
  fix: FixCandidate | null;
}

/** Watch-local query (not part of the contracts): progress of the watch, for the API/dashboard and tests. */
export const fixWatchStatusQuery = defineQuery<FixWatchStatus>('fixWatchStatus');

/** Registry names compare case-insensitively; PyPI also treats '-', '_' and '.' as the same (PEP 503). */
export function samePackage(a: string, b: string): boolean {
  const norm = (s: string) => s.trim().toLowerCase().replace(/[-_.]+/g, '-');
  return norm(a) === norm(b);
}

