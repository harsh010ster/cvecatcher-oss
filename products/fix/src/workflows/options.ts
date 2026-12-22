/**
 * Tunables for remediationWorkflow. Pure data (workflow-safe): imported by the workflow bundle and by callers.
 * Durations are Temporal duration strings ("6 hours") or milliseconds.
 */
import type { sleep } from '@temporalio/workflow';

/** Temporal duration: milliseconds or an ms-style string such as "6 hours". */
export type Duration = Parameters<typeof sleep>[0];

export interface RemediationWorkflowOptions {
  /** How long to wait for each `ciResult` signal before treating CI as status "timeout". Default 6 hours. */
  ciTimeout?: Duration;
  /**
   * How long to wait for the `merged` signal once the change is AWAITING_REVIEW. Default: no limit (the PR stays
   * open until a human merges it). When it elapses the workflow returns AWAITING_REVIEW without a merge.
   */
  reviewTimeout?: Duration;
}

export const DEFAULT_CI_TIMEOUT: Duration = '6 hours';

/** Workflow-local error type names (thrown by FixActivities) that Temporal must not retry. */
export const FIX_NON_RETRYABLE = ['NoRemediatorError', 'MergeRefusedError', 'TargetNotFoundError', 'WorkflowDispatchError'] as const;
