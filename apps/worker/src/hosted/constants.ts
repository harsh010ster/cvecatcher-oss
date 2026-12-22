/**
 * Names and shapes shared by the hosted workflows (Temporal sandbox) and the worker. No imports with side
 * effects: the workflow bundle includes this file.
 */
import type { TenantId } from '@cvecatcher/contracts';

/** Task queue of the worker-owned hosted workflows (./workflows.ts). */
export const HOSTED_TASK_QUEUE = 'vc-hosted' as const;

export const HOSTED_WORKFLOWS = {
  maintenance: 'hostedMaintenanceWorkflow',
  plannedRescan: 'plannedRescanWorkflow',
  weeklyDigest: 'weeklyDigestWorkflow',
  /** Daily product-telemetry retention (platform-wide, one schedule). */
  telemetryRetention: 'telemetryRetentionWorkflow',
} as const;

export interface PlannedRescanInput { tenantId: TenantId }
export interface WeeklyDigestInput { tenantId: TenantId }

export interface ReconcileResult { tenants: number; created: number; updated: number; unchanged: number; failed: number }
/** Rows removed (events, feedback) and feedback texts cleared by one retention run. */
export interface TelemetryPruneResult { events: number; feedback: number; texts: number }

/** Activities of the hosted queue (./activities.ts). */
export interface HostedActivities {
  /** Per-workspace products and rescan / digest / detect schedules (create-or-update, idempotent). */
  hostedReconcileSchedules(): Promise<ReconcileResult>;
  /** Targets of a planned rescan, after their visibility was re-checked with the Git host. */
  hostedRescanTargets(tenantId: TenantId): Promise<{ targetIds: string[] }>;
  /** Builds and sends each team's digest for the week before `at` (idempotent per team, week and member). */
  hostedWeeklyDigest(tenantId: TenantId, at: string): Promise<{ teams: number; sent: number }>;
  /** Product events/feedback older than 13 months deleted, feedback text older than 180 days cleared. */
  hostedPruneTelemetry(): Promise<TelemetryPruneResult>;
}
