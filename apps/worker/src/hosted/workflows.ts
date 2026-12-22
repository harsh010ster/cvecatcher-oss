/**
 * Workflows of the hosted product (task queue vc-hosted). Deterministic: no I/O, time from workflowInfo().
 */
import { executeChild, log, proxyActivities, workflowInfo } from '@temporalio/workflow';
import { TASK_QUEUES, WORKFLOWS, type InventoryInput, type InventoryResult } from '@cvecatcher/contracts/temporal';
import type { HostedActivities, PlannedRescanInput, TelemetryPruneResult, WeeklyDigestInput } from './constants.js';

const acts = proxyActivities<HostedActivities>({
  startToCloseTimeout: '30 minutes',
  retry: { maximumAttempts: 5, nonRetryableErrorTypes: ['UnknownTenantError', 'TenantRegionMismatchError'] },
});

/** Hourly: per-workspace products, default team and schedules. */
export async function hostedMaintenanceWorkflow(): Promise<void> {
  const r = await acts.hostedReconcileSchedules();
  log.info('workspace schedules reconciled', { ...r });
}

/** At the configured interval: inventory of the workspace's targets (child on vc-detect). */
export async function plannedRescanWorkflow(input: PlannedRescanInput): Promise<InventoryResult | null> {
  const { targetIds } = await acts.hostedRescanTargets(input.tenantId);
  if (targetIds.length === 0) return null;
  const args: InventoryInput = { tenantId: input.tenantId, targetIds };
  return executeChild(WORKFLOWS.inventory, {
    workflowId: `inventory:${input.tenantId}:planned:${workflowInfo().workflowId}`,
    taskQueue: TASK_QUEUES.detect,
    args: [args],
  });
}

/** Mondays: each team's digest of the previous week. The period comes from the run's start time (replay-safe). */
export async function weeklyDigestWorkflow(input: WeeklyDigestInput): Promise<{ teams: number; sent: number }> {
  return acts.hostedWeeklyDigest(input.tenantId, workflowInfo().runStartTime.toISOString());
}

/** WP-116, daily: product-telemetry retention (13 months for events and feedback, 180 days for feedback text). */
export async function telemetryRetentionWorkflow(): Promise<TelemetryPruneResult> {
  const r = await acts.hostedPruneTelemetry();
  log.info('product telemetry retention applied', { ...r });
  return r;
}

/** The erasure sweep (due deletions, disconnected-source retention) runs on this queue too. */
export { erasureSweepWorkflow } from '../erasure/workflows.js';
