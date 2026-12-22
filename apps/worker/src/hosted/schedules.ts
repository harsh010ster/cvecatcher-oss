/**
 * Schedules of the hosted product (VC_HOSTED=1). Pure definitions, applied with the same idempotent
 * ensureSchedules as the deployment's own schedules.
 *
 * - vc-hosted-maintenance (hourly): the per-workspace reconcile below.
 * - per workspace (reconciled hourly from its plan):
 *   - vc-rescan-<tenant>: plannedRescanWorkflow at the plan's interval (free and team daily, business and enterprise hourly);
 *     the workflow skips targets over the plan's limit at run time.
 *   - vc-digest-<tenant>: weeklyDigestWorkflow, Mondays.
 *   - vc-detect-<tenant>: the detect daemon keep-alive (as for the deployment tenant).
 * Times are staggered per tenant (hash of the tenant id) so workspaces do not all start in the same minute.
 */
import { sha256Hex, type TenantId } from '@cvecatcher/contracts';
import { TASK_QUEUES, WORKFLOWS } from '@cvecatcher/contracts/temporal';
import { DETECT_CRON, type ScheduleDefinition } from '../schedules.js';

import { HOSTED_TASK_QUEUE, HOSTED_WORKFLOWS, type PlannedRescanInput, type WeeklyDigestInput } from './constants.js';

export const HOSTED_MAINTENANCE_CRON = '55 * * * *';
export const HOSTED_MAINTENANCE_SCHEDULE_ID = 'vc-hosted-maintenance';
/** Once a day, outside the inventory (02:30) and digest (06:00-08:59) windows. */
export const TELEMETRY_RETENTION_CRON = '17 4 * * *';
export const TELEMETRY_RETENTION_SCHEDULE_ID = 'vc-telemetry-retention';

/** Deterministic 32-bit spread of a tenant id. */
function spread(tenantId: TenantId): number {
  return Number.parseInt(sha256Hex(`vc-schedule:${tenantId}`).slice(0, 8), 16);
}

const HOUR_DIVISORS = [1, 2, 3, 4, 6, 8, 12] as const;

/**
 * Cron for "at most every `minutes`": weekly (>= 7 days), daily (>= 1 day), every N hours (N divides 24, rounded up so
 * the interval is never shorter than the plan's), hourly at the shortest (sub-hourly plans are clamped to hourly).
 */
export function rescanCron(tenantId: TenantId, minutes: number): string {
  const h = spread(tenantId);
  const minute = h % 60;
  const hour = Math.floor(h / 60) % 24;
  const dow = Math.floor(h / 1440) % 7;
  if (minutes >= 7 * 24 * 60) return `${minute} ${hour} * * ${dow}`;
  if (minutes >= 24 * 60) return `${minute} ${hour} * * *`;
  const want = Math.max(1, Math.ceil(minutes / 60));
  const n = HOUR_DIVISORS.find((d) => d >= want);
  if (n === undefined) return `${minute} ${hour} * * *`; // 13..23 hours: daily is the next interval >= the plan's
  return n === 1 ? `${minute} * * * *` : `${minute} ${hour % n}-23/${n} * * *`;
}

/** Monday digest, staggered between 06:00 and 08:59 UTC. */
export function digestCron(tenantId: TenantId): string {
  const h = spread(tenantId);
  return `${h % 60} ${6 + (Math.floor(h / 60) % 3)} * * 1`;
}

export function hostedMaintenanceSchedule(): ScheduleDefinition {
  return {
    scheduleId: HOSTED_MAINTENANCE_SCHEDULE_ID,
    description: 'hosted: hourly per-workspace schedule reconcile',
    workflowType: HOSTED_WORKFLOWS.maintenance,
    workflowId: 'hosted-maintenance',
    taskQueue: HOSTED_TASK_QUEUE,
    args: [],
    cronExpressions: [HOSTED_MAINTENANCE_CRON],
    overlap: 'SKIP',
    catchupWindow: '1h',
  };
}

/** The daily product-telemetry retention run. One for the platform, never per workspace. */
export function telemetryRetentionSchedule(): ScheduleDefinition {
  return {
    scheduleId: TELEMETRY_RETENTION_SCHEDULE_ID,
    description: 'telemetry: daily retention of product events and feedback (13 months; feedback text 180 days)',
    workflowType: HOSTED_WORKFLOWS.telemetryRetention,
    workflowId: 'telemetry-retention',
    taskQueue: HOSTED_TASK_QUEUE,
    args: [],
    cronExpressions: [TELEMETRY_RETENTION_CRON],
    overlap: 'SKIP',
    catchupWindow: '12h',
  };
}

export interface TenantScheduleInputs {
  tenantId: TenantId;
  /** The plan's minimum minutes between rescans (WorkspaceLimits.rescanIntervalMinutes). */
  rescanIntervalMinutes: number;
  /** Send the weekly digest (a mailer is configured). */
  digest: boolean;
}

/** One workspace's schedules, sorted by scheduleId. */
export function hostedTenantSchedules(inp: TenantScheduleInputs): ScheduleDefinition[] {
  const { tenantId } = inp;
  const rescan: PlannedRescanInput = { tenantId };
  const defs: ScheduleDefinition[] = [
    {
      scheduleId: `vc-rescan-${tenantId}`,
      description: `rescan: every ${inp.rescanIntervalMinutes} minutes per plan`,
      workflowType: HOSTED_WORKFLOWS.plannedRescan,
      workflowId: `planned-rescan:${tenantId}`,
      taskQueue: HOSTED_TASK_QUEUE,
      args: [rescan],
      cronExpressions: [rescanCron(tenantId, inp.rescanIntervalMinutes)],
      overlap: 'SKIP',
      catchupWindow: inp.rescanIntervalMinutes >= 24 * 60 ? '6h' : '1h',
    },
    {
      scheduleId: `vc-detect-${tenantId}`,
      description: 'detect: hourly keep-alive of the tenant detect daemon',
      workflowType: WORKFLOWS.detectKeepalive,
      workflowId: `detect-keepalive:${tenantId}`,
      taskQueue: TASK_QUEUES.detect,
      args: [{ tenantId }],
      cronExpressions: [DETECT_CRON],
      overlap: 'SKIP',
      catchupWindow: '1h',
    },
  ];
  if (inp.digest) {
    const digest: WeeklyDigestInput = { tenantId };
    defs.push({
      scheduleId: `vc-digest-${tenantId}`,
      description: 'email: weekly digest per team',
      workflowType: HOSTED_WORKFLOWS.weeklyDigest,
      workflowId: `weekly-digest:${tenantId}`,
      taskQueue: HOSTED_TASK_QUEUE,
      args: [digest],
      cronExpressions: [digestCron(tenantId)],
      overlap: 'SKIP',
      catchupWindow: '12h',
    });
  }
  return defs.sort((a, b) => (a.scheduleId < b.scheduleId ? -1 : a.scheduleId > b.scheduleId ? 1 : 0));
}

const WEEK_MS = 7 * 86_400_000;

/** The digest's half-open week: the full Monday-to-Monday (UTC) week before the one `at` falls in. */
export function digestPeriod(at: Date): { start: string; end: string } {
  const d = new Date(Date.UTC(at.getUTCFullYear(), at.getUTCMonth(), at.getUTCDate()));
  const sinceMonday = (d.getUTCDay() + 6) % 7;
  const end = d.getTime() - sinceMonday * 86_400_000;
  return { start: new Date(end - WEEK_MS).toISOString(), end: new Date(end).toISOString() };
}
