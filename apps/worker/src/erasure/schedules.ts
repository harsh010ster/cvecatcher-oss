import type { ScheduleDefinition } from '../schedules.js';
import { ERASURE_SCHEDULE_ID, ERASURE_SWEEP_CRON, ERASURE_TASK_QUEUE, ERASURE_WORKFLOWS } from './constants.js';

/** The deployment-wide erasure sweep (one schedule, not per workspace: deletion must outlive the workspace). */
export function erasureSweepSchedule(): ScheduleDefinition {
  return {
    scheduleId: ERASURE_SCHEDULE_ID,
    description: 'erasure: hourly run of due workspace/account deletions and disconnected-source retention',
    workflowType: ERASURE_WORKFLOWS.sweep,
    workflowId: 'erasure-sweep',
    taskQueue: ERASURE_TASK_QUEUE,
    args: [],
    cronExpressions: [ERASURE_SWEEP_CRON],
    overlap: 'SKIP',
    catchupWindow: '6h',
  };
}
