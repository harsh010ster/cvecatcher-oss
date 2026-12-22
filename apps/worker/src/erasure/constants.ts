/** Names shared by the erasure workflow (Temporal sandbox) and the worker. No side-effect imports. */
import type { TenantId } from '@cvecatcher/contracts';

/** Runs on the hosted queue next to the other worker-owned sweeps. */
export const ERASURE_TASK_QUEUE = 'vc-hosted' as const;
export const ERASURE_WORKFLOWS = { sweep: 'erasureSweepWorkflow' } as const;
export const ERASURE_SCHEDULE_ID = 'vc-erasure-sweep';
/** Hourly, offset from the other hosted sweeps. */
export const ERASURE_SWEEP_CRON = '35 * * * *';

export interface DeletionSweepResult { completed: number; failed: number; skipped: number }
export interface SourceSweepResult { warned: number; deleted: number; failed: number }

export interface SourceDisconnectedInput {
  tenantId: TenantId;
  connectionId: string;
  provider: 'github' | 'gitlab' | 'bitbucket' | 'azure-devops' | 'gitea' | 'generic';
  account: string;
  targetIds: string[];
}

export interface ErasureActivities {
  /** Deletion requests whose 7-day window has closed: run them (platform-core DataRightsService.runDue). */
  erasureRunDue(): Promise<DeletionSweepResult>;
  /** Disconnected Git sources: warning email before deletion, then delete their repos' data. */
  erasureSweepSources(): Promise<SourceSweepResult>;
}
