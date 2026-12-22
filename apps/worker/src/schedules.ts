/**
 * Temporal Schedules the worker owns. Definitions are pure data (snapshot-tested); `ensureSchedules` applies them
 * create-or-update at startup, idempotently: each schedule's action memo carries a hash of its definition, and an
 * unchanged definition is left untouched (no update RPC, no reset of the schedule's state or history).
 */
import { canonicalJson, sha256Hex, type AdvisorySourceKey, type Logger, type TenantId } from '@cvecatcher/contracts';
import {
  TASK_QUEUES,
  WORKFLOWS,
  type AdvisorySyncInput,
  type InventoryInput,
} from '@cvecatcher/contracts/temporal';

export interface ScheduleDefinition {
  scheduleId: string;
  /** Human-readable purpose (logged; also the schedule's note). */
  description: string;
  workflowType: string;
  /** Temporal appends the scheduled time to this id for each run. */
  workflowId: string;
  taskQueue: string;
  args: unknown[];
  /** UTC cron expressions. */
  cronExpressions: string[];
  /** Never run two of the same at once; a long sync simply skips the next tick. */
  overlap: 'SKIP';
  /** After an outage, run at most one missed action, and only if it is this recent. */
  catchupWindow: string;
}

/**
 * Minute offsets are staggered so feeds, inventory and detect never all start in the same minute.
 * KEV and EPSS publish at most daily; everything else is polled hourly.
 */
export const FEED_CRON: Readonly<Record<AdvisorySourceKey, string>> = {
  osv: '5 * * * *',
  ghsa: '15 * * * *',
  nvd: '25 * * * *',
  'vendor-csaf': '45 * * * *',
  kev: '10 6 * * *',
  epss: '20 7 * * *',
};
/** Daily feeds may catch up a missed run for longer than hourly ones. */
const DAILY_FEEDS: ReadonlySet<AdvisorySourceKey> = new Set(['kev', 'epss']);

export const INVENTORY_CRON = '30 2 * * *';
export const DETECT_CRON = '40 * * * *';
/** WP-77 package-watch keep-alive (offset from detect). */
export const PACKAGE_WATCH_CRON = '50 * * * *';

export interface ScheduleInputs {
  tenantId: TenantId;
  /** Feeds registered in this deployment (air-gapped: only the ones in the mirror bundle). */
  feeds: readonly AdvisorySourceKey[];
  /** The tenant holds Watch, so its package-watch daemon must be kept running. */
  watch?: boolean;
}

/** Every schedule for this deployment, sorted by scheduleId (deterministic). */
export function scheduleDefinitions(inp: ScheduleInputs): ScheduleDefinition[] {
  const defs: ScheduleDefinition[] = [];
  for (const source of [...new Set(inp.feeds)].sort()) {
    const input: AdvisorySyncInput = { source, cursor: null };
    defs.push({
      scheduleId: `vc-advisory-sync-${source}`,
      description: `advisory sync: ${source}`,
      workflowType: WORKFLOWS.advisorySync,
      workflowId: `advisory-sync:${source}`,
      taskQueue: TASK_QUEUES.advisory,
      args: [input],
      cronExpressions: [FEED_CRON[source]],
      overlap: 'SKIP',
      catchupWindow: DAILY_FEEDS.has(source) ? '12h' : '1h',
    });
  }
  const inventory: InventoryInput = { tenantId: inp.tenantId, targetIds: [] };
  defs.push({
    scheduleId: `vc-inventory-${inp.tenantId}`,
    description: 'inventory: nightly SBOM refresh of all targets',
    workflowType: WORKFLOWS.inventory,
    workflowId: `inventory:${inp.tenantId}:scheduled`,
    taskQueue: TASK_QUEUES.detect,
    args: [inventory],
    cronExpressions: [INVENTORY_CRON],
    overlap: 'SKIP',
    catchupWindow: '6h',
  });
  // The detect daemon (workflowIds.detect) polls by itself; the Schedule only makes sure it is running.
  // Scheduling detectWorkflow directly started a second daemon (Schedules suffix workflow ids). Dogfood D4.
  defs.push({
    scheduleId: `vc-detect-${inp.tenantId}`,
    description: 'detect: hourly keep-alive of the tenant detect daemon',
    workflowType: WORKFLOWS.detectKeepalive,
    workflowId: `detect-keepalive:${inp.tenantId}`,
    taskQueue: TASK_QUEUES.detect,
    args: [{ tenantId: inp.tenantId }],
    cronExpressions: [DETECT_CRON],
    overlap: 'SKIP',
    catchupWindow: '1h',
  });
  // The package-watch daemon sweeps watched packages by itself; the Schedule only keeps it running (same
  // keep-alive pattern as detect).
  if (inp.watch) {
    defs.push({
      scheduleId: `vc-package-watch-${inp.tenantId}`,
      description: 'watch: hourly keep-alive of the tenant package-watch daemon',
      workflowType: WORKFLOWS.packageWatchKeepalive,
      workflowId: `package-watch-keepalive:${inp.tenantId}`,
      taskQueue: TASK_QUEUES.watch,
      args: [{ tenantId: inp.tenantId }],
      cronExpressions: [PACKAGE_WATCH_CRON],
      overlap: 'SKIP',
      catchupWindow: '1h',
    });
  }
  return defs.sort((a, b) => (a.scheduleId < b.scheduleId ? -1 : a.scheduleId > b.scheduleId ? 1 : 0));
}

/** Stable hash of a definition; stored in the schedule's action memo as `vcScheduleHash`. */
export function scheduleHash(def: ScheduleDefinition): string {
  return sha256Hex(canonicalJson(def));
}

export const SCHEDULE_HASH_MEMO_KEY = 'vcScheduleHash';

/** The worker's only door to Temporal schedules (TemporalScheduleGateway in production, a fake in tests). */
export interface ScheduleGateway {
  /** The stored definition hash, '' if the schedule exists without one, or null if it does not exist. */
  currentHash(scheduleId: string): Promise<string | null>;
  /** Creates the schedule; resolves 'exists' if another worker created it first (race at rollout). */
  create(def: ScheduleDefinition, hash: string): Promise<'created' | 'exists'>;
  update(def: ScheduleDefinition, hash: string): Promise<void>;
}

export type ScheduleOutcome = 'created' | 'updated' | 'unchanged';

export async function ensureSchedules(gateway: ScheduleGateway, defs: readonly ScheduleDefinition[], logger: Logger): Promise<Record<string, ScheduleOutcome>> {
  const out: Record<string, ScheduleOutcome> = {};
  for (const def of defs) {
    const hash = scheduleHash(def);
    const current = await gateway.currentHash(def.scheduleId);
    let outcome: ScheduleOutcome;
    if (current === hash) {
      outcome = 'unchanged';
    } else if (current === null && (await gateway.create(def, hash)) === 'created') {
      outcome = 'created';
    } else {
      await gateway.update(def, hash);
      outcome = 'updated';
    }
    out[def.scheduleId] = outcome;
    logger.info('schedule ensured', { schedule_id: def.scheduleId, outcome, cron: def.cronExpressions });
  }
  return out;
}
