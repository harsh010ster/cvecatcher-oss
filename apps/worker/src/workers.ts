/**
 * Worker plan: which Temporal workers this process runs, on which task queue, with which workflows and activities.
 * Pure: building the plan touches no network, so entitlement gating is unit-tested without a Temporal server.
 */
import { TASK_QUEUES } from '@cvecatcher/contracts/temporal';
import type {
  AdvisoryActivities,
  DetectActivities,
  FixActivities,
  InventoryActivities,
  NotifyActivities,
  PlatformActivities,
  TriageActivities,
  WatchActivities,
} from '@cvecatcher/contracts/temporal';
import type { WorkerProduct } from './entitlements.js';
import { HOSTED_TASK_QUEUE, type HostedActivities } from './hosted/constants.js';
import { fileURLToPath } from 'node:url';

/** The worker-owned hosted workflows (plan-aware rescans, digest, billing sweep). */
export const hostedWorkflowsPath: string = fileURLToPath(new URL('./hosted/workflows.ts', import.meta.url));
import type { ProductModules } from './products.js';

/** Any activity function (parameters are checked where each activity is implemented). */
/** Advisory activities the detect workflows call (contracts v0.3 added advisoryHeadCursor; dogfood D5 found it unregistered). */
export const DETECT_ADVISORY_ACTIVITIES = ['getAdvisory', 'listAdvisoriesModifiedSince', 'advisoryHeadCursor'] as const;

export type ActivityFn = (...args: never[]) => Promise<unknown>;
export type ActivityMap = Record<string, ActivityFn>;

export type TaskQueue = (typeof TASK_QUEUES)[keyof typeof TASK_QUEUES] | typeof HOSTED_TASK_QUEUE;

export interface WorkerSpec {
  taskQueue: TaskQueue;
  /** Product that owns this worker (`platform` for the advisory plane and the AI queue). */
  owner: WorkerProduct | 'platform';
  /** Absent for activity-only workers (vc-ai). */
  workflowsPath?: string;
  activities: ActivityMap;
  maxConcurrentActivityTaskExecutions: number;
}

export interface BuiltActivities {
  advisory: AdvisoryActivities;
  platform: PlatformActivities;
  inventory: InventoryActivities;
  notify: NotifyActivities;
  detect: DetectActivities & TriageActivities;
  watch?: WatchActivities;
  fix?: FixActivities;
  /** Only in hosted mode (VC_HOSTED=1). */
  hosted?: HostedActivities;
}

export interface PlanInputs {
  products: readonly WorkerProduct[];
  modules: ProductModules;
  activities: BuiltActivities;
  maxConcurrentActivities: number;
  /** AI calls are slow and budgeted: the vc-ai queue gets a smaller slice (at least 1). */
  aiConcurrencyDivisor?: number;
}

/** Copies an activity object's methods into a plain map (Temporal registers own enumerable function properties). */
function asMap(...objs: object[]): ActivityMap {
  const out: ActivityMap = {};
  for (const o of objs) {
    for (const [k, v] of Object.entries(o)) {
      if (typeof v !== 'function') continue;
      if (k in out) throw new Error(`duplicate activity name "${k}"`);
      out[k] = v as ActivityFn;
    }
  }
  return out;
}

const pick = <T extends object, K extends keyof T>(o: T, keys: readonly K[]): Pick<T, K> => {
  const out = {} as Pick<T, K>;
  for (const k of keys) out[k] = o[k];
  return out;
};

/**
 * - vc-advisory: advisorySyncWorkflow (from the detect module) + AdvisoryActivities. Public data only.
 * - vc-detect:   detect workflows + platform, advisory reads, inventory, detect/triage and notify activities.
 * - vc-watch:    only with the "watch" entitlement: fixWatchWorkflow + platform, watch and notify activities.
 * - vc-fix:      only with the "fix" entitlement: remediationWorkflow + platform, fix and notify activities.
 * - vc-ai:       activity-only queue for the AI-capable activities of the entitled products (workflows may route
 *                analyzeReachability / classifyReleaseRisk / attemptAiPatch there to isolate AI concurrency). With AI
 *                disabled these activities still run (deterministic path), so the queue is always served.
 */
export function planWorkers(inp: PlanInputs): WorkerSpec[] {
  const { activities: a, modules, maxConcurrentActivities: max } = inp;
  const has = (p: WorkerProduct) => inp.products.includes(p);
  if (!has('detect')) throw new Error('planWorkers: detect is always on');
  const specs: WorkerSpec[] = [
    { taskQueue: TASK_QUEUES.advisory, owner: 'platform', workflowsPath: modules.detect.workflowsPath, activities: asMap(a.advisory), maxConcurrentActivityTaskExecutions: max },
    {
      taskQueue: TASK_QUEUES.detect,
      owner: 'detect',
      workflowsPath: modules.detect.workflowsPath,
      activities: asMap(a.platform, pick(a.advisory, DETECT_ADVISORY_ACTIVITIES), a.inventory, a.detect, a.notify),
      maxConcurrentActivityTaskExecutions: max,
    },
  ];
  const ai: object[] = [pick(a.detect, ['analyzeReachability'])];
  if (has('watch')) {
    if (!a.watch) throw new Error('planWorkers: watch activities missing');
    specs.push({ taskQueue: TASK_QUEUES.watch, owner: 'watch', workflowsPath: modules.watch.workflowsPath, activities: asMap(a.platform, a.watch, a.notify), maxConcurrentActivityTaskExecutions: max });
    ai.push(pick(a.watch, ['classifyReleaseRisk']));
  }
  if (has('fix')) {
    if (!a.fix) throw new Error('planWorkers: fix activities missing');
    specs.push({ taskQueue: TASK_QUEUES.fix, owner: 'fix', workflowsPath: modules.fix.workflowsPath, activities: asMap(a.platform, a.fix, a.notify), maxConcurrentActivityTaskExecutions: max });
    ai.push(pick(a.fix, ['attemptAiPatch']));
  }
  if (a.hosted) {
    specs.push({ taskQueue: HOSTED_TASK_QUEUE, owner: 'platform', workflowsPath: hostedWorkflowsPath, activities: asMap(a.hosted), maxConcurrentActivityTaskExecutions: Math.max(1, Math.floor(max / 4)) });
  }
  specs.push({
    taskQueue: TASK_QUEUES.ai,
    owner: 'platform',
    activities: asMap(...ai),
    maxConcurrentActivityTaskExecutions: Math.max(1, Math.floor(max / (inp.aiConcurrencyDivisor ?? 4))),
  });
  return specs;
}

// ------------------------------------------------------------------ runtime seam
export type WorkerRunState = 'INITIALIZED' | 'RUNNING' | 'STOPPING' | 'DRAINING' | 'DRAINED' | 'STOPPED' | 'FAILED';

export interface RunnableWorker {
  readonly taskQueue: string;
  /** Resolves when the worker stops (after shutdown()), rejects on a fatal worker error. */
  run(): Promise<void>;
  shutdown(): void;
  getState(): WorkerRunState;
}

/** The worker's door to the Temporal worker SDK (TemporalWorkerFactory in production, a fake in tests). */
export interface WorkerFactory {
  create(spec: WorkerSpec): Promise<RunnableWorker>;
}
