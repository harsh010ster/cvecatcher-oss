import { existsSync } from 'node:fs';
import { delimiter, join } from 'node:path';
import { RecordingLogger } from '@cvecatcher/contracts/fakes';
import { parseDeploymentConfig, type DeploymentConfig } from '@cvecatcher/platform-core';
import type { ProductModules } from '../src/products.js';
import type { ScheduleDefinition, ScheduleGateway } from '../src/schedules.js';
import type { RunnableWorker, WorkerFactory, WorkerRunState, WorkerSpec } from '../src/workers.js';

// The inventory asks PATH whether cdxgen is installed and runs it if so. These tests cover our own readers with scripted
// commands, so a developer's global cdxgen must not change what they do.
process.env.PATH = (process.env.PATH ?? '').split(delimiter).filter((d) => !existsSync(join(d, 'cdxgen'))).join(delimiter);

export const TENANT = 't-acme';
export const MASTER_KEY = Buffer.alloc(32, 7).toString('base64');

/** A valid worker env (shape A, local KMS, AI disabled, detect only). */
export function workerEnv(over: Record<string, string | undefined> = {}): Record<string, string | undefined> {
  return {
    VC_COMPONENT: 'worker',
    VC_TENANT_ID: TENANT,
    VC_TENANT_NAME: 'Acme',
    VC_REGION: 'eu',
    VC_ENTITLEMENTS: JSON.stringify([{ product: 'detect' }]),
    VC_TEMPORAL_ADDRESS: 'temporal.invalid:7233',
    VC_TEMPORAL_NAMESPACE: 'cvecatcher-acme',
    DATABASE_URL: 'postgres://unused',
    VC_KMS_MODE: 'local',
    VC_KMS_LOCAL_MASTER_KEY: MASTER_KEY,
    PORT: '8080',
    ...over,
  };
}

export const config = (over: Record<string, string | undefined> = {}): DeploymentConfig => parseDeploymentConfig(workerEnv(over));

export const entitlements = (...products: string[]) => JSON.stringify(products.map((product) => ({ product })));

/** Product modules that record which products were constructed (stand-ins for WP-21/22/23). */
export function fakeModules(): ProductModules & { created: string[] } {
  const created: string[] = [];
  const fn = (name: string) => async () => name;
  return {
    created,
    detect: {
      workflowsPath: '/fake/detect/workflows.ts',
      createActivities: () => {
        created.push('detect');
        return { matchTarget: fn('matchTarget'), resolveOwner: fn('resolveOwner'), scoreCandidate: fn('scoreCandidate'), analyzeReachability: fn('analyzeReachability'), pushVex: fn('pushVex') } as never;
      },
    },
    watch: {
      workflowsPath: '/fake/watch/workflows.ts',
      createActivities: () => {
        created.push('watch');
        return { checkFixAvailability: fn('checkFixAvailability'), classifyReleaseRisk: fn('classifyReleaseRisk') } as never;
      },
    },
    fix: {
      workflowsPath: '/fake/fix/workflows.ts',
      createActivities: () => {
        created.push('fix');
        return { proposeRemediation: fn('proposeRemediation'), attemptAiPatch: fn('attemptAiPatch'), evaluateAutoMerge: fn('evaluateAutoMerge'), mergeRemediation: fn('mergeRemediation') } as never;
      },
    },
  };
}

export class FakeWorker implements RunnableWorker {
  state: WorkerRunState = 'INITIALIZED';
  private stopped!: () => void;
  private failed!: (e: Error) => void;
  constructor(readonly spec: WorkerSpec) {}
  get taskQueue() { return this.spec.taskQueue; }
  run(): Promise<void> {
    this.state = 'RUNNING';
    return new Promise<void>((resolve, reject) => {
      this.stopped = resolve;
      this.failed = reject;
    });
  }
  shutdown(): void {
    this.state = 'STOPPED';
    this.stopped();
  }
  fail(): void {
    this.state = 'FAILED';
    this.failed(new Error('boom'));
  }
  getState(): WorkerRunState { return this.state; }
}

export class FakeWorkerFactory implements WorkerFactory {
  readonly workers: FakeWorker[] = [];
  async create(spec: WorkerSpec) {
    const w = new FakeWorker(spec);
    this.workers.push(w);
    return w;
  }
}

export class FakeScheduleGateway implements ScheduleGateway {
  readonly stored = new Map<string, { def: ScheduleDefinition; hash: string }>();
  readonly calls: string[] = [];
  /** Simulates another replica creating the schedule between describe and create. */
  raceOn = new Set<string>();
  async currentHash(id: string) {
    this.calls.push(`describe ${id}`);
    return this.stored.get(id)?.hash ?? null;
  }
  async create(def: ScheduleDefinition, hash: string) {
    this.calls.push(`create ${def.scheduleId}`);
    if (this.raceOn.delete(def.scheduleId)) {
      this.stored.set(def.scheduleId, { def, hash: 'other-replica' });
      return 'exists' as const;
    }
    this.stored.set(def.scheduleId, { def, hash });
    return 'created' as const;
  }
  async update(def: ScheduleDefinition, hash: string) {
    this.calls.push(`update ${def.scheduleId}`);
    this.stored.set(def.scheduleId, { def, hash });
  }
}

export const logger = () => new RecordingLogger();
