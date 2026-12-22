/**
 * Production adapters to the Temporal SDK. Kept thin: all decisions (which queues, which activities, which
 * schedules) are made in pure code (workers.ts, schedules.ts) and tested without a server.
 */
import { readFile } from 'node:fs/promises';
import { join } from 'node:path';
import { Client, Connection, ScheduleAlreadyRunning, ScheduleNotFoundError, ScheduleOverlapPolicy } from '@temporalio/client';
import type { Duration, PayloadCodec } from '@temporalio/common';
import { bundleWorkflowCode, NativeConnection, Worker, type BundleOptions } from '@temporalio/worker';
import { workerPayloadCodec, type DeploymentConfig } from '@cvecatcher/platform-core';
import { SCHEDULE_HASH_MEMO_KEY, type ScheduleDefinition, type ScheduleGateway } from './schedules.js';
import type { RunnableWorker, WorkerFactory, WorkerSpec } from './workers.js';

/** Lets the workflow bundler resolve `./x.js` imports to `x.ts` sources (packages ship TypeScript, no build step). */
export const tsSourceWebpackHook: NonNullable<BundleOptions['webpackConfigHook']> = (config) => ({
  ...config,
  // Production images (`pnpm deploy`) put the workspace packages under node_modules, where Temporal's `.ts` rule
  // excludes them: the worker then failed with "Module parse failed" (WP-100 finding). Compile @cvecatcher sources there.
  module: {
    ...config.module,
    rules: (config.module?.rules ?? []).map((r) =>
      r && typeof r === 'object' && 'test' in r && String(r.test) === String(/\.ts$/)
        ? { ...r, exclude: (p: string) => /node_modules/.test(p) && !/[\\/]@cvecatcher[\\/+]/.test(p) }
        : r),
  },
  resolve: {
    ...config.resolve,
    extensions: [...new Set(['.ts', '.tsx', '.js', '.mjs', ...(config.resolve?.extensions ?? [])])],
    extensionAlias: { ...config.resolve?.extensionAlias, '.js': ['.ts', '.tsx', '.js'], '.mjs': ['.mts', '.mjs'] },
  },
});

export interface TemporalTls {
  serverNameOverride?: string;
  serverRootCACertificate?: Buffer;
  clientCertPair: { crt: Buffer; key: Buffer };
}

/** mTLS material from VC_TEMPORAL_TLS_DIR (Helm mounts a kubernetes.io/tls Secret: tls.crt, tls.key, optional ca.crt). */
export async function loadTemporalTls(t: DeploymentConfig['temporal']): Promise<TemporalTls | undefined> {
  if (!t.tlsDir) return undefined;
  const [crt, key, ca] = await Promise.all([
    readFile(join(t.tlsDir, 'tls.crt')),
    readFile(join(t.tlsDir, 'tls.key')),
    readFile(join(t.tlsDir, 'ca.crt')).catch(() => undefined),
  ]);
  return {
    clientCertPair: { crt, key },
    ...(ca ? { serverRootCACertificate: ca } : {}),
    ...(t.tlsServerName ? { serverNameOverride: t.tlsServerName } : {}),
  };
}

export interface TemporalConnections {
  workers: WorkerFactory;
  schedules: ScheduleGateway;
  /** The client (workflow list / describe / cancel / signal) for activities that manage other workflows. */
  client?: Client;
  close(): Promise<void>;
}

/** Activity interceptors installed on every worker (metering). */
export interface ConnectOptions {
  activityInterceptors?: NonNullable<NonNullable<Parameters<typeof Worker.create>[0]['interceptors']>['activity']>;
  /**
   * Hosted mode (one worker for every workspace). Default: VC_HOSTED from the process environment.
   * TODO: pass `hosted: !!extra.hosted` from main.ts and drop the environment default.
   */
  hosted?: boolean;
}

/** VC_HOSTED=1|true, as apps/worker/src/extra-env.ts reads it. */
export function hostedFromEnv(env: Record<string, string | undefined> = process.env): boolean {
  return ['1', 'true'].includes(env['VC_HOSTED']?.trim() ?? '');
}

/**
 * The worker's payload codec. Self-hosted: the deployment tenant's codec, unchanged. Hosted: a multi-tenant codec that
 * decodes each payload with the key its `vc-tenant` names and encodes with the key of the workflow's workspace, so the
 * payloads the API encrypts per workspace decode here and the worker's own payloads stay encrypted per workspace.
 */
export function temporalPayloadCodec(codec: PayloadCodec, opts: Pick<ConnectOptions, 'hosted'> = {}): PayloadCodec {
  return workerPayloadCodec(codec, { hosted: opts.hosted ?? hostedFromEnv() });
}

/** Connects the worker (native) and client connections. Both use the same payload codec (see temporalPayloadCodec). */
export async function connectTemporal(config: DeploymentConfig, codec: PayloadCodec, opts: ConnectOptions = {}): Promise<TemporalConnections> {
  const tls = await loadTemporalTls(config.temporal);
  const { address, namespace } = config.temporal;
  const payloadCodec = temporalPayloadCodec(codec, opts);
  const native = await NativeConnection.connect({ address, ...(tls ? { tls } : {}) });
  const connection = await Connection.connect({ address, ...(tls ? { tls } : {}) });
  const dataConverter = { payloadCodecs: [payloadCodec] };
  const client = new Client({ connection, namespace, dataConverter });
  return {
    workers: new TemporalWorkerFactory(native, namespace, dataConverter, opts.activityInterceptors),
    schedules: new TemporalScheduleGateway(client),
    client,
    async close() {
      await native.close();
      await connection.close();
    },
  };
}

/**
 * On SIGTERM (every deploy recreates the worker container) running activities get this long to finish before
 * they are cancelled; the scan's SBOM activity is then retried on the new worker (its 2-minute heartbeat timeout
 * catches an attempt that was cut off without a word). Below deploy/prod/docker-compose.yml's stop_grace_period (30 s),
 * so the worker drains before Docker kills it.
 */
export const WORKER_SHUTDOWN_GRACE_MS = 20_000;

export class TemporalWorkerFactory implements WorkerFactory {
  /** Each workflows module is bundled once, however many queues register it. */
  private readonly bundles = new Map<string, ReturnType<typeof bundleWorkflowCode>>();
  constructor(
    private readonly connection: NativeConnection,
    private readonly namespace: string,
    private readonly dataConverter: { payloadCodecs: PayloadCodec[] },
    private readonly activityInterceptors?: ConnectOptions['activityInterceptors'],
  ) {}

  private bundle(path: string) {
    let b = this.bundles.get(path);
    if (!b) {
      b = bundleWorkflowCode({ workflowsPath: path, webpackConfigHook: tsSourceWebpackHook });
      this.bundles.set(path, b);
    }
    return b;
  }

  async create(spec: WorkerSpec): Promise<RunnableWorker> {
    const worker = await Worker.create({
      connection: this.connection,
      namespace: this.namespace,
      taskQueue: spec.taskQueue,
      activities: spec.activities,
      dataConverter: this.dataConverter,
      maxConcurrentActivityTaskExecutions: spec.maxConcurrentActivityTaskExecutions,
      shutdownGraceTime: WORKER_SHUTDOWN_GRACE_MS,
      ...(this.activityInterceptors ? { interceptors: { activity: this.activityInterceptors } } : {}),
      ...(spec.workflowsPath ? { workflowBundle: await this.bundle(spec.workflowsPath) } : {}),
    });
    return { taskQueue: spec.taskQueue, run: () => worker.run(), shutdown: () => worker.shutdown(), getState: () => worker.getState() };
  }
}

function scheduleOptions(def: ScheduleDefinition, hash: string) {
  return {
    spec: { cronExpressions: def.cronExpressions },
    action: {
      type: 'startWorkflow' as const,
      workflowType: def.workflowType,
      workflowId: def.workflowId,
      taskQueue: def.taskQueue,
      args: def.args,
      memo: { [SCHEDULE_HASH_MEMO_KEY]: hash },
    },
    policies: { overlap: ScheduleOverlapPolicy[def.overlap], catchupWindow: def.catchupWindow as Duration },
  };
}

export class TemporalScheduleGateway implements ScheduleGateway {
  constructor(private readonly client: Client) {}

  async currentHash(scheduleId: string): Promise<string | null> {
    try {
      const d = await this.client.schedule.getHandle(scheduleId).describe();
      const memo = d.action.type === 'startWorkflow' ? d.action.memo : undefined;
      const h = memo?.[SCHEDULE_HASH_MEMO_KEY];
      return typeof h === 'string' ? h : '';
    } catch (e) {
      if (e instanceof ScheduleNotFoundError) return null;
      throw e;
    }
  }

  async create(def: ScheduleDefinition, hash: string): Promise<'created' | 'exists'> {
    try {
      await this.client.schedule.create({ scheduleId: def.scheduleId, ...scheduleOptions(def, hash), state: { note: def.description } });
      return 'created';
    } catch (e) {
      if (e instanceof ScheduleAlreadyRunning) return 'exists';
      throw e;
    }
  }

  async update(def: ScheduleDefinition, hash: string): Promise<void> {
    // Replaces spec/action/policies; keeps the schedule's paused flag (an operator may have paused it).
    await this.client.schedule.getHandle(def.scheduleId).update((prev) => ({
      ...scheduleOptions(def, hash),
      state: { paused: prev.state.paused, note: def.description },
    }));
  }
}
