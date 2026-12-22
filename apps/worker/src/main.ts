/**
 * apps/worker entry point: one deployable worker that wires every package from config.
 *
 *   parseDeploymentConfig -> createPgDb + migrate (all package migration dirs; VC_MIGRATIONS=external: only checks that
 *   the one-shot migrate service applied them all) -> KMS (LocalKms / AwsKms) -> hosted email (unsubscribe secret from
 *   the SecretStore, WP-104)
 *   -> TenantPayloadCodec as the Temporal data converter -> registries -> tenant bootstrap
 *   -> Temporal Schedules (create-or-update) -> Temporal Workers per task queue -> /healthz + /readyz on $PORT.
 *
 * Run: `node --experimental-strip-types apps/worker/src/main.ts` (the deploy image owns the exact command).
 */
import { readdir } from 'node:fs/promises';
import type { Server } from 'node:http';
import type { Clock, Logger, TenantId } from '@cvecatcher/contracts';
import { backfillInventoryFields, inventoryPlaintextRemaining, rehashRepoRoutes } from '@cvecatcher/inventory';
import {
  backfillPlatformCoreFields,
  createPgDb,
  FieldCipher,
  platformCorePlaintextRemaining,
  RepoRouteKey,
  describeDeploymentConfig,
  JsonLogger,
  migrate,
  parseDeploymentConfig,
  PgSecretStore,
  type Db,
  type DeploymentConfig,
} from '@cvecatcher/platform-core';
import { bootstrapTenant, composeWorker, createKms, migrationDirs, type ComposeOptions, type Composition } from './compose.js';
import { describeWorkerExtraEnv, type WorkerExtraEnv } from './extra-env.js';
import { parseWorkerEnv, withHostedEmail, type ParsedWorkerEnv } from './hosted/extra-env.js';
import { createHealthServer } from './health.js';
import { ensureSchedules, type ScheduleOutcome } from './schedules.js';
import { connectTemporal, type TemporalConnections } from './temporal.js';
import { meteringActivityInterceptors } from '@cvecatcher/platform-core';
import type { RunnableWorker } from './workers.js';

export interface RunWorkerOptions {
  config: DeploymentConfig;
  extra: WorkerExtraEnv;
  db: Db;
  logger: Logger;
  /** Connects Temporal once the codec exists (production: connectTemporal). */
  temporal: (comp: Composition) => Promise<TemporalConnections>;
  clock?: Clock;
  /** Test seams forwarded to composeWorker (fakes for KMS, HTTP, command runner, product modules, AI clients). */
  compose?: Partial<Pick<ComposeOptions, 'kms' | 'http' | 'runner' | 'github' | 'modules' | 'aiClients' | 'hosted' | 'erasure'>>;
  /** Listen port; defaults to config.http.port (0 = ephemeral, for tests). */
  port?: number;
  /**
   * 'run' (default): migrate() at start, as the database owner. 'external' (VC_MIGRATIONS=external, deploy/prod and
   * helm): a one-shot migrate job ran them as the owner; the worker's least-privilege login only checks that none is
   * pending (SELECT on schema_migrations) and refuses to start otherwise.
   */
  migrations?: MigrationsMode;
  /** The hosted email env whose unsubscribe secret is read from the SecretStore (parseWorkerEnv). */
  hostedEmailEnv?: ParsedWorkerEnv['hostedEmailEnv'];
}

export type MigrationsMode = 'run' | 'external';

/** VC_MIGRATIONS: unset/`run` = migrate at start; `external` = the migrate job owns them. Anything else is refused. */
export function parseMigrationsMode(env: Record<string, string | undefined>): MigrationsMode {
  const v = env['VC_MIGRATIONS']?.trim().toLowerCase();
  if (!v || v === 'run') return 'run';
  if (v === 'external') return 'external';
  throw new Error('VC_MIGRATIONS must be "run" or "external"');
}

export class MigrationsPendingError extends Error {
  constructor(readonly pending: string[]) {
    super(`${pending.length} migration(s) not applied (first: ${pending[0]}); run the migrate job first (VC_MIGRATIONS=external)`);
    this.name = 'MigrationsPendingError';
  }
}

/**
 * The migration files in `dirs` that schema_migrations does not list. Reads only (no CREATE), so a login without DDL
 * rights can run it. A database that was never migrated has no schema_migrations: every file is pending.
 */
export async function pendingMigrations(db: Db, dirs: string[]): Promise<string[]> {
  const files: string[] = [];
  for (const dir of dirs) {
    let names: string[] = [];
    try {
      names = await readdir(dir);
    } catch {
      continue; // same as migrate(): a package without migrations
    }
    files.push(...names.filter((n) => n.endsWith('.sql')));
  }
  const done = await db.admin(async (sql) => {
    const { rows } = await sql.query<{ present: boolean }>(`SELECT to_regclass('public.schema_migrations') IS NOT NULL AS present`);
    if (!rows[0]?.present) return new Set<string>();
    return new Set((await sql.query<{ name: string }>(`SELECT name FROM schema_migrations`)).rows.map((r) => r.name));
  });
  return files.filter((f) => !done.has(f)).sort();
}

export interface RunningWorker {
  composition: Composition;
  server: Server;
  workers: RunnableWorker[];
  migrations: string[];
  schedules: Record<string, ScheduleOutcome>;
  /** Settles when every worker has stopped; rejects if one fails. */
  done: Promise<void>;
  stop(): Promise<void>;
}

export async function runWorker(opts: RunWorkerOptions): Promise<RunningWorker> {
  const { config, extra, db, logger } = opts;
  const clock = opts.clock ?? { now: () => new Date() };
  if (config.component !== 'worker') throw new Error(`VC_COMPONENT must be "worker" (got ${config.component})`);
  logger.info('worker starting', { config: describeDeploymentConfig(config), integrations: describeWorkerExtraEnv(extra) });

  let workers: RunnableWorker[] = [];
  let failed = false;
  let dbOk = true;
  const server = createHealthServer({
    live: () => !failed,
    checks: [
      {
        name: 'database',
        check: async () => {
          await db.admin((sql) => sql.query('SELECT 1'));
          return dbOk;
        },
      },
      { name: 'workers', check: async () => workers.length > 0 && workers.every((w) => w.getState() === 'RUNNING') },
    ],
  });
  await new Promise<void>((resolve) => server.listen(opts.port ?? config.http.port, resolve));

  let migrations: string[] = [];
  if ((opts.migrations ?? 'run') === 'external') {
    const pending = await pendingMigrations(db, migrationDirs());
    if (pending.length) {
      failed = true;
      await new Promise<void>((resolve) => server.close(() => resolve()));
      throw new MigrationsPendingError(pending);
    }
    logger.info('migrations run externally; none pending');
  } else {
    migrations = await migrate(db, migrationDirs());
    logger.info('migrations applied', { count: migrations.length });
  }

  // One KMS for the composition and the hosted email secret lookup below (both read the same SecretStore).
  const kms = opts.compose?.kms ?? createKms(config, db, logger);
  const effectiveExtra = opts.hostedEmailEnv
    ? await withHostedEmail({ extra, hostedEmailEnv: opts.hostedEmailEnv }, new PgSecretStore(db, kms), logger)
    : extra;
  const composition = composeWorker({ config, extra: effectiveExtra, db, logger, clock, ...opts.compose, kms });
  for (const w of composition.warnings) logger.warn(w);
  await bootstrapTenant(composition.deps.tenants, config, clock);
  logger.info('worker composed', {
    products: composition.products,
    task_queues: composition.workers.map((w) => w.taskQueue),
    feeds: composition.registries.feeds.list().map((f) => f.key),
    reachability: composition.registries.reachability.list().map((a) => a.key),
    ai: composition.registries.aiProvider ? composition.registries.aiProvider.key : 'disabled',
  });

  composition.meter.start();
  // Encrypt rows written before field encryption (resumable, idempotent; in the background so start-up is not
  // held up). The drop migrations stay disabled until every workspace reports zero plaintext rows.
  void backfillEncryptedFields(db, composition.deps.tenants, logger);
  const temporal = await opts.temporal(composition);
  // Activities that manage other workflows (fix-watch hand-over) get the client now that it exists.
  if (temporal.client) composition.bindTemporalClient(temporal.client as unknown as Parameters<Composition['bindTemporalClient']>[0]);
  composition.bindScheduleGateway(temporal.schedules);
  const schedules = await ensureSchedules(temporal.schedules, composition.schedules, logger);
  // Hosted workspaces get their plan's schedules now instead of at the next hourly maintenance run.
  if (composition.activities.hosted) {
    await composition.activities.hosted.hostedReconcileSchedules().catch((e: unknown) => {
      logger.warn('initial workspace schedule reconcile failed; the hourly maintenance retries', { error: e instanceof Error ? e.name : 'unknown' });
    });
  }
  workers = await Promise.all(composition.workers.map((spec) => temporal.workers.create(spec)));

  const done = Promise.all(
    workers.map((w) =>
      w.run().catch((e: unknown) => {
        failed = true;
        logger.error('worker failed', { task_queue: w.taskQueue, error: e instanceof Error ? e.name : 'unknown' });
        for (const other of workers) if (other !== w && other.getState() === 'RUNNING') other.shutdown();
        throw e;
      }),
    ),
  ).then(() => undefined);
  logger.info('worker running', { task_queues: workers.map((w) => w.taskQueue) });

  let stopping: Promise<void> | undefined;
  const stop = () =>
    (stopping ??= (async () => {
      dbOk = false;
      for (const w of workers) if (w.getState() === 'RUNNING') w.shutdown();
      await done.catch(() => undefined);
      await temporal.close();
      await composition.meter.stop().catch(() => undefined); // last flush of the usage counters
      await new Promise<void>((resolve) => server.close(() => resolve()));
      logger.info('worker stopped');
    })());

  return { composition, server, workers, migrations, schedules, done, stop };
}

export async function main(env: Record<string, string | undefined> = process.env): Promise<RunningWorker> {
  const config = parseDeploymentConfig(env);
  const { extra, hostedEmailEnv } = parseWorkerEnv(env);
  const migrations = parseMigrationsMode(env);
  const logger = new JsonLogger({ service: 'cvecatcher-worker' });
  if (!config.databaseUrl) throw new Error('DATABASE_URL is required');
  const db = await createPgDb(config.databaseUrl);
  const closeDbs = () => db.close();
  const running = await runWorker({
    config, extra, db, logger, migrations,
    ...(hostedEmailEnv ? { hostedEmailEnv } : {}),
    // Every activity execution counted per tenant and product (counters only).
    temporal: (comp) => connectTemporal(config, comp.codec, {
      activityInterceptors: [meteringActivityInterceptors(comp.meter, { productOf: (a) => comp.productOfActivity(a) }) as never],
    }),
  });
  const shutdown = (signal: string) => {
    logger.info('shutdown requested', { signal });
    void running.stop().finally(closeDbs);
  };
  process.once('SIGTERM', () => shutdown('SIGTERM'));
  process.once('SIGINT', () => shutdown('SIGINT'));
  running.done.catch(() => {
    process.exitCode = 1;
    void running.stop().finally(closeDbs);
  });
  return running;
}

if (import.meta.url === `file://${process.argv[1]}`) {
  main().catch((e: unknown) => {
    // Config errors list missing/invalid variable names only (never values).
    process.stderr.write(`worker failed to start: ${e instanceof Error ? e.message : 'unknown error'}\n`);
    process.exit(1);
  });
}

/** Runs the WP-119 backfill for every workspace; logs counts only (never data). Never throws. */
export async function backfillEncryptedFields(db: Db, tenants: { list(): Promise<{ id: string }[]> }, logger: Logger): Promise<void> {
  const cipher = FieldCipher.for(db);
  if (!cipher) return; // no EnvelopeKms on this Db: nothing is encrypted
  const routeKey = RepoRouteKey.for(db);
  try {
    for (const t of await tenants.list()) {
      const id = t.id as TenantId;
      await backfillPlatformCoreFields(db, cipher, id, { logger });
      // Key the repo routing hash first, while the plaintext ref still routes the row.
      if (routeKey) await rehashRepoRoutes(db, routeKey, id, { logger });
      await backfillInventoryFields(db, cipher, id, { logger });
      const left = { ...(await platformCorePlaintextRemaining(db, id)), ...(await inventoryPlaintextRemaining(db, id)) };
      const total = Object.values(left).reduce((a, b) => a + b, 0);
      if (total > 0) logger.warn('field encryption backfill left plaintext rows', { tenant_id: id, ...left });
    }
    logger.info('field encryption backfill done');
  } catch (e) {
    logger.warn('field encryption backfill failed; it resumes at the next start', { error: e instanceof Error ? e.name : 'unknown' });
  }
}
