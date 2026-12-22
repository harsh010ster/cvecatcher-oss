/**
 * Product telemetry in the hosted worker composition: the daily retention schedule (registered once, never per
 * workspace), the retention activity on PGlite, decorated activities, the sink flushed on shutdown, the shared pepper.
 * One PGlite for the file (lesson 14).
 */
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { FakeEventSink, fixedClock, RecordingLogger } from '@cvecatcher/contracts/fakes';
import { limitsFromEnv } from '@cvecatcher/limits';
import { createPgliteDb, DefaultGitHostRegistry, migrate, RecordedHttpClient, ScriptedCommandRunner, type Db } from '@cvecatcher/platform-core';
import { actorHasher, PgTelemetryStore } from '@cvecatcher/telemetry';
import { bootstrapTenant, composeWorker, migrationDirs, type ComposeOptions, type Composition } from '../src/compose.js';
import type { WorkerExtraEnv } from '../src/extra-env.js';
import { ensureSchedules } from '../src/schedules.js';
import { hostedTenantSchedules, TELEMETRY_RETENTION_SCHEDULE_ID } from '../src/hosted/schedules.js';
import { TELEMETRY_PEPPER_SECRET, TELEMETRY_PEPPER_TENANT } from '../src/telemetry/index.js';
import { config, fakeModules, FakeScheduleGateway, TENANT } from './helpers.js';

const clock = fixedClock('2026-11-30T12:00:00.000Z');
const NOW = clock.now().toISOString();
const extra: WorkerExtraEnv = { hosted: { appBaseUrl: 'https://app.example.com', limits: limitsFromEnv({}), gitOAuth: {} } };

let db: Db;
beforeAll(async () => {
  db = await createPgliteDb();
  await migrate(db, migrationDirs());
});
afterAll(async () => { await db.close(); });

function compose(over: Partial<ComposeOptions> = {}): Composition {
  return composeWorker({
    config: config(), extra, db, logger: new RecordingLogger(), clock, modules: fakeModules(),
    http: new RecordedHttpClient({}), runner: new ScriptedCommandRunner({}),
    hosted: { registry: new DefaultGitHostRegistry([]), flags: { isEnabled: async () => true } },
    ...over,
  });
}

describe('telemetry retention schedule', () => {
  it('is registered once for the platform, on the hosted queue, daily', () => {
    const comp = compose({ telemetry: { sink: new FakeEventSink(), env: {} } });
    const defs = comp.schedules.filter((s) => s.scheduleId === TELEMETRY_RETENTION_SCHEDULE_ID);
    expect(defs).toHaveLength(1);
    expect(defs[0]).toMatchObject({ workflowType: 'telemetryRetentionWorkflow', taskQueue: 'vc-hosted', args: [], overlap: 'SKIP' });
    expect(defs[0]!.cronExpressions).toEqual(['17 4 * * *']);
    // Never per workspace.
    expect(hostedTenantSchedules({ tenantId: 'w1', rescanIntervalMinutes: 1440, digest: true }).map((d) => d.scheduleId)).not.toContain(TELEMETRY_RETENTION_SCHEDULE_ID);
  });

  it('applying the schedules on every start creates it once and leaves it alone afterwards', async () => {
    const gateway = new FakeScheduleGateway();
    const log = new RecordingLogger();
    const a = await ensureSchedules(gateway, compose({ telemetry: { sink: new FakeEventSink(), env: {} } }).schedules, log);
    const b = await ensureSchedules(gateway, compose({ telemetry: { sink: new FakeEventSink(), env: {} } }).schedules, log);
    expect(a[TELEMETRY_RETENTION_SCHEDULE_ID]).toBe('created');
    expect(b[TELEMETRY_RETENTION_SCHEDULE_ID]).toBe('unchanged');
    expect(gateway.calls.filter((c) => c === `create ${TELEMETRY_RETENTION_SCHEDULE_ID}`)).toHaveLength(1);
  });

  it('the hosted retention activity prunes product_events and feedback text on the database', async () => {
    const comp = compose({ telemetry: { sink: new FakeEventSink(), env: {} } });
    const store = new PgTelemetryStore(db);
    const old = new Date(Date.parse(NOW) - 400 * 86_400_000).toISOString();
    await store.insertEvents([
      { name: 'scan_completed', tenantId: 'w-old', at: old, props: { components: 1 } },
      { name: 'scan_completed', tenantId: 'w-old', at: NOW, props: { components: 2 } },
    ]);
    const r = await comp.activities.hosted!.hostedPruneTelemetry();
    expect(r).toMatchObject({ events: 1 });
    expect((await store.eventsSince(old)).map((e) => e.at)).toEqual([NOW]);
  });

  it('self-hosted: no product telemetry, no retention schedule, activities undecorated', () => {
    const plain = composeWorker({ config: config(), extra: {}, db, logger: new RecordingLogger(), clock, modules: fakeModules(), http: new RecordedHttpClient({}), runner: new ScriptedCommandRunner({}) });
    expect(plain.telemetry.enabled).toBe(false);
    expect(plain.telemetry.wiring).toBeUndefined();
    expect(plain.schedules.map((s) => s.scheduleId)).not.toContain(TELEMETRY_RETENTION_SCHEDULE_ID);
  });
});

describe('decorated activities in the composition', () => {
  it('the registered platform activities emit fix_pr_merged once per merge audit', async () => {
    const sink = new FakeEventSink();
    const comp = compose({ telemetry: { sink, env: {} } });
    await bootstrapTenant(comp.deps.tenants, config(), clock);
    const spec = comp.workers.find((w) => w.taskQueue === 'vc-fix')!;
    // The same decorated object is registered on every queue that runs platform activities.
    expect(spec.activities.audit).toBe(comp.activities.platform.audit);
    await comp.activities.platform.audit(TENANT, 'pr.merged', { type: 'finding', id: 'f-unknown' }, { prId: 'x' });
    await comp.telemetry.wiring!.idle();
    expect(sink.events).toEqual([{ name: 'fix_pr_merged', tenantId: TENANT, at: NOW, props: { ecosystem: 'other', source: 'worker' } }]);
  });

  it('shutdown (meter.stop, main.ts) flushes the product-event buffer to the database', async () => {
    const comp = compose({ telemetry: { env: {} } }); // the real PgEventSink
    expect(comp.telemetry.enabled).toBe(true);
    await comp.telemetry.sink.record({ name: 'scan_failed', tenantId: 'w-flush', at: NOW, props: { reason: 'timeout' } });
    const store = new PgTelemetryStore(db);
    expect((await store.eventsSince(NOW)).filter((e) => e.tenantId === 'w-flush')).toEqual([]);
    comp.meter.start();
    await comp.meter.stop();
    expect((await store.eventsSince(NOW)).filter((e) => e.tenantId === 'w-flush')).toEqual([
      { name: 'scan_failed', tenantId: 'w-flush', at: NOW, props: { reason: 'timeout' } },
    ]);
  });
});

describe('telemetry pepper', () => {
  it('reads the platform SecretStore entry the API creates; never creates one itself', async () => {
    const comp = compose({ telemetry: { sink: new FakeEventSink(), env: {} } });
    expect(await comp.telemetry.actors.actor()).toBeNull();
    expect(await comp.deps.secrets.get(TELEMETRY_PEPPER_TENANT, TELEMETRY_PEPPER_SECRET)).toBeNull();
    const pepper = 'p'.repeat(43);
    await comp.deps.secrets.put(TELEMETRY_PEPPER_TENANT, TELEMETRY_PEPPER_SECRET, pepper);
    const actor = await comp.telemetry.actors.actor();
    expect(actor!('user-1')).toBe(actorHasher(pepper)('user-1'));
  });

  it('VC_TELEMETRY_PEPPER wins, as in the API', async () => {
    const env = 'e'.repeat(40);
    const comp = compose({ telemetry: { sink: new FakeEventSink(), env: { VC_TELEMETRY_PEPPER: env } } });
    expect((await comp.telemetry.actors.actor())!('user-1')).toBe(actorHasher(env)('user-1'));
  });
});
