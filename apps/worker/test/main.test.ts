import type { AddressInfo } from 'node:net';
import { afterEach, describe, expect, it } from 'vitest';
import { RecordingLogger, fixedClock } from '@cvecatcher/contracts/fakes';
import { createPgliteDb, RecordedHttpClient, ScriptedCommandRunner, type Db } from '@cvecatcher/platform-core';
import { runWorker, type RunningWorker } from '../src/main.js';
import { config, entitlements, fakeModules, FakeScheduleGateway, FakeWorkerFactory, MASTER_KEY, TENANT } from './helpers.js';

const running: RunningWorker[] = [];
afterEach(async () => {
  for (const r of running.splice(0)) await r.stop();
});

async function start(db: Db, env: Record<string, string | undefined> = {}, gateway = new FakeScheduleGateway()) {
  const factory = new FakeWorkerFactory();
  const logger = new RecordingLogger();
  let closed = false;
  const r = await runWorker({
    config: config(env), extra: {}, db, logger, clock: fixedClock('2026-11-28T12:00:00.000Z'), port: 0,
    compose: { modules: fakeModules(), http: new RecordedHttpClient({}), runner: new ScriptedCommandRunner({}) },
    temporal: async () => ({ workers: factory, schedules: gateway, close: async () => { closed = true; } }),
  });
  running.push(r);
  const base = `http://127.0.0.1:${(r.server.address() as AddressInfo).port}`;
  return { r, factory, logger, gateway, base, isClosed: () => closed };
}

const get = async (url: string) => {
  const res = await fetch(url);
  return { status: res.status, body: (await res.json()) as Record<string, unknown> };
};

describe('runWorker (no Temporal server)', () => {
  it('migrates, bootstraps the tenant, ensures schedules, starts one worker per queue and serves /healthz + /readyz', async () => {
    const db = await createPgliteDb();
    const { r, factory, logger, gateway, base } = await start(db);
    expect(r.migrations.length).toBeGreaterThan(0);
    expect(factory.workers.map((w) => w.taskQueue)).toEqual(['vc-advisory', 'vc-detect', 'vc-ai']);
    expect(factory.workers.every((w) => w.getState() === 'RUNNING')).toBe(true);
    expect(Object.values(r.schedules).every((o) => o === 'created')).toBe(true);
    expect([...gateway.stored.keys()]).toContain(`vc-detect-${TENANT}`);
    expect(await r.composition.deps.tenants.get(TENANT)).toMatchObject({ id: TENANT, region: 'eu' });

    expect(await get(`${base}/healthz`)).toEqual({ status: 200, body: { ok: true } });
    expect(await get(`${base}/readyz`)).toEqual({ status: 200, body: { ok: true, checks: { database: true, workers: true } } });
    expect((await fetch(`${base}/nope`)).status).toBe(404);

    // The startup summary comes from describeDeploymentConfig: no master key, no DB URL.
    const startup = JSON.stringify(logger.lines.find((l) => l.msg === 'worker starting')!.fields);
    expect(startup).not.toContain(MASTER_KEY);
    expect(startup).not.toContain('postgres://');
  });

  it('a restart is idempotent: no migrations, unchanged schedules', async () => {
    const db = await createPgliteDb();
    const gateway = new FakeScheduleGateway();
    const first = await start(db, {}, gateway);
    await first.r.stop();
    running.splice(running.indexOf(first.r), 1);
    const second = await start(db, {}, gateway);
    expect(second.r.migrations).toEqual([]);
    expect(Object.values(second.r.schedules).every((o) => o === 'unchanged')).toBe(true);
  });

  it('entitlement gating end to end: a detect+fix tenant runs vc-fix but not vc-watch', async () => {
    const db = await createPgliteDb();
    const { factory } = await start(db, { VC_ENTITLEMENTS: entitlements('detect', 'fix') });
    expect(factory.workers.map((w) => w.taskQueue)).toEqual(['vc-advisory', 'vc-detect', 'vc-fix', 'vc-ai']);
  });

  it('logs the ZDR warning for an EU tenant on anthropic-api', async () => {
    const db = await createPgliteDb();
    const { logger } = await start(db, { VC_AI_PROVIDER: 'anthropic-api', ANTHROPIC_API_KEY: 'sk-ant-test-key', VC_AI_TOKEN_BUDGET: '1000' });
    expect(logger.lines.some((l) => l.level === 'warn' && /ZDR/.test(l.msg))).toBe(true);
    expect(JSON.stringify(logger.lines)).not.toContain('sk-ant-test-key');
  });

  it('a failed worker makes /healthz fail and stops the others; stop() closes Temporal and the server', async () => {
    const db = await createPgliteDb();
    const { r, factory, base, isClosed } = await start(db);
    factory.workers[1]!.fail();
    await expect(r.done).rejects.toThrow('boom');
    expect((await get(`${base}/healthz`)).status).toBe(503);
    expect((await get(`${base}/readyz`)).body).toMatchObject({ ok: false });
    expect(factory.workers.filter((w) => w.getState() === 'RUNNING')).toHaveLength(0);
    await r.stop();
    expect(isClosed()).toBe(true);
    expect(r.server.listening).toBe(false);
  });

  it('refuses a non-worker component', async () => {
    const db = await createPgliteDb();
    const cfg = { ...config(), component: 'api' as const };
    await expect(
      runWorker({ config: cfg, extra: {}, db, logger: new RecordingLogger(), port: 0, temporal: async () => { throw new Error('unreachable'); } }),
    ).rejects.toThrow(/VC_COMPONENT/);
  });
});
