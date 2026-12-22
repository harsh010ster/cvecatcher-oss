import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { RecordingLogger } from '@cvecatcher/contracts/fakes';
import type { UsageRecord } from '@cvecatcher/contracts';
import type { Db } from '../../src/runtime/db.js';
import { BatchingMeter, lastDays, PgUsageRepository, sanitizeLabel } from '../../src/metering/index.js';
import { freshDb } from '../tenancy/db-fixture.js';
import { MutableClock } from '../registry-cache/helpers.js';

let db: Db;
let clock: MutableClock;
beforeEach(async () => {
  db = await freshDb();
  clock = new MutableClock('2026-11-28T23:59:00.000Z');
});
afterEach(async () => { await db.close(); });

const rec = (over: Partial<UsageRecord> = {}): UsageRecord => ({ tenantId: 't-acme', product: 'detect', kind: 'temporal_action', label: 'matchTarget', amount: 1, ...over });

async function rows(tenant: string) {
  const { rows: r } = await db.withTenant(tenant, (sql) =>
    sql.query(`SELECT tenant_id, to_char(day, 'YYYY-MM-DD') AS day, product, kind, label, amount, events::float8 AS events FROM usage_daily ORDER BY day, product, kind, label`),
  );
  return r;
}

describe('BatchingMeter', () => {
  it('aggregates in memory and flushes one row per (day, tenant, product, kind, label)', async () => {
    const meter = new BatchingMeter({ db, clock });
    for (let i = 0; i < 5; i++) meter.record(rec());
    meter.record(rec({ kind: 'cpu_ms', amount: 120 }));
    meter.record(rec({ kind: 'cpu_ms', amount: 30.5 }));
    clock.advance(120); // next UTC day
    meter.record(rec());
    expect(meter.stats().buffered).toBe(3);
    await meter.flush();
    expect(meter.stats()).toMatchObject({ buffered: 0, flushedRows: 3, recorded: 8 });
    expect(await rows('t-acme')).toEqual([
      { tenant_id: 't-acme', day: '2026-11-28', product: 'detect', kind: 'cpu_ms', label: 'matchTarget', amount: 150.5, events: 2 },
      { tenant_id: 't-acme', day: '2026-11-28', product: 'detect', kind: 'temporal_action', label: 'matchTarget', amount: 5, events: 5 },
      { tenant_id: 't-acme', day: '2026-11-29', product: 'detect', kind: 'temporal_action', label: 'matchTarget', amount: 1, events: 1 },
    ]);
  });

  it('adds to existing rows on later flushes (upsert)', async () => {
    const meter = new BatchingMeter({ db, clock });
    meter.record(rec({ amount: 2 }));
    await meter.flush();
    meter.record(rec({ amount: 3 }));
    await meter.flush();
    expect(await rows('t-acme')).toMatchObject([{ amount: 5, events: 2 }]);
  });

  it('writes each tenant under RLS; platform rows go to the "platform" pseudo-tenant', async () => {
    const meter = new BatchingMeter({ db, clock });
    meter.record(rec({ tenantId: 't-acme' }));
    meter.record(rec({ tenantId: 't-other', product: 'watch' }));
    meter.record(rec({ tenantId: 'platform', product: 'platform', kind: 'http_request', label: 'registry.npm' }));
    await meter.flush();
    expect((await rows('t-acme')).map((r) => r['tenant_id'])).toEqual(['t-acme']);
    expect((await rows('t-other')).map((r) => r['tenant_id'])).toEqual(['t-other']);
    expect((await rows('platform')).map((r) => r['label'])).toEqual(['registry.npm']);
  });

  it('usage_daily has RLS enabled and FORCED; registry.http_cache is public data without tenant columns', async () => {
    const { rows: rls } = await db.admin((sql) => sql.query(`SELECT relname, relrowsecurity, relforcerowsecurity FROM pg_class WHERE relname IN ('usage_daily', 'http_cache') ORDER BY relname`));
    expect(rls).toEqual([
      { relname: 'http_cache', relrowsecurity: false, relforcerowsecurity: false },
      { relname: 'usage_daily', relrowsecurity: true, relforcerowsecurity: true },
    ]);
    const { rows: cols } = await db.admin((sql) => sql.query(`SELECT column_name FROM information_schema.columns WHERE table_schema = 'registry' AND table_name = 'http_cache' AND column_name LIKE '%tenant%'`));
    expect(cols).toEqual([]);
  });

  it('RLS: a tenant session cannot read or write another tenant\'s usage', async () => {
    const meter = new BatchingMeter({ db, clock });
    meter.record(rec({ tenantId: 't-acme' }));
    meter.record(rec({ tenantId: 't-other' }));
    await meter.flush();
    const seen = await db.withTenant('t-other', (sql) => sql.query(`SELECT tenant_id FROM usage_daily`));
    expect(seen.rows).toEqual([{ tenant_id: 't-other' }]);
    await expect(
      db.withTenant('t-other', (sql) => sql.query(`INSERT INTO usage_daily (tenant_id, day, product, kind, label, amount, events) VALUES ('t-acme', '2026-11-28', 'detect', 'cpu_ms', 'x', 1, 1)`)),
    ).rejects.toThrow(/row-level security/);
    await expect(db.withTenant('t-acme', (sql) => sql.query(`DELETE FROM usage_daily`))).rejects.toThrow(/permission denied/);
  });

  it('rejects invalid records and replaces unsafe labels with "invalid"; never throws', async () => {
    const meter = new BatchingMeter({ db, clock });
    meter.record(rec({ amount: -1 }));
    meter.record(rec({ amount: Number.NaN }));
    meter.record(rec({ kind: 'gpu_hours' as never }));
    meter.record(rec({ product: 'everything' as never }));
    meter.record(rec({ tenantId: '' }));
    meter.record(null as never);
    meter.record(rec({ amount: 0 }));
    meter.record(rec({ label: 'https://registry.npmjs.org/lodash' }));
    meter.record(rec({ label: 'acme/payments-service' }));
    meter.record(rec({ label: 'lodash@4.17.21' }));
    expect(meter.stats()).toMatchObject({ rejected: 6, recorded: 3 });
    await meter.flush();
    expect(await rows('t-acme')).toMatchObject([{ label: 'invalid', amount: 3 }]);
    expect(sanitizeLabel('checkPackageFixes')).toBe('checkPackageFixes');
    expect(sanitizeLabel('registry.npm.cached')).toBe('registry.npm.cached');
    expect(sanitizeLabel('a b')).toBe('invalid');
  });

  it('keeps aggregates when a flush fails and writes them on the next one; logs no data', async () => {
    const logger = new RecordingLogger();
    let fail = true;
    const flaky: Db = { ...db, withTenant: (t, fn) => (fail ? Promise.reject(new Error('connection to secret-host failed')) : db.withTenant(t, fn)) };
    const meter = new BatchingMeter({ db: flaky, clock, logger });
    meter.record(rec({ label: 'scanRepo' }));
    await expect(meter.flush()).resolves.toBeUndefined();
    expect(meter.stats()).toMatchObject({ buffered: 1, failedFlushes: 1 });
    meter.record(rec({ label: 'scanRepo' }));
    fail = false;
    await meter.flush();
    expect(await rows('t-acme')).toMatchObject([{ label: 'scanRepo', amount: 2, events: 2 }]);
    expect(JSON.stringify(logger.lines)).not.toMatch(/secret-host|scanRepo|t-acme/);
  });

  it('caps the buffer while the database is down (drops and counts)', async () => {
    const meter = new BatchingMeter({ db: { ...db, withTenant: () => Promise.reject(new Error('down')) }, clock, flushAtKeys: 1000, maxBufferedKeys: 1000 });
    for (let i = 0; i < 1005; i++) meter.record(rec({ label: `a${i}` }));
    expect(meter.stats()).toMatchObject({ buffered: 1000, dropped: 5 });
  });

  it('flushes in the background at flushAtKeys and on stop()', async () => {
    const meter = new BatchingMeter({ db, clock, flushAtKeys: 2 });
    meter.record(rec({ label: 'a' }));
    meter.record(rec({ label: 'b' }));
    await meter.flush();
    expect((await rows('t-acme')).length).toBe(2);
    meter.start();
    meter.record(rec({ label: 'c' }));
    await meter.stop();
    expect((await rows('t-acme')).length).toBe(3);
  });

  it('serialises concurrent flushes', async () => {
    const meter = new BatchingMeter({ db, clock });
    meter.record(rec({ amount: 1 }));
    const a = meter.flush();
    meter.record(rec({ amount: 2 }));
    await Promise.all([a, meter.flush(), meter.flush()]);
    expect(await rows('t-acme')).toMatchObject([{ amount: 3, events: 2 }]);
  });
});

describe('PgUsageRepository', () => {
  async function seed() {
    clock = new MutableClock('2026-10-01T10:00:00.000Z');
    const m = new BatchingMeter({ db, clock });
    m.record(rec({ amount: 100 })); // outside the 30-day window
    await m.flush();
    clock.advance(58 * 86_400); // 2026-11-28
    const m2 = new BatchingMeter({ db, clock });
    m2.record(rec({ kind: 'temporal_action', amount: 4 }));
    m2.record(rec({ kind: 'ai_tokens', label: 'anthropic.claude-sonnet', amount: 1500 }));
    m2.record(rec({ product: 'watch', kind: 'http_request', label: 'registry.npm', amount: 7 }));
    m2.record(rec({ tenantId: 't-other', product: 'fix', kind: 'ai_tokens', label: 'anthropic.claude-haiku', amount: 900 }));
    m2.record(rec({ tenantId: 'platform', product: 'platform', kind: 'http_request', label: 'registry.npm', amount: 20 }));
    await m2.flush();
  }

  it('tenantUsage: own usage per product and kind (RLS), within the range', async () => {
    await seed();
    const repo = new PgUsageRepository(db);
    const u = await repo.tenantUsage('t-acme', lastDays(clock.now(), 30));
    expect(u.range).toEqual({ from: '2026-10-30', to: '2026-11-28' });
    expect(u.totals).toEqual([
      { product: 'detect', kind: 'ai_tokens', amount: 1500, events: 1 },
      { product: 'detect', kind: 'temporal_action', amount: 4, events: 1 },
      { product: 'watch', kind: 'http_request', amount: 7, events: 1 },
    ]);
    expect(u.daily.every((d) => d.day === '2026-11-28')).toBe(true);
    expect((await repo.tenantUsage('t-other', lastDays(clock.now(), 30))).totals).toEqual([{ product: 'fix', kind: 'ai_tokens', amount: 900, events: 1 }]);
    await expect(repo.tenantUsage('t-acme', { from: '2026-12-01', to: '2026-11-01' })).rejects.toThrow(RangeError);
  });

  it('platformUsage: per tenant totals and top labels across tenants (admin)', async () => {
    await seed();
    const p = await new PgUsageRepository(db).platformUsage(lastDays(clock.now(), 30), { topLabelsPerKind: 1 });
    expect(p.tenants).toEqual([
      { tenantId: 'platform', kind: 'http_request', amount: 20, events: 1 },
      { tenantId: 't-acme', kind: 'ai_tokens', amount: 1500, events: 1 },
      { tenantId: 't-acme', kind: 'http_request', amount: 7, events: 1 },
      { tenantId: 't-acme', kind: 'temporal_action', amount: 4, events: 1 },
      { tenantId: 't-other', kind: 'ai_tokens', amount: 900, events: 1 },
    ]);
    expect(p.topLabels).toEqual([
      { kind: 'ai_tokens', label: 'anthropic.claude-sonnet', amount: 1500, events: 1 },
      { kind: 'http_request', label: 'registry.npm', amount: 27, events: 2 },
      { kind: 'temporal_action', label: 'matchTarget', amount: 4, events: 1 },
    ]);
  });

  it('lastDays computes inclusive UTC ranges', () => {
    expect(lastDays('2026-03-01T05:00:00Z', 30)).toEqual({ from: '2026-01-31', to: '2026-03-01' });
    expect(lastDays('2026-03-01T05:00:00Z', 1)).toEqual({ from: '2026-03-01', to: '2026-03-01' });
  });
});
