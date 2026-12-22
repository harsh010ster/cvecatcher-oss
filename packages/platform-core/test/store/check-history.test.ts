import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import type { CheckRecord } from '@cvecatcher/contracts';
import { tenantContext } from '@cvecatcher/contracts/fakes';
import { PgCheckHistoryRepository, type CheckRecordWithState } from '../../src/store/check-history.js';
import type { Db } from '../../src/runtime/db.js';
import { freshDb } from '../tenancy/db-fixture.js';

let db: Db;
beforeEach(async () => { db = await freshDb(); });
afterEach(async () => { await db.close(); });

const ctx = tenantContext('t-acme');

function check(over: Partial<CheckRecordWithState> = {}): CheckRecordWithState {
  return {
    tenantId: 't-acme', targetId: 'tg-1', checkId: 'c-1', checkedAt: '2026-11-01T06:00:00.000Z', kind: 'scan', revision: 'abc123',
    counts: { open: 2, exploited: 1 }, newFindingIds: ['f-b', 'f-a'], fixedFindingIds: [], escalatedFindingIds: [], ...over,
  };
}

describe('PgCheckHistoryRepository', () => {
  it('records and lists newest first, with paging by `before`', async () => {
    const repo = new PgCheckHistoryRepository(db);
    await repo.record(ctx, check());
    await repo.record(ctx, check({ checkId: 'c-2', checkedAt: '2026-11-02T06:00:00.000Z', kind: 'daily-match', newFindingIds: [], fixedFindingIds: ['f-a'] }));
    await repo.record(ctx, check({ checkId: 'c-3', checkedAt: '2026-11-03T06:00:00.000Z', kind: 'daily-match', newFindingIds: [] }));
    const all = await repo.list(ctx, 'tg-1');
    expect(all.map((c) => c.checkId)).toEqual(['c-3', 'c-2', 'c-1']);
    const first = all.at(-1)!;
    const expected: CheckRecord = {
      tenantId: 't-acme', targetId: 'tg-1', checkId: 'c-1', checkedAt: '2026-11-01T06:00:00.000Z', kind: 'scan', revision: 'abc123',
      counts: { open: 2, exploited: 1 }, newFindingIds: ['f-a', 'f-b'], fixedFindingIds: [], escalatedFindingIds: [],
    };
    expect(first).toEqual(expected);
    expect((await repo.list(ctx, 'tg-1', { limit: 1 })).map((c) => c.checkId)).toEqual(['c-3']);
    expect((await repo.list(ctx, 'tg-1', { before: '2026-11-03T06:00:00.000Z' })).map((c) => c.checkId)).toEqual(['c-2', 'c-1']);
    expect(await repo.list(ctx, 'tg-other')).toEqual([]);
  });

  it('a retried record of the same check replaces its row', async () => {
    const repo = new PgCheckHistoryRepository(db);
    await repo.record(ctx, check());
    await repo.record(ctx, check({ counts: { open: 3, exploited: 0 } }));
    const rows = await repo.list(ctx, 'tg-1');
    expect(rows).toHaveLength(1);
    expect(rows[0]!.counts).toEqual({ open: 3, exploited: 0 });
  });

  it('latestState returns the comparison base, skipping the check being retried', async () => {
    const repo = new PgCheckHistoryRepository(db);
    expect(await repo.latestState(ctx, 'tg-1')).toBeNull();
    await repo.record(ctx, check({ state: { open: ['f-b', 'f-a'], exploited: ['f-a'], epss: { 'f-a': 0.5 } } }));
    await repo.record(ctx, check({ checkId: 'c-2', checkedAt: '2026-11-02T06:00:00.000Z' }));
    const latest = await repo.latestState(ctx, 'tg-1');
    expect(latest?.check.checkId).toBe('c-2');
    expect(latest?.state).toBeNull();
    const before = await repo.latestState(ctx, 'tg-1', { excludeCheckId: 'c-2' });
    expect(before?.check.checkId).toBe('c-1');
    expect(before?.state).toEqual({ open: ['f-a', 'f-b'], exploited: ['f-a'], epss: { 'f-a': 0.5 } });
  });

  it('fixable round-trips sorted; old rows and states without it read undefined', async () => {
    const repo = new PgCheckHistoryRepository(db);
    await repo.record(ctx, check({ state: { open: ['f-c', 'f-a', 'f-b'], exploited: [], epss: {}, fixable: ['f-c', 'f-a', 'f-c'] } }));
    expect((await repo.latestState(ctx, 'tg-1'))?.state).toEqual({ open: ['f-a', 'f-b', 'f-c'], exploited: [], epss: {}, fixable: ['f-a', 'f-c'] });
    // An empty list is a baseline too (no finding had a fix), not "unknown".
    await repo.record(ctx, check({ checkId: 'c-2', checkedAt: '2026-11-02T06:00:00.000Z', state: { open: ['f-a'], exploited: [], epss: {}, fixable: [] } }));
    expect((await repo.latestState(ctx, 'tg-1'))?.state?.fixable).toEqual([]);
    await repo.record(ctx, check({ checkId: 'c-3', checkedAt: '2026-11-03T06:00:00.000Z', state: { open: ['f-a'], exploited: [], epss: {} } }));
    const s3 = (await repo.latestState(ctx, 'tg-1'))?.state;
    expect(s3).toEqual({ open: ['f-a'], exploited: [], epss: {} });
    expect(s3 && 'fixable' in s3).toBe(false);
    // A row written before the field existed (raw JSON without it).
    await db.withTenant('t-acme', (sql) => sql.query(
      `INSERT INTO check_history (tenant_id, target_id, check_id, checked_at, kind, revision, open_count, exploited_count, new_finding_ids, fixed_finding_ids, escalated_finding_ids, state)
       VALUES ('t-acme', 'tg-1', 'c-old', '2026-11-04T06:00:00.000Z', 'daily-match', NULL, 1, 0, '[]', '[]', '[]', '{"open":["f-a"],"exploited":[],"epss":{}}')`,
    ));
    expect((await repo.latestState(ctx, 'tg-1'))?.state?.fixable).toBeUndefined();
  });

  it('is isolated per workspace (RLS) and rejects a record of another workspace', async () => {
    const repo = new PgCheckHistoryRepository(db);
    await repo.record(ctx, check());
    expect(await repo.list(tenantContext('t-other'), 'tg-1')).toEqual([]);
    expect(await repo.latestState(tenantContext('t-other'), 'tg-1')).toBeNull();
    await expect(repo.record(tenantContext('t-other'), check())).rejects.toThrow(/different tenant/);
    const raw = await db.withTenant('t-other', (sql) => sql.query(`SELECT * FROM check_history`));
    expect(raw.rows).toEqual([]);
  });

  it('nextCheckAt follows the newest daily re-match, rolled past now; null without one', async () => {
    const repo = new PgCheckHistoryRepository(db, { clock: { now: () => new Date('2026-11-05T12:00:00.000Z') } });
    await repo.record(ctx, check());
    expect(await repo.nextCheckAt(ctx, 'tg-1')).toBeNull();
    await repo.record(ctx, check({ checkId: 'c-2', checkedAt: '2026-11-05T06:10:00.000Z', kind: 'daily-match' }));
    expect(await repo.nextCheckAt(ctx, 'tg-1')).toBe('2026-11-06T06:10:00.000Z');
    await repo.record(ctx, check({ checkId: 'c-3', checkedAt: '2026-11-02T06:10:00.000Z', kind: 'daily-match' }));
    expect(await repo.nextCheckAt(ctx, 'tg-1')).toBe('2026-11-06T06:10:00.000Z');
    const stale = new PgCheckHistoryRepository(db, { clock: { now: () => new Date('2026-11-09T07:00:00.000Z') } });
    expect(await stale.nextCheckAt(ctx, 'tg-1')).toBe('2026-11-10T06:10:00.000Z');
  });

  it('prune keeps each workspace its plan history (default 90 days)', async () => {
    const repo = new PgCheckHistoryRepository(db, { historyDays: (t) => (t === 't-short' ? 7 : Number.NaN) });
    const now = '2026-12-01T00:00:00.000Z';
    await repo.record(ctx, check({ checkId: 'old', checkedAt: '2026-08-01T00:00:00.000Z' }));
    await repo.record(ctx, check({ checkId: 'kept', checkedAt: '2026-09-15T00:00:00.000Z' }));
    const short = tenantContext('t-short');
    await repo.record(short, check({ tenantId: 't-short', checkId: 'old', checkedAt: '2026-11-20T00:00:00.000Z' }));
    await repo.record(short, check({ tenantId: 't-short', checkId: 'kept', checkedAt: '2026-11-28T00:00:00.000Z' }));
    expect(await repo.prune(now)).toBe(2);
    expect((await repo.list(ctx, 'tg-1')).map((c) => c.checkId)).toEqual(['kept']);
    expect((await repo.list(short, 'tg-1')).map((c) => c.checkId)).toEqual(['kept']);
  });

  it('rejects malformed input', async () => {
    const repo = new PgCheckHistoryRepository(db);
    await expect(repo.record(ctx, check({ checkedAt: 'yesterday' }))).rejects.toThrow(RangeError);
    await expect(repo.record(ctx, check({ kind: 'weekly' as CheckRecord['kind'] }))).rejects.toThrow(RangeError);
    await expect(repo.list(ctx, 'tg-1', { before: 'nope' })).rejects.toThrow(RangeError);
  });
});
