import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import type { TenantId } from '@cvecatcher/contracts';
import type { Db } from '../../src/runtime/db.js';
import { PgDisconnectedSources } from '../../src/erasure/index.js';
import { fullDb } from './world.js';
import { AT, rowsForTenant, seedWorkspace } from './seed.js';

const A = 't-alpha' as TenantId;
const DAY = 86_400_000;
const at = (d: number) => new Date(new Date(AT).getTime() + d * DAY).toISOString();
const TARGET = `${A}-target-1`;

let db: Db;
beforeEach(async () => {
  db = await fullDb();
  await seedWorkspace(db, { tenantId: A, userId: 'u-ada', email: 'ada@example.com' });
});
afterEach(async () => { await db.close(); });

async function deactivate(): Promise<void> {
  await db.admin((sql) => sql.query(`UPDATE targets SET active = false WHERE tenant_id = $1 AND id = $2`, [A, TARGET]));
}

describe('disconnected sources', () => {
  it('deletes the repos data 30 days after disconnect', async () => {
    const store = new PgDisconnectedSources(db);
    await deactivate();
    const src = await store.recordDisconnect(A, { connectionId: 'gc_conn00001', provider: 'github', account: '42', targetIds: [TARGET] }, AT);
    expect(src.deleteAfter).toBe(at(30));
    expect(await store.due(at(29))).toHaveLength(1); // the seeded row (delete_after = AT) is due; ours not yet
    const due = await store.due(at(30));
    const ours = due.find((d) => d.connectionId === 'gc_conn00001')!;
    expect(ours).toBeTruthy();
    const counts = await store.deleteData(A, ours.connectionId, ours.disconnectedAt, at(30));
    expect(counts).toMatchObject({ findings: 1, sboms: 1, targets: 1, finding_suppressions: 1, inventory_deltas: 1, detect_coverage_scans: 1 });
    const left = await rowsForTenant(db, A);
    for (const t of ['findings', 'sboms', 'targets', 'inventory_deltas', 'detect_coverage_scans', 'notification_refs']) expect(left[t], t).toBeUndefined();
    expect((await store.pending(A)).map((p) => p.connectionId)).toEqual(['c0']);
    // running again is a no-op
    expect(await store.deleteData(A, ours.connectionId, ours.disconnectedAt, at(31))).toEqual({});
  });

  it('reconnecting the same account calls the deletion off', async () => {
    const store = new PgDisconnectedSources(db, 10);
    await store.recordDisconnect(A, { connectionId: 'gc_conn00001', provider: 'github', account: '42', targetIds: [TARGET] }, AT);
    expect(await store.reconnected(A, 'github', '42', at(2))).toEqual([TARGET]);
    expect((await store.due(at(60))).filter((d) => d.connectionId === 'gc_conn00001')).toEqual([]);
  });

  it('keeps targets that became active again under another connection', async () => {
    const store = new PgDisconnectedSources(db);
    const src = await store.recordDisconnect(A, { connectionId: 'gc_conn00001', provider: 'github', account: '42', targetIds: [TARGET] }, AT);
    // target still active (re-added elsewhere)
    expect(await store.deleteData(A, src.connectionId, src.disconnectedAt, at(30))).toEqual({});
    expect((await rowsForTenant(db, A))['targets']).toBe(1);
  });

  it('records the warning once', async () => {
    const store = new PgDisconnectedSources(db);
    const src = await store.recordDisconnect(A, { connectionId: 'gc_conn00001', provider: 'github', account: '42', targetIds: [] }, AT);
    await store.markWarned(A, src.connectionId, src.disconnectedAt, at(23));
    await store.markWarned(A, src.connectionId, src.disconnectedAt, at(24));
    expect((await store.get(A, src.connectionId, src.disconnectedAt))?.warnedAt).toBe(at(23));
  });
});
