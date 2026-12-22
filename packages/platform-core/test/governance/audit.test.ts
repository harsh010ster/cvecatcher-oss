import { afterAll, describe, expect, it } from 'vitest';
import { auditLogConformance } from '@cvecatcher/contracts/conformance';
import { InMemoryAuditLog, auditHash, fixedClock } from '@cvecatcher/contracts/fakes';
import type { AuditEventInput } from '@cvecatcher/contracts';
import type { Db } from '../../src/runtime/db.js';
import { PgAuditLog } from '../../src/governance/index.js';
import { freshDb } from './helpers.js';

const dbs: Db[] = [];
async function make() {
  const db = await freshDb();
  dbs.push(db);
  return { db, log: new PgAuditLog(db, { clock: fixedClock() }) };
}
afterAll(async () => { await Promise.all(dbs.map((d) => d.close())); });

auditLogConformance('pg (PGlite)', async () => (await make()).log);

const T = 't-acme';
const ev = (action: string, data: Record<string, unknown> = {}): AuditEventInput => ({
  tenantId: T, actor: { type: 'system', ref: 'test' }, action, subject: { type: 'finding', id: 'f1' }, data,
});

describe('PgAuditLog', () => {
  it('produces exactly the same events and hashes as the contracts fake', async () => {
    const { log } = await make();
    const fake = new InMemoryAuditLog(fixedClock());
    const inputs = [ev('a'), ev('b', { z: 1, a: { y: [1, 'two', null], x: true } }), ev('c', { nested: { deep: 'x' } })];
    for (const i of inputs) expect(await log.append(i)).toEqual(await fake.append(i));
    expect(await log.list(T)).toEqual(await fake.list(T));
  });

  it('round-trips through the database so verify() recomputes the same hashes', async () => {
    const { log } = await make();
    const e = await log.append(ev('a', { when: new Date('2026-02-03T04:05:06.789Z'), drop: undefined, n: 1.5 }));
    const [stored] = await log.list(T);
    expect(stored).toEqual(e);
    expect(stored!.data).toEqual({ when: '2026-02-03T04:05:06.789Z', n: 1.5 });
    const { hash, prevHash, ...rest } = stored!;
    expect(auditHash(prevHash, rest)).toBe(hash);
    expect(await log.verify(T)).toEqual({ ok: true });
  });

  it('pages with afterSeq and limit', async () => {
    const { log } = await make();
    for (const a of ['a', 'b', 'c', 'd']) await log.append(ev(a));
    expect((await log.list(T, { afterSeq: 1, limit: 2 })).map((e) => e.seq)).toEqual([2, 3]);
    expect((await log.list(T, { afterSeq: 4 }))).toEqual([]);
  });

  it('assigns gap-free sequence numbers under concurrent appends', async () => {
    const { log } = await make();
    await Promise.all(Array.from({ length: 20 }, (_, i) => log.append(ev(`a${i}`))));
    expect((await log.list(T)).map((e) => e.seq)).toEqual(Array.from({ length: 20 }, (_, i) => i + 1));
    expect(await log.verify(T)).toEqual({ ok: true });
  });

  it('keeps independent chains per tenant', async () => {
    const { log } = await make();
    await log.append(ev('a'));
    const other = await log.append({ ...ev('x'), tenantId: 't-other' });
    expect(other.seq).toBe(1);
    expect(other.prevHash).toBe('0'.repeat(64));
    expect(await log.verify(T)).toEqual({ ok: true });
    expect(await log.verify('t-other')).toEqual({ ok: true });
  });

  it('rejects human actors that are not personal refs', async () => {
    const { log } = await make();
    await expect(log.append({ ...ev('a'), actor: { type: 'human', ref: 'octocat' } })).rejects.toThrow(/PersonalRefStore/);
    await expect(log.append({ ...ev('a'), actor: { type: 'human', ref: 'pr_0123abcd' } })).resolves.toMatchObject({ seq: 1 });
  });

  it('the app role cannot UPDATE, DELETE or TRUNCATE audit rows', async () => {
    const { db, log } = await make();
    await log.append(ev('a'));
    await expect(db.withTenant(T, (sql) => sql.query(`UPDATE audit_log SET action = 'forged'`))).rejects.toThrow(/permission denied/);
    await expect(db.withTenant(T, (sql) => sql.query(`DELETE FROM audit_log`))).rejects.toThrow(/permission denied/);
    await expect(db.withTenant(T, (sql) => sql.query(`TRUNCATE audit_log`))).rejects.toThrow(/permission denied/);
    expect((await log.list(T)).map((e) => e.action)).toEqual(['a']);
    expect(await log.verify(T)).toEqual({ ok: true });
  });

  it('blocks UPDATE even for the table owner (trigger)', async () => {
    const { db, log } = await make();
    await log.append(ev('a'));
    await expect(db.admin((sql) => sql.query(`UPDATE audit_log SET action = 'forged'`))).rejects.toThrow(/append-only/);
  });

  it('the app role cannot insert rows for another tenant (RLS)', async () => {
    const { db } = await make();
    await expect(db.withTenant('t-other', (sql) => sql.query(
      `INSERT INTO audit_log VALUES ('${T}', 1, now(), 'system', 'x', 'a', 's', '1', '{}', '${'0'.repeat(64)}', '${'1'.repeat(64)}')`,
    ))).rejects.toThrow(/row-level security/);
  });

  it('verify() detects tampering, a deleted row and a forged chain', async () => {
    const { db, log } = await make();
    for (const a of ['a', 'b', 'c', 'd']) await log.append(ev(a));
    const tamper = (stmt: string) => db.admin(async (sql) => {
      await sql.query(`ALTER TABLE audit_log DISABLE TRIGGER audit_log_no_update`);
      await sql.query(stmt);
      await sql.query(`ALTER TABLE audit_log ENABLE TRIGGER audit_log_no_update`);
    });

    await tamper(`UPDATE audit_log SET data = '{"x":1}' WHERE seq = 3`);
    expect(await log.verify(T)).toEqual({ ok: false, brokenAtSeq: 3 });

    const { db: db2, log: log2 } = await make();
    for (const a of ['a', 'b', 'c', 'd']) await log2.append(ev(a));
    await db2.admin((sql) => sql.query(`DELETE FROM audit_log WHERE seq = 2`));
    expect(await log2.verify(T)).toEqual({ ok: false, brokenAtSeq: 2 });

    // Re-hashing a modified row without fixing the successor still breaks at the successor.
    const { db: db3, log: log3 } = await make();
    for (const a of ['a', 'b', 'c']) await log3.append(ev(a));
    const [, e2] = await log3.list(T);
    const forged = { ...e2!, action: 'forged' };
    const { hash: _h, prevHash: _p, ...rest } = forged;
    await db3.admin(async (sql) => {
      await sql.query(`ALTER TABLE audit_log DISABLE TRIGGER audit_log_no_update`);
      await sql.query(`UPDATE audit_log SET action = 'forged', hash = $1 WHERE seq = 2`, [auditHash(e2!.prevHash, rest)]);
    });
    expect(await log3.verify(T)).toEqual({ ok: false, brokenAtSeq: 3 });
  });

  it('verifies chains longer than one page', async () => {
    const { log } = await make();
    for (let i = 0; i < 1005; i++) await log.append(ev(`a${i}`));
    expect(await log.verify(T)).toEqual({ ok: true });
  }, 60_000);
});
