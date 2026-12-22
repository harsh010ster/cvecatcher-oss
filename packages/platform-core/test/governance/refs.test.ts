import { afterAll, describe, expect, it } from 'vitest';
import { personalRefConformance } from '@cvecatcher/contracts/conformance';
import { FakeKms, fixedClock } from '@cvecatcher/contracts/fakes';
import { createHmac } from 'node:crypto';
import type { Db } from '../../src/runtime/db.js';
import { PERSONAL_REF_AAD, PgAuditLog, PgPersonalRefStore } from '../../src/governance/index.js';
import { PEPPER, freshDb } from './helpers.js';

const dbs: Db[] = [];
async function make(pepper: string = PEPPER) {
  const db = await freshDb();
  dbs.push(db);
  const kms = new FakeKms();
  const clock = fixedClock();
  return { db, kms, clock, store: new PgPersonalRefStore(db, { pepper, kms, clock }) };
}
afterAll(async () => { await Promise.all(dbs.map((d) => d.close())); });

personalRefConformance('pg (PGlite)', async () => (await make()).store);

const T = 't-acme';

describe('PgPersonalRefStore', () => {
  it('stores the external id only as KMS ciphertext and a peppered HMAC', async () => {
    const { db, kms, store } = await make();
    const id = await store.ref(T, 'email', 'dev@acme.io');
    expect(id).toMatch(/^pr_[0-9a-f]{32}$/);
    const [row] = (await db.admin((sql) => sql.query<{ external_id_ciphertext: Uint8Array; lookup_hash: string }>(
      `SELECT external_id_ciphertext, lookup_hash FROM personal_refs`,
    ))).rows;
    const expectedLookup = createHmac('sha256', PEPPER).update(`${T}|email|dev@acme.io`).digest('hex');
    expect(row!.lookup_hash).toBe(expectedLookup);
    const dump = JSON.stringify(row) + Buffer.from(row!.external_id_ciphertext).toString('latin1');
    expect(dump).not.toContain('dev@acme.io');
    expect(new TextDecoder().decode(await kms.decrypt(T, new Uint8Array(row!.external_id_ciphertext), PERSONAL_REF_AAD))).toBe('dev@acme.io');
    await expect(kms.decrypt(T, new Uint8Array(row!.external_id_ciphertext), 'other')).rejects.toThrow();
  });

  it('keys idempotency on (tenant, provider, externalId)', async () => {
    const { store } = await make();
    const a = await store.ref(T, 'github', 'octocat');
    expect(await store.ref(T, 'slack', 'octocat')).not.toBe(a);
    expect(await store.ref('t-other', 'github', 'octocat')).not.toBe(a);
    expect(await store.ref(T, 'github', 'octocat')).toBe(a);
  });

  it('is idempotent under concurrent ref() calls', async () => {
    const { store } = await make();
    const ids = await Promise.all(Array.from({ length: 10 }, () => store.ref(T, 'github', 'octocat')));
    expect(new Set(ids).size).toBe(1);
  });

  it('get() returns public metadata only, with erasedAt after erasure', async () => {
    const { store, clock } = await make();
    const id = await store.ref(T, 'slack', 'U123');
    expect(await store.get(T, id)).toEqual({ id, tenantId: T, provider: 'slack', createdAt: '2026-01-01T00:00:00.000Z' });
    clock.set('2026-03-01T00:00:00.000Z');
    await store.erase(T, id);
    clock.set('2026-04-01T00:00:00.000Z');
    await store.erase(T, id); // idempotent: keeps the first erasure time
    expect(await store.get(T, id)).toEqual({ id, tenantId: T, provider: 'slack', createdAt: '2026-01-01T00:00:00.000Z', erasedAt: '2026-03-01T00:00:00.000Z' });
    expect(await store.get(T, 'pr_unknown')).toBeNull();
    expect(await store.get('t-other', id)).toBeNull();
    await expect(store.erase(T, 'pr_unknown')).resolves.toBeUndefined();
  });

  it('erasure nulls ciphertext and lookup hash in the database', async () => {
    const { db, store } = await make();
    const id = await store.ref(T, 'github', 'octocat');
    await store.erase(T, id);
    const [row] = (await db.admin((sql) => sql.query(`SELECT external_id_ciphertext, lookup_hash, erased_at FROM personal_refs WHERE id = $1`, [id]))).rows;
    expect(row).toMatchObject({ external_id_ciphertext: null, lookup_hash: null });
    expect((row as { erased_at: unknown }).erased_at).toBeTruthy();
  });

  it('another tenant cannot erase or resolve a ref', async () => {
    const { store } = await make();
    const id = await store.ref(T, 'github', 'octocat');
    await store.erase('t-other', id);
    expect(await store.resolve(T, id)).toBe('octocat');
  });

  it('the app role cannot DELETE refs or un-erase them', async () => {
    const { db, store } = await make();
    const id = await store.ref(T, 'github', 'octocat');
    await expect(db.withTenant(T, (sql) => sql.query(`DELETE FROM personal_refs`))).rejects.toThrow(/permission denied/);
    await expect(db.withTenant(T, (sql) => sql.query(`UPDATE personal_refs SET provider = 'slack'`))).rejects.toThrow(/permission denied/);
    await store.erase(T, id);
    await expect(db.withTenant(T, (sql) => sql.query(`UPDATE personal_refs SET erased_at = NULL`))).rejects.toThrow(/personal_refs_erasure_complete/);
  });

  it('a different pepper yields different lookup hashes (no cross-deployment linkage)', async () => {
    const a = new PgPersonalRefStore((await make()).db, { pepper: PEPPER, kms: new FakeKms() });
    const b = new PgPersonalRefStore((await make()).db, { pepper: 'another-pepper-0123456789', kms: new FakeKms() });
    expect(a.lookupHash(T, 'github', 'octocat')).not.toBe(b.lookupHash(T, 'github', 'octocat'));
  });

  it('rejects short peppers and unknown providers', async () => {
    const { db } = await make();
    expect(() => new PgPersonalRefStore(db, { pepper: 'short', kms: new FakeKms() })).toThrow(/16 bytes/);
    const s = new PgPersonalRefStore(db, { pepper: PEPPER, kms: new FakeKms() });
    // @ts-expect-error invalid provider on purpose
    await expect(s.ref(T, 'myspace', 'x')).rejects.toThrow(/provider/);
  });

  it('erasure: the audit chain still verifies and keeps the ref id, which no longer resolves', async () => {
    const { db, store } = await make();
    const audit = new PgAuditLog(db, { clock: fixedClock() });
    const who = await store.ref(T, 'github', 'octocat');
    await audit.append({ tenantId: T, actor: { type: 'human', ref: who }, action: 'finding.transition', subject: { type: 'finding', id: 'f1' }, data: { to: 'NOT_AFFECTED' } });
    await store.erase(T, who);
    await audit.append({ tenantId: T, actor: { type: 'system', ref: 'gdpr' }, action: 'personal_ref.erased', subject: { type: 'personal_ref', id: who }, data: {} });
    expect(await audit.verify(T)).toEqual({ ok: true });
    const [first] = await audit.list(T);
    expect(first!.actor.ref).toBe(who);
    expect(await store.resolve(T, first!.actor.ref)).toBeNull();
    expect((await store.get(T, who))?.erasedAt).toBeTruthy();
  });
});
