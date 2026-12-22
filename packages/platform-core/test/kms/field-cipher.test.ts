import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import type { TenantId } from '@cvecatcher/contracts';
import type { Db, Sql } from '../../src/runtime/index.js';
import {
  EnvelopeKms, FieldCipher, FieldKeyVersionError, KmsDecryptError, LocalDataKeyProvider, LocalKms, fieldKeyVersion, isFieldCiphertext,
  type DataKeyProvider,
} from '../../src/kms/index.js';
import { keysDb, masterKey } from './helpers.js';

const A = 't-alpha';
const B = 't-bravo';
const ref = (rowId: string, column = 'body', table = 'findings') => ({ table, column, rowId });

/** Counts unwraps (KMS calls) and database transactions, to prove the hot path does neither. */
class CountingProvider implements DataKeyProvider {
  readonly provider = 'local' as const;
  readonly keyRef: string;
  unwraps = 0;
  generates = 0;
  constructor(private readonly inner = new LocalDataKeyProvider(masterKey())) { this.keyRef = inner.keyRef; }
  generate(t: TenantId, v: number) { this.generates++; return this.inner.generate(t, v); }
  unwrap(t: TenantId, v: number, w: Uint8Array, r: string) { this.unwraps++; return this.inner.unwrap(t, v, w, r); }
}

function countingDb(db: Db): Db & { txs: number } {
  const out = {
    txs: 0,
    admin: <T>(fn: (sql: Sql) => Promise<T>) => db.admin(fn),
    withTenant: <T>(t: TenantId, fn: (sql: Sql) => Promise<T>) => { out.txs++; return db.withTenant(t, fn); },
    withPublic: <T>(fn: (sql: Sql) => Promise<T>) => { out.txs++; return db.withPublic(fn); },
    close: () => db.close(),
  };
  return out;
}

let db: Db;
beforeEach(async () => { db = await keysDb(); });
afterEach(async () => { await db.close(); });

describe('FieldCipher', () => {
  it('round-trips text, bytes and JSON and binds ciphertext to tenant, table, column and row', async () => {
    const fc = FieldCipher.of(new LocalKms(db, masterKey()));
    const a = (await fc.forTenant(A, { create: true }))!;
    const b = (await fc.forTenant(B, { create: true }))!;
    const ct = a.sealJson(ref('f-1'), { targetRef: 'acme/payments', name: 'lodash' });
    expect(isFieldCiphertext(ct)).toBe(true);
    expect(Buffer.from(ct).toString('latin1')).not.toContain('lodash');
    expect(a.openJson(ref('f-1'), ct)).toEqual({ targetRef: 'acme/payments', name: 'lodash' });
    expect(a.openText(ref('t-1', 'ref', 'targets'), a.seal(ref('t-1', 'ref', 'targets'), 'acme/payments'))).toBe('acme/payments');

    // Moved to another row, column, table or tenant: authentication fails, always with the same message.
    for (const attempt of [
      () => a.open(ref('f-2'), ct),
      () => a.open(ref('f-1', 'reason'), ct),
      () => a.open(ref('f-1', 'body', 'sboms'), ct),
      () => b.open(ref('f-1'), ct),
    ]) expect(attempt).toThrow(new KmsDecryptError('authentication failed'));
    const tampered = new Uint8Array(ct);
    tampered[tampered.length - 1]! ^= 1;
    expect(() => a.open(ref('f-1'), tampered)).toThrow(KmsDecryptError);
    expect(() => a.open(ref('f-1'), new Uint8Array([1, 2, 3]))).toThrow(KmsDecryptError);
  });

  it('deflates large values before encryption; the format byte is authenticated', async () => {
    const fc = FieldCipher.of(new LocalKms(db, masterKey()));
    const a = (await fc.forTenant(A, { create: true }))!;
    const big = Array.from({ length: 2000 }, (_, i) => ({ purl: `pkg:npm/@acme/internal-${i}@1.0.0`, name: `@acme/internal-${i}` }));
    const json = JSON.stringify(big);
    const ct = a.sealJson(ref('s-1', 'components', 'sboms'), big);
    expect(ct[3]).toBe(0x02);
    expect(ct.length).toBeLessThan(json.length / 4);
    expect(a.openJson(ref('s-1', 'components', 'sboms'), ct)).toEqual(big);
    expect(a.seal(ref('x'), 'short')[3]).toBe(0x01);
    const flipped = new Uint8Array(ct);
    flipped[3] = 0x01;
    expect(() => a.open(ref('s-1', 'components', 'sboms'), flipped)).toThrow(new KmsDecryptError('authentication failed'));
  });

  it('is two random encryptions apart for the same value (random IV), but the blind index is deterministic per tenant', async () => {
    const fc = FieldCipher.of(new LocalKms(db, masterKey()));
    const a = (await fc.forTenant(A, { create: true }))!;
    const b = (await fc.forTenant(B, { create: true }))!;
    expect(Buffer.from(a.seal(ref('x'), 'v')).equals(Buffer.from(a.seal(ref('x'), 'v')))).toBe(false);
    expect(a.blindIndex('target.ref', 'acme/payments').equals(a.blindIndex('target.ref', 'acme/payments'))).toBe(true);
    expect(a.blindIndex('target.ref', 'acme/payments').equals(a.blindIndex('target.ref', 'acme/other'))).toBe(false);
    expect(a.blindIndex('target.ref', 'acme/payments').equals(a.blindIndex('finding.package', 'acme/payments'))).toBe(false);
    expect(a.blindIndex('target.ref', 'acme/payments').equals(b.blindIndex('target.ref', 'acme/payments'))).toBe(false);
  });

  it('hot path: no KMS call and no database round trip per row', async () => {
    const provider = new CountingProvider();
    const cdb = countingDb(db);
    const fc = FieldCipher.of(new EnvelopeKms(cdb, provider));
    const c = (await fc.forTenant(A, { create: true }))!;
    const before = { unwraps: provider.unwraps, generates: provider.generates, txs: cdb.txs };
    const rows = Array.from({ length: 1000 }, (_, i) => ({ rowId: `f-${i}`, ct: c.sealJson(ref(`f-${i}`), { i }) }));
    const out = c.openJsonMany<{ i: number }>('findings', 'body', rows);
    expect(out.map((r) => r.i)).toEqual(rows.map((_, i) => i));
    expect((await fc.forTenant(A, { create: false }))).toBe(c); // cached
    expect({ unwraps: provider.unwraps, generates: provider.generates, txs: cdb.txs }).toEqual(before);
  });

  it('reading a tenant without a key creates none; writing creates version 1', async () => {
    const fc = FieldCipher.of(new LocalKms(db, masterKey()));
    expect(await fc.forTenant(A, { create: false })).toBeNull();
    const { rows } = await db.withTenant(A, (sql) => sql.query(`SELECT 1 FROM tenant_keys`));
    expect(rows).toEqual([]);
    expect((await fc.forTenant(A, { create: true }))!.keyVersion).toBe(1);
  });

  it('rotation: new writes use the new key version, old ciphertext still opens, the blind index is stable', async () => {
    const kms = new LocalKms(db, masterKey());
    const fc = FieldCipher.of(kms);
    const v1 = (await fc.forTenant(A, { create: true }))!;
    const old = v1.seal(ref('f-1'), 'old');
    const idx = v1.blindIndex('target.ref', 'acme/payments');
    expect(await kms.rotate(A)).toBe(2);
    const v2 = (await fc.forTenant(A, { create: true }))!;
    expect(v2.keyVersion).toBe(2);
    const fresh = v2.seal(ref('f-2'), 'new');
    expect([fieldKeyVersion(old), fieldKeyVersion(fresh)]).toEqual([1, 2]);
    expect(v2.openText(ref('f-1'), old)).toBe('old');
    expect(v2.blindIndex('target.ref', 'acme/payments').equals(idx)).toBe(true);
  });

  it('a key version rotated in by another process: open throws FieldKeyVersionError, run() reloads and retries once', async () => {
    const mine = FieldCipher.of(new LocalKms(db, masterKey()));
    const otherKms = new LocalKms(db, masterKey());
    const other = FieldCipher.of(otherKms);
    const stale = (await mine.forTenant(A, { create: true }))!;
    await otherKms.rotate(A);
    const ct = (await other.forTenant(A, { create: true }))!.seal(ref('f-9'), 'from v2');
    expect(() => stale.open(ref('f-9'), ct)).toThrow(FieldKeyVersionError);
    let calls = 0;
    const text = await mine.run(A, false, async (c) => { calls++; return c!.openText(ref('f-9'), ct); });
    expect([text, calls]).toEqual(['from v2', 2]);
  });

  it('crypto-shredding: once tenant_keys rows are gone and caches cleared, ciphertext can no longer be opened', async () => {
    const kms = new LocalKms(db, masterKey());
    const fc = FieldCipher.of(kms);
    const ct = (await fc.forTenant(A, { create: true }))!.seal(ref('f-1'), 'acme/payments');
    await db.admin((sql) => sql.query(`DELETE FROM tenant_keys WHERE tenant_id = $1`, [A]));
    kms.clearCache(); // the erasure engine's keyCaches step; FieldCipher listens to it
    expect(await fc.forTenant(A, { create: false })).toBeNull();
    await expect(fc.run(A, false, async (c) => {
      if (!c) throw new KmsDecryptError('no usable data key for this tenant');
      return c.open(ref('f-1'), ct);
    })).rejects.toThrow(KmsDecryptError);
    // A new key for the same tenant id does not bring the data back.
    const again = (await fc.forTenant(A, { create: true }))!;
    expect(() => again.open(ref('f-1'), ct)).toThrow(KmsDecryptError);
  });

  it('FieldCipher.for(db) follows the first EnvelopeKms built on that Db', async () => {
    expect(FieldCipher.for(db)).toBeNull();
    const first = new LocalKms(db, masterKey());
    new LocalKms(db, masterKey(9));
    expect(FieldCipher.for(db)).toBe(FieldCipher.of(first));
  });
});
