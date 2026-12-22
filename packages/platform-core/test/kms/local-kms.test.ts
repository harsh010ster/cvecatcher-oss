import { afterEach, describe, expect, it } from 'vitest';
import { kmsConformance } from '@cvecatcher/contracts/conformance';
import { RecordingLogger } from '@cvecatcher/contracts/fakes';
import { KmsDecryptError, KmsKeyError, LocalKms, parseMasterKey } from '../../src/kms/index.js';
import type { Db } from '../../src/runtime/index.js';
import { keysDb, masterKey } from './helpers.js';

const enc = (s: string) => new TextEncoder().encode(s);
const dec = (b: Uint8Array) => new TextDecoder().decode(b);

const dbs: Db[] = [];
async function freshDb() {
  const db = await keysDb();
  dbs.push(db);
  return db;
}
afterEach(async () => {
  await Promise.all(dbs.splice(0).map((d) => d.close()));
});

kmsConformance('local-kms', async () => new LocalKms(await freshDb(), masterKey()));

describe('LocalKms', () => {
  it('creates one wrapped data key per tenant on first use and stores no plaintext key', async () => {
    const db = await freshDb();
    const logger = new RecordingLogger();
    const kms = new LocalKms(db, masterKey(), { logger });
    await kms.encrypt('t-a', enc('x'), 'ctx');
    await kms.encrypt('t-a', enc('y'), 'ctx');
    await kms.encrypt('t-b', enc('z'), 'ctx');
    const rows = await db.admin((sql) =>
      sql.query<{ tenant_id: string; key_version: number; provider: string; key_ref: string; wrapped_key: Uint8Array }>(
        `SELECT tenant_id, key_version, provider, key_ref, wrapped_key FROM tenant_keys ORDER BY tenant_id`,
      ),
    );
    expect(rows.rows.map((r) => [r.tenant_id, r.key_version, r.provider])).toEqual([['t-a', 1, 'local'], ['t-b', 1, 'local']]);
    expect(rows.rows[0]!.key_ref).toMatch(/^local:[0-9a-f]{16}$/);
    expect(rows.rows[0]!.wrapped_key.length).toBe(12 + 16 + 32);
    expect(logger.lines.filter((l) => l.msg === 'tenant data key created')).toHaveLength(2);
    expect(JSON.stringify(logger.lines)).not.toMatch(/wrapped|plaintext/i);
  });

  it('decrypts with a fresh instance (key reloaded from tenant_keys)', async () => {
    const db = await freshDb();
    const ct = await new LocalKms(db, masterKey()).encrypt('t-a', enc('persisted'), 'ctx');
    expect(dec(await new LocalKms(db, masterKey()).decrypt('t-a', ct, 'ctx'))).toBe('persisted');
  });

  it('fails with a different master key', async () => {
    const db = await freshDb();
    const ct = await new LocalKms(db, masterKey(1)).encrypt('t-a', enc('x'), 'ctx');
    await expect(new LocalKms(db, masterKey(2)).decrypt('t-a', ct, 'ctx')).rejects.toBeInstanceOf(KmsDecryptError);
    await expect(new LocalKms(db, masterKey(2)).encrypt('t-a', enc('x'), 'ctx')).rejects.toBeInstanceOf(KmsKeyError);
  });

  it('rejects tampered ciphertext and garbage', async () => {
    const kms = new LocalKms(await freshDb(), masterKey());
    const ct = await kms.encrypt('t-a', enc('hello'), 'ctx');
    const bad = new Uint8Array(ct);
    bad[bad.length - 1]! ^= 1;
    await expect(kms.decrypt('t-a', bad, 'ctx')).rejects.toBeInstanceOf(KmsDecryptError);
    await expect(kms.decrypt('t-a', enc('nope'), 'ctx')).rejects.toBeInstanceOf(KmsDecryptError);
  });

  it('does not create a key for a tenant on decrypt', async () => {
    const db = await freshDb();
    const kms = new LocalKms(db, masterKey());
    const ct = await kms.encrypt('t-a', enc('x'), 'ctx');
    await expect(kms.decrypt('t-never', ct, 'ctx')).rejects.toBeInstanceOf(KmsDecryptError);
    const n = await db.admin((sql) => sql.query<{ n: number }>(`SELECT count(*)::int AS n FROM tenant_keys WHERE tenant_id = 't-never'`));
    expect(n.rows[0]!.n).toBe(0);
  });

  it('uses a random IV (same input, different ciphertext)', async () => {
    const kms = new LocalKms(await freshDb(), masterKey());
    const a = await kms.encrypt('t-a', enc('same'), 'ctx');
    const b = await kms.encrypt('t-a', enc('same'), 'ctx');
    expect(Buffer.from(a).equals(Buffer.from(b))).toBe(false);
  });

  it('handles concurrent first use without duplicate keys', async () => {
    const db = await freshDb();
    const k1 = new LocalKms(db, masterKey());
    const k2 = new LocalKms(db, masterKey());
    const cts = await Promise.all([k1.encrypt('t-a', enc('1'), 'c'), k2.encrypt('t-a', enc('2'), 'c'), k1.encrypt('t-a', enc('3'), 'c')]);
    const k3 = new LocalKms(db, masterKey());
    expect(await Promise.all(cts.map(async (c) => dec(await k3.decrypt('t-a', c, 'c'))))).toEqual(['1', '2', '3']);
  });

  it('rotates: new ciphertexts use the new version, old ones still decrypt', async () => {
    const db = await freshDb();
    const kms = new LocalKms(db, masterKey());
    const old = await kms.encrypt('t-a', enc('old'), 'ctx');
    expect(await kms.rotate('t-a')).toBe(2);
    const fresh = await kms.encrypt('t-a', enc('new'), 'ctx');
    expect(new DataView(fresh.buffer).getUint32(4)).toBe(2);
    const other = new LocalKms(db, masterKey());
    expect(dec(await other.decrypt('t-a', old, 'ctx'))).toBe('old');
    expect(dec(await other.decrypt('t-a', fresh, 'ctx'))).toBe('new');
  });

  it('keeps tenant_keys isolated by RLS and append-only for the app role', async () => {
    const db = await freshDb();
    await new LocalKms(db, masterKey()).encrypt('t-a', enc('x'), 'ctx');
    expect((await db.withTenant('t-b', (sql) => sql.query(`SELECT * FROM tenant_keys`))).rows).toEqual([]);
    await expect(db.withTenant('t-a', (sql) => sql.query(`UPDATE tenant_keys SET key_ref = 'x'`))).rejects.toThrow(/permission denied/);
    await expect(db.withTenant('t-a', (sql) => sql.query(`DELETE FROM tenant_keys`))).rejects.toThrow(/permission denied/);
  });

  it('requires a tenant id', async () => {
    const kms = new LocalKms(await freshDb(), masterKey());
    await expect(kms.encrypt('', enc('x'), 'ctx')).rejects.toBeInstanceOf(KmsKeyError);
  });
});

describe('master key parsing', () => {
  const good = Buffer.alloc(32, 9).toString('base64');
  it('accepts base64 32 bytes', () => {
    expect(parseMasterKey(good)).toHaveLength(32);
  });
  it('rejects missing, short and non-base64 values without echoing them', () => {
    expect(() => parseMasterKey(undefined)).toThrow(/not set/);
    const short = Buffer.alloc(16, 1).toString('base64');
    expect(() => parseMasterKey(short)).toThrow(/32 bytes/);
    try { parseMasterKey(short); } catch (e) { expect((e as Error).message).not.toContain(short); }
    expect(() => parseMasterKey('not base64!!')).toThrow(/base64/);
  });
  it('LocalKms.fromEnv reads VC_MASTER_KEY', async () => {
    const db = await freshDb();
    const kms = LocalKms.fromEnv(db, { env: { VC_MASTER_KEY: good } });
    const ct = await kms.encrypt('t-a', enc('env'), 'ctx');
    expect(dec(await new LocalKms(db, new Uint8Array(Buffer.alloc(32, 9))).decrypt('t-a', ct, 'ctx'))).toBe('env');
    expect(() => LocalKms.fromEnv(db, { env: {} })).toThrow(KmsKeyError);
  });
});
