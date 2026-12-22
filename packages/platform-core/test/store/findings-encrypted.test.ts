/**
 * PgFindingRepository with field encryption (finding bodies sealed with the workspace key, blind indexes for
 * the lookups), the rollout (mixed plaintext / encrypted rows, backfill, re-encryption) and the drop migration.
 */
import { readFile } from 'node:fs/promises';
import { join } from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import type { Finding, FindingState } from '@cvecatcher/contracts';
import { findingRepositoryConformance } from '@cvecatcher/contracts/conformance';
import { sampleAsset, sampleFinding, tenantContext } from '@cvecatcher/contracts/fakes';
import { splitSql, type Db } from '../../src/runtime/db.js';
import { FieldCipher, KmsDecryptError, LocalKms, clearColumnCache } from '../../src/kms/index.js';
import {
  PgFindingRepository, backfillPlatformCoreFields, platformCorePlaintextRemaining, reencryptPlatformCoreFields,
} from '../../src/store/index.js';
import { MIGRATIONS_DIR, freshDb } from '../tenancy/db-fixture.js';

const key = new Uint8Array(32).fill(3);

findingRepositoryConformance('PgFindingRepository (PGlite, field-encrypted)', async () => {
  const db = await freshDb();
  new LocalKms(db, key); // registers the Db's field cipher: the default store encrypts
  return new PgFindingRepository(db);
});

const ctx = tenantContext('t-acme');
const other = tenantContext('t-other');
let db: Db;
let kms: LocalKms;
let enc: PgFindingRepository;
let plain: PgFindingRepository;

beforeEach(async () => {
  db = await freshDb();
  kms = new LocalKms(db, key);
  enc = new PgFindingRepository(db);
  plain = new PgFindingRepository(db, undefined, { fieldCipher: null }); // a writer from before the KMS (rollout)
});
afterEach(async () => { await db.close(); });

function f(i: number, over: Partial<Finding> = {}, pkg = `pkg-${String(i).padStart(3, '0')}`): Finding {
  const base = sampleFinding(sampleAsset(pkg, '1.0.0'));
  return { ...base, id: `f-${String(i).padStart(3, '0')}`, ...over };
}

/** Every column of every row, as text, as a database dump would show it. */
async function dump(table: string): Promise<string> {
  const { rows } = await db.admin((sql) => sql.query<{ t: string }>(`SELECT t::text AS t FROM ${table} t`));
  const hex = await db.admin((sql) => sql.query<{ t: string }>(`SELECT encode(convert_to(t::text, 'UTF8'), 'escape') AS t FROM ${table} t`));
  return rows.map((r) => r.t).join('\n') + hex.rows.map((r) => r.t).join('\n');
}

describe('PgFindingRepository with field encryption', () => {
  it('stores no plaintext body: a full dump of findings shows neither the repository nor the package name', async () => {
    const lodash = sampleFinding(); // lodash in acme/payments
    await enc.upsert(ctx, { ...lodash, remediation: { kind: 'pr', provider: 'github', id: 'pr-qz4242', url: 'https://github.com/acme/payments/pull/4242', branch: 'cvecatcher/lodash-4.17.21', aiAuthored: false, remediator: 'renovate' } });
    await enc.transition(ctx, lodash.id, 'AFFECTED');
    const text = await dump('findings');
    expect(text).toContain('CVE-2021-23337'); // advisory ids stay plaintext (public data, queried)
    // Search strings that cannot occur by chance in the hex ids and hashes of a dump (a bare '4242' sometimes did).
    for (const secret of ['acme/payments', 'lodash', 'cvecatcher/lodash', 'pr-qz4242', 'pull/4242']) expect(text).not.toContain(secret);
    const { rows } = await db.admin((sql) => sql.query<{ body: unknown; body_enc: Uint8Array; enc_key_version: number; ecosystem: string }>(
      `SELECT body, body_enc, enc_key_version, ecosystem FROM findings`));
    expect(rows[0]).toMatchObject({ body: null, enc_key_version: 1, ecosystem: 'npm' });
    expect(await enc.get(ctx, lodash.id)).toMatchObject({ state: 'AFFECTED', targetRef: 'acme/payments', asset: { name: 'lodash' } });
  });

  it('ciphertext moved to another row or another tenant does not decrypt', async () => {
    await enc.upsert(ctx, f(1));
    await enc.upsert(ctx, f(2));
    await enc.upsert(other, { ...f(1), tenantId: other.tenantId });
    // Swap the bodies of two rows of the same tenant.
    await db.admin((sql) => sql.query(
      `UPDATE findings a SET body_enc = b.body_enc FROM findings b WHERE a.tenant_id = 't-acme' AND b.tenant_id = 't-acme' AND a.id = 'f-001' AND b.id = 'f-002'`));
    await expect(enc.get(ctx, 'f-001')).rejects.toThrow(KmsDecryptError);
    expect((await enc.get(ctx, 'f-002'))?.id).toBe('f-002');
    // Copy t-other's ciphertext of the same finding id into t-acme's row.
    await db.admin((sql) => sql.query(
      `UPDATE findings a SET body_enc = b.body_enc FROM findings b WHERE a.tenant_id = 't-acme' AND b.tenant_id = 't-other' AND a.id = 'f-002' AND b.id = 'f-001'`));
    await expect(enc.get(ctx, 'f-002')).rejects.toThrow(KmsDecryptError);
  });

  it('reads both forms during the rollout: every query finds plaintext and encrypted rows alike', async () => {
    const remediation = (i: number) => ({ kind: 'pr' as const, provider: 'github' as const, id: `pr-${i}`, url: `https://x/${i}`, branch: `fix/${i}`, aiAuthored: false, remediator: 'renovate' as const });
    // Odd rows written before the KMS existed (plaintext), even rows encrypted; one package across both forms.
    for (let i = 1; i <= 8; i++) {
      const repo = i % 2 ? plain : enc;
      await repo.upsert(ctx, f(i, { state: 'AFFECTED', remediation: remediation(i) }, i <= 4 ? 'shared-pkg' : `pkg-${i}`));
    }
    const plaintextRows = async () => (await db.admin((q) => q.query<{ n: number }>(`SELECT count(*)::int AS n FROM findings WHERE body IS NOT NULL`))).rows[0]?.n;
    expect(await plaintextRows()).toBe(4);
    expect((await enc.listByState(ctx, ['AFFECTED'], { limit: 3 })).items.map((x) => x.id)).toEqual(['f-001', 'f-002', 'f-003']);
    expect((await enc.listByState(ctx, ['AFFECTED'])).items).toHaveLength(8);
    expect((await enc.findWatching(ctx, { ecosystem: 'npm', packageName: 'shared-pkg' })).map((x) => x.id)).toEqual(['f-001', 'f-002', 'f-003', 'f-004']);
    const page1 = await enc.findWatchingPage(ctx, { ecosystem: 'npm', packageName: 'shared-pkg' }, { limit: 2 });
    const page2 = await enc.findWatchingPage(ctx, { ecosystem: 'npm', packageName: 'shared-pkg' }, { limit: 2, cursor: page1.cursor! });
    expect([...page1.items, ...page2.items].map((x) => x.id)).toEqual(['f-001', 'f-002', 'f-003', 'f-004']);
    expect(page2.cursor).toBeNull();
    expect(await enc.watchedPackages(ctx)).toEqual([
      { ecosystem: 'npm', packageName: 'pkg-5', findings: 1 },
      { ecosystem: 'npm', packageName: 'pkg-6', findings: 1 },
      { ecosystem: 'npm', packageName: 'pkg-7', findings: 1 },
      { ecosystem: 'npm', packageName: 'pkg-8', findings: 1 },
      { ecosystem: 'npm', packageName: 'shared-pkg', findings: 4 },
    ]);
    for (const i of [1, 2, 7, 8]) {
      expect((await enc.findByRemediation(ctx, { targetRef: 'acme/payments', branch: `fix/${i}` }))?.id).toBe(`f-00${i}`);
      expect((await enc.findByRemediation(ctx, { targetRef: 'acme/payments', prId: `pr-${i}` }))?.id).toBe(`f-00${i}`);
    }
    expect(await enc.findByRemediation(ctx, { targetRef: 'acme/other', branch: 'fix/2' })).toBeNull();
    expect(await enc.findByRemediation(ctx, { targetRef: 'acme/payments', branch: 'fix/99' })).toBeNull();
    // Another workspace's blind index never matches (different key).
    expect(await enc.findWatching(other, { ecosystem: 'npm', packageName: 'shared-pkg' })).toEqual([]);
    expect((await enc.countByState(ctx)).AFFECTED).toBe(8);
    expect(await plaintextRows()).toBe(4); // reads never rewrite
    // A transition through the encrypting store rewrites a plaintext row encrypted.
    await enc.transition(ctx, 'f-001', 'FIX_AVAILABLE');
    expect(await plaintextRows()).toBe(3);
    expect((await enc.findWatching(ctx, { ecosystem: 'npm', packageName: 'shared-pkg' })).map((x) => [x.id, x.state])[0]).toEqual(['f-001', 'FIX_AVAILABLE']);
  });

  it('backfill encrypts old rows in batches, survives a crash mid-batch and resumes; re-running is a no-op', async () => {
    for (let i = 1; i <= 23; i++) await plain.upsert(ctx, f(i));
    const fc = FieldCipher.of(kms);
    expect(await platformCorePlaintextRemaining(db, ctx.tenantId)).toEqual({ findings: 23, finding_suppressions: 0, scan_reports: 0 });

    let seen = 0;
    await expect(backfillPlatformCoreFields(db, fc, ctx.tenantId, {
      batchSize: 10,
      beforeRow: () => { if (++seen === 15) throw new Error('worker killed'); }, // dies in the middle of batch 2
    })).rejects.toThrow('worker killed');
    // Batch 1 committed, batch 2 rolled back as a whole.
    expect((await platformCorePlaintextRemaining(db, ctx.tenantId)).findings).toBe(13);
    expect((await enc.listByState(ctx, ['NEW'])).items.map((x) => x.id)).toEqual(Array.from({ length: 23 }, (_, i) => f(i + 1).id));

    const res = await backfillPlatformCoreFields(db, fc, ctx.tenantId, { batchSize: 10 });
    expect(res).toEqual([{ table: 'findings', rows: 13, remaining: 0 }, { table: 'finding_suppressions', rows: 0, remaining: 0 }, { table: 'scan_reports', rows: 0, remaining: 0 }]);
    expect(await backfillPlatformCoreFields(db, fc, ctx.tenantId, { batchSize: 10 })).toEqual([
      { table: 'findings', rows: 0, remaining: 0 }, { table: 'finding_suppressions', rows: 0, remaining: 0 }, { table: 'scan_reports', rows: 0, remaining: 0 },
    ]);
    expect(await dump('findings')).not.toContain('pkg-0');
    expect((await enc.findWatching(ctx, { ecosystem: 'npm', packageName: 'pkg-007' })).map((x) => x.id)).toEqual([]); // NEW is not watched
    await enc.transition(ctx, 'f-007', 'AFFECTED');
    expect(await enc.watchedPackages(ctx)).toEqual([{ ecosystem: 'npm', packageName: 'pkg-007', findings: 1 }]);
  });

  it('re-encrypts rows of an old key version after rotation; reads work before and after', async () => {
    for (let i = 1; i <= 5; i++) await enc.upsert(ctx, f(i));
    await kms.rotate(ctx.tenantId);
    await enc.upsert(ctx, f(6));
    const versions = async () => (await db.admin((sql) => sql.query<{ v: number; n: string }>(
      `SELECT enc_key_version AS v, count(*)::text AS n FROM findings GROUP BY 1 ORDER BY 1`))).rows;
    expect(await versions()).toEqual([{ v: 1, n: '5' }, { v: 2, n: '1' }]);
    const res = await reencryptPlatformCoreFields(db, FieldCipher.of(kms), ctx.tenantId, { batchSize: 2 });
    expect(res[0]).toEqual({ table: 'findings', rows: 5, remaining: 0 });
    expect(await versions()).toEqual([{ v: 2, n: '6' }]);
    // The ciphertext itself was re-sealed: its header names key version 2 (not only the bookkeeping column).
    const headers = (await db.admin((sql) => sql.query<{ h: string }>(`SELECT DISTINCT encode(substring(body_enc from 5 for 4), 'hex') AS h FROM findings`))).rows;
    expect(headers).toEqual([{ h: '00000002' }]);
    expect((await enc.listByState(ctx, ['NEW'])).items).toHaveLength(6);
  });

  it('the drop migration refuses while plaintext is left, then drops it; the store keeps working without the old column', async () => {
    const sql = await readFile(join(MIGRATIONS_DIR, 'platform_core_0990_drop_plaintext.sql.pending'), 'utf8');
    const apply = () => db.admin(async (q) => { for (const s of splitSql(sql)) await q.query(s); });
    await plain.upsert(ctx, f(1));
    await enc.upsert(ctx, f(2));
    await expect(apply()).rejects.toThrow(/plaintext rows left/);
    await backfillPlatformCoreFields(db, FieldCipher.of(kms), ctx.tenantId);
    await apply();
    clearColumnCache(db);
    const { rows } = await db.admin((q) => q.query(`SELECT column_name FROM information_schema.columns WHERE table_name = 'findings' AND column_name = 'body'`));
    expect(rows).toEqual([]);
    const after = new PgFindingRepository(db);
    await after.upsert(ctx, f(3));
    await after.transition(ctx, 'f-003', 'AFFECTED');
    expect((await after.listByState(ctx, ['NEW', 'AFFECTED'] as FindingState[])).items.map((x) => x.id)).toEqual(['f-001', 'f-002', 'f-003']);
    expect((await after.findWatching(ctx, { ecosystem: 'npm', packageName: 'pkg-003' })).map((x) => x.id)).toEqual(['f-003']);
    expect(await after.watchedPackages(ctx)).toEqual([{ ecosystem: 'npm', packageName: 'pkg-003', findings: 1 }]);
    // Without a KMS the store now refuses instead of writing plaintext into a column that no longer exists.
    await expect(new PgFindingRepository(db, undefined, { fieldCipher: null }).get(ctx, 'f-001')).rejects.toThrow(/configure a KMS/);
    // RLS is FORCEd again after the guard's count.
    const rls = await db.admin((q) => q.query<{ f: boolean }>(`SELECT relforcerowsecurity AS f FROM pg_class WHERE relname = 'findings'`));
    expect(rls.rows[0]?.f).toBe(true);
  });
});
