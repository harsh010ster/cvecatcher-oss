/**
 * Targets.ref, sboms.components / components_delta and inventory_deltas.added/removed/changed stored encrypted
 * with the workspace key; blind index (ref_hmac) and route hash (ref_route) for the lookups; the rollout (mixed rows,
 * backfill, re-encryption) and the drop migration.
 */
import { readFile } from 'node:fs/promises';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { canonicalJson, packageKeyString } from '@cvecatcher/contracts';
import { T, sampleAsset, sampleSbom, sampleTarget, tenantContext } from '@cvecatcher/contracts/fakes';
import {
  FieldCipher, KmsDecryptError, LocalKms, PgGitConnectionStore, RepoRouteKey, clearColumnCache, createPgliteDb, ensureRepoRouteAccess, migrate, splitSql, type Db,
} from '@cvecatcher/platform-core';
import { diffInventory } from '../src/delta.js';
import { PgInventoryDeltaRepository } from '../src/delta-store.js';
import {
  INVENTORY_MIGRATIONS_DIR, PgSbomRepository, PgTargetRepository, backfillInventoryFields, inventoryPlaintextRemaining, reencryptInventoryFields,
  rehashRepoRoutes,
} from '../src/store.js';

const PLATFORM_CORE_MIGRATIONS = fileURLToPath(new URL('../../platform-core/migrations', import.meta.url));
const acme = tenantContext(T);
const other = tenantContext('t-other');
const loc = (targetId = 'tgt-payments') => ({ targetId, manifestPath: 'package.json', direct: true });
const at = (v: number) => new Date(Date.UTC(2026, 10, 1) + v * 3_600_000).toISOString();

let db: Db;
let kms: LocalKms;
beforeEach(async () => {
  db = await createPgliteDb();
  await migrate(db, [PLATFORM_CORE_MIGRATIONS, INVENTORY_MIGRATIONS_DIR]);
  kms = new LocalKms(db, new Uint8Array(32).fill(13));
});
afterEach(async () => { await db.close(); });

async function dump(table: string): Promise<string> {
  const { rows } = await db.admin((sql) => sql.query<{ t: string }>(`SELECT t::text AS t FROM ${table} t`));
  return rows.map((r) => r.t).join('\n');
}

function version(v: number, targetId = 'tgt-payments'): ReturnType<typeof sampleSbom> {
  return sampleSbom(
    [sampleAsset('lodash', `4.17.${20 + v}`, 'npm', { location: loc(targetId) }), sampleAsset('express', '4.18.2', 'npm', { location: loc(targetId) }),
      ...Array.from({ length: 30 }, (_, i) => sampleAsset(`internal-acme-lib-${i}`, '1.0.0', 'npm', { location: loc(targetId) }))],
    { id: `${targetId}-v${v}`, targetId, generatedAt: at(v), sourceRevision: `rev-${v}` },
  );
}

describe('inventory stores with field encryption', () => {
  it('a full dump of targets, sboms and inventory_deltas shows neither the repository nor any package name', async () => {
    const targets = new PgTargetRepository(db);
    const sboms = new PgSbomRepository(db, { snapshotEvery: 3 });
    const deltas = new PgInventoryDeltaRepository(db);
    await targets.upsert(acme, sampleTarget());
    let prev = null;
    for (let v = 0; v < 5; v++) {
      const s = version(v);
      await sboms.put(acme, s);
      await deltas.put(acme, diffInventory(prev, s));
      prev = s;
    }
    const text = [await dump('targets'), await dump('sboms'), await dump('inventory_deltas')].join('\n');
    for (const secret of ['acme/payments', 'lodash', 'express', 'internal-acme-lib']) expect(text, secret).not.toContain(secret);
    // Reverse-delta rows are encrypted too, and every version reads back exactly.
    const shapes = (await db.admin((sql) => sql.query<{ full: boolean; delta: boolean }>(
      `SELECT components_enc IS NOT NULL AS full, components_delta_enc IS NOT NULL AS delta FROM sboms ORDER BY id`))).rows;
    expect(shapes.some((r) => r.delta)).toBe(true);
    for (let v = 0; v < 5; v++) expect(canonicalJson((await sboms.get(acme, `tgt-payments-v${v}`))!.components)).toBe(canonicalJson(version(v).components));
    expect((await sboms.latest(acme, 'tgt-payments'))?.id).toBe('tgt-payments-v4');
    expect((await targets.get(acme, 'tgt-payments'))?.ref).toBe('acme/payments');
    expect((await deltas.listForTarget(acme, 'tgt-payments')).map((d) => d.toRevision)).toEqual(['rev-4', 'rev-3', 'rev-2', 'rev-1', 'rev-0']);
    expect((await deltas.listForTarget(acme, 'tgt-payments'))[0]!.changed.map((c) => c.after.version)).toEqual(['4.17.24']);
    // The package -> targets index works on blind-index keys.
    expect(await sboms.targetsUsing(acme, [packageKeyString('npm', 'lodash')])).toEqual(['tgt-payments']);
    expect(await sboms.targetsUsing(acme, [packageKeyString('npm', 'left-pad')])).toEqual([]);
    expect(await sboms.targetsUsing(other, [packageKeyString('npm', 'lodash')])).toEqual([]);
    // Prune keeps the chain readable (materialises an encrypted delta row).
    expect(await sboms.prune(acme, 2)).toBe(3);
    expect(canonicalJson((await sboms.get(acme, 'tgt-payments-v3'))!.components)).toBe(canonicalJson(version(3).components));
  });

  it('ciphertext moved between rows or tenants does not decrypt', async () => {
    const targets = new PgTargetRepository(db);
    await targets.upsert(acme, sampleTarget());
    await targets.upsert(acme, sampleTarget({ id: 'tgt-web', ref: 'acme/web' }));
    await targets.upsert(other, sampleTarget({ tenantId: other.tenantId, id: 'tgt-web' }));
    await db.admin((sql) => sql.query(`UPDATE targets a SET ref_enc = b.ref_enc FROM targets b WHERE a.tenant_id = $1 AND a.id = 'tgt-payments' AND b.tenant_id = $1 AND b.id = 'tgt-web'`, [T]));
    await expect(targets.get(acme, 'tgt-payments')).rejects.toThrow(KmsDecryptError);
    await db.admin((sql) => sql.query(`UPDATE targets a SET ref_enc = b.ref_enc FROM targets b WHERE a.tenant_id = $1 AND a.id = 'tgt-web' AND b.tenant_id = 't-other' AND b.id = 'tgt-web'`, [T]));
    await expect(targets.get(acme, 'tgt-web')).rejects.toThrow(KmsDecryptError);

    const sboms = new PgSbomRepository(db);
    await targets.upsert(acme, sampleTarget({ id: 'tgt-2', ref: 'acme/two' }));
    await sboms.put(acme, version(0, 'tgt-2'));
    await sboms.put(acme, { ...version(0, 'tgt-2'), id: 'other-sbom', generatedAt: at(-5) }); // older: stays full
    await db.admin((sql) => sql.query(`UPDATE sboms a SET components_enc = b.components_enc FROM sboms b WHERE a.id = 'other-sbom' AND b.id = 'tgt-2-v0'`));
    await expect(sboms.get(acme, 'other-sbom')).rejects.toThrow(KmsDecryptError);
  });

  it('blind-index lookups find the right target; webhook routing (keyed route hash, WP-121) finds encrypted and plaintext repos', async () => {
    const enc = new PgTargetRepository(db);
    const plain = new PgTargetRepository(db, { fieldCipher: null });
    await enc.upsert(acme, sampleTarget());
    await enc.upsert(acme, sampleTarget({ id: 'tgt-img', kind: 'image', ref: 'ghcr.io/acme/payments:1' }));
    await plain.upsert(acme, sampleTarget({ id: 'tgt-old', ref: 'acme/legacy' })); // written before the KMS
    await enc.upsert(other, sampleTarget({ tenantId: other.tenantId, id: 'tgt-x', ref: 'acme/payments' }));

    expect((await enc.findByRef(acme, 'acme/payments')).map((t) => t.id)).toEqual(['tgt-payments']);
    expect((await enc.findByRef(acme, 'acme/legacy')).map((t) => t.id)).toEqual(['tgt-old']);
    expect((await enc.findByRef(acme, 'ghcr.io/acme/payments:1', { kind: 'image' })).map((t) => t.id)).toEqual(['tgt-img']);
    expect(await enc.findByRef(acme, 'acme/payments', { kind: 'image' })).toEqual([]);
    expect(await enc.findByRef(acme, 'acme/nothing')).toEqual([]);
    expect((await enc.findByRef(other, 'acme/payments')).map((t) => t.id)).toEqual(['tgt-x']);
    expect(await dump('targets')).not.toContain('acme/payments');

    const routes = new PgGitConnectionStore(db);
    const route = async (repo: string) => (await routes.routeByRepository('github', repo)).map((r) => ({ tenant_id: r.tenantId, target_id: r.targetId }));
    expect(await route('ACME/Payments')).toEqual([{ tenant_id: T, target_id: 'tgt-payments' }, { tenant_id: 't-other', target_id: 'tgt-x' }]);
    expect(await route('acme/legacy')).toEqual([{ tenant_id: T, target_id: 'tgt-old' }]);
    expect(await route('ghcr.io/acme/payments:1')).toEqual([]); // images are never routed
    await enc.deactivate(acme, 'tgt-payments');
    expect(await route('acme/payments')).toEqual([{ tenant_id: 't-other', target_id: 'tgt-x' }]);
    // Only repo targets carry a route digest.
    const img = (await db.admin((sql) => sql.query<{ r: unknown; v: unknown }>(`SELECT ref_route AS r, ref_route_version AS v FROM targets WHERE id = 'tgt-img'`))).rows;
    expect(img).toEqual([{ r: null, v: null }]);
  });

  it('backfill encrypts plaintext inventory rows in batches, resumes after a crash mid-batch, and is idempotent', async () => {
    const plainTargets = new PgTargetRepository(db, { fieldCipher: null });
    const plainSboms = new PgSbomRepository(db, { fieldCipher: null, snapshotEvery: 3 });
    const plainDeltas = new PgInventoryDeltaRepository(db, { fieldCipher: null });
    for (let i = 0; i < 7; i++) await plainTargets.upsert(acme, sampleTarget({ id: `tgt-${i}`, ref: `acme/repo-${i}` }));
    let prev = null;
    for (let v = 0; v < 5; v++) {
      const s = version(v, 'tgt-0');
      await plainSboms.put(acme, s);
      await plainDeltas.put(acme, diffInventory(prev, s));
      prev = s;
    }
    expect(await inventoryPlaintextRemaining(db, T)).toEqual({ targets: 7, sboms: 5, inventory_deltas: 5 });
    expect(await dump('sboms')).toContain('lodash');

    let n = 0;
    await expect(backfillInventoryFields(db, FieldCipher.of(kms), T, { batchSize: 3, beforeRow: () => { if (++n === 5) throw new Error('crash'); } }))
      .rejects.toThrow('crash');
    expect(await inventoryPlaintextRemaining(db, T)).toEqual({ targets: 4, sboms: 5, inventory_deltas: 5 }); // batch 1 kept, batch 2 rolled back

    const res = await backfillInventoryFields(db, FieldCipher.of(kms), T, { batchSize: 3 });
    expect(res).toEqual([
      { table: 'targets', rows: 4, remaining: 0 }, { table: 'sboms', rows: 5, remaining: 0 }, { table: 'inventory_deltas', rows: 5, remaining: 0 },
    ]);
    expect((await backfillInventoryFields(db, FieldCipher.of(kms), T)).map((r) => r.rows)).toEqual([0, 0, 0]);
    const text = [await dump('targets'), await dump('sboms'), await dump('inventory_deltas')].join('\n');
    for (const secret of ['acme/repo', 'lodash', 'internal-acme-lib']) expect(text, secret).not.toContain(secret);

    const targets = new PgTargetRepository(db);
    const sboms = new PgSbomRepository(db, { snapshotEvery: 3 });
    expect((await targets.list(acme)).map((t) => t.ref)).toEqual(Array.from({ length: 7 }, (_, i) => `acme/repo-${i}`));
    expect((await targets.findByRef(acme, 'acme/repo-3')).map((t) => t.id)).toEqual(['tgt-3']);
    for (let v = 0; v < 5; v++) expect(canonicalJson((await sboms.get(acme, `tgt-0-v${v}`))!.components)).toBe(canonicalJson(version(v, 'tgt-0').components));
    expect(await sboms.targetsUsing(acme, [packageKeyString('npm', 'lodash')])).toEqual(['tgt-0']);
    expect((await new PgInventoryDeltaRepository(db).listForTarget(acme, 'tgt-0'))).toHaveLength(5);
    expect(await new PgGitConnectionStore(db).routeByRepository('github', 'acme/repo-6')).toEqual([{ tenantId: T, targetId: 'tgt-6' }]);
  });

  it('re-encrypts after rotation and works after the drop migration (which refuses while plaintext is left)', async () => {
    const targets = new PgTargetRepository(db);
    const sboms = new PgSbomRepository(db, { snapshotEvery: 3 });
    await targets.upsert(acme, sampleTarget());
    for (let v = 0; v < 3; v++) await sboms.put(acme, version(v));
    await kms.rotate(T);
    await sboms.put(acme, version(3));
    const res = await reencryptInventoryFields(db, FieldCipher.of(kms), T);
    expect(res.map((r) => r.rows)).toEqual([1, 3, 0]);
    const versions = (await db.admin((sql) => sql.query<{ v: number }>(`SELECT DISTINCT enc_key_version AS v FROM sboms UNION SELECT DISTINCT enc_key_version FROM targets`))).rows;
    expect(versions).toEqual([{ v: 2 }]);
    const headers = (await db.admin((sql) => sql.query<{ h: string }>(
      `SELECT DISTINCT encode(substring(c from 5 for 4), 'hex') AS h FROM (
         SELECT components_enc AS c FROM sboms UNION ALL SELECT components_delta_enc FROM sboms UNION ALL SELECT ref_enc FROM targets) x
       WHERE c IS NOT NULL`))).rows;
    expect(headers).toEqual([{ h: '00000002' }]);

    // Written by a process with neither field encryption nor a routing key: plaintext ref, no route digest.
    await new PgTargetRepository(db, { fieldCipher: null, routeKey: null }).upsert(acme, sampleTarget({ id: 'tgt-late', ref: 'acme/late' }));
    const drop = await readFile(join(INVENTORY_MIGRATIONS_DIR, 'inventory_0990_drop_plaintext.sql.pending'), 'utf8');
    const apply = () => db.admin(async (sql) => { for (const s of splitSql(drop)) await sql.query(s); });
    await expect(apply()).rejects.toThrow(/plaintext rows left/);
    await backfillInventoryFields(db, FieldCipher.of(kms), T);
    await expect(apply()).rejects.toThrow(/repository routes not keyed/); // WP-121 gate
    expect((await rehashRepoRoutes(db, RepoRouteKey.of(kms), T)).remaining).toBe(0);
    await apply();
    clearColumnCache(db);

    const t2 = new PgTargetRepository(db);
    const s2 = new PgSbomRepository(db, { snapshotEvery: 3 });
    const d2 = new PgInventoryDeltaRepository(db);
    expect((await t2.list(acme)).map((t) => t.ref)).toEqual(['acme/late', 'acme/payments']);
    await s2.put(acme, version(4));
    await d2.put(acme, diffInventory(version(3), version(4)));
    for (let v = 0; v < 5; v++) expect(canonicalJson((await s2.get(acme, `tgt-payments-v${v}`))!.components)).toBe(canonicalJson(version(v).components));
    expect((await d2.listForTarget(acme, 'tgt-payments'))[0]!.toRevision).toBe('rev-4');
    // The plain-name git_repo_route is gone; routing goes through the keyed digest only.
    const fn = (await db.admin((sql) => sql.query<{ f: string | null }>(`SELECT to_regprocedure('git_repo_route(text,text,text)')::text AS f`))).rows;
    expect(fn).toEqual([{ f: null }]);
    expect(await new PgGitConnectionStore(db).routeByRepository('github', 'acme/late')).toEqual([{ tenantId: T, targetId: 'tgt-late' }]);
    // Integrator (WP-119 out-of-scope finding 2): the router's grant is re-applied at start-up and must still work.
    await expect(ensureRepoRouteAccess(db)).resolves.toBe(true);
    await expect(new PgTargetRepository(db, { fieldCipher: null }).list(acme)).rejects.toThrow(/configure a KMS/);
  });
});
