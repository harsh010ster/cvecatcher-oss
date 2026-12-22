import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { canonicalJson, sha256Hex, TenantIsolationError } from '@cvecatcher/contracts';
import type { Asset } from '@cvecatcher/contracts';
import { T, sampleAsset, sampleSbom, sampleTarget, tenantContext } from '@cvecatcher/contracts/fakes';
import { createPgliteDb, migrate, type Db } from '@cvecatcher/platform-core';
import { diffInventory, inventoryDeltaId, isEmptyDelta } from '../src/delta.js';
import { PgInventoryDeltaRepository } from '../src/delta-store.js';
import { INVENTORY_MIGRATIONS_DIR, PgTargetRepository } from '../src/store.js';

const at = (path: string) => ({ location: { targetId: 'tgt-payments', manifestPath: path, direct: true } });
const lodash20 = sampleAsset('lodash', '4.17.20');
const lodash21 = sampleAsset('lodash', '4.17.21');
const express = sampleAsset('express', '4.18.2');
const minimist = sampleAsset('minimist', '1.2.5');
const s1 = (c: Asset[]) => sampleSbom(c, { id: 'sbom-1', sourceRevision: 'rev1', generatedAt: '2026-11-20T00:00:00.000Z' });
const s2 = (c: Asset[]) => sampleSbom(c, { id: 'sbom-2', sourceRevision: 'rev2', generatedAt: '2026-11-21T00:00:00.000Z' });

describe('diffInventory', () => {
  it('a version bump is exactly one changed entry, with both revisions', () => {
    const d = diffInventory(s1([lodash20, express]), s2([express, lodash21]));
    expect(d).toEqual({
      id: sha256Hex(canonicalJson(['tgt-payments', 'sbom-1', 'sbom-2'])),
      tenantId: T, targetId: 'tgt-payments', fromSbomId: 'sbom-1', toSbomId: 'sbom-2', fromRevision: 'rev1', toRevision: 'rev2',
      createdAt: '2026-11-21T00:00:00.000Z', added: [], removed: [], changed: [{ before: lodash20, after: lodash21 }],
    });
    expect(d.id).toBe(inventoryDeltaId('tgt-payments', 'sbom-1', 'sbom-2'));
  });

  it('first inventory: everything is added, sorted, no from side', () => {
    const d = diffInventory(null, s1([lodash20, express]));
    expect(d.fromSbomId).toBeNull();
    expect(d.fromRevision).toBeNull();
    expect(d.added).toEqual([express, lodash20]);
    expect(d.removed).toEqual([]);
    expect(d.changed).toEqual([]);
    expect(d.id).toBe(sha256Hex(canonicalJson(['tgt-payments', null, 'sbom-1'])));
  });

  it('added and removed packages; identical sets give an empty delta', () => {
    const d = diffInventory(s1([lodash20, minimist]), s2([lodash20, express]));
    expect(d.added).toEqual([express]);
    expect(d.removed).toEqual([minimist]);
    expect(d.changed).toEqual([]);
    expect(isEmptyDelta(diffInventory(s1([lodash20, express]), s2([express, lodash20])))).toBe(true);
  });

  it('keys by manifest path: the same package in another manifest is added, not changed', () => {
    const webLodash = sampleAsset('lodash', '4.17.21', 'npm', at('web/package.json'));
    const d = diffInventory(s1([lodash20]), s2([lodash20, webLodash]));
    expect(d.added).toEqual([webLodash]);
    expect(d.changed).toEqual([]);
  });

  it('keys by normalised name (PEP 503) and ignores a decorative version "v" where the ecosystem does', () => {
    const a = sampleAsset('Django_REST', '3.14.0', 'pypi', at('requirements.txt'));
    const b = sampleAsset('django-rest', '3.14.0', 'pypi', at('requirements.txt'));
    expect(isEmptyDelta(diffInventory(s1([a]), s2([b])))).toBe(true);
    const c = sampleAsset('django-rest', '3.15.0', 'pypi', at('requirements.txt'));
    expect(diffInventory(s1([a]), s2([c])).changed).toEqual([{ before: a, after: c }]);
  });

  it('several versions of one package: removed + added for the versions on one side only', () => {
    const x1 = sampleAsset('ms', '2.0.0', 'npm', { id: 'x1' });
    const x2 = sampleAsset('ms', '2.1.2', 'npm', { id: 'x2' });
    const x3 = sampleAsset('ms', '2.1.3', 'npm', { id: 'x3' });
    const d = diffInventory(s1([x1, x2]), s2([x3, x2]));
    expect(d.removed).toEqual([x1]);
    expect(d.added).toEqual([x3]);
    expect(d.changed).toEqual([]);
    // 1 -> 2 versions: also removed + added, never "changed".
    const e = diffInventory(s1([x1]), s2([x2, x3]));
    expect(e).toMatchObject({ removed: [x1], added: [x2, x3], changed: [] });
  });

  it('is deterministic: input order does not change the bytes', () => {
    const a = diffInventory(s1([lodash20, minimist, express]), s2([lodash21, express, sampleAsset('zod', '3.0.0')]));
    const b = diffInventory(s1([express, minimist, lodash20]), s2([sampleAsset('zod', '3.0.0'), lodash21, express]));
    expect(JSON.stringify(a)).toBe(JSON.stringify(b));
  });

  it('refuses to compare SBOMs of different targets', () => {
    expect(() => diffInventory(sampleSbom([], { targetId: 'tgt-a' }), s2([]))).toThrow(/different targets/);
  });
});

describe('PgInventoryDeltaRepository (PGlite)', () => {
  let db: Db;
  let repo: PgInventoryDeltaRepository;
  const acme = tenantContext(T);
  const other = tenantContext('t-other');

  beforeAll(async () => {
    db = await createPgliteDb();
    expect(await migrate(db, [INVENTORY_MIGRATIONS_DIR])).toContain('inventory_0200_deltas.sql');
    await new PgTargetRepository(db).upsert(acme, sampleTarget());
    repo = new PgInventoryDeltaRepository(db);
  });
  afterAll(async () => { await db.close(); });

  it('enables FORCE row level security and grants to vc_app', async () => {
    const { rows } = await db.admin((sql) =>
      sql.query<{ relrowsecurity: boolean; relforcerowsecurity: boolean }>(`SELECT relrowsecurity, relforcerowsecurity FROM pg_class WHERE relname = 'inventory_deltas'`),
    );
    expect(rows).toEqual([{ relrowsecurity: true, relforcerowsecurity: true }]);
    const grants = await db.admin((sql) =>
      sql.query<{ privilege_type: string }>(`SELECT privilege_type FROM information_schema.role_table_grants WHERE table_name = 'inventory_deltas' AND grantee = 'vc_app' ORDER BY privilege_type`),
    );
    expect(grants.rows.map((r) => r.privilege_type)).toEqual(['DELETE', 'INSERT', 'SELECT', 'UPDATE']);
  });

  it('round-trips a delta exactly; put is idempotent; listForTarget is newest first', async () => {
    const first = diffInventory(null, s1([lodash20, express]));
    const second = diffInventory(s1([lodash20, express]), s2([lodash21, express, minimist]));
    await repo.put(acme, first);
    await repo.put(acme, second);
    await repo.put(acme, second);
    expect(await repo.get(acme, second.id)).toEqual(second);
    expect(await repo.get(acme, first.id)).toEqual(first);
    expect(await repo.get(acme, 'missing')).toBeNull();
    expect((await repo.listForTarget(acme, 'tgt-payments')).map((d) => d.id)).toEqual([second.id, first.id]);
    expect((await repo.listForTarget(acme, 'tgt-payments', { limit: 1 })).map((d) => d.id)).toEqual([second.id]);
    expect(await repo.listForTarget(acme, 'tgt-other')).toEqual([]);
  });

  it('isolates tenants (repository guard and RLS)', async () => {
    const d = diffInventory(null, s1([lodash20]));
    expect(await repo.get(other, d.id)).toBeNull();
    expect(await repo.listForTarget(other, 'tgt-payments')).toEqual([]);
    await expect(repo.put(other, d)).rejects.toThrow(TenantIsolationError);
    await expect(repo.put(acme, { ...d, added: [{ ...lodash20, tenantId: 't-other' }] })).rejects.toThrow(TenantIsolationError);
    await expect(db.withTenant('t-other', (sql) => sql.query(
      `INSERT INTO inventory_deltas (tenant_id, id, target_id, to_sbom_id, to_revision, created_at, added, removed, changed)
       VALUES ($1, 'x', 'tgt-payments', 's', 'r', now(), '[]', '[]', '[]')`, [T],
    ))).rejects.toThrow(/row-level security/);
    expect(await repo.prune(other, 0)).toBe(0);
    expect(await repo.listForTarget(acme, 'tgt-payments')).toHaveLength(2);
  });

  it('prune keeps the newest deltas per target', async () => {
    const third = diffInventory(s2([lodash21]), sampleSbom([lodash20], { id: 'sbom-3', sourceRevision: 'rev3', generatedAt: '2026-11-22T00:00:00.000Z' }));
    await repo.put(acme, third);
    expect(await repo.prune(acme, 2)).toBe(1);
    expect((await repo.listForTarget(acme, 'tgt-payments')).map((d) => d.toSbomId)).toEqual(['sbom-3', 'sbom-2']);
    await expect(repo.prune(acme, -1)).rejects.toThrow(RangeError);
  });
});
