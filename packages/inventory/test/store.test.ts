import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { TenantIsolationError } from '@cvecatcher/contracts';
import { T, sampleAsset, sampleSbom, sampleTarget, tenantContext } from '@cvecatcher/contracts/fakes';
import { createPgliteDb, migrate, type Db } from '@cvecatcher/platform-core';
import { INVENTORY_MIGRATIONS_DIR, PgSbomRepository, PgTargetRepository } from '../src/store.js';

let db: Db;
let targets: PgTargetRepository;
let sboms: PgSbomRepository;
const acme = tenantContext(T);
const other = tenantContext('t-other');

beforeAll(async () => {
  db = await createPgliteDb();
  expect(await migrate(db, [INVENTORY_MIGRATIONS_DIR])).toEqual(['inventory_0100_inventory.sql', 'inventory_0200_deltas.sql', 'inventory_0300_package_keys.sql', 'inventory_0301_sbom_meta.sql', 'inventory_0302_target_vendored_scan.sql', 'inventory_0400_sbom_history_deltas.sql', 'inventory_0401_toast_lz4.sql', 'inventory_0500_target_git_host.sql', 'inventory_0600_target_active.sql', 'inventory_0700_repo_route_access.sql', 'inventory_0900_field_encryption.sql', 'inventory_0920_keyed_route.sql', 'inventory_1000_scan_state.sql', 'inventory_1100_target_private.sql']);
  targets = new PgTargetRepository(db);
  sboms = new PgSbomRepository(db);
});
afterAll(async () => { await db.close(); });

describe('migration', () => {
  it('enables FORCE row level security on both tables', async () => {
    const { rows } = await db.admin((sql) =>
      sql.query<{ relname: string; relrowsecurity: boolean; relforcerowsecurity: boolean }>(
        `SELECT relname, relrowsecurity, relforcerowsecurity FROM pg_class WHERE relname IN ('targets', 'sboms') ORDER BY relname`,
      ),
    );
    expect(rows).toEqual([
      { relname: 'sboms', relrowsecurity: true, relforcerowsecurity: true },
      { relname: 'targets', relrowsecurity: true, relforcerowsecurity: true },
    ]);
  });
});

describe('PgTargetRepository', () => {
  it('stores visibility; an upsert without it keeps the stored value; absent = unknown (contracts v0.13)', async () => {
    const t = { id: 'tgt-vis', tenantId: T, kind: 'repo' as const, ref: 'acme/vis', internetFacing: false, environment: 'prod' as const };
    await targets.upsert(acme, t);
    expect((await targets.get(acme, 'tgt-vis'))?.private).toBeUndefined();
    await targets.upsert(acme, { ...t, private: false });
    expect((await targets.get(acme, 'tgt-vis'))?.private).toBe(false);
    await targets.upsert(acme, t); // e.g. a settings update: visibility kept
    expect((await targets.get(acme, 'tgt-vis'))?.private).toBe(false);
    await targets.upsert(acme, { ...t, private: true }); // privatized
    expect((await targets.get(acme, 'tgt-vis'))?.private).toBe(true);
    await targets.deactivate(acme, 'tgt-vis');
  });

  it('deactivate hides a target from list() but keeps it for get(); re-adding with active: true reactivates (contracts v0.9)', async () => {
    const t = { id: 'tgt-gone', tenantId: T, kind: 'repo' as const, ref: 'acme/gone', internetFacing: false, environment: 'prod' as const };
    await targets.upsert(acme, t);
    await targets.deactivate(acme, 'tgt-gone');
    expect((await targets.list(acme)).map((x) => x.id)).not.toContain('tgt-gone');
    expect((await targets.get(acme, 'tgt-gone'))?.active).toBe(false);
    await targets.upsert(acme, t); // a plain upsert (e.g. a rescan) keeps it inactive
    expect((await targets.get(acme, 'tgt-gone'))?.active).toBe(false);
    await targets.upsert(acme, { ...t, active: true });
    expect((await targets.list(acme)).map((x) => x.id)).toContain('tgt-gone');
    expect((await targets.get(acme, 'tgt-gone'))?.active).toBeUndefined();
    await targets.deactivate(acme, 'tgt-gone'); // the shared database: later tests list only their own targets
  });

  it('upserts, gets and lists targets sorted by id', async () => {
    await targets.upsert(acme, sampleTarget({ id: 'tgt-z', ref: 'acme/z' }));
    await targets.upsert(acme, sampleTarget());
    await targets.upsert(acme, sampleTarget({ id: 'tgt-img', kind: 'image', ref: 'ghcr.io/acme/payments:1', defaultBranch: undefined, internetFacing: false, environment: 'staging' }));
    expect(await targets.get(acme, 'tgt-payments')).toEqual(sampleTarget());
    expect(await targets.get(acme, 'tgt-img')).toEqual({ id: 'tgt-img', tenantId: T, kind: 'image', ref: 'ghcr.io/acme/payments:1', internetFacing: false, environment: 'staging' });
    expect((await targets.list(acme)).map((t) => t.id)).toEqual(['tgt-img', 'tgt-payments', 'tgt-z']);

    await targets.upsert(acme, sampleTarget({ internetFacing: false, environment: 'dev' }));
    expect(await targets.get(acme, 'tgt-payments')).toMatchObject({ internetFacing: false, environment: 'dev' });
    await targets.upsert(acme, sampleTarget());
  });

  it('isolates tenants', async () => {
    expect(await targets.list(other)).toEqual([]);
    expect(await targets.get(other, 'tgt-payments')).toBeNull();
    await expect(targets.upsert(other, sampleTarget())).rejects.toThrow(TenantIsolationError);
    // Even bypassing the repository guard, RLS rejects a cross-tenant write.
    await expect(db.withTenant('t-other', (sql) => sql.query(`INSERT INTO targets (tenant_id, id, kind, ref, environment) VALUES ($1, 'x', 'repo', 'r', 'prod')`, [T]))).rejects.toThrow(/row-level security/);
  });
});

describe('PgSbomRepository', () => {
  const lodash = sampleAsset('lodash', '4.17.20');
  const express = sampleAsset('express', '4.18.2', 'npm', { location: { targetId: 'tgt-payments', manifestPath: 'package.json', direct: false } });
  const at = (h: number) => `2026-11-${String(10 + h).padStart(2, '0')}T08:00:00.000Z`;

  it('round-trips an SBOM exactly and returns the latest per target', async () => {
    expect(await sboms.latest(acme, 'tgt-payments')).toBeNull();
    const s1 = sampleSbom([lodash, express], { id: 'sbom-1', generatedAt: at(1) });
    const s2 = sampleSbom([lodash], { id: 'sbom-2', generatedAt: at(2) });
    await sboms.put(acme, s2);
    await sboms.put(acme, s1);
    await sboms.put(acme, s1); // idempotent
    expect(await sboms.latest(acme, 'tgt-payments')).toEqual(s2);
    expect(await sboms.get(acme, 'sbom-1')).toEqual(s1);
    expect(await sboms.get(acme, 'missing')).toBeNull();
  });

  it('isolates tenants', async () => {
    expect(await sboms.latest(other, 'tgt-payments')).toBeNull();
    expect(await sboms.get(other, 'sbom-1')).toBeNull();
    await expect(sboms.put(other, sampleSbom([lodash], { id: 'x' }))).rejects.toThrow(TenantIsolationError);
    expect(await sboms.prune(other, 0)).toBe(0);
    expect(await sboms.get(acme, 'sbom-1')).not.toBeNull();
  });

  it('rejects SBOMs for unknown targets', async () => {
    await expect(sboms.put(acme, sampleSbom([], { id: 'orphan', targetId: 'tgt-nope' }))).rejects.toThrow(/foreign key/);
  });

  it('prune keeps the newest N per target', async () => {
    for (let i = 3; i <= 6; i++) await sboms.put(acme, sampleSbom([lodash], { id: `sbom-${i}`, generatedAt: at(i) }));
    await sboms.put(acme, sampleSbom([], { id: 'img-1', targetId: 'tgt-img', generatedAt: at(1) }));
    await sboms.put(acme, sampleSbom([], { id: 'img-2', targetId: 'tgt-img', generatedAt: at(2) }));

    expect(await sboms.prune(acme, 3)).toBe(3); // payments: 6 -> 3, img: 2 -> 2
    const ids = (await db.withTenant(T, (sql) => sql.query<{ id: string }>(`SELECT id FROM sboms ORDER BY id`))).rows.map((r) => r.id);
    expect(ids).toEqual(['img-1', 'img-2', 'sbom-4', 'sbom-5', 'sbom-6']);
    expect((await sboms.latest(acme, 'tgt-payments'))?.id).toBe('sbom-6');
    expect(await sboms.prune(acme, 3)).toBe(0);
    await expect(sboms.prune(acme, -1)).rejects.toThrow(RangeError);
  });

  it('breaks generatedAt ties by id, deterministically', async () => {
    await targets.upsert(acme, sampleTarget({ id: 'tgt-tie', ref: 'acme/tie' }));
    await sboms.put(acme, sampleSbom([], { id: 'b', targetId: 'tgt-tie', generatedAt: at(1) }));
    await sboms.put(acme, sampleSbom([], { id: 'a', targetId: 'tgt-tie', generatedAt: at(1) }));
    expect((await sboms.latest(acme, 'tgt-tie'))?.id).toBe('b');
    expect(await sboms.prune(acme, 1)).toBe(4); // tie: 1, payments: 3 -> 1, img: 2 -> 1
    expect((await sboms.latest(acme, 'tgt-payments'))?.id).toBe('sbom-6');
    expect((await sboms.latest(acme, 'tgt-img'))?.id).toBe('img-2');
    expect((await sboms.get(acme, 'a'))).toBeNull();
  });
});

describe('PgSbomRepository keeps coverage gaps and the dependency fingerprint (F1, WP-73)', () => {
  it('round-trips coverageGaps, gaps and dependencyFingerprint', async () => {
    const repo = new PgSbomRepository(db);
    const ctx = tenantContext(T);
    await new PgTargetRepository(db).upsert(ctx, sampleTarget({ id: 'tgt-meta' }));
    const sbom = {
      id: 'sbom-meta', tenantId: T, targetId: 'tgt-meta', format: 'cyclonedx-1.6' as const, generatedAt: '2026-11-29T00:00:00.000Z',
      generator: { name: 'cvecatcher-readers', version: '1' }, sourceRevision: 'abcdef1', components: [],
      coverageGaps: ['Cargo.lock: 1 crates from git have no crates.io release and were not checked (x11-clipboard)'],
      gaps: [{ kind: 'not-inventoried' as const, path: 'Cargo.lock', count: 1, detail: 'Cargo.lock: 1 crates from git have no crates.io release and were not checked (x11-clipboard)' }],
      dependencyFingerprint: 'f'.repeat(64),
    };
    await repo.put(ctx, sbom);
    expect(await repo.get(ctx, 'sbom-meta')).toEqual(sbom);
    expect((await repo.latest(ctx, 'tgt-meta'))?.dependencyFingerprint).toBe('f'.repeat(64));
  });
});

describe('PgTargetRepository: vendored scan opt-in', () => {
  it('round-trips vendoredScan and defaults to off', async () => {
    const targets = new PgTargetRepository(db);
    await targets.upsert(acme, sampleTarget({ id: 'tgt-vendored', vendoredScan: true }));
    await targets.upsert(acme, sampleTarget({ id: 'tgt-plain' }));
    expect((await targets.get(acme, 'tgt-vendored'))?.vendoredScan).toBe(true);
    expect((await targets.get(acme, 'tgt-plain'))?.vendoredScan).toBeUndefined();
  });
});
