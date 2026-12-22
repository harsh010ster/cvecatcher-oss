/**
 * PgInventoryDeltaRepository after WP-82: the JSONB columns may now be lz4-compressed (inventory_0401, a no-op on
 * PGlite); behaviour is unchanged, and deltas keep pointing at SBOM ids that stay readable when stored as reverse deltas.
 */
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { TenantIsolationError, canonicalJson } from '@cvecatcher/contracts';
import { T, sampleAsset, sampleSbom, sampleTarget, tenantContext } from '@cvecatcher/contracts/fakes';
import { createPgliteDb, migrate, type Db } from '@cvecatcher/platform-core';
import { diffInventory } from '../src/delta.js';
import { PgInventoryDeltaRepository } from '../src/delta-store.js';
import { INVENTORY_MIGRATIONS_DIR, PgSbomRepository, PgTargetRepository } from '../src/store.js';

const acme = tenantContext(T);
let db: Db;
let deltas: PgInventoryDeltaRepository;
let sboms: PgSbomRepository;

beforeAll(async () => {
  db = await createPgliteDb();
  await migrate(db, [INVENTORY_MIGRATIONS_DIR]);
  await new PgTargetRepository(db).upsert(acme, sampleTarget({ id: 'tgt-d', ref: 'acme/d' }));
  deltas = new PgInventoryDeltaRepository(db);
  sboms = new PgSbomRepository(db, { snapshotEvery: 3 });
});
afterAll(async () => { await db.close(); });

const loc = { targetId: 'tgt-d', manifestPath: 'package.json', direct: true };
const at = (v: number) => new Date(Date.UTC(2026, 10, 1) + v * 3_600_000).toISOString();

describe('PgInventoryDeltaRepository with SBOM history as reverse deltas', () => {
  it('stores the delta of each version; both SBOMs of every delta read back exactly', async () => {
    const versions = Array.from({ length: 6 }, (_, v) =>
      sampleSbom([sampleAsset('lodash', `4.17.${20 + v}`, 'npm', { location: loc }), sampleAsset('express', '4.18.2', 'npm', { location: loc }), ...(v % 2 ? [sampleAsset('debug', '4.3.4', 'npm', { location: loc })] : [])],
        { id: `d-v${v}`, targetId: 'tgt-d', generatedAt: at(v), sourceRevision: `rev-${v}` }));
    let prev = null;
    for (const s of versions) {
      await sboms.put(acme, s);
      const d = diffInventory(prev, s);
      await deltas.put(acme, d);
      await deltas.put(acme, d); // idempotent
      prev = s;
    }
    const listed = await deltas.listForTarget(acme, 'tgt-d');
    expect(listed.map((d) => d.toSbomId)).toEqual(['d-v5', 'd-v4', 'd-v3', 'd-v2', 'd-v1', 'd-v0']);
    expect((await deltas.listForTarget(acme, 'tgt-d', { limit: 2 })).length).toBe(2);
    for (const d of listed) {
      expect(await deltas.get(acme, d.id)).toEqual(d);
      const from = d.fromSbomId ? await sboms.get(acme, d.fromSbomId) : null;
      const to = await sboms.get(acme, d.toSbomId);
      expect(canonicalJson(diffInventory(from, to!))).toBe(canonicalJson(d));
    }
    const { rows } = await db.admin((sql) => sql.query<{ n: number }>(`SELECT count(*)::int AS n FROM sboms WHERE components IS NULL`));
    expect(rows[0]!.n).toBeGreaterThan(0); // some of those SBOMs were rebuilt from reverse deltas

    expect(await deltas.prune(acme, 2)).toBe(4);
    expect(await sboms.prune(acme, 2)).toBe(4);
    for (const d of await deltas.listForTarget(acme, 'tgt-d')) expect(await sboms.get(acme, d.toSbomId)).not.toBeNull();
  });

  it('isolates tenants', async () => {
    const other = tenantContext('t-other');
    expect(await deltas.listForTarget(other, 'tgt-d')).toEqual([]);
    const d = diffInventory(null, sampleSbom([], { id: 'x', targetId: 'tgt-d' }));
    await expect(deltas.put(other, d)).rejects.toThrow(TenantIsolationError);
  });
});
