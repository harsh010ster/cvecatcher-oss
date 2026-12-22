/**
 * SBOM history as latest + reverse deltas. Every version reads back exactly what was put (canonicalJson), the
 * latest is always stored in full, chains are bounded by K, pruning keeps chains consistent, rows from before the
 * migration keep working, and the layout is deterministic.
 */
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { canonicalJson } from '@cvecatcher/contracts';
import type { Asset, Sbom } from '@cvecatcher/contracts';
import { T, sampleAsset, sampleSbom, sampleTarget, tenantContext } from '@cvecatcher/contracts/fakes';
import { createPgliteDb, migrate, type Db } from '@cvecatcher/platform-core';
import {
  DEFAULT_SBOM_SNAPSHOT_EVERY, INVENTORY_MIGRATIONS_DIR, PgSbomRepository, PgTargetRepository, applyReverseDelta, encodeReverseDelta,
} from '../src/store.js';
import { prng } from './store-bench.js';

const acme = tenantContext(T);
const other = tenantContext('t-other');
let db: Db;

async function freshDb(): Promise<Db> {
  const d = await createPgliteDb();
  await migrate(d, [INVENTORY_MIGRATIONS_DIR]);
  const targets = new PgTargetRepository(d);
  for (const id of ['tgt-a', 'tgt-b']) await targets.upsert(acme, sampleTarget({ id, ref: `acme/${id}` }));
  return d;
}

beforeEach(async () => { db = await freshDb(); });
afterEach(async () => { await db.close(); });

const at = (v: number) => new Date(Date.UTC(2026, 10, 1) + v * 3_600_000).toISOString();

function asset(targetId: string, n: number, version: string, extra: Partial<Asset> = {}): Asset {
  return sampleAsset(`pkg-${n}`, version, 'npm', { location: { targetId, manifestPath: n % 3 ? 'package-lock.json' : 'web/package-lock.json', direct: n % 4 === 0 }, ...extra });
}

/** `count` versions of one target, each with a few random changes: bumps, adds, removes, moves and field edits. */
function history(targetId: string, count: number, seed: number, size = 40): Sbom[] {
  const rnd = prng(seed);
  const pick = (n: number) => Math.floor(rnd() * n);
  let comps = Array.from({ length: size }, (_, i) => asset(targetId, i, `1.0.${i}`));
  let next = size;
  const out: Sbom[] = [];
  for (let v = 0; v < count; v++) {
    if (v > 0) {
      comps = [...comps];
      const changes = 1 + pick(4);
      for (let c = 0; c < changes; c++) {
        const op = pick(5);
        if (op === 0 && comps.length) { const i = pick(comps.length); comps[i] = { ...comps[i]!, version: `${comps[i]!.version}-${v}` }; }
        else if (op === 1) comps.splice(pick(comps.length + 1), 0, asset(targetId, next++, '0.0.1'));
        else if (op === 2 && comps.length > 1) comps.splice(pick(comps.length), 1);
        else if (op === 3 && comps.length > 1) { const [m] = comps.splice(pick(comps.length), 1); comps.splice(pick(comps.length + 1), 0, m!); }
        else if (comps.length) { const i = pick(comps.length); comps[i] = { ...comps[i]!, cpe: `cpe:2.3:a:acme:pkg:${v}:*:*:*:*:*:*:*` }; }
      }
    }
    out.push(sampleSbom(comps, { id: `${targetId}-v${String(v).padStart(2, '0')}`, targetId, generatedAt: at(v), sourceRevision: `rev-${v}` }));
  }
  return out;
}

interface Shape { id: string; full: boolean; base: string | null; seq: number | null; keys: number }
async function shape(d: Db, targetId: string): Promise<Shape[]> {
  const { rows } = await d.admin((sql) =>
    sql.query<Shape>(
      `SELECT id, components IS NOT NULL AS full, base_sbom_id AS base, delta_seq AS seq, coalesce(cardinality(package_keys), -1) AS keys
       FROM sboms WHERE target_id = $1 ORDER BY generated_at, id COLLATE "C"`,
      [targetId],
    ),
  );
  return rows;
}

async function expectAllEqual(repo: PgSbomRepository, sboms: readonly Sbom[]): Promise<void> {
  for (const s of sboms) {
    const got = await repo.get(acme, s.id);
    expect(got, s.id).not.toBeNull();
    expect(canonicalJson(got), s.id).toBe(canonicalJson(s));
  }
}

describe('reverse delta codec', () => {
  const a = (n: number, v = '1') => asset('tgt-a', n, v);

  it('round-trips edits, moves, duplicates and empty lists exactly, in order', () => {
    const base = [a(1), a(2), a(3), a(4), a(5)];
    const cases: Asset[][] = [
      [], base, [a(1), a(3), a(4), a(5)], [a(9), ...base, a(8)], [a(5), a(4), a(3), a(2), a(1)], [a(2), a(2), a(2)],
      [a(1), a(2, '2'), a(3), a(4), a(5)], [a(7), a(8)],
    ];
    for (const target of cases) expect(canonicalJson(applyReverseDelta(base, encodeReverseDelta(base, target)))).toBe(canonicalJson(target));
    expect(applyReverseDelta([], encodeReverseDelta([], base))).toEqual(base);
  });

  it('copies unchanged runs and spells out only what changed', () => {
    const base = Array.from({ length: 100 }, (_, i) => a(i));
    const target = [...base];
    target[50] = a(50, '2');
    target.splice(80, 1);
    expect(encodeReverseDelta(base, target)).toEqual([{ c: [0, 50] }, { a: [a(50, '2')] }, { c: [51, 29] }, { c: [81, 19] }]);
  });

  it('rejects a script that does not fit its base', () => {
    expect(() => applyReverseDelta([a(1)], [{ c: [0, 2] }])).toThrow(/does not fit/);
    expect(() => applyReverseDelta([a(1)], [{ c: [-1, 1] }])).toThrow(/does not fit/);
  });
});

describe('PgSbomRepository: latest + reverse deltas', () => {
  it('round-trips 20 versions with random small changes; latest is full, chains are bounded by K', async () => {
    const repo = new PgSbomRepository(db);
    const versions = history('tgt-a', 20, 7);
    for (const s of versions) await repo.put(acme, s);

    await expectAllEqual(repo, versions);
    expect(canonicalJson(await repo.latest(acme, 'tgt-a'))).toBe(canonicalJson(versions.at(-1)));

    const rows = await shape(db, 'tgt-a');
    expect(rows.at(-1)).toMatchObject({ id: 'tgt-a-v19', full: true, base: null });
    // Oldest to newest: 9 deltas then a snapshot, 9 deltas, a snapshot (v19 = latest), with K = 10.
    expect(DEFAULT_SBOM_SNAPSHOT_EVERY).toBe(10);
    expect(rows.map((r) => (r.full ? 'F' : String(r.seq))).join(' ')).toBe('1 2 3 4 5 6 7 8 9 F 1 2 3 4 5 6 7 8 9 F');
    for (const [i, r] of rows.entries()) if (!r.full) expect(r.base).toBe(rows[i + 1]!.id); // each delta against the next version
    expect(rows.filter((r) => !r.full).every((r) => r.keys === 0)).toBe(true); // only full rows carry index keys
  });

  it('honours a configurable K, and K = 1 keeps every version in full (the layout before WP-82)', async () => {
    const versions = history('tgt-a', 12, 11);
    const k3 = new PgSbomRepository(db, { snapshotEvery: 3 });
    for (const s of versions) await k3.put(acme, s);
    expect((await shape(db, 'tgt-a')).map((r) => (r.full ? 'F' : String(r.seq))).join(' ')).toBe('1 2 F 1 2 F 1 2 F 1 2 F');
    await expectAllEqual(k3, versions);

    const k1 = new PgSbomRepository(db, { snapshotEvery: 1 });
    const b = history('tgt-b', 5, 12);
    for (const s of b) await k1.put(acme, s);
    expect((await shape(db, 'tgt-b')).every((r) => r.full)).toBe(true);
    await expectAllEqual(k1, b);

    expect(() => new PgSbomRepository(db, { snapshotEvery: 0 })).toThrow(RangeError);
    expect(() => new PgSbomRepository(db, { snapshotEvery: 2.5 })).toThrow(RangeError);
  });

  it('prune in the middle of a chain keeps every remaining version readable', async () => {
    const repo = new PgSbomRepository(db);
    const versions = history('tgt-a', 20, 21);
    for (const s of versions) await repo.put(acme, s);
    expect(await repo.prune(acme, 13)).toBe(7); // drops v00..v06: the middle of the first chain
    const rows = await shape(db, 'tgt-a');
    expect(rows[0]).toMatchObject({ id: 'tgt-a-v07', full: false, seq: 8 });
    await expectAllEqual(repo, versions.slice(7));
    for (const s of versions.slice(0, 7)) expect(await repo.get(acme, s.id)).toBeNull();

    expect(await repo.prune(acme, 3)).toBe(10);
    await expectAllEqual(repo, versions.slice(17));
    expect(await repo.prune(acme, 0)).toBe(3);
    expect(await repo.latest(acme, 'tgt-a')).toBeNull();
  });

  it('prune materialises a kept version whose base is pruned (unusual history), and the FK guards the chain', async () => {
    const repo = new PgSbomRepository(db, { snapshotEvery: 1 });
    const versions = history('tgt-a', 3, 31);
    for (const s of versions) await repo.put(acme, s);
    // Hand-made: v01 as a delta against the OLDER v00 (put never writes this, but prune must not lose v01).
    await db.admin((sql) =>
      sql.query(`UPDATE sboms SET components = NULL, components_delta = $2::jsonb, base_sbom_id = 'tgt-a-v00', delta_seq = 1 WHERE id = $1`,
        ['tgt-a-v01', JSON.stringify(encodeReverseDelta(versions[0]!.components, versions[1]!.components))]),
    );
    await expectAllEqual(repo, versions);
    await expect(db.admin((sql) => sql.query(`DELETE FROM sboms WHERE id = 'tgt-a-v00'`))).rejects.toThrow(/foreign key/);

    expect(await repo.prune(acme, 2)).toBe(1);
    expect((await shape(db, 'tgt-a')).map((r) => [r.id, r.full])).toEqual([['tgt-a-v01', true], ['tgt-a-v02', true]]);
    await expectAllEqual(repo, versions.slice(1));
  });

  it('concurrent puts on two targets keep both histories exact', async () => {
    const repo = new PgSbomRepository(db, { snapshotEvery: 4 });
    const a = history('tgt-a', 9, 41), b = history('tgt-b', 9, 42);
    for (let v = 0; v < 9; v++) await Promise.all([repo.put(acme, a[v]!), repo.put(acme, b[v]!), repo.put(acme, a[v]!)]);
    await expectAllEqual(repo, [...a, ...b]);
    for (const t of ['tgt-a', 'tgt-b']) {
      const rows = await shape(db, t);
      expect(rows.map((r) => (r.full ? 'F' : String(r.seq))).join(' ')).toBe('1 2 3 F 1 2 3 F F');
    }
  });

  it('is deterministic: the same puts give byte-identical stored rows', async () => {
    const dump = async (d: Db) => (await d.admin((sql) =>
      sql.query<Record<string, unknown>>(
        `SELECT id, base_sbom_id, delta_seq, components::text AS c, components_delta::text AS d, package_keys, component_hash FROM sboms ORDER BY id COLLATE "C"`,
      ))).rows;
    const versions = [...history('tgt-a', 15, 51), ...history('tgt-b', 15, 52)];
    const other = await freshDb();
    try {
      for (const s of versions) await new PgSbomRepository(db).put(acme, s);
      for (const s of versions) await new PgSbomRepository(other).put(acme, s);
      expect(canonicalJson(await dump(other))).toBe(canonicalJson(await dump(db)));
    } finally {
      await other.close();
    }
  });

  it('stores an older version arriving late in full and leaves the chain alone', async () => {
    const repo = new PgSbomRepository(db);
    const versions = history('tgt-a', 6, 61);
    for (const s of [...versions.slice(0, 2), ...versions.slice(3)]) await repo.put(acme, s);
    await repo.put(acme, versions[2]!);
    await repo.put(acme, versions[2]!); // idempotent
    expect((await shape(db, 'tgt-a')).find((r) => r.id === 'tgt-a-v02')).toMatchObject({ full: true });
    expect((await repo.latest(acme, 'tgt-a'))?.id).toBe('tgt-a-v05');
    await expectAllEqual(repo, versions);
  });

  it('keeps rows stored before the migration (full) readable and starts deltas from the next put', async () => {
    const versions = history('tgt-a', 6, 71);
    const legacy = new PgSbomRepository(db, { snapshotEvery: 1 }); // writes exactly the pre-WP-82 rows
    for (const s of versions.slice(0, 5)) await legacy.put(acme, s);
    await db.admin((sql) => sql.query(`UPDATE sboms SET package_keys = NULL`)); // and from before inventory_0300

    const repo = new PgSbomRepository(db);
    await expectAllEqual(repo, versions.slice(0, 5));
    await repo.put(acme, versions[5]!);
    expect((await shape(db, 'tgt-a')).map((r) => (r.full ? 'F' : String(r.seq))).join(' ')).toBe('F F F F 1 F');
    await expectAllEqual(repo, versions);
    expect(await repo.targetsUsing(acme, [`npm:${versions[5]!.components[0]!.name}`])).toEqual(['tgt-a']);
  });

  it('targetsUsing reads only the latest version, which stays indexed', async () => {
    const repo = new PgSbomRepository(db);
    const v0 = sampleSbom([asset('tgt-a', 1, '1.0.0'), sampleAsset('lodash', '4.17.20', 'npm', { location: { targetId: 'tgt-a', manifestPath: 'package.json', direct: true } })], { id: 'a0', targetId: 'tgt-a', generatedAt: at(0) });
    const v1 = sampleSbom([asset('tgt-a', 1, '1.0.0')], { id: 'a1', targetId: 'tgt-a', generatedAt: at(1) });
    await repo.put(acme, v0);
    await repo.put(acme, v1);
    expect(await repo.targetsUsing(acme, ['npm:lodash'])).toEqual([]);
    expect(await repo.targetsUsing(acme, ['npm:pkg-1'])).toEqual(['tgt-a']);
    expect(canonicalJson(await repo.get(acme, 'a0'))).toBe(canonicalJson(v0));
  });

  it('isolates tenants along the chain and deletes whole chains with their target', async () => {
    const repo = new PgSbomRepository(db);
    const versions = history('tgt-a', 5, 81);
    for (const s of versions) await repo.put(acme, s);
    expect(await repo.get(other, versions[0]!.id)).toBeNull();
    expect(await repo.latest(other, 'tgt-a')).toBeNull();
    expect(await repo.prune(other, 0)).toBe(0);
    await expectAllEqual(repo, versions);

    await db.withTenant(T, (sql) => sql.query(`DELETE FROM targets WHERE id = 'tgt-a'`));
    expect(await shape(db, 'tgt-a')).toEqual([]);
  });

  it('keeps FORCE RLS and the vc_app grants on sboms', async () => {
    const { rows } = await db.admin((sql) =>
      sql.query<{ relrowsecurity: boolean; relforcerowsecurity: boolean; grants: string }>(
        `SELECT c.relrowsecurity, c.relforcerowsecurity,
                (SELECT string_agg(privilege_type, ',' ORDER BY privilege_type) FROM information_schema.role_table_grants g WHERE g.table_name = 'sboms' AND g.grantee = 'vc_app') AS grants
         FROM pg_class c WHERE c.relname = 'sboms'`,
      ),
    );
    expect(rows[0]).toEqual({ relrowsecurity: true, relforcerowsecurity: true, grants: 'DELETE,INSERT,SELECT,UPDATE' });
  });
});

describe('inventory_0401_toast_lz4', () => {
  it('is a no-op on PGlite (no lz4): the default compression stays and the columns keep working', async () => {
    const { rows } = await db.admin((sql) =>
      sql.query<{ lz4: boolean; attcompression: string }>(
        `SELECT EXISTS (SELECT 1 FROM pg_settings WHERE name = 'default_toast_compression' AND 'lz4' = ANY (enumvals)) AS lz4,
                (SELECT string_agg(attcompression::text, '') FROM pg_attribute WHERE attrelid = 'sboms'::regclass AND attname IN ('components', 'components_delta', 'package_keys')) AS attcompression`,
      ),
    );
    expect(rows[0]?.lz4).toBe(false);
    expect(rows[0]?.attcompression).toBe('');
    const { rows: applied } = await db.admin((sql) => sql.query<{ name: string }>(`SELECT name FROM schema_migrations WHERE name LIKE 'inventory_04%' ORDER BY name`));
    expect(applied.map((r) => r.name)).toEqual(['inventory_0400_sbom_history_deltas.sql', 'inventory_0401_toast_lz4.sql']);
  });
});
