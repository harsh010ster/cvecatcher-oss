import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { createPgliteDb, type Db } from '@cvecatcher/platform-core';
import { tenantContext } from '@cvecatcher/contracts/fakes';
import {
  InMemoryCoverageStatsStore, migrateDetect, PgCoverageStatsStore, type CoverageScanStats, type CoverageStatsStore,
} from '../src/index.js';

const A = tenantContext('t-alpha');
const B = tenantContext('t-beta');
const C = tenantContext('t-gamma');

const at = (i: number) => new Date(Date.UTC(2026, 10, 1) + i * 3_600_000).toISOString();
function scan(targetId: string, i: number, over: Partial<CoverageScanStats> = {}): CoverageScanStats {
  return {
    targetId, scanId: `sbom-${targetId}-${String(i).padStart(3, '0')}`, recordedAt: at(i), total: 10, checked: Math.min(10, i),
    byEcosystem: [{ key: 'npm', total: 6, checked: Math.min(6, i) }, { key: 'nuget', total: 4, checked: 0 }],
    gaps: [{ kind: 'unsupported-ecosystem', ecosystem: 'nuget', basename: null, entries: 1, components: 4 }],
    ...over,
  };
}

/** The same behaviour against Postgres (PGlite) and the in-memory store. */
const stores: [string, () => Promise<{ store: CoverageStatsStore; db?: Db }>][] = [
  ['PgCoverageStatsStore', async () => {
    const db = await createPgliteDb();
    expect(await migrateDetect(db)).toEqual(['detect_0100_coverage_stats.sql', 'detect_0200_match_cache.sql', 'detect_0300_crosscheck.sql']);
    expect(await migrateDetect(db)).toEqual([]); // idempotent
    return { store: new PgCoverageStatsStore(db), db };
  }],
  ['InMemoryCoverageStatsStore', async () => ({ store: new InMemoryCoverageStatsStore() })],
];

describe.each(stores)('%s', (_name, make) => {
  let store: CoverageStatsStore;
  let db: Db | undefined;
  beforeEach(async () => ({ store, db } = await make()));
  afterEach(async () => db?.close());

  it('returns the latest scan per target with its ecosystems and gaps', async () => {
    await store.record(A, scan('tgt-b', 1));
    await store.record(A, scan('tgt-a', 1));
    await store.record(A, scan('tgt-a', 2, { gaps: [
      { kind: 'unread-manifest', ecosystem: null, basename: 'conanfile.txt', entries: 2, components: 2 },
      { kind: 'unsupported-ecosystem', ecosystem: 'nuget', basename: null, entries: 1, components: 4 },
    ] }));
    const cur = await store.current(A);
    expect(cur.map((s) => [s.targetId, s.scanId])).toEqual([['tgt-a', 'sbom-tgt-a-002'], ['tgt-b', 'sbom-tgt-b-001']]);
    expect(cur[0]).toEqual(scan('tgt-a', 2, { gaps: [
      { kind: 'unread-manifest', ecosystem: null, basename: 'conanfile.txt', entries: 2, components: 2 },
      { kind: 'unsupported-ecosystem', ecosystem: 'nuget', basename: null, entries: 1, components: 4 },
    ] }));
    expect(await store.current(A, { targetId: 'tgt-b' })).toHaveLength(1);
  });

  it('re-recording a scan replaces its counts and keeps its first recordedAt', async () => {
    await store.record(A, scan('tgt-a', 1));
    await store.record(A, scan('tgt-a', 1, { recordedAt: at(50), checked: 9, gaps: [] }));
    const [s] = await store.current(A);
    expect(s).toMatchObject({ recordedAt: at(1), checked: 9, gaps: [] });
    expect(await store.trend(A)).toHaveLength(1);
  });

  it('trend: the last 30 scans per target, oldest first', async () => {
    for (let i = 1; i <= 35; i++) await store.record(A, scan('tgt-a', i));
    await store.record(A, scan('tgt-b', 3));
    const trend = await store.trend(A);
    const a = trend.filter((p) => p.targetId === 'tgt-a');
    expect(a).toHaveLength(30);
    expect(a[0]).toEqual({ targetId: 'tgt-a', scanId: 'sbom-tgt-a-006', recordedAt: at(6), total: 10, checked: 6, gapEntries: 1 });
    expect(a.at(-1)!.scanId).toBe('sbom-tgt-a-035');
    expect(trend.at(-1)).toMatchObject({ targetId: 'tgt-b' });
    expect(await store.trend(A, { targetId: 'tgt-a', limit: 2 })).toHaveLength(2);
  });

  it('tenant isolation: a tenant never sees another tenant\'s scans', async () => {
    await store.record(A, scan('tgt-shared-id', 1));
    expect(await store.current(B)).toEqual([]);
    expect(await store.trend(B)).toEqual([]);
    await store.record(B, scan('tgt-shared-id', 2, { checked: 0 }));
    expect((await store.current(A))[0]!.scanId).toBe('sbom-tgt-shared-id-001');
    expect((await store.current(B))[0]!.checked).toBe(0);
  });

  it('platformGaps: latest scan per target, tenant counts without ids, rare basenames collapsed', async () => {
    const gap = (basename: string | null, kind: CoverageScanStats['gaps'][number]['kind'] = 'unread-manifest') =>
      ({ kind, ecosystem: null, basename, entries: 1, components: 1 });
    // An older scan of A's target with a gap the latest scan no longer has: ignored.
    await store.record(A, scan('tgt-1', 1, { gaps: [gap('old.cfg')] }));
    await store.record(A, scan('tgt-1', 2, { gaps: [gap('conanfile.txt'), gap('acme-only.build')] }));
    await store.record(A, scan('tgt-2', 2, { gaps: [gap('conanfile.txt')] }));
    await store.record(B, scan('tgt-9', 3, { gaps: [gap('conanfile.txt'), gap('beta-only.build')] }));
    await store.record(C, scan('tgt-7', 3, { gaps: [gap(null, 'unsupported-ecosystem')] }));

    const rows = await store.platformGaps();
    expect(rows).toEqual([
      { kind: 'unread-manifest', ecosystem: null, basename: 'conanfile.txt', tenants: 2, targets: 3, entries: 3, components: 3 },
      { kind: 'unread-manifest', ecosystem: null, basename: '*', tenants: 2, targets: 2, entries: 2, components: 2 },
      { kind: 'unsupported-ecosystem', ecosystem: null, basename: null, tenants: 1, targets: 1, entries: 1, components: 1 },
    ]);
    const json = JSON.stringify(rows);
    for (const leak of ['t-alpha', 't-beta', 't-gamma', 'tgt-', 'sbom-', 'acme-only', 'beta-only', 'old.cfg']) expect(json).not.toContain(leak);
    expect((await store.platformGaps({ minTenants: 1 })).map((r) => r.basename)).toEqual(['conanfile.txt', 'acme-only.build', 'beta-only.build', null]);
  });
});

describe('detect_0100_coverage_stats.sql on PGlite (RLS)', () => {
  let db: Db;
  beforeEach(async () => {
    db = await createPgliteDb();
    await migrateDetect(db);
    await new PgCoverageStatsStore(db).record(A, scan('tgt-a', 1));
  });
  afterEach(async () => db.close());

  const TABLES = ['detect_coverage_scans', 'detect_coverage_ecosystems', 'detect_coverage_gaps'];

  it('every table has RLS enabled and FORCEd, and is granted to vc_app', async () => {
    const { rows } = await db.admin((sql) => sql.query<{ relname: string; relrowsecurity: boolean; relforcerowsecurity: boolean }>(
      `SELECT relname, relrowsecurity, relforcerowsecurity FROM pg_class WHERE relname LIKE 'detect_coverage_%' AND relkind = 'r' ORDER BY relname`,
    ));
    expect(rows).toEqual(TABLES.slice().sort().map((relname) => ({ relname, relrowsecurity: true, relforcerowsecurity: true })));
    for (const t of TABLES) {
      const { rows: g } = await db.admin((sql) => sql.query<{ ok: boolean }>(
        `SELECT has_table_privilege('vc_app', $1, 'SELECT') AND has_table_privilege('vc_app', $1, 'INSERT') AND has_table_privilege('vc_app', $1, 'DELETE') AS ok`, [t],
      ));
      expect(g[0]!.ok, t).toBe(true);
    }
  });

  it('as vc_app: other tenants and tenant-less sessions read nothing and cannot write another tenant\'s rows', async () => {
    for (const t of TABLES) {
      const own = await db.withTenant(A.tenantId, (sql) => sql.query<{ n: number }>(`SELECT count(*)::int AS n FROM ${t}`));
      expect(own.rows[0]!.n, t).toBeGreaterThan(0);
      const other = await db.withTenant(B.tenantId, (sql) => sql.query<{ n: number }>(`SELECT count(*)::int AS n FROM ${t}`));
      expect(other.rows[0]!.n, t).toBe(0);
      const none = await db.withPublic((sql) => sql.query<{ n: number }>(`SELECT count(*)::int AS n FROM ${t}`));
      expect(none.rows[0]!.n, t).toBe(0);
    }
    await expect(db.withTenant(B.tenantId, (sql) => sql.query(
      `INSERT INTO detect_coverage_scans (tenant_id, target_id, scan_id, recorded_at, total, checked) VALUES ('t-alpha', 'x', 'y', now(), 1, 1)`,
    ))).rejects.toThrow(/row-level security/);
    const del = await db.withTenant(B.tenantId, (sql) => sql.query(`DELETE FROM detect_coverage_scans RETURNING scan_id`));
    expect(del.rows).toEqual([]);
  });

  it('rejects basenames that are paths', async () => {
    await expect(db.withTenant(A.tenantId, (sql) => sql.query(
      `INSERT INTO detect_coverage_gaps (tenant_id, target_id, scan_id, kind, basename, entries, components) VALUES ('t-alpha', 'tgt-a', 'sbom-tgt-a-001', 'parse-error', 'apps/web/package.json', 1, 1)`,
    ))).rejects.toThrow(/check constraint/);
  });

  it('the cross-tenant rollup is the only cross-tenant read, and returns no tenant ids', async () => {
    const { rows } = await db.withPublic((sql) => sql.query<Record<string, unknown>>(`SELECT * FROM detect_coverage_gap_rollup(1)`));
    expect(rows.length).toBe(1);
    expect(Object.keys(rows[0]!).sort()).toEqual(['basename', 'components', 'ecosystem', 'entries', 'kind', 'targets', 'tenants']);
    const { rows: priv } = await db.admin((sql) => sql.query<{ pub: boolean }>(
      `SELECT has_function_privilege('public', 'detect_coverage_gap_rollup(integer)', 'EXECUTE') AS pub`,
    ));
    expect(priv[0]!.pub).toBe(false);
  });
});
