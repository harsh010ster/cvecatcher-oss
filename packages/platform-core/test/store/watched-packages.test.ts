/**
 * PgFindingRepository.watchedPackages / findWatchingPage, checked against the contracts fake
 * (InMemoryFindingRepository.watchedPackages) so both stores answer the same, plus RLS isolation and the index.
 */
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import type { Ecosystem, Finding, FindingRepository, FindingState } from '@cvecatcher/contracts';
import { InMemoryFindingRepository, sampleAsset, sampleFinding, tenantContext } from '@cvecatcher/contracts/fakes';
import { FINDINGS_WATCH_INDEX_SQL, PgFindingRepository } from '../../src/store/index.js';
import type { Db } from '../../src/runtime/db.js';
import { freshDb } from '../tenancy/db-fixture.js';

const A = tenantContext('t-acme');
const B = tenantContext('t-beta');
let db: Db;
beforeEach(async () => {
  db = await freshDb();
  await db.admin((sql) => sql.query(FINDINGS_WATCH_INDEX_SQL));
});
afterEach(async () => { await db.close(); });

function finding(i: number, name: string, state: FindingState, ecosystem: Ecosystem | null = 'npm', tenantId = 't-acme'): Finding {
  const asset = { ...sampleAsset(name, '1.0.0', ecosystem ?? 'npm', { location: { targetId: `tgt-${i}`, manifestPath: 'package.json', direct: true } }), tenantId };
  if (!ecosystem) delete (asset as { ecosystem?: Ecosystem }).ecosystem;
  return { ...sampleFinding(asset), id: `f-${String(i).padStart(4, '0')}`, tenantId, state };
}

/** A mixed world: two ecosystems, other states, an OS package without ecosystem, a second tenant. */
function world(): Finding[] {
  return [
    finding(1, 'lodash', 'AFFECTED'),
    finding(2, 'lodash', 'AFFECTED'),
    finding(3, 'lodash', 'FIX_AVAILABLE'),
    finding(4, 'express', 'AFFECTED'),
    finding(5, 'requests', 'AFFECTED', 'pypi'),
    finding(6, 'openssl', 'AFFECTED', null),
    finding(7, 'axios', 'NEW'),
    finding(8, 'minimist', 'FIXED'),
    finding(9, 'lodash', 'AFFECTED', 'npm', 't-beta'),
    finding(10, 'zlib-ng', 'AFFECTED', 'npm', 't-beta'),
  ];
}

async function seed(repo: FindingRepository, fs: Finding[]) {
  for (const f of fs) await repo.upsert(f.tenantId === 't-acme' ? A : B, f);
}

describe('PgFindingRepository.watchedPackages', () => {
  it('returns distinct AFFECTED packages with counts, sorted, and matches the contracts fake', async () => {
    const pg = new PgFindingRepository(db);
    const fake = new InMemoryFindingRepository();
    await seed(pg, world());
    await seed(fake, world());
    const expected = [
      { ecosystem: 'npm', packageName: 'express', findings: 1 },
      { ecosystem: 'npm', packageName: 'lodash', findings: 2 },
      { ecosystem: 'pypi', packageName: 'requests', findings: 1 },
    ];
    expect(await pg.watchedPackages(A)).toEqual(expected);
    expect(await fake.watchedPackages(A)).toEqual(expected);
  });

  it('is tenant-isolated (RLS + explicit filter)', async () => {
    const pg = new PgFindingRepository(db);
    await seed(pg, world());
    expect(await pg.watchedPackages(B)).toEqual([
      { ecosystem: 'npm', packageName: 'lodash', findings: 1 },
      { ecosystem: 'npm', packageName: 'zlib-ng', findings: 1 },
    ]);
    expect(await pg.watchedPackages(tenantContext('t-none'))).toEqual([]);
    // RLS alone (no tenant filter in the statement) still hides other tenants' rows.
    const { rows } = await db.withTenant('t-beta', (sql) => sql.query<{ n: string | number }>(`SELECT count(*) AS n FROM findings`));
    expect(Number(rows[0]!.n)).toBe(2);
  });

  it('scales by package: 1,000 AFFECTED findings over 50 packages are 50 rows', async () => {
    const pg = new PgFindingRepository(db);
    const fs = Array.from({ length: 1000 }, (_, i) => finding(i, `pkg-${String(i % 50).padStart(2, '0')}`, 'AFFECTED'));
    await db.withTenant('t-acme', async (sql) => {
      for (const f of fs) {
        await sql.query(
          `INSERT INTO findings (tenant_id, id, advisory_id, asset_id, target_id, team_id, state, priority_score, priority_tier, body, created_at, updated_at)
           VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10::jsonb,$11,$12)`,
          [f.tenantId, f.id, f.advisoryId, f.asset.id, f.asset.location.targetId, f.owner.teamId, f.state, 60, 'high', JSON.stringify(f), f.createdAt, f.updatedAt],
        );
      }
    });
    const pkgs = await pg.watchedPackages(A);
    expect(pkgs).toHaveLength(50);
    expect(pkgs.every((p) => p.findings === 20)).toBe(true);
    expect(pkgs[0]).toEqual({ ecosystem: 'npm', packageName: 'pkg-00', findings: 20 });
  });

  it('the watch index exists and is usable for the grouped query', async () => {
    const { rows } = await db.admin((sql) => sql.query<{ indexdef: string }>(`SELECT indexdef FROM pg_indexes WHERE indexname = 'findings_watch'`));
    expect(rows[0]?.indexdef).toContain("(body -> 'asset'::text) ->> 'ecosystem'::text");
    // Re-running the statement is a no-op (IF NOT EXISTS), so the integrator's migration is idempotent.
    await db.admin((sql) => sql.query(FINDINGS_WATCH_INDEX_SQL));
  });
});

describe('PgFindingRepository.findWatchingPage', () => {
  it('pages through the findings on a package in id order, AFFECTED only when asked', async () => {
    const pg = new PgFindingRepository(db);
    const fs = Array.from({ length: 7 }, (_, i) => finding(i, 'lodash', i === 3 ? 'FIX_AVAILABLE' : 'AFFECTED'));
    await seed(pg, [...fs, finding(50, 'express', 'AFFECTED'), finding(51, 'lodash', 'AFFECTED', 'npm', 't-beta')]);

    const seen: string[] = [];
    let cursor: string | undefined;
    for (let page = 0; page < 10; page++) {
      const r = await pg.findWatchingPage(A, { ecosystem: 'npm', packageName: 'lodash', states: ['AFFECTED'] }, { limit: 2, ...(cursor ? { cursor } : {}) });
      seen.push(...r.items.map((f) => f.id));
      if (!r.cursor) break;
      cursor = r.cursor;
    }
    expect(seen).toEqual(['f-0000', 'f-0001', 'f-0002', 'f-0004', 'f-0005', 'f-0006']);

    const all = await pg.findWatchingPage(A, { ecosystem: 'npm', packageName: 'lodash' }, { limit: 1000 });
    expect(all.items.map((f) => f.id)).toEqual((await pg.findWatching(A, { ecosystem: 'npm', packageName: 'lodash' })).map((f) => f.id));
    expect(all.cursor).toBeNull();
    expect((await pg.findWatchingPage(A, { ecosystem: 'npm', packageName: 'lodash', states: [] })).items).toEqual([]);
  });
});
