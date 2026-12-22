import { describe, expect, it } from 'vitest';
import type { Advisory } from '@cvecatcher/contracts';
import { InMemoryAdvisoryStore } from '@cvecatcher/contracts/fakes';
import { createPgliteDb, migrate } from '@cvecatcher/platform-core';
import { ADVISORY_PLANE_MIGRATIONS_DIR, PgAdvisoryStore } from '../../src/index.js';

/** Deterministic PRNG so the test is reproducible. */
function rng(seed: number) { return () => ((seed = (seed * 1103515245 + 12345) & 0x7fffffff) / 0x7fffffff); }

function generate(n: number, seed = 7): Advisory[] {
  const r = rng(seed);
  const out: Advisory[] = [];
  for (let i = 0; i < n; i++) {
    const cve = `CVE-2026-${1000 + Math.floor(r() * n * 0.6)}`; // ~40% share a CVE with another record
    const kind = r();
    const id = kind < 0.4 ? `GHSA-${i}` : kind < 0.8 ? `PYSEC-${i}` : `OSV-${i}`;
    const aliases = r() < 0.9 ? [cve] : [];
    if (r() < 0.1) aliases.push(`GHSA-${Math.floor(r() * i)}`); // cross-links that merge groups
    out.push({
      id, aliases, sources: ['osv'], summary: id, published: '2026-01-01T00:00:00Z', modified: `2026-0${1 + Math.floor(r() * 8)}-01T00:00:00Z`, cvss: [],
      affected: [{ ecosystem: 'npm', packageName: `pkg-${Math.floor(r() * 50)}`, origin: id, ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }, { fixed: `1.${i % 9}.0` }] }] }],
      references: [],
    });
  }
  return out;
}

const view = (a: Advisory | null) => a && ({ id: a.id, aliases: [...a.aliases].sort(), origins: a.affected.map((x) => x.origin).sort() });

describe('PgAdvisoryStore bulk upsert (dogfood: set-based writes)', () => {
  it('matches the reference in-memory merge on overlapping, cross-linked records', async () => {
    const data = generate(3000);
    const db = await createPgliteDb();
    await migrate(db, [ADVISORY_PLANE_MIGRATIONS_DIR]);
    const pg = new PgAdvisoryStore(db);
    const mem = new InMemoryAdvisoryStore();
    for (let off = 0; off < data.length; off += 700) { // batches that straddle groups
      await pg.upsert(data.slice(off, off + 700));
      await mem.upsert(data.slice(off, off + 700));
    }
    for (const probe of ['CVE-2026-1000', 'CVE-2026-1500', 'CVE-2026-2200', 'GHSA-10', 'PYSEC-2999', 'OSV-77']) {
      expect(view(await pg.findByAlias(probe)), probe).toEqual(view(await mem.findByAlias(probe)));
    }
    const count = (await db.admin((sql) => sql.query<{ n: number }>(`SELECT count(*)::int AS n FROM advisory.advisories`))).rows[0]!.n;
    const memIds = new Set<string>();
    for (const a of data) for (const x of [a.id, ...a.aliases]) { const m = await mem.findByAlias(x); if (m) memIds.add(m.id); }
    expect(count).toBe(memIds.size);
    await db.close();
  }, 120_000);

  it('one large batch equals one-record-at-a-time through the same store (sequential semantics)', async () => {
    const data = generate(1500, 5);
    const mk = async () => { const db = await createPgliteDb(); await migrate(db, [ADVISORY_PLANE_MIGRATIONS_DIR]); return { db, s: new PgAdvisoryStore(db) }; };
    const bulk = await mk(), seq = await mk();
    await bulk.s.upsert(data);
    for (const a of data) await seq.s.upsert([a]);
    const dump = async (db: Awaited<ReturnType<typeof mk>>['db']) => (await db.admin((sql) => sql.query<{ id: string; aliases: string[] }>(
      `SELECT v.id, array_agg(a.alias ORDER BY a.alias) AS aliases FROM advisory.advisories v JOIN advisory.aliases a ON a.advisory_id = v.id GROUP BY v.id ORDER BY v.id`))).rows;
    expect(await dump(bulk.db)).toEqual(await dump(seq.db));
    await bulk.db.close(); await seq.db.close();
  }, 180_000);

  it('imports 5k records quickly (in-process PGlite; real Postgres is faster)', async () => {
    const data = generate(5_000, 11);
    const db = await createPgliteDb();
    await migrate(db, [ADVISORY_PLANE_MIGRATIONS_DIR]);
    const t0 = Date.now();
    const r = await new PgAdvisoryStore(db).upsert(data);
    const ms = Date.now() - t0;
    expect(r.inserted + r.updated).toBe(5_000);
    expect(ms).toBeLessThan(60_000);
    await db.close();
  }, 120_000);
});
