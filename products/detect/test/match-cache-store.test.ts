// PgMatchCacheStore (advisory.match_cache, detect_0200_match_cache.sql) on PGlite.
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createPgliteDb, migrate, type Db } from '@cvecatcher/platform-core';
import { detectMigrationsDir, InMemoryMatchCacheStore, PgMatchCacheStore, type MatchCacheEntry, type MatchCacheStore } from '../src/index.js';

const hex = (n: number) => n.toString(16).padStart(64, '0');
const entry = (n: number, rev: string, over: Partial<MatchCacheEntry> = {}): MatchCacheEntry => ({
  key: hex(n), advisoryRevision: rev, advisoryIds: n % 3 === 0 ? [] : [`CVE-${n}`, `GHSA-${n}`], rangeHash: hex(n + 1),
  hits: n % 2 ? [{ advisoryId: `CVE-${n}`, matchedBy: 'purl', affectedIndex: 1 }] : [], ...over,
});

let db: Db;
beforeAll(async () => {
  db = await createPgliteDb();
  await migrate(db, [detectMigrationsDir]);
});
afterAll(async () => { await db.close(); });

describe('advisory.match_cache', () => {
  it('is public data: schema advisory, no tenant column, no RLS, granted to vc_app', async () => {
    const cols = await db.admin((sql) => sql.query<{ column_name: string }>(
      `SELECT column_name FROM information_schema.columns WHERE table_schema = 'advisory' AND table_name = 'match_cache' ORDER BY column_name`));
    expect(cols.rows.map((r) => r.column_name)).toEqual(['advisory_ids', 'advisory_revision', 'hits', 'key', 'range_hash']);
    const rls = await db.admin((sql) => sql.query<{ relrowsecurity: boolean }>(
      `SELECT c.relrowsecurity FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = 'advisory' AND c.relname = 'match_cache'`));
    expect(rls.rows[0]?.relrowsecurity).toBe(false);
    // vc_app (withPublic) can read and write it.
    await new PgMatchCacheStore(db).putMany([entry(999_999, 'probe')]);
    expect(await new PgMatchCacheStore(db).pruneStale('x')).toBeGreaterThanOrEqual(1);
  });

  it('rejects keys that are not sha256 hex (nothing readable is stored as a key)', async () => {
    await expect(new PgMatchCacheStore(db).putMany([entry(1, 'r', { key: 'npm:lodash@4.17.20' })])).rejects.toThrow();
  });

  for (const [name, make] of [['Pg', () => new PgMatchCacheStore(db)], ['InMemory', () => new InMemoryMatchCacheStore()]] as const) {
    it(`${name}: round-trips entries, filters by revision, replaces by key, prunes stale ones (batches > 1000)`, async () => {
      const store: MatchCacheStore = make();
      await store.pruneStale('none'); // start empty
      const entries = Array.from({ length: 2_345 }, (_, i) => entry(i, 'r1'));
      await store.putMany(entries);
      const keys = entries.map((e) => e.key);
      const got = await store.getMany(keys, 'r1');
      expect(got.size).toBe(entries.length);
      for (const e of [entries[0]!, entries[1]!, entries[2]!, entries[2_344]!]) expect(got.get(e.key)).toEqual(e);
      expect((await store.getMany(keys, 'r2')).size).toBe(0);
      expect((await store.getMany([], 'r1')).size).toBe(0);

      await store.putMany([entry(5, 'r2', { advisoryIds: ['CVE-NEW'] })]);
      expect((await store.getMany([hex(5)], 'r1')).size).toBe(0);
      expect((await store.getMany([hex(5)], 'r2')).get(hex(5))?.advisoryIds).toEqual(['CVE-NEW']);

      expect(await store.pruneStale('r2')).toBe(entries.length - 1);
      expect((await store.getMany(keys, 'r2')).size).toBe(1);
    });
  }
});
