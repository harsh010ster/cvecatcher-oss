import { afterEach, describe, expect, it } from 'vitest';
import type { Advisory } from '@cvecatcher/contracts';
import { advisoryStoreConformance } from '@cvecatcher/contracts/conformance';
import { ADV_LODASH, ADV_LOG4J, InMemoryAdvisoryStore } from '@cvecatcher/contracts/fakes';
import { createPgliteDb, migrate, type Db } from '@cvecatcher/platform-core';
import { ADVISORY_PLANE_MIGRATIONS_DIR, PgAdvisoryStore } from '../../src/store/index.js';

const dbs: Db[] = [];
async function freshStore(): Promise<{ db: Db; store: PgAdvisoryStore }> {
  const db = await createPgliteDb();
  dbs.push(db);
  await migrate(db, [ADVISORY_PLANE_MIGRATIONS_DIR]);
  return { db, store: new PgAdvisoryStore(db) };
}
// Close each test's PGlite right after it: keeping one in-memory Postgres per test open until the end of the file
// exhausted the worker's memory under the full parallel suite ("Worker exited unexpectedly", 3 sessions, Wave 12-13).
afterEach(async () => { await Promise.all(dbs.splice(0).map((d) => d.close())); });

advisoryStoreConformance('PgAdvisoryStore (PGlite)', async () => (await freshStore()).store);

const ghsaOnly: Advisory = { ...ADV_LODASH, id: 'GHSA-35jh-r3h4-6jhm', aliases: [], sources: ['ghsa'] };

describe('PgAdvisoryStore', () => {
  it('applies the migration with grants to vc_app and keeps advisory tables free of RLS', async () => {
    const { db } = await freshStore();
    const rls = await db.admin((sql) => sql.query<{ relname: string; relrowsecurity: boolean }>(
      `SELECT c.relname, c.relrowsecurity FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
       WHERE n.nspname = 'advisory' AND c.relkind = 'r' ORDER BY c.relname`));
    expect(rls.rows).toEqual([
      { relname: 'advisories', relrowsecurity: false },
      { relname: 'affected_index', relrowsecurity: false },
      { relname: 'aliases', relrowsecurity: false },
      { relname: 'feed_cursors', relrowsecurity: false },
    ]);
    // withPublic runs as vc_app: all four privileges must work.
    await db.withPublic(async (sql) => {
      await sql.query(`INSERT INTO advisory.feed_cursors (source, cursor) VALUES ('osv', 'x')`);
      await sql.query(`UPDATE advisory.feed_cursors SET cursor = 'y'`);
      await sql.query(`DELETE FROM advisory.feed_cursors`);
    });
  });

  it('counts inserts and updates and is idempotent', async () => {
    const { store } = await freshStore();
    expect(await store.upsert([ADV_LODASH, ADV_LOG4J])).toEqual({ inserted: 2, updated: 0 });
    const before = await store.get('CVE-2021-23337');
    expect(await store.upsert([ADV_LODASH])).toEqual({ inserted: 0, updated: 1 });
    expect(await store.get('CVE-2021-23337')).toEqual(before);
  });

  it('re-keys a GHSA record to the CVE when the CVE arrives, moving aliases and index rows', async () => {
    const { db, store } = await freshStore();
    await store.upsert([ghsaOnly]);
    expect((await store.get('GHSA-35jh-r3h4-6jhm'))?.id).toBe('GHSA-35jh-r3h4-6jhm');
    await store.upsert([{ ...ADV_LODASH, id: 'CVE-2021-23337', aliases: ['GHSA-35jh-r3h4-6jhm'], sources: ['nvd'], affected: [] }]);
    expect(await store.get('GHSA-35jh-r3h4-6jhm')).toBeNull();
    const merged = await store.get('CVE-2021-23337');
    expect(merged?.aliases).toEqual(['GHSA-35jh-r3h4-6jhm']);
    expect(merged?.sources).toEqual(['ghsa', 'nvd']);
    // affected kept from the GHSA record because the NVD one had none
    expect(merged?.affected).toEqual(ADV_LODASH.affected);
    expect((await store.query({ ecosystem: 'npm', packageName: 'lodash' })).map((a) => a.id)).toEqual(['CVE-2021-23337']);
    const counts = await db.admin((sql) => sql.query<{ n: number }>(`SELECT count(*)::int AS n FROM advisory.advisories`));
    expect(counts.rows[0]?.n).toBe(1);
  });

  it('collapses two existing records that a new advisory links together', async () => {
    const { store } = await freshStore();
    await store.upsert([{ ...ghsaOnly, id: 'GHSA-aaaa-bbbb-cccc', aliases: [] }]);
    await store.upsert([{ ...ghsaOnly, id: 'RHSA-2026:1', aliases: [], sources: ['vendor-csaf'], affected: [] }]);
    const r = await store.upsert([{ ...ghsaOnly, id: 'CVE-2026-0001', aliases: ['GHSA-aaaa-bbbb-cccc', 'RHSA-2026:1'], sources: ['nvd'], affected: [] }]);
    expect(r).toEqual({ inserted: 0, updated: 1 });
    const a = await store.findByAlias('RHSA-2026:1');
    expect(a?.id).toBe('CVE-2026-0001');
    expect(a?.aliases).toEqual(['GHSA-aaaa-bbbb-cccc', 'RHSA-2026:1']);
    expect(a?.sources).toEqual(['ghsa', 'nvd', 'vendor-csaf']);
    expect(await store.get('GHSA-aaaa-bbbb-cccc')).toBeNull();
  });

  it('keeps ranges from other packages when a source updates its own ranges', async () => {
    const { store } = await freshStore();
    await store.upsert([ADV_LODASH]);
    await store.upsert([{
      ...ADV_LODASH, sources: ['vendor-csaf'], aliases: [],
      affected: [{ cpe: 'cpe:2.3:a:redhat:enterprise_linux:9:*:*:*:*:*:*:*', ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }] }] }],
    }]);
    const a = await store.get('CVE-2021-23337');
    expect(a?.affected.map((r) => r.packageName ?? r.cpe)).toEqual(['lodash', 'cpe:2.3:a:redhat:enterprise_linux:9:*:*:*:*:*:*:*']);
    expect((await store.query({ cpeVendor: 'redhat', cpeProduct: 'enterprise_linux' })).map((x) => x.id)).toEqual(['CVE-2021-23337']);
    expect((await store.query({ ecosystem: 'npm', packageName: 'lodash' })).map((x) => x.id)).toEqual(['CVE-2021-23337']);
    // same package again replaces the range instead of duplicating it
    const fixedLater = { ...ADV_LODASH.affected[0]!, ranges: [{ type: 'SEMVER' as const, events: [{ introduced: '0' }, { fixed: '4.17.22' }] }] };
    await store.upsert([{ ...ADV_LODASH, affected: [fixedLater] }]);
    expect((await store.get('CVE-2021-23337'))?.affected).toHaveLength(2);
  });

  it('applies enrichments set-based, last one wins, unknown aliases ignored', async () => {
    const { store } = await freshStore();
    await store.upsert([ADV_LODASH]);
    const n = await store.applyEnrichments([
      { alias: 'GHSA-35jh-r3h4-6jhm', epss: { score: 0.1, percentile: 0.5, date: '2026-01-01' } },
      { alias: 'CVE-2021-23337', epss: { score: 0.2, percentile: 0.6, date: '2026-01-02' } },
      { alias: 'CVE-1999-0001', kev: { dateAdded: '2026-01-01' } },
    ]);
    expect(n).toBe(2);
    expect((await store.get('CVE-2021-23337'))?.epss).toEqual({ score: 0.2, percentile: 0.6, date: '2026-01-02' });
  });

  it('lists modified advisories in order and behaves like the in-memory fake', async () => {
    const { store } = await freshStore();
    const fake = new InMemoryAdvisoryStore();
    for (const s of [store, fake]) await s.upsert([ADV_LOG4J, ADV_LODASH]);
    const pg = (await store.listModifiedSince('2021-01-01T00:00:00Z', 10)).map((a) => a.id);
    const mem = (await fake.listModifiedSince('2021-01-01T00:00:00Z', 10)).map((a) => a.id);
    expect(pg).toEqual(['CVE-2021-23337', 'CVE-2021-44228']);
    expect(pg).toEqual(mem);
    expect((await store.listModifiedSince('2021-03-01T00:00:00Z', 10)).map((a) => a.id)).toEqual(['CVE-2021-44228']);
    expect(await store.listModifiedSince('2021-01-01T00:00:00Z', 0)).toEqual([]);
  });

  it('stores and clears cursors', async () => {
    const { store } = await freshStore();
    expect(await store.getCursor('vendor-csaf')).toBeNull();
    await store.setCursor('vendor-csaf', 'a');
    await store.setCursor('vendor-csaf', 'b');
    expect(await store.getCursor('vendor-csaf')).toBe('b');
    await store.setCursor('vendor-csaf', null);
    expect(await store.getCursor('vendor-csaf')).toBeNull();
  });
});
