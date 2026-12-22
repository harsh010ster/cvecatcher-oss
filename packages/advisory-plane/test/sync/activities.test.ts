import { afterAll, describe, expect, it } from 'vitest';
import {
  canonicalJson, FactoryRegistry, UnknownFactoryKeyError,
  type Advisory, type AdvisoryFeed, type AdvisorySourceKey, type AdvisoryStore,
} from '@cvecatcher/contracts';
import { ADV_LODASH, ADV_LOG4J, ADV_REQUESTS, InMemoryAdvisoryStore, RecordingLogger, StaticAdvisoryFeed } from '@cvecatcher/contracts/fakes';
import { createPgliteDb, migrate, RecordedHttpClient, type Db } from '@cvecatcher/platform-core';
import { createAdvisoryActivities } from '../../src/sync/index.js';
import { ADVISORY_PLANE_MIGRATIONS_DIR, PgAdvisoryStore } from '../../src/store/index.js';
import { CsafFeed } from '../../src/feeds/csaf/index.js';
import { defaultRecordings } from '../feeds/csaf/helpers.js';

const dbs: Db[] = [];
afterAll(async () => { await Promise.all(dbs.map((d) => d.close())); });

async function pgStore(): Promise<PgAdvisoryStore> {
  const db = await createPgliteDb();
  dbs.push(db);
  await migrate(db, [ADVISORY_PLANE_MIGRATIONS_DIR]);
  return new PgAdvisoryStore(db);
}

const PAGES = [
  { advisories: [ADV_LODASH, { ...ADV_LOG4J, kev: undefined, epss: undefined }] },
  { advisories: [ADV_REQUESTS, { ...ADV_LODASH, id: 'GHSA-35jh-r3h4-6jhm', aliases: [], sources: ['ghsa'] as AdvisorySourceKey[] }], enrichments: [{ alias: 'CVE-2021-44228', kev: { dateAdded: '2021-12-10' } }] },
];

function registry(...feeds: AdvisoryFeed[]) {
  const r = new FactoryRegistry<AdvisorySourceKey, AdvisoryFeed>('advisory-feeds');
  for (const f of feeds) r.register(f);
  return r;
}

/** Store whose setCursor fails once: simulates a worker crash after upsert/enrich but before the cursor is saved. */
class CrashOnceStore implements AdvisoryStore {
  crashes = 0;
  constructor(private readonly inner: AdvisoryStore) {}
  upsert(a: Advisory[]) { return this.inner.upsert(a); }
  applyEnrichments(e: Parameters<AdvisoryStore['applyEnrichments']>[0]) { return this.inner.applyEnrichments(e); }
  get(id: string) { return this.inner.get(id); }
  findByAlias(alias: string) { return this.inner.findByAlias(alias); }
  query(q: Parameters<AdvisoryStore['query']>[0]) { return this.inner.query(q); }
  listModifiedSince(since: string, limit: number) { return this.inner.listModifiedSince(since, limit); }
  headCursor() { return this.inner.headCursor(); }
  getCursor(s: AdvisorySourceKey) { return this.inner.getCursor(s); }
  async setCursor(s: AdvisorySourceKey, c: string | null) {
    if (this.crashes-- > 0) throw new Error('worker crashed');
    return this.inner.setCursor(s, c);
  }
}

async function snapshot(store: AdvisoryStore): Promise<string> {
  const all = await store.listModifiedSince('1970-01-01T00:00:00Z', 100);
  return canonicalJson({ all, cursor: await store.getCursor('osv') });
}

describe.each([
  ['InMemoryAdvisoryStore', async () => new InMemoryAdvisoryStore() as AdvisoryStore],
  ['PgAdvisoryStore', pgStore as () => Promise<AdvisoryStore>],
])('createAdvisoryActivities with %s', (_name, makeStore) => {
  it('fetches pages, persists the cursor after each page and resumes from it', async () => {
    const store = await makeStore();
    const acts = createAdvisoryActivities({ feeds: registry(new StaticAdvisoryFeed('osv', PAGES)), store, logger: new RecordingLogger() });

    const p1 = await acts.fetchAdvisoryPage('osv', null);
    expect(p1).toEqual({ upserted: 2, enriched: 0, nextCursor: '1', hasMore: true });
    expect(await store.getCursor('osv')).toBe('1');

    // A fresh run passes null: the stored cursor is used, so page 0 is not re-read.
    const p2 = await acts.fetchAdvisoryPage('osv', null);
    expect(p2).toEqual({ upserted: 2, enriched: 1, nextCursor: '2', hasMore: false });
    expect(await store.getCursor('osv')).toBe('2');

    const lodash = await acts.getAdvisory('GHSA-35jh-r3h4-6jhm'); // resolved by alias
    expect(lodash?.id).toBe('CVE-2021-23337');
    expect([...(lodash?.sources ?? [])].sort()).toEqual(['ghsa', 'osv']);
    expect((await acts.getAdvisory('CVE-2021-44228'))?.kev).toEqual({ dateAdded: '2021-12-10' });
    expect(await acts.getAdvisory('CVE-1999-0001')).toBeNull();

    // past the end: no new data, cursor kept
    expect(await acts.fetchAdvisoryPage('osv', null)).toEqual({ upserted: 0, enriched: 0, nextCursor: '2', hasMore: false });
  });

  it('a retry after a crash before setCursor converges to the same state as a clean run', async () => {
    const clean = await makeStore();
    const cleanActs = createAdvisoryActivities({ feeds: registry(new StaticAdvisoryFeed('osv', PAGES)), store: clean });
    await cleanActs.fetchAdvisoryPage('osv', null);
    await cleanActs.fetchAdvisoryPage('osv', '1');

    const crashing = new CrashOnceStore(await makeStore());
    const acts = createAdvisoryActivities({ feeds: registry(new StaticAdvisoryFeed('osv', PAGES)), store: crashing });
    await acts.fetchAdvisoryPage('osv', null);
    crashing.crashes = 1;
    await expect(acts.fetchAdvisoryPage('osv', '1')).rejects.toThrow('worker crashed');
    expect(await crashing.getCursor('osv')).toBe('1'); // cursor not advanced
    // Temporal retries the activity with the same arguments
    const retried = await acts.fetchAdvisoryPage('osv', '1');
    expect(retried).toEqual({ upserted: 2, enriched: 1, nextCursor: '2', hasMore: false });
    // and even a duplicate delivery of the same page changes nothing
    await acts.fetchAdvisoryPage('osv', '1');
    expect(await snapshot(crashing)).toBe(await snapshot(clean));
  });

  it('lists modified advisories with a since-cursor', async () => {
    const store = await makeStore();
    const acts = createAdvisoryActivities({ feeds: registry(new StaticAdvisoryFeed('osv', PAGES)), store });
    await acts.fetchAdvisoryPage('osv', null);
    await acts.fetchAdvisoryPage('osv', null);
    const first = await acts.listAdvisoriesModifiedSince('2000-01-01T00:00:00Z', 2);
    expect(first.advisories.map((a) => a.id)).toEqual(['CVE-2021-23337', 'CVE-2021-44228']);
    expect(first.nextCursor).toBe('2021-12-20T00:00:00Z|CVE-2021-44228'); // keyset cursor (modified|id)
    const second = await acts.listAdvisoriesModifiedSince(first.nextCursor!, 2);
    expect(second).toEqual({ advisories: [expect.objectContaining({ id: 'CVE-2023-32681' })], nextCursor: null });
  });
});

describe('createAdvisoryActivities wiring', () => {
  it('fails for an unregistered source', async () => {
    const acts = createAdvisoryActivities({ feeds: registry(), store: new InMemoryAdvisoryStore() });
    await expect(acts.fetchAdvisoryPage('nvd', null)).rejects.toBeInstanceOf(UnknownFactoryKeyError);
  });

  it('syncs the CSAF feed end-to-end into Postgres', async () => {
    const store = await pgStore();
    const feed = new CsafFeed({ http: new RecordedHttpClient(defaultRecordings()), logger: new RecordingLogger(), pageSize: 2 });
    const acts = createAdvisoryActivities({ feeds: registry(feed), store });
    let res = await acts.fetchAdvisoryPage('vendor-csaf', null);
    let rounds = 1;
    while (res.hasMore) { res = await acts.fetchAdvisoryPage('vendor-csaf', res.nextCursor); rounds++; }
    expect(rounds).toBeGreaterThan(1);
    expect(await store.getCursor('vendor-csaf')).toBe(res.nextCursor);
    const rh = await store.findByAlias('GHSA-c2h4-p6q8-r9v3');
    expect(rh?.id).toBe('CVE-2026-0001');
    expect((await store.query({ ecosystem: 'pypi', packageName: 'example-lib' })).map((a) => a.id)).toEqual(['CVE-2026-0001']);
    expect((await store.listModifiedSince('2000-01-01T00:00:00Z', 100))).toHaveLength(7);
  });
});
