import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { gzipSync } from 'node:zlib';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createAdvisoryActivities, PgAdvisoryStore } from '@cvecatcher/advisory-plane';
import { FactoryRegistry, type AdvisoryFeed, type AdvisorySourceKey } from '@cvecatcher/contracts';
import { createPgliteDb, migrate } from '@cvecatcher/platform-core';
import { loadEpssCsv, loadKevCatalog, loadNvd, loadOsv } from '@cvecatcher/testkit';
import { MIRROR_BASE_URL, MirrorHttpClient } from '../src/airgap/mirror-http.js';
import { createOfflineFeeds, FeedBundleError, OfflineNvdFeed, OfflineOsvFeed } from '../src/airgap/offline-feeds.js';
import { ZipReader } from '../src/airgap/zip.js';
import { migrationDirs } from '../src/compose.js';
import { makeZip } from './zip-writer.js';

let root: string;
const json = (o: unknown) => Buffer.from(JSON.stringify(o), 'utf8');

function writeBundle(dir: string, bundleId: string) {
  mkdirSync(join(dir, 'osv', 'npm'), { recursive: true });
  mkdirSync(join(dir, 'osv', 'Go'), { recursive: true });
  mkdirSync(join(dir, 'nvd'), { recursive: true });
  mkdirSync(join(dir, 'kev'), { recursive: true });
  mkdirSync(join(dir, 'epss'), { recursive: true });
  writeFileSync(join(dir, 'manifest.json'), JSON.stringify({ format: 'cvecatcher-feeds/v1', bundleId }));
  writeFileSync(join(dir, 'osv', 'npm', 'all.zip'), makeZip([
    { name: 'GHSA-35jh-r3h4-6jhm.json', data: json(loadOsv('GHSA-35jh-r3h4-6jhm')) },
    { name: 'GHSA-jfh8-c2jp-5v3q.json', data: json(loadOsv('GHSA-jfh8-c2jp-5v3q')) },
    { name: 'MAL-2025-25502.json', data: json(loadOsv('MAL-2025-25502')) },
  ], { zip64: true }));
  writeFileSync(join(dir, 'osv', 'Go', 'all.zip'), makeZip([{ name: 'GO-2022-1059.json', data: json(loadOsv('GO-2022-1059')) }]));
  writeFileSync(join(dir, 'nvd', 'cves-0000000.json.gz'), gzipSync(json(loadNvd('CVE-2021-23337'))));
  writeFileSync(join(dir, 'nvd', 'cves-0002000.json.gz'), gzipSync(json(loadNvd('CVE-2021-44228'))));
  writeFileSync(join(dir, 'kev', 'known_exploited_vulnerabilities.json'), json(loadKevCatalog()));
  writeFileSync(join(dir, 'epss', 'epss_scores-current.csv.gz'), gzipSync(Buffer.from(loadEpssCsv(), 'utf8')));
}

beforeAll(() => {
  root = mkdtempSync(join(tmpdir(), 'vc-feeds-'));
  writeBundle(root, 'cvecatcher-feeds-20261128');
});
afterAll(() => rmSync(root, { recursive: true, force: true }));

async function drain(feed: AdvisoryFeed, cursor: string | null = null, pageSize?: number) {
  const pages = [];
  for (let i = 0; i < 20; i++) {
    const page = await feed.fetchSince(cursor, pageSize ? { pageSize } : undefined);
    pages.push(page);
    cursor = page.nextCursor;
    if (!page.hasMore) break;
  }
  return { pages, cursor };
}

describe('ZipReader', () => {
  it('reads deflated entries from plain and ZIP64 archives, in name order', async () => {
    for (const zip64 of [false, true]) {
      const p = join(root, `t${zip64}.zip`);
      writeFileSync(p, makeZip([{ name: 'b.json', data: Buffer.from('{"b":2}') }, { name: 'dir/', data: Buffer.alloc(0) }, { name: 'a.json', data: Buffer.from('{"a":1}') }], { zip64 }));
      const z = await ZipReader.open(p);
      expect(z.entries.map((e) => e.name)).toEqual(['a.json', 'b.json']);
      expect((await z.read(z.entries[1]!)).toString()).toBe('{"b":2}');
      await z.close();
    }
  });

  it('rejects files that are not zips', async () => {
    const p = join(root, 'bad.zip');
    writeFileSync(p, 'not a zip');
    await expect(ZipReader.open(p)).rejects.toThrow(/end of central directory/);
  });
});

describe('OfflineOsvFeed', () => {
  it('pages every ecosystem archive and finishes with a done cursor', async () => {
    const { pages, cursor } = await drain(new OfflineOsvFeed(root), null, 2);
    // Canonical ids prefer the CVE; the OSV ids survive as aliases.
    const names = pages.flatMap((p) => p.advisories.flatMap((a) => [a.id, ...a.aliases]));
    expect(pages.flatMap((p) => p.advisories)).toHaveLength(4);
    expect(names).toEqual(expect.arrayContaining(['GO-2022-1059', 'GHSA-35jh-r3h4-6jhm', 'CVE-2021-23337', 'MAL-2025-25502']));
    expect(pages.map((p) => p.nextCursor)).toEqual(['cvecatcher-feeds-20261128|1:0', 'cvecatcher-feeds-20261128|1:2', 'cvecatcher-feeds-20261128|done']);
    expect(cursor).toBe('cvecatcher-feeds-20261128|done');
    // Same bundle again: empty page, cursor unchanged.
    expect(await new OfflineOsvFeed(root).fetchSince(cursor)).toEqual({ advisories: [], enrichments: [], nextCursor: cursor, hasMore: false });
  });

  it('a new bundle restarts from the beginning', async () => {
    const page = await new OfflineOsvFeed(root).fetchSince('cvecatcher-feeds-20261101|done');
    expect(page.advisories.length).toBeGreaterThan(0);
    expect(page.nextCursor?.startsWith('cvecatcher-feeds-20261128|')).toBe(true);
  });

  it('rejects malformed cursors of the current bundle', async () => {
    await expect(new OfflineOsvFeed(root).fetchSince('cvecatcher-feeds-20261128|x')).rejects.toBeInstanceOf(FeedBundleError);
  });
});

describe('OfflineNvdFeed', () => {
  it('emits one NVD page file per call', async () => {
    const { pages } = await drain(new OfflineNvdFeed(root));
    expect(pages.map((p) => p.advisories.map((a) => a.id))).toEqual([['CVE-2021-23337'], ['CVE-2021-44228']]);
    expect(pages.map((p) => p.hasMore)).toEqual([true, false]);
  });
});

describe('KEV and EPSS from the mirror', () => {
  it('serve enrichments through MirrorHttpClient; EPSS resumes a paged day from the current snapshot', async () => {
    const feeds = Object.fromEntries(createOfflineFeeds(root).map((f) => [f.key, f]));
    expect(Object.keys(feeds)).toEqual(['osv', 'nvd', 'kev', 'epss']);
    const kev = await feeds['kev']!.fetchSince(null);
    expect(kev.enrichments.map((e) => e.alias)).toContain('CVE-2021-44228');
    const p1 = await feeds['epss']!.fetchSince(null, { pageSize: 1 });
    expect(p1.hasMore).toBe(true);
    // A fresh feed instance (worker restart) resumes via the dated file name, rewritten to the snapshot.
    const fresh = createOfflineFeeds(root).find((f) => f.key === 'epss')!;
    const p2 = await fresh.fetchSince(p1.nextCursor, { pageSize: 10 });
    expect(p2.enrichments.map((e) => e.alias)).toEqual(['CVE-2021-44228', 'CVE-2023-32681']);
  });

  it('MirrorHttpClient never leaves the bundle and never touches the network', async () => {
    const http = new MirrorHttpClient(root);
    expect((await http.request({ method: 'GET', url: `${MIRROR_BASE_URL}..%2F..%2Fetc%2Fpasswd` })).status).toBe(404);
    expect((await http.request({ method: 'GET', url: 'https://www.cisa.gov/kev.json' })).status).toBe(404);
    expect((await http.request({ method: 'POST', url: `${MIRROR_BASE_URL}manifest.json` })).status).toBe(404);
    expect((await http.request({ method: 'GET', url: `${MIRROR_BASE_URL}manifest.json` })).status).toBe(200);
  });
});

describe('advisory sync activities over the offline feeds (PGlite)', () => {
  it('fetchAdvisoryPage ingests the mirror into the advisory store', async () => {
    const db = await createPgliteDb();
    await migrate(db, migrationDirs());
    const feeds = new FactoryRegistry<AdvisorySourceKey, AdvisoryFeed>('AdvisoryFeed');
    for (const f of createOfflineFeeds(root)) feeds.register(f);
    const store = new PgAdvisoryStore(db);
    const acts = createAdvisoryActivities({ feeds, store });
    let cursor: string | null = null;
    for (let i = 0; i < 10; i++) {
      const r = await acts.fetchAdvisoryPage('nvd', cursor);
      cursor = r.nextCursor;
      if (!r.hasMore) break;
    }
    expect(await store.findByAlias('CVE-2021-44228')).not.toBeNull();
    const kev = await acts.fetchAdvisoryPage('kev', null);
    expect(kev.enriched).toBeGreaterThan(0);
    await db.close();
  });
});
