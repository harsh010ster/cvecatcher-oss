import { describe, expect, it } from 'vitest';
import { readFileSync } from 'node:fs';
import { InMemoryAdvisoryStore, StaticAdvisoryFeed } from '@cvecatcher/contracts/fakes';
import { NodeCommandRunner } from '@cvecatcher/platform-core';
import { backfillEnrichments, importOsvBulk } from '../../src/backfill/index.js';

const zip = readFileSync(new URL('./fixtures/npm-all.zip', import.meta.url));
const http = { request: async (r: { url: string }) => ({ status: r.url.endsWith('/npm/all.zip') ? 200 : 404, headers: {}, body: new Uint8Array(zip) }) };

describe('importOsvBulk', () => {
  it('imports every record of the dump, skips unparseable ones, and sets the OSV cursor', async () => {
    const store = new InMemoryAdvisoryStore();
    const res = await importOsvBulk({ ecosystems: ['npm'], store, runner: new NodeCommandRunner(), http, batchSize: 1 });
    expect(res.ecosystems[0]).toMatchObject({ ecosystem: 'npm', records: 3, imported: 2, skipped: 1, newestModified: '2024-03-01T00:00:00Z' });
    expect((await store.get('CVE-2021-23337'))?.aliases).toContain('GHSA-35jh-r3h4-6jhm');
    expect((await store.query({ ecosystem: 'npm', packageName: 'evil-pkg' }))[0]?.malicious).toBe(true);
    expect(await store.getCursor('osv')).toBe('2024-03-01T00:00:00Z');
  });
  it('can skip malicious-package records and rejects unknown ecosystems', async () => {
    const store = new InMemoryAdvisoryStore();
    await importOsvBulk({ ecosystems: ['npm'], store, runner: new NodeCommandRunner(), http, skipMalicious: true });
    expect(await store.query({ ecosystem: 'npm', packageName: 'evil-pkg' })).toEqual([]);
    await expect(importOsvBulk({ ecosystems: ['Haskell'], store, runner: new NodeCommandRunner(), http })).rejects.toThrow(/unsupported/);
  });
});

describe('backfillEnrichments', () => {
  it('applies KEV-style enrichments to existing advisories and stores the cursor', async () => {
    const store = new InMemoryAdvisoryStore();
    await importOsvBulk({ ecosystems: ['npm'], store, runner: new NodeCommandRunner(), http });
    const kev = new StaticAdvisoryFeed('kev', [{ advisories: [], enrichments: [{ alias: 'CVE-2021-23337', kev: { dateAdded: '2025-01-01' } }] }]);
    expect(await backfillEnrichments(kev, store)).toEqual({ pages: 1, applied: 1 });
    expect((await store.get('CVE-2021-23337'))?.kev?.dateAdded).toBe('2025-01-01');
    expect(await store.getCursor('kev')).toBe('1');
  });
});

describe('importOsvBulk packageFilter and download cache (dogfood fix for slow backfill)', () => {
  it('imports only advisories for the given packages and caches the dump', async () => {
    const { mkdtemp } = await import('node:fs/promises');
    const { existsSync } = await import('node:fs');
    const { tmpdir } = await import('node:os');
    const { join } = await import('node:path');
    const { packageKey } = await import('../../src/backfill/index.js');
    const mirror = await mkdtemp(join(tmpdir(), 'osv-mirror-'));
    const store = new InMemoryAdvisoryStore();
    let downloads = 0;
    const countingHttp = { request: async (r: { url: string }) => { downloads++; return http.request(r); } };
    const opts = { ecosystems: ['npm'], store, runner: new NodeCommandRunner(), http: countingHttp, mirrorDir: mirror, cacheDownloads: true, packageFilter: new Set([packageKey('npm', 'lodash')]) };
    const res = await importOsvBulk(opts);
    expect(res.ecosystems[0]).toMatchObject({ imported: 1, skipped: 2 });
    expect(await store.query({ ecosystem: 'npm', packageName: 'evil-pkg' })).toEqual([]);
    expect(existsSync(join(mirror, 'npm', 'all.zip'))).toBe(true);
    await importOsvBulk(opts);
    expect(downloads).toBe(1);
  });
});

describe('importOsvBulk name index (warm CLI scans re-parsed the whole npm dump)', () => {
  const setup = async () => {
    const { mkdtemp } = await import('node:fs/promises');
    const { tmpdir } = await import('node:os');
    const { join } = await import('node:path');
    const mirror = await mkdtemp(join(tmpdir(), 'osv-mirror-'));
    const unzipCalls: string[][] = [];
    const inner = new NodeCommandRunner();
    const runner = { run: (c: Parameters<NodeCommandRunner['run']>[0]) => { unzipCalls.push(c.args); return inner.run(c); } };
    return { mirror, unzipCalls, runner, zipPath: join(mirror, 'npm', 'all.zip'), indexPath: join(mirror, 'npm', 'all.zip.index.json') };
  };
  const snapshot = async (store: InMemoryAdvisoryStore) => JSON.stringify([
    ...(await store.query({ ecosystem: 'npm', packageName: 'lodash' })), ...(await store.query({ ecosystem: 'npm', packageName: 'evil-pkg' })),
  ]);

  it('builds the index on the first filtered run and reads only the filtered records afterwards, with identical results', async () => {
    const { existsSync } = await import('node:fs');
    const { packageKey } = await import('../../src/backfill/index.js');
    const { mirror, unzipCalls, runner, indexPath } = await setup();
    const packageFilter = new Set([packageKey('npm', 'lodash'), packageKey('npm', 'not-in-dump')]);
    const cold = new InMemoryAdvisoryStore();
    const a = await importOsvBulk({ ecosystems: ['npm'], store: cold, runner, http, mirrorDir: mirror, cacheDownloads: true, packageFilter });
    expect(a.ecosystems[0]).toMatchObject({ read: 'full', records: 3, imported: 1, skipped: 2 });
    expect(existsSync(indexPath)).toBe(true);

    const warm = new InMemoryAdvisoryStore();
    unzipCalls.length = 0;
    const b = await importOsvBulk({ ecosystems: ['npm'], store: warm, runner, http, mirrorDir: mirror, cacheDownloads: true, packageFilter });
    expect(b.ecosystems[0]).toMatchObject({ read: 'index', records: 3, imported: 1, skipped: 2, affectedPackages: [packageKey('npm', 'lodash')] });
    // Same result apart from how it was read and where the dump came from (WP-85 freshness: downloaded, then cached).
    expect({ ...b.ecosystems[0], read: 'full', freshness: undefined }).toEqual({ ...a.ecosystems[0], freshness: undefined });
    expect(b.cursor).toBe(a.cursor);
    expect(await snapshot(warm)).toBe(await snapshot(cold));
    // Only the one lodash record was extracted, not the whole dump.
    expect(unzipCalls).toHaveLength(1);
    expect(unzipCalls[0]!.filter((x) => x.endsWith('.json'))).toHaveLength(1);
  });

  it('ignores a stale or corrupt index and rebuilds it; useIndex: false never writes one', async () => {
    const { writeFile, readFile, utimes } = await import('node:fs/promises');
    const { existsSync } = await import('node:fs');
    const { packageKey } = await import('../../src/backfill/index.js');
    const { mirror, runner, zipPath, indexPath } = await setup();
    const packageFilter = new Set([packageKey('npm', 'evil-pkg')]);
    const run = (over: object = {}) => importOsvBulk({ ecosystems: ['npm'], store: new InMemoryAdvisoryStore(), runner, http, mirrorDir: mirror, cacheDownloads: true, packageFilter, ...over });

    const off = await run({ useIndex: false });
    expect(off.ecosystems[0]!.read).toBe('full');
    expect(existsSync(indexPath)).toBe(false);

    await run();
    expect((await run()).ecosystems[0]!.read).toBe('index');
    await utimes(zipPath, new Date('2030-01-01'), new Date('2030-01-01')); // "a new dump was downloaded"
    const stale = await run();
    expect(stale.ecosystems[0]).toMatchObject({ read: 'full', imported: 1, digest: off.ecosystems[0]!.digest });
    expect(JSON.parse(await readFile(indexPath, 'utf8')).zipMtimeMs).toBe(new Date('2030-01-01').getTime());

    await writeFile(indexPath, '{not json');
    expect((await run()).ecosystems[0]).toMatchObject({ read: 'full', imported: 1 });
    expect((await run()).ecosystems[0]!.read).toBe('index');
  });

  it('digest changes only when the imported advisories change', async () => {
    const { packageKey } = await import('../../src/backfill/index.js');
    const { mirror, runner } = await setup();
    const run = (names: string[]) => importOsvBulk({ ecosystems: ['npm'], store: new InMemoryAdvisoryStore(), runner, http, mirrorDir: mirror, cacheDownloads: true, packageFilter: new Set(names.map((n) => packageKey('npm', n))) });
    const lodash = (await run(['lodash'])).ecosystems[0]!.digest;
    expect((await run(['lodash', 'left-pad'])).ecosystems[0]!.digest).toBe(lodash);
    expect((await run(['lodash', 'evil-pkg'])).ecosystems[0]!.digest).not.toBe(lodash);
  });
});

describe('importOsvBulk name index: NuGet ids are case-insensitive (D8 jellyfin: 12 -> 1 findings once warm)', () => {
  it('a warm, indexed run finds the mixed-case NuGet id exactly as the cold run does', async () => {
    const { mkdtemp } = await import('node:fs/promises');
    const { tmpdir } = await import('node:os');
    const { join } = await import('node:path');
    const { packageKey } = await import('../../src/backfill/index.js');
    const nugetZip = readFileSync(new URL('./fixtures/nuget-all.zip', import.meta.url));
    const nugetHttp = { request: async (r: { url: string }) => ({ status: r.url.endsWith('/NuGet/all.zip') ? 200 : 404, headers: {}, body: new Uint8Array(nugetZip) }) };
    const mirror = await mkdtemp(join(tmpdir(), 'osv-mirror-nuget-'));
    const runner = new NodeCommandRunner();
    // The CLI builds the filter from inventory names, which may be cased differently from OSV's spelling.
    const packageFilter = new Set([packageKey('nuget', 'newtonsoft.json')]);
    const run = async () => {
      const store = new InMemoryAdvisoryStore();
      const r = await importOsvBulk({ ecosystems: ['NuGet'], store, runner, http: nugetHttp, mirrorDir: mirror, cacheDownloads: true, packageFilter });
      return { r: r.ecosystems[0]!, found: (await store.query({ ecosystem: 'nuget', packageName: 'Newtonsoft.Json' })).map((a) => a.id) };
    };
    const cold = await run();
    expect(cold.r).toMatchObject({ read: 'full', imported: 1 });
    expect(cold.found).toEqual(['CVE-2024-21907']);
    const warm = await run();
    expect(warm.r).toMatchObject({ read: 'index', imported: 1 });
    expect(warm.found).toEqual(cold.found);
  });
});

describe('importOsvBulk continueOnError (Wave 6: one unreadable dump must not abort the scan)', () => {
  it('imports the readable dumps, lists the failed one, and does not advance the cursor', async () => {
    const store = new InMemoryAdvisoryStore();
    const runner = new NodeCommandRunner();
    const r = await importOsvBulk({ ecosystems: ['npm', 'NuGet'], store, runner, http, continueOnError: true });
    expect(r.ecosystems.map((e) => e.ecosystem)).toEqual(['npm']);
    expect(r.failed).toEqual([{ ecosystem: 'NuGet', reason: expect.stringContaining('HTTP 404'), errorClass: 'HTTP 404' }]);
    expect(r.cursor).toBeNull();
    expect(await store.getCursor('osv')).toBeNull();
    // Default: the first failure still throws.
    await expect(importOsvBulk({ ecosystems: ['NuGet'], store, runner, http })).rejects.toThrow(/HTTP 404/);
  });
});

describe('importOsvBulk unchangedDigests (warm scans re-upserted the same records)', () => {
  it('writes nothing when the selection hashes to the given digest, and imports normally otherwise', async () => {
    const { packageKey } = await import('../../src/backfill/index.js');
    const packageFilter = new Set([packageKey('npm', 'lodash')]);
    const first = await importOsvBulk({ ecosystems: ['npm'], store: new InMemoryAdvisoryStore(), runner: new NodeCommandRunner(), http, packageFilter });
    const digest = first.ecosystems[0]!.digest;

    const store = new InMemoryAdvisoryStore();
    let upserts = 0;
    const orig = store.upsert.bind(store);
    store.upsert = async (a) => { upserts++; return orig(a); };
    const same = await importOsvBulk({ ecosystems: ['npm'], store, runner: new NodeCommandRunner(), http, packageFilter, unchangedDigests: { npm: digest } });
    expect(same.ecosystems[0]).toMatchObject({ unchanged: true, imported: 1, skipped: 2, digest });
    expect(upserts).toBe(0);
    expect(same.cursor).toBe(first.cursor);

    const other = await importOsvBulk({ ecosystems: ['npm'], store, runner: new NodeCommandRunner(), http, packageFilter, unchangedDigests: { npm: 'stale' }, batchSize: 1 });
    expect(other.ecosystems[0]).toMatchObject({ unchanged: false, imported: 1, digest });
    expect(upserts).toBe(1);
    expect((await store.get('CVE-2021-23337'))?.id).toBe('CVE-2021-23337');
  });
});
