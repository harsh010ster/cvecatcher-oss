import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { RecordingLogger } from '@cvecatcher/contracts/fakes';
import type { HttpClient } from '@cvecatcher/contracts';
import type { Db } from '../../src/runtime/db.js';
import {
  InMemoryRegistryCacheStore,
  PersistentRegistryCache,
  PgRegistryCacheStore,
  registryCacheKey,
  registryRuleFor,
  type CachedEntry,
  type RegistryCacheStore,
} from '../../src/registry-cache/index.js';
import { freshDb } from '../tenancy/db-fixture.js';
import { MutableClock, RecordedRegistry, text, type Recording } from './helpers.js';

const NPM_LODASH = 'https://registry.npmjs.org/lodash';
const PYPI_REQUESTS = 'https://pypi.org/pypi/requests/json';
const NPM_MISSING = 'https://registry.npmjs.org/does-not-exist-xyz';

const lodashDoc = { name: 'lodash', 'dist-tags': { latest: '4.17.21' }, versions: Object.fromEntries(Array.from({ length: 200 }, (_, i) => [`4.17.${i}`, { version: `4.17.${i}` }])) };

function recordings(): Record<string, Recording> {
  return {
    [`GET ${NPM_LODASH}`]: { body: lodashDoc, headers: { 'Content-Type': 'application/json', ETag: 'W/"lodash-1"', 'Last-Modified': 'Sat, 20 Feb 2021 15:42:16 GMT', 'Set-Cookie': 'x=1' } },
    [`GET ${PYPI_REQUESTS}`]: { body: { info: { name: 'requests', version: '2.32.3' } }, headers: { 'content-type': 'application/json' } },
    [`GET ${NPM_MISSING}`]: { status: 404, body: { error: 'Not found' } },
  };
}

let db: Db;
let clock: MutableClock;
let registry: RecordedRegistry;
let logger: RecordingLogger;
let store: PgRegistryCacheStore;
let cache: PersistentRegistryCache;

beforeEach(async () => {
  db = await freshDb();
  clock = new MutableClock();
  registry = new RecordedRegistry(recordings());
  logger = new RecordingLogger();
  store = new PgRegistryCacheStore(db);
  cache = new PersistentRegistryCache(registry, { store, clock, logger });
});
afterEach(async () => {
  await cache.idle();
  await db.close();
});

const get = (url: string, headers?: Record<string, string>) => cache.request({ method: 'GET', url, ...(headers ? { headers } : {}) });

describe('PersistentRegistryCache', () => {
  it('miss then hit: the second request makes no network call and returns the same body', async () => {
    const a = await get(NPM_LODASH);
    expect(a.headers['x-cvecatcher-cache']).toBe('miss');
    clock.advance(60);
    const b = await get(NPM_LODASH);
    expect(registry.count).toBe(1);
    expect(b.status).toBe(200);
    expect(b.headers['x-cvecatcher-cache']).toBe('hit');
    expect(JSON.parse(text(b.body))).toEqual(lodashDoc);
    // Only selected headers are kept (never Set-Cookie).
    expect(b.headers).toEqual({ 'content-type': 'application/json', etag: 'W/"lodash-1"', 'last-modified': 'Sat, 20 Feb 2021 15:42:16 GMT', 'x-cvecatcher-cache': 'hit' });
    expect(cache.stats()).toMatchObject({ requests: 2, misses: 1, hits: 1, networkRequests: 1 });
  });

  it('is shared across cache instances (persistent, all tenants)', async () => {
    await get(NPM_LODASH);
    const other = new PersistentRegistryCache(registry, { store: new PgRegistryCacheStore(db), clock });
    expect((await other.request({ method: 'GET', url: NPM_LODASH })).headers['x-cvecatcher-cache']).toBe('hit');
    expect(registry.count).toBe(1);
  });

  it('stores the body compressed with validators in registry.http_cache', async () => {
    await get(NPM_LODASH);
    const { rows } = await db.admin((sql) =>
      sql.query<{ host: string; body_bytes: number; stored_bytes: number; etag: string; last_modified: string; status: number }>(
        `SELECT host, body_bytes, octet_length(body) AS stored_bytes, etag, last_modified, status FROM registry.http_cache`,
      ),
    );
    expect(rows).toHaveLength(1);
    expect(rows[0]).toMatchObject({ host: 'registry.npmjs.org', status: 200, etag: 'W/"lodash-1"', last_modified: 'Sat, 20 Feb 2021 15:42:16 GMT' });
    expect(rows[0]!.stored_bytes).toBeLessThan(rows[0]!.body_bytes / 3);
  });

  it('revalidates after the TTL with If-None-Match / If-Modified-Since; 304 refreshes the TTL only', async () => {
    await get(NPM_LODASH);
    const first = await cache.entryInfo(NPM_LODASH);
    clock.advance(3601);
    const r = await get(NPM_LODASH);
    expect(r.headers['x-cvecatcher-cache']).toBe('revalidated');
    expect(JSON.parse(text(r.body))).toEqual(lodashDoc);
    expect(registry.seen[1]!.headers).toMatchObject({ 'if-none-match': 'W/"lodash-1"', 'if-modified-since': 'Sat, 20 Feb 2021 15:42:16 GMT' });
    const after = await cache.entryInfo(NPM_LODASH);
    expect(after!.changedAt).toEqual(first!.changedAt);
    expect(after!.expiresAt.getTime()).toBe(clock.now().getTime() + 3600_000);
    expect(await cache.changedSince(NPM_LODASH, first!.fetchedAt)).toBe(false);
    // Fresh again: no request.
    await get(NPM_LODASH);
    expect(registry.count).toBe(2);
  });

  it('"changed since": a new release changes the content hash and changed_at', async () => {
    await get(NPM_LODASH);
    const checkedAt = clock.now();
    clock.advance(3601);
    registry.recordings[`GET ${NPM_LODASH}`] = { body: { ...lodashDoc, 'dist-tags': { latest: '4.17.22' } }, headers: { etag: 'W/"lodash-2"' } };
    const r = await get(NPM_LODASH);
    expect(r.headers['x-cvecatcher-cache']).toBe('miss');
    expect(await cache.changedSince(NPM_LODASH, checkedAt)).toBe(true);
    expect(await cache.changedSince(NPM_LODASH, clock.now())).toBe(false);
    expect(await cache.changedSince('https://registry.npmjs.org/never-fetched', checkedAt)).toBeNull();
  });

  it('a 200 with an identical body after expiry (no validators) does not count as a change', async () => {
    await get(PYPI_REQUESTS);
    const t0 = clock.now();
    clock.advance(3601);
    await get(PYPI_REQUESTS);
    expect(registry.count).toBe(2);
    expect(await cache.changedSince(PYPI_REQUESTS, t0)).toBe(false);
  });

  it.each([
    ['authorization', { authorization: 'Bearer npm_secret' }],
    ['Authorization (case)', { Authorization: 'Basic dXNlcjpwYXNz' }],
    ['cookie', { cookie: 'session=1' }],
    ['own conditional header', { 'if-none-match': 'x' }],
  ])('never shares requests with %s', async (_n, headers) => {
    await get(NPM_LODASH, headers);
    await get(NPM_LODASH, headers);
    expect(registry.count).toBe(2);
    const { rows } = await db.admin((sql) => sql.query(`SELECT key FROM registry.http_cache`));
    expect(rows).toEqual([]);
    expect(cache.stats().bypassed).toBe(2);
  });

  it('passes through non-GET, non-allow-listed hosts, userinfo, ports and plain http', async () => {
    const urls = ['https://npm.internal.example/lodash', 'https://user:pw@registry.npmjs.org/lodash', 'https://registry.npmjs.org:8443/lodash', 'http://registry.npmjs.org/lodash'];
    const recs = Object.fromEntries(urls.map((u) => [`GET ${u}`, { body: 'x' }]));
    const reg = new RecordedRegistry({ ...recs, [`POST ${PYPI_REQUESTS}`]: { body: 'x' } });
    const c = new PersistentRegistryCache(reg, { store, clock });
    for (const u of urls) for (let i = 0; i < 2; i++) await c.request({ method: 'GET', url: u });
    for (let i = 0; i < 2; i++) await c.request({ method: 'POST', url: PYPI_REQUESTS, body: '{}' });
    expect(reg.count).toBe(urls.length * 2 + 2);
    expect(c.stats().bypassed).toBe(urls.length * 2 + 2);
  });

  it('only caches the public paths of hosts that also serve private data', () => {
    expect(registryRuleFor('https://api.github.com/repos/scinfu/SwiftSoup/tags')).not.toBeNull();
    expect(registryRuleFor('https://api.github.com/user/repos')).toBeNull();
    expect(registryRuleFor('https://api.github.com/repos/acme/private/contents/x')).toBeNull();
    expect(registryRuleFor('https://pypi.org/manage/projects/')).toBeNull();
    expect(registryRuleFor('https://api.osv.dev/v1/vulns/GHSA-xxxx')).not.toBeNull();
  });

  it('keys on Accept (npm abbreviated vs full documents)', async () => {
    await get(NPM_LODASH, { accept: 'application/vnd.npm.install-v1+json' });
    await get(NPM_LODASH);
    await get(NPM_LODASH, { Accept: 'application/vnd.npm.install-v1+json' });
    expect(registry.count).toBe(2);
    expect(registryCacheKey(NPM_LODASH)).not.toBe(registryCacheKey(NPM_LODASH, 'application/vnd.npm.install-v1+json'));
  });

  it('negative-caches 404 with a short TTL', async () => {
    expect((await get(NPM_MISSING)).status).toBe(404);
    clock.advance(300);
    const r = await get(NPM_MISSING);
    expect(r.status).toBe(404);
    expect(r.headers['x-cvecatcher-cache']).toBe('negative-hit');
    expect(registry.count).toBe(1);
    clock.advance(301);
    await get(NPM_MISSING);
    expect(registry.count).toBe(2);
    expect(registry.seen[1]!.headers['if-none-match']).toBeUndefined();
  });

  it('serves stale entries when the registry fails (network error, 5xx, 429), within maxStaleSec', async () => {
    const c = new PersistentRegistryCache(registry, { store, clock, logger, maxStaleSec: 86_400 });
    await c.request({ method: 'GET', url: NPM_LODASH });
    clock.advance(3601);
    registry.failWith = 'throw';
    const a = await c.request({ method: 'GET', url: NPM_LODASH });
    expect(a.headers['x-cvecatcher-cache']).toBe('stale');
    expect(JSON.parse(text(a.body))).toEqual(lodashDoc);
    for (const status of [503, 429]) {
      registry.failWith = status;
      expect((await c.request({ method: 'GET', url: NPM_LODASH })).headers['x-cvecatcher-cache']).toBe('stale');
    }
    expect(c.stats().staleServed).toBe(3);
    // Logged without the URL (package names stay out of logs).
    expect(logger.lines.some((l) => JSON.stringify(l).includes('lodash'))).toBe(false);
    // Too old for stale-on-error: the failure surfaces.
    clock.advance(86_400);
    registry.failWith = 'throw';
    await expect(c.request({ method: 'GET', url: NPM_LODASH })).rejects.toThrow('ECONNRESET');
    registry.failWith = 503;
    expect((await c.request({ method: 'GET', url: NPM_LODASH })).status).toBe(503);
  });

  it('a failure without a cached entry is not cached', async () => {
    registry.failWith = 500;
    expect((await get(NPM_LODASH)).status).toBe(500);
    registry.failWith = null;
    expect((await get(NPM_LODASH)).status).toBe(200);
    expect(registry.count).toBe(2);
  });

  it('deduplicates concurrent requests for the same key into one fetch', async () => {
    registry.delayMs = 20;
    const results = await Promise.all(Array.from({ length: 8 }, () => get(NPM_LODASH)));
    expect(registry.count).toBe(1);
    expect(new Set(results.map((r) => text(r.body))).size).toBe(1);
    expect(cache.stats()).toMatchObject({ deduplicated: 7, misses: 1 });
    // Each caller gets its own copy.
    results[0]!.body[0] = 0;
    expect(results[1]!.body[0]).not.toBe(0);
  });

  it('honours Cache-Control no-store / private and the per-entry size cap', async () => {
    registry.recordings[`GET ${PYPI_REQUESTS}`] = { body: { info: {} }, headers: { 'cache-control': 'private, max-age=0' } };
    await get(PYPI_REQUESTS);
    await get(PYPI_REQUESTS);
    expect(registry.count).toBe(2);
    const small = new PersistentRegistryCache(registry, { store, clock, maxEntryBytes: 100 });
    await small.request({ method: 'GET', url: NPM_LODASH });
    await small.request({ method: 'GET', url: NPM_LODASH });
    expect(registry.count).toBe(4);
  });

  it('degrades to pass-through when the store fails', async () => {
    const broken: RegistryCacheStore = {
      get: async () => { throw new Error('connection refused to db-host'); },
      put: async () => { throw new Error('boom'); },
      touch: async () => { throw new Error('boom'); },
      evict: async () => { throw new Error('boom'); },
    };
    const c = new PersistentRegistryCache(registry, { store: broken, clock, logger });
    expect((await c.request({ method: 'GET', url: NPM_LODASH })).status).toBe(200);
    expect((await c.request({ method: 'GET', url: NPM_LODASH })).status).toBe(200);
    expect(c.stats().storeErrors).toBe(4);
    expect(logger.lines.every((l) => !JSON.stringify(l).includes('db-host'))).toBe(true);
  });

  it('evicts entries past the stale window and least recently used ones above the size cap', async () => {
    const recs: Record<string, Recording> = {};
    for (let i = 0; i < 6; i++) recs[`GET https://registry.npmjs.org/p${i}`] = { body: 'x'.repeat(1000) + i };
    const reg = new RecordedRegistry(recs);
    const c = new PersistentRegistryCache(reg, { store, clock, maxStaleSec: 3600, maxTotalBytes: 3 * 340, evictEvery: 0, touchIntervalSec: 0 });
    await c.request({ method: 'GET', url: 'https://registry.npmjs.org/p0' });
    clock.advance(2 * 3600 + 1); // p0 expired more than maxStaleSec ago
    for (let i = 1; i < 6; i++) {
      clock.advance(1);
      await c.request({ method: 'GET', url: `https://registry.npmjs.org/p${i}` });
    }
    clock.advance(1);
    await c.request({ method: 'GET', url: 'https://registry.npmjs.org/p1' }); // p1 hit (touch)
    const r = await c.maintenance();
    const { rows } = await db.admin((sql) => sql.query<{ url: string }>(`SELECT url FROM registry.http_cache ORDER BY url`));
    expect(rows.map((x) => x.url.split('/').pop())).toEqual(['p1', 'p4', 'p5']);
    expect(r.evicted).toBe(3);
  });

  it('runs eviction in the background every N writes', async () => {
    const mem = new InMemoryRegistryCacheStore();
    const recs: Record<string, Recording> = {};
    for (let i = 0; i < 4; i++) recs[`GET https://registry.npmjs.org/q${i}`] = { body: 'y'.repeat(500) };
    const c = new PersistentRegistryCache(new RecordedRegistry(recs), { store: mem, clock, maxTotalBytes: 2 * 800, evictEvery: 2 });
    for (let i = 0; i < 4; i++) {
      clock.advance(1);
      await c.request({ method: 'GET', url: `https://registry.npmjs.org/q${i}` });
    }
    await c.idle();
    expect([...mem.entries.values()].map((e: CachedEntry) => e.url.split('/').pop()).sort()).toEqual(['q2', 'q3']);
  });

  it('works with the in-memory store too', async () => {
    const c = new PersistentRegistryCache(registry as HttpClient, { store: new InMemoryRegistryCacheStore(), clock });
    await c.request({ method: 'GET', url: NPM_LODASH });
    expect((await c.request({ method: 'GET', url: NPM_LODASH })).headers['x-cvecatcher-cache']).toBe('hit');
  });
});
