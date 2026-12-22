/**
 * Cached OSV dumps have a maximum age (conditional GET revalidation, atomic replacement, stale-but-kept on a
 * failed refresh, offline), one failing dump never costs the others, and KEV/EPSS failures are reported, not thrown.
 */
import { mkdtemp, readFile, rm, stat, writeFile } from 'node:fs/promises';
import { existsSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { InMemoryAdvisoryStore, StaticAdvisoryFeed } from '@cvecatcher/contracts/fakes';
import type { AdvisoryFeed, HttpClient } from '@cvecatcher/contracts';
import { NodeCommandRunner } from '@cvecatcher/platform-core';
import { describeError, importOsvBulk, packageKey, tryBackfillEnrichments, type OsvBulkImportOptions } from '../../src/backfill/index.js';

const NPM_ZIP = readFileSync(new URL('./fixtures/npm-all.zip', import.meta.url));
const NUGET_ZIP = readFileSync(new URL('./fixtures/nuget-all.zip', import.meta.url));
const NOW = new Date('2026-11-29T12:00:00.000Z');
const H = 3_600_000;
const iso = (msAgo: number) => new Date(NOW.getTime() - msAgo).toISOString();

type Req = Parameters<HttpClient['request']>[0];
type Answer = { status: number; body?: Uint8Array; headers?: Record<string, string> } | Error;

/** Answers per URL suffix (last path segments), records every request with its headers. */
function fakeHttp(answers: Record<string, Answer | Answer[]>) {
  const requests: Req[] = [];
  const http: HttpClient = {
    async request(req) {
      requests.push(req);
      const key = Object.keys(answers).find((k) => req.url.endsWith(k));
      const a0 = key ? answers[key]! : { status: 404 };
      const a = Array.isArray(a0) ? (a0.length > 1 ? a0.shift()! : a0[0]!) : a0;
      if (a instanceof Error) throw a;
      return { status: a.status, headers: a.headers ?? {}, body: a.body ?? new Uint8Array() };
    },
  };
  return { http, requests };
}

const dirs: string[] = [];
afterEach(async () => { await Promise.all(dirs.splice(0).map((d) => rm(d, { recursive: true, force: true }))); });
async function mirror(): Promise<string> {
  const d = await mkdtemp(join(tmpdir(), 'vc-wp85-mirror-'));
  dirs.push(d);
  return d;
}
/** A dump already cached in the mirror, fetched `msAgo` before NOW (meta written as the importer does). */
async function cached(dir: string, msAgo: number, meta: Record<string, string> = {}) {
  const { mkdir } = await import('node:fs/promises');
  await mkdir(join(dir, 'npm'), { recursive: true });
  await writeFile(join(dir, 'npm', 'all.zip'), NPM_ZIP);
  await writeFile(join(dir, 'npm', 'all.zip.meta.json'), JSON.stringify({ fetchedAt: iso(msAgo), ...meta }));
}
const base = (dir: string, http: HttpClient, extra: Partial<OsvBulkImportOptions> = {}): OsvBulkImportOptions => ({
  ecosystems: ['npm'], store: new InMemoryAdvisoryStore(), runner: new NodeCommandRunner(), http, mirrorDir: dir, cacheDownloads: true,
  packageFilter: new Set([packageKey('npm', 'lodash')]), maxAgeMs: 24 * H, now: () => NOW, continueOnError: true, ...extra,
});
const readMeta = async (dir: string) => JSON.parse(await readFile(join(dir, 'npm', 'all.zip.meta.json'), 'utf8')) as Record<string, string>;

describe('OSV dump freshness', () => {
  it('a first download stores the zip with its fetch time and validators', async () => {
    const dir = await mirror();
    const { http } = fakeHttp({ '/npm/all.zip': { status: 200, body: NPM_ZIP, headers: { ETag: '"v1"', 'Last-Modified': 'Sat, 28 Nov 2026 00:00:00 GMT' } } });
    const res = await importOsvBulk(base(dir, http));
    expect(res.ecosystems[0]!.imported).toBe(1);
    expect(res.ecosystems[0]!.freshness).toEqual({ fetchedAt: NOW.toISOString(), ageHours: 0, stale: false, origin: 'downloaded' });
    expect(await readMeta(dir)).toEqual({ fetchedAt: NOW.toISOString(), etag: '"v1"', lastModified: 'Sat, 28 Nov 2026 00:00:00 GMT' });
  });

  it('a dump younger than the maximum age is used without any request', async () => {
    const dir = await mirror();
    await cached(dir, 3 * H);
    const { http, requests } = fakeHttp({});
    const res = await importOsvBulk(base(dir, http));
    expect(requests).toEqual([]);
    expect(res.ecosystems[0]!.freshness).toEqual({ fetchedAt: iso(3 * H), ageHours: 3, stale: false, origin: 'cached' });
  });

  it('a stale dump is revalidated with a conditional GET: 304 keeps the zip and renews fetchedAt', async () => {
    const dir = await mirror();
    await cached(dir, 30 * H, { etag: '"v1"', lastModified: 'Sat, 28 Nov 2026 00:00:00 GMT' });
    const before = await stat(join(dir, 'npm', 'all.zip'));
    const { http, requests } = fakeHttp({ '/npm/all.zip': { status: 304 } });
    const res = await importOsvBulk(base(dir, http));
    expect(requests).toHaveLength(1);
    expect(requests[0]!.headers).toEqual({ 'if-none-match': '"v1"', 'if-modified-since': 'Sat, 28 Nov 2026 00:00:00 GMT' });
    expect(res.ecosystems[0]!.freshness).toEqual({ fetchedAt: NOW.toISOString(), ageHours: 0, stale: false, origin: 'revalidated' });
    expect(res.ecosystems[0]!.imported).toBe(1);
    expect((await stat(join(dir, 'npm', 'all.zip'))).mtimeMs).toBe(before.mtimeMs);
    expect(await readMeta(dir)).toMatchObject({ fetchedAt: NOW.toISOString(), etag: '"v1"' });
  });

  it('a stale dump is replaced by a 200 (new validators stored)', async () => {
    const dir = await mirror();
    await cached(dir, 30 * H, { etag: '"v1"' });
    // The "new" dump: the NuGet fixture, so the replacement is visible in what gets imported.
    const { http } = fakeHttp({ '/npm/all.zip': { status: 200, body: NUGET_ZIP, headers: { etag: '"v2"' } } });
    const res = await importOsvBulk(base(dir, http, { packageFilter: undefined }));
    expect(res.ecosystems[0]!.freshness?.origin).toBe('refreshed');
    expect(Buffer.compare(await readFile(join(dir, 'npm', 'all.zip')), NUGET_ZIP)).toBe(0);
    expect(await readMeta(dir)).toEqual({ fetchedAt: NOW.toISOString(), etag: '"v2"' });
  });

  it('a failed refresh keeps the old dump, imports from it and marks it stale with the error class', async () => {
    for (const failure of [{ status: 503 } as Answer, Object.assign(new TypeError('fetch failed'), { cause: { code: 'ECONNRESET' } }) as Answer]) {
      const dir = await mirror();
      await cached(dir, 30 * H, { etag: '"v1"' });
      const { http } = fakeHttp({ '/npm/all.zip': failure });
      const res = await importOsvBulk(base(dir, http));
      expect(res.failed).toEqual([]);
      expect(res.ecosystems[0]!.imported).toBe(1);
      expect(res.ecosystems[0]!.freshness).toEqual({ fetchedAt: iso(30 * H), ageHours: 30, stale: true, origin: 'cached', refreshError: failure instanceof Error ? 'ECONNRESET' : 'HTTP 503' });
      expect(Buffer.compare(await readFile(join(dir, 'npm', 'all.zip')), NPM_ZIP)).toBe(0);
      expect((await readMeta(dir)).fetchedAt).toBe(iso(30 * H));
    }
  });

  it('a download that breaks mid-stream never replaces the cached dump (streaming client)', async () => {
    const dir = await mirror();
    await cached(dir, 30 * H);
    const http = {
      request: async () => { throw new Error('download() must be used'); },
      // Like FetchHttpClient.download: writes a temp file and only renames after a complete body; here it fails first.
      download: async (_req: Req, dest: string) => { await writeFile(`${dest}.123.part`, 'PARTIAL'); await rm(`${dest}.123.part`); throw Object.assign(new Error('terminated'), { name: 'TypeError' }); },
    };
    const res = await importOsvBulk(base(dir, http));
    expect(res.ecosystems[0]!.freshness).toMatchObject({ stale: true, refreshError: 'network error' });
    expect(Buffer.compare(await readFile(join(dir, 'npm', 'all.zip')), NPM_ZIP)).toBe(0);
  });

  it('streams with download() when the client offers it', async () => {
    const dir = await mirror();
    let streamed = 0;
    const http = {
      request: async () => { throw new Error('download() must be used'); },
      download: async (_req: Req, dest: string) => { streamed++; await writeFile(dest, NPM_ZIP); return { status: 200, headers: { etag: '"s"' }, bytes: NPM_ZIP.length }; },
    };
    const res = await importOsvBulk(base(dir, http));
    expect(streamed).toBe(1);
    expect(res.ecosystems[0]!.freshness?.origin).toBe('downloaded');
    expect((await readMeta(dir)).etag).toBe('"s"');
  });

  it('--offline: never fetches; an old dump is used and marked stale; a missing one is a named failure', async () => {
    const dir = await mirror();
    await cached(dir, 50 * H);
    const { http, requests } = fakeHttp({ '/npm/all.zip': { status: 200, body: NPM_ZIP } });
    const res = await importOsvBulk(base(dir, http, { offline: true, ecosystems: ['npm', 'NuGet'] }));
    expect(requests).toEqual([]);
    expect(res.ecosystems.map((r) => [r.ecosystem, r.freshness?.stale, r.freshness?.ageHours])).toEqual([['npm', true, 50]]);
    expect(res.failed).toEqual([{ ecosystem: 'NuGet', reason: 'osv-bulk: NuGet/all.zip is not cached and offline mode never downloads', errorClass: 'error' }]);
  });

  it('refresh: true revalidates a young dump too', async () => {
    const dir = await mirror();
    await cached(dir, 1 * H, { etag: '"v1"' });
    const { http, requests } = fakeHttp({ '/npm/all.zip': { status: 304 } });
    const res = await importOsvBulk(base(dir, http, { refresh: true }));
    expect(requests).toHaveLength(1);
    expect(res.ecosystems[0]!.freshness?.origin).toBe('revalidated');
  });

  it('a dump without metadata (cached before WP-85 or copied in) ages from its mtime; a mirror not ours is never fetched', async () => {
    const dir = await mirror();
    const { mkdir, utimes } = await import('node:fs/promises');
    await mkdir(join(dir, 'npm'), { recursive: true });
    await writeFile(join(dir, 'npm', 'all.zip'), NPM_ZIP);
    await utimes(join(dir, 'npm', 'all.zip'), new Date(NOW.getTime() - 48 * H), new Date(NOW.getTime() - 48 * H));
    const { http, requests } = fakeHttp({ '/npm/all.zip': { status: 503 } });
    const airgap = await importOsvBulk(base(dir, http, { cacheDownloads: false }));
    expect(requests).toEqual([]);
    expect(airgap.ecosystems[0]!.freshness).toMatchObject({ ageHours: 48, stale: true, origin: 'cached' });
    // Our cache: an unconditional GET (no validators known).
    await importOsvBulk(base(dir, http));
    expect(requests).toHaveLength(1);
    expect(requests[0]!.headers).toBeUndefined();
    expect(existsSync(join(dir, 'npm', 'all.zip.meta.json'))).toBe(false);
  });

  it('without maxAgeMs (the worker) a cached dump is used as before, never fetched', async () => {
    const dir = await mirror();
    await cached(dir, 1000 * H);
    const { http, requests } = fakeHttp({});
    const res = await importOsvBulk(base(dir, http, { maxAgeMs: undefined }));
    expect(requests).toEqual([]);
    expect(res.ecosystems[0]!.freshness?.stale).toBe(false);
  });
});

describe('one OSV ecosystem failing', () => {
  it('a 500 on one dump is a named failure with its error class; the other ecosystems are imported', async () => {
    const dir = await mirror();
    const { http } = fakeHttp({ '/npm/all.zip': { status: 200, body: NPM_ZIP }, '/NuGet/all.zip': { status: 500 } });
    const res = await importOsvBulk(base(dir, http, { ecosystems: ['npm', 'NuGet'], packageFilter: undefined }));
    expect(res.ecosystems.map((r) => r.ecosystem)).toEqual(['npm']);
    expect(res.failed).toEqual([{ ecosystem: 'NuGet', reason: 'osv-bulk: GET https://osv-vulnerabilities.storage.googleapis.com/NuGet/all.zip -> HTTP 500', errorClass: 'HTTP 500' }]);
    expect(res.cursor).toBeNull();
  });
});

describe('tryBackfillEnrichments', () => {
  const failing = (err: Error): AdvisoryFeed => ({ key: 'kev', fetchSince: async () => { throw err; } } as unknown as AdvisoryFeed);

  it('a failing feed is reported with its error class and its cursor reset; nothing is thrown', async () => {
    const store = new InMemoryAdvisoryStore();
    await store.setCursor('kev', 'old');
    const out = await tryBackfillEnrichments(failing(Object.assign(new Error('CISA KEV catalog returned HTTP 503'), { status: 503 })), store);
    expect(out).toEqual({ source: 'kev', pages: 0, applied: 0, error: { errorClass: 'HTTP 503' } });
    expect(await store.getCursor('kev')).toBeNull();
  });

  it('a working feed is the plain backfill result', async () => {
    const store = new InMemoryAdvisoryStore();
    const kev = new StaticAdvisoryFeed('kev', [{ advisories: [], enrichments: [] }]);
    expect(await tryBackfillEnrichments(kev, store)).toEqual({ source: 'kev', pages: 1, applied: 0 });
  });

  it('describeError gives short, secret-free classes', () => {
    expect(describeError(Object.assign(new Error('x'), { name: 'TimeoutError' }))).toBe('timeout');
    expect(describeError(new SyntaxError('Unexpected token < in JSON'))).toBe('invalid response');
    expect(describeError(Object.assign(new TypeError('fetch failed'), { cause: { code: 'ENOTFOUND' } }))).toBe('ENOTFOUND');
    expect(describeError(new Error('EPSS source returned HTTP 502 for https://x?token=1'))).toBe('HTTP 502');
    expect(describeError('nope')).toBe('unknown error');
  });
});
