import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import type { HttpClient } from '@cvecatcher/contracts';
import { advisoryFeedConformance } from '@cvecatcher/contracts/conformance';
import { RecordedHttpClient } from '@cvecatcher/platform-core';
import {
  EPSS_API_URL, EPSS_CSV_BASE_URL, EpssFeed, EpssHttpError, decodeEpssCursor, parseEpssCsv,
} from '../../../src/feeds/epss/index.js';

/** Real EPSS daily CSV (5 rows kept), recorded 2026-11-28 from epss.empiricalsecurity.com. */
const CSV_GZ = new Uint8Array(readFileSync(new URL('./fixtures/epss_scores-sample.csv.gz', import.meta.url)));
const CSV_TEXT = readFileSync(new URL('./fixtures/epss_scores-sample.csv', import.meta.url), 'utf8');
const CURRENT = `${EPSS_CSV_BASE_URL}/epss_scores-current.csv.gz`;
const DATED = `${EPSS_CSV_BASE_URL}/epss_scores-2026-11-27.csv.gz`;

/** RecordedHttpClient only carries string bodies; gzip needs raw bytes. Same semantics: unrecorded requests throw. */
class BinaryRecordedHttpClient implements HttpClient {
  readonly requests: string[] = [];
  constructor(private readonly recordings: Record<string, { status?: number; body: Uint8Array; headers?: Record<string, string> }>) {}
  async request(req: Parameters<HttpClient['request']>[0]) {
    const key = `${req.method} ${req.url}`;
    this.requests.push(key);
    const r = this.recordings[key];
    if (!r) throw new Error(`BinaryRecordedHttpClient: no recording for ${key}`);
    return { status: r.status ?? 200, headers: r.headers ?? {}, body: r.body };
  }
}

const csvHttp = () => new BinaryRecordedHttpClient({ [`GET ${CURRENT}`]: { body: CSV_GZ }, [`GET ${DATED}`]: { body: CSV_GZ } });

advisoryFeedConformance('EpssFeed csv (recorded)', () => new EpssFeed({ http: csvHttp() }));

describe('parseEpssCsv', () => {
  it('parses the gzip file, its score date and model version, sorted by CVE', () => {
    const csv = parseEpssCsv(CSV_GZ);
    expect(csv.date).toBe('2026-11-27');
    expect(csv.modelVersion).toBe('v2026.06.15');
    expect(csv.rows.map((r) => r.cve)).toEqual(['CVE-1999-0001', 'CVE-2014-0160', 'CVE-2021-44228', 'CVE-2023-4966', 'CVE-2024-3094']);
    expect(csv.rows[2]).toEqual({ cve: 'CVE-2021-44228', score: 0.99999, percentile: 1 });
  });

  it('accepts an already-decompressed body', () => {
    expect(parseEpssCsv(new TextEncoder().encode(CSV_TEXT))).toEqual(parseEpssCsv(CSV_GZ));
  });

  it('rejects files without a score date or header', () => {
    expect(() => parseEpssCsv(new TextEncoder().encode('cve,epss,percentile\nCVE-1-1,0.1,0.2\n'))).toThrow(/score_date/);
    expect(() => parseEpssCsv(new TextEncoder().encode('#score_date:2026-01-01T00:00:00Z\nfoo,bar\n'))).toThrow(/header/);
  });
});

describe('EpssFeed (csv)', () => {
  it('emits enrichments only, cursor = score date', async () => {
    const p = await new EpssFeed({ http: csvHttp() }).fetchSince(null);
    expect(p.advisories).toEqual([]);
    expect(p.hasMore).toBe(false);
    expect(p.nextCursor).toBe('2026-11-27');
    expect(p.enrichments).toHaveLength(5);
    expect(p.enrichments.find((e) => e.alias === 'CVE-2024-3094')).toEqual({
      alias: 'CVE-2024-3094', epss: { score: 0.30832, percentile: 0.98661, date: '2026-11-27' },
    });
  });

  it('returns no items when the score date is unchanged (or older)', async () => {
    const f = new EpssFeed({ http: csvHttp() });
    expect(await f.fetchSince('2026-11-27')).toEqual({ advisories: [], enrichments: [], nextCursor: '2026-11-27', hasMore: false });
    expect(await f.fetchSince('2026-11-28')).toEqual({ advisories: [], enrichments: [], nextCursor: '2026-11-28', hasMore: false });
  });

  it('pages through a day with date@offset cursors, downloading the file once', async () => {
    const http = csvHttp();
    const f = new EpssFeed({ http, pageSize: 2 });
    const p1 = await f.fetchSince('2026-11-26');
    expect(p1.enrichments.map((e) => e.alias)).toEqual(['CVE-1999-0001', 'CVE-2014-0160']);
    expect(p1).toMatchObject({ hasMore: true, nextCursor: '2026-11-27@2' });
    const p2 = await f.fetchSince(p1.nextCursor);
    expect(p2).toMatchObject({ hasMore: true, nextCursor: '2026-11-27@4' });
    const p3 = await f.fetchSince(p2.nextCursor);
    expect(p3.enrichments.map((e) => e.alias)).toEqual(['CVE-2024-3094']);
    expect(p3).toMatchObject({ hasMore: false, nextCursor: '2026-11-27' });
    expect(http.requests).toEqual([`GET ${CURRENT}`]);
  });

  it('resumes a page on a fresh worker from the dated file', async () => {
    const http = csvHttp();
    const p = await new EpssFeed({ http }).fetchSince('2026-11-27@3', { pageSize: 10 });
    expect(p.enrichments.map((e) => e.alias)).toEqual(['CVE-2023-4966', 'CVE-2024-3094']);
    expect(http.requests).toEqual([`GET ${DATED}`]);
  });

  it('follows a "current" redirect when the HTTP client does not', async () => {
    const http = new BinaryRecordedHttpClient({
      [`GET ${CURRENT}`]: { status: 302, headers: { location: 'epss_scores-2026-11-27.csv.gz' }, body: new Uint8Array() },
      [`GET ${DATED}`]: { body: CSV_GZ },
    });
    const p = await new EpssFeed({ http }).fetchSince(null);
    expect(p.enrichments).toHaveLength(5);
    expect(http.requests).toEqual([`GET ${CURRENT}`, `GET ${DATED}`]);
  });

  it('throws on HTTP errors and bad cursors', async () => {
    const http = new BinaryRecordedHttpClient({ [`GET ${CURRENT}`]: { status: 404, body: new Uint8Array() } });
    await expect(new EpssFeed({ http }).fetchSince(null)).rejects.toBeInstanceOf(EpssHttpError);
    expect(() => decodeEpssCursor('yesterday')).toThrow();
    expect(() => decodeEpssCursor('2026-11-27@-1')).toThrow();
    expect(decodeEpssCursor('2026-11-27@5')).toEqual({ date: '2026-11-27', offset: 5 });
  });
});

// ---------------------------------------------------------------- FIRST EPSS API
const apiRow = (cve: string, epss: string, percentile: string) => ({ cve, epss, percentile, date: '2026-11-27' });
const apiPage = (offset: number, data: ReturnType<typeof apiRow>[]) => ({
  status: 'OK', 'status-code': 200, version: '1.0', access: 'public', total: 3, offset, limit: 2, data,
});
const apiHttp = () =>
  new RecordedHttpClient({
    [`GET ${EPSS_API_URL}?limit=2&offset=0`]: {
      body: apiPage(0, [apiRow('CVE-2023-4966', '0.999990000', '0.999980000'), apiRow('CVE-2021-44228', '0.999990000', '1.000000000')]),
    },
    [`GET ${EPSS_API_URL}?date=2026-11-27&limit=2&offset=2`]: { body: apiPage(2, [apiRow('CVE-2014-0160', '0.999990000', '0.999980000')]) },
    [`GET ${EPSS_API_URL}?limit=10000&offset=0`]: { body: { ...apiPage(0, [apiRow('CVE-2014-0160', '0.999990000', '0.999980000')]), total: 1 } },
  });

advisoryFeedConformance('EpssFeed api (recorded)', () => new EpssFeed({ http: apiHttp(), source: 'api' }));

describe('EpssFeed (api)', () => {
  it('pages with limit/offset and pins the date after the first page', async () => {
    const http = apiHttp();
    const f = new EpssFeed({ http, source: 'api', pageSize: 2 });
    const p1 = await f.fetchSince(null);
    expect(p1.enrichments).toEqual([
      { alias: 'CVE-2023-4966', epss: { score: 0.99999, percentile: 0.99998, date: '2026-11-27' } },
      { alias: 'CVE-2021-44228', epss: { score: 0.99999, percentile: 1, date: '2026-11-27' } },
    ]);
    expect(p1).toMatchObject({ hasMore: true, nextCursor: '2026-11-27@2' });
    const p2 = await f.fetchSince(p1.nextCursor);
    expect(p2.enrichments.map((e) => e.alias)).toEqual(['CVE-2014-0160']);
    expect(p2).toMatchObject({ hasMore: false, nextCursor: '2026-11-27' });
  });

  it('caps the request size at the API maximum and skips unchanged days', async () => {
    const f = new EpssFeed({ http: apiHttp(), source: 'api', pageSize: 50_000 });
    expect((await f.fetchSince(null)).nextCursor).toBe('2026-11-27');
    expect(await f.fetchSince('2026-11-27')).toEqual({ advisories: [], enrichments: [], nextCursor: '2026-11-27', hasMore: false });
  });
});
