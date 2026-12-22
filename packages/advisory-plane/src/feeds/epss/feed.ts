import { gunzipSync } from 'node:zlib';
import type { AdvisoryEnrichment, AdvisoryFeed, AdvisoryFeedPage, HttpClient, Logger } from '@cvecatcher/contracts';

/**
 * Daily EPSS CSV host. The files moved from epss.cyentia.com to epss.empiricalsecurity.com in 2025
 * (the old host answers with a 301 to the new one). Verified 2026-11-28.
 */
export const EPSS_CSV_BASE_URL = 'https://epss.empiricalsecurity.com';
/** FIRST EPSS API (JSON, max 10 000 rows per request). */
export const EPSS_API_URL = 'https://api.first.org/data/v1/epss';
export const EPSS_API_MAX_LIMIT = 10_000;
export const EPSS_DEFAULT_PAGE_SIZE = 10_000;

export interface EpssFeedOptions {
  http: HttpClient;
  /** "csv" (default): one gzip download per day. "api": the paginated FIRST EPSS API. */
  source?: 'csv' | 'api';
  csvBaseUrl?: string;
  apiUrl?: string;
  /** Enrichments per page (keeps activity payloads small). Default 10 000. */
  pageSize?: number;
  logger?: Logger;
  timeoutMs?: number;
}

export class EpssHttpError extends Error {
  constructor(readonly status: number, readonly url: string) {
    super(`EPSS source returned HTTP ${status} for ${url}`);
    this.name = 'EpssHttpError';
  }
}

export interface EpssRow {
  cve: string;
  score: number;
  percentile: number;
}

export interface EpssCsv {
  /** Score date, YYYY-MM-DD. */
  date: string;
  modelVersion?: string;
  rows: EpssRow[];
}

interface EpssCursor {
  date: string;
  /** Present while a day's scores are being paged. */
  offset?: number;
}

const DATE_RE = /^\d{4}-\d{2}-\d{2}$/;

export function encodeEpssCursor(c: EpssCursor): string {
  return c.offset === undefined ? c.date : `${c.date}@${c.offset}`;
}

export function decodeEpssCursor(cursor: string): EpssCursor {
  const [date, off, ...rest] = cursor.split('@');
  if (!date || !DATE_RE.test(date) || rest.length > 0) throw new Error(`Invalid EPSS cursor: ${cursor}`);
  if (off === undefined) return { date };
  const offset = Number(off);
  if (!Number.isInteger(offset) || offset < 0) throw new Error(`Invalid EPSS cursor: ${cursor}`);
  return { date, offset };
}

/** Decompresses (if gzip) and parses an EPSS daily CSV. Rows are sorted by CVE id for determinism. */
export function parseEpssCsv(body: Uint8Array): EpssCsv {
  const isGzip = body.length >= 2 && body[0] === 0x1f && body[1] === 0x8b;
  const text = new TextDecoder().decode(isGzip ? gunzipSync(body) : body);
  let date: string | undefined;
  let modelVersion: string | undefined;
  let header: string[] | undefined;
  const rows: EpssRow[] = [];
  for (const raw of text.split('\n')) {
    const line = raw.trim();
    if (!line) continue;
    if (line.startsWith('#')) {
      // e.g. "#model_version:v2026.06.15,score_date:2026-11-27T12:00:25Z"
      for (const kv of line.slice(1).split(',')) {
        const i = kv.indexOf(':');
        if (i < 0) continue;
        const k = kv.slice(0, i).trim();
        const v = kv.slice(i + 1).trim();
        if (k === 'score_date') date = v.slice(0, 10);
        if (k === 'model_version') modelVersion = v;
      }
      continue;
    }
    const cols = line.split(',').map((c) => c.trim());
    if (!header) {
      header = cols.map((c) => c.toLowerCase());
      continue;
    }
    const cve = cols[header.indexOf('cve')];
    const score = Number(cols[header.indexOf('epss')]);
    const percentile = Number(cols[header.indexOf('percentile')]);
    if (!cve || !Number.isFinite(score) || !Number.isFinite(percentile)) continue;
    rows.push({ cve: cve.toUpperCase(), score, percentile });
  }
  if (!header || !header.includes('cve') || !header.includes('epss') || !header.includes('percentile')) {
    throw new Error('EPSS CSV is missing the cve,epss,percentile header');
  }
  if (!date || !DATE_RE.test(date)) throw new Error('EPSS CSV is missing the score_date header comment');
  rows.sort((a, b) => (a.cve < b.cve ? -1 : a.cve > b.cve ? 1 : 0));
  const out: EpssCsv = { date, rows };
  if (modelVersion) out.modelVersion = modelVersion;
  return out;
}

function toEnrichment(r: EpssRow, date: string): AdvisoryEnrichment {
  return { alias: r.cve, epss: { score: r.score, percentile: r.percentile, date } };
}

interface ApiResponse {
  total: number;
  offset: number;
  data: { cve: string; epss: string; percentile: string; date: string }[];
}

/**
 * FIRST EPSS feed (key "epss"). Emits enrichments only.
 *
 * Cursor: the score date (YYYY-MM-DD) once a day has been fully emitted; `YYYY-MM-DD@<offset>` while a day's
 * ~400k scores are being paged. cursor=null starts with the latest published day (no historical backfill).
 * If the latest day is not newer than the cursor, the page is empty and the cursor is returned unchanged.
 */
export class EpssFeed implements AdvisoryFeed {
  readonly key = 'epss' as const;
  private readonly http: HttpClient;
  private readonly source: 'csv' | 'api';
  private readonly csvBaseUrl: string;
  private readonly apiUrl: string;
  private readonly pageSize: number;
  private readonly logger: Logger | undefined;
  private readonly timeoutMs: number;
  /** Last parsed CSV, so paging through one day downloads the file once per worker. */
  private cache: EpssCsv | null = null;

  constructor(opts: EpssFeedOptions) {
    this.http = opts.http;
    this.source = opts.source ?? 'csv';
    this.csvBaseUrl = (opts.csvBaseUrl ?? EPSS_CSV_BASE_URL).replace(/\/+$/, '');
    this.apiUrl = opts.apiUrl ?? EPSS_API_URL;
    this.pageSize = positive(opts.pageSize ?? EPSS_DEFAULT_PAGE_SIZE);
    this.logger = opts.logger?.child({ feed: 'epss', source: this.source });
    this.timeoutMs = opts.timeoutMs ?? 120_000;
  }

  async fetchSince(cursor: string | null, opts?: { pageSize?: number }): Promise<AdvisoryFeedPage> {
    const c = cursor === null ? null : decodeEpssCursor(cursor);
    const pageSize = positive(opts?.pageSize ?? this.pageSize);
    return this.source === 'api' ? this.fetchApi(c, cursor, pageSize) : this.fetchCsv(c, cursor, pageSize);
  }

  // ------------------------------------------------------------------ CSV
  private async fetchCsv(c: EpssCursor | null, cursor: string | null, pageSize: number): Promise<AdvisoryFeedPage> {
    let csv: EpssCsv;
    let offset = 0;
    if (c?.offset !== undefined) {
      csv = this.cache?.date === c.date ? this.cache : await this.downloadCsv(`${this.csvBaseUrl}/epss_scores-${c.date}.csv.gz`);
      if (csv.date !== c.date) throw new Error(`EPSS file for ${c.date} reports score date ${csv.date}`);
      offset = c.offset;
    } else {
      csv = await this.downloadCsv(`${this.csvBaseUrl}/epss_scores-current.csv.gz`);
      if (c !== null && csv.date <= c.date) return unchanged(cursor, csv.date, this.logger);
    }
    this.cache = csv;
    const slice = csv.rows.slice(offset, offset + pageSize);
    const end = offset + slice.length;
    const hasMore = end < csv.rows.length;
    this.logger?.info('epss page', { score_date: csv.date, offset, count: slice.length, total: csv.rows.length });
    return {
      advisories: [],
      enrichments: slice.map((r) => toEnrichment(r, csv.date)),
      nextCursor: encodeEpssCursor(hasMore ? { date: csv.date, offset: end } : { date: csv.date }),
      hasMore,
    };
  }

  private async downloadCsv(url: string, redirects = 0): Promise<EpssCsv> {
    const res = await this.http.request({ method: 'GET', url, timeoutMs: this.timeoutMs });
    // FetchHttpClient follows redirects; other clients may surface "current" -> dated-file 302s.
    if (res.status >= 300 && res.status < 400 && redirects < 3) {
      const loc = res.headers.location ?? res.headers.Location;
      if (loc) return this.downloadCsv(new URL(loc, url).toString(), redirects + 1);
    }
    if (res.status < 200 || res.status >= 300) throw new EpssHttpError(res.status, url);
    return parseEpssCsv(res.body);
  }

  // ------------------------------------------------------------------ API
  private async fetchApi(c: EpssCursor | null, cursor: string | null, pageSize: number): Promise<AdvisoryFeedPage> {
    const limit = Math.min(pageSize, EPSS_API_MAX_LIMIT);
    const offset = c?.offset ?? 0;
    const params = new URLSearchParams();
    if (c?.offset !== undefined) params.set('date', c.date);
    params.set('limit', String(limit));
    params.set('offset', String(offset));
    const url = `${this.apiUrl}?${params.toString()}`;
    const res = await this.http.request({ method: 'GET', url, headers: { accept: 'application/json' }, timeoutMs: this.timeoutMs });
    if (res.status < 200 || res.status >= 300) throw new EpssHttpError(res.status, url);
    const body = JSON.parse(new TextDecoder().decode(res.body)) as ApiResponse;
    if (!body || !Array.isArray(body.data) || typeof body.total !== 'number') throw new Error('EPSS API returned an unexpected response shape');

    const date = c?.offset !== undefined ? c.date : body.data[0]?.date;
    if (!date || !DATE_RE.test(date)) {
      if (c === null) return { advisories: [], enrichments: [], nextCursor: null, hasMore: false };
      return unchanged(cursor, c.date, this.logger);
    }
    if (c !== null && c.offset === undefined && date <= c.date) return unchanged(cursor, date, this.logger);

    const enrichments: AdvisoryEnrichment[] = [];
    for (const d of body.data) {
      const score = Number(d.epss);
      const percentile = Number(d.percentile);
      if (!d.cve || !Number.isFinite(score) || !Number.isFinite(percentile)) continue;
      enrichments.push(toEnrichment({ cve: d.cve.toUpperCase(), score, percentile }, d.date || date));
    }
    const end = offset + body.data.length;
    const hasMore = body.data.length > 0 && end < body.total;
    this.logger?.info('epss page', { score_date: date, offset, count: enrichments.length, total: body.total });
    return {
      advisories: [],
      enrichments,
      nextCursor: encodeEpssCursor(hasMore ? { date, offset: end } : { date }),
      hasMore,
    };
  }
}

function unchanged(cursor: string | null, latest: string, logger: Logger | undefined): AdvisoryFeedPage {
  logger?.info('epss scores unchanged', { score_date: latest });
  return { advisories: [], enrichments: [], nextCursor: cursor, hasMore: false };
}

function positive(n: number): number {
  return Number.isFinite(n) && n >= 1 ? Math.floor(n) : 1;
}
