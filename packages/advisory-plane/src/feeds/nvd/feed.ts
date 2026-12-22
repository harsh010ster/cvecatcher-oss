import type { AdvisoryFeed, AdvisoryFeedPage, Clock, HttpClient, Logger } from '@cvecatcher/contracts';
import { mapNvdCve } from './mapping.js';
import type { NvdCveResponse } from './types.js';

export const NVD_CVE_API_URL = 'https://services.nvd.nist.gov/rest/json/cves/2.0';
/** NVD rejects lastModStartDate/lastModEndDate ranges longer than 120 days. */
export const NVD_MAX_WINDOW_DAYS = 120;
/** NVD's maximum resultsPerPage for the CVE API. */
export const NVD_MAX_PAGE_SIZE = 2000;

const DAY_MS = 86_400_000;

export interface NvdFeedOptions {
  http: HttpClient;
  /** Optional NVD API key (sent as the `apiKey` header). Never logged. */
  apiKey?: string;
  clock?: Clock;
  logger?: Logger;
  baseUrl?: string;
  /** Minimum delay between two requests made by this instance. Default: 6000ms without a key, 600ms with one. */
  delayMs?: number;
  /** Injected for tests; defaults to setTimeout. */
  sleep?: (ms: number) => Promise<void>;
  /** Window length in days (1..120). Default 120. */
  windowDays?: number;
  /** cursor=null bootstraps from `now - bootstrapDays`. Default 120. */
  bootstrapDays?: number;
  /** Default resultsPerPage (1..2000). Default 2000. */
  pageSize?: number;
  timeoutMs?: number;
}

export class NvdHttpError extends Error {
  constructor(readonly status: number, readonly url: string) {
    super(`NVD API returned HTTP ${status}${status === 403 || status === 429 || status === 503 ? ' (rate limited or unavailable; retry later)' : ''}`);
    this.name = 'NvdHttpError';
  }
}

/** Parsed cursor. A plain ISO timestamp means "everything modified before it is done". */
interface NvdCursor {
  start: string;
  /** Present while a window is being paged. */
  end?: string;
  startIndex: number;
}

const CURSOR_PREFIX = 'nvd1|';

export function encodeNvdCursor(c: NvdCursor): string {
  if (c.end === undefined) return c.start;
  return `${CURSOR_PREFIX}${c.start}|${c.end}|${c.startIndex}`;
}

export function decodeNvdCursor(cursor: string): NvdCursor {
  if (cursor.startsWith(CURSOR_PREFIX)) {
    const [start, end, idx] = cursor.slice(CURSOR_PREFIX.length).split('|');
    const startIndex = Number(idx);
    if (!start || !end || !Number.isInteger(startIndex) || startIndex < 0 || !isIso(start) || !isIso(end)) {
      throw new Error(`Invalid NVD cursor: ${cursor}`);
    }
    return { start, end, startIndex };
  }
  if (!isIso(cursor)) throw new Error(`Invalid NVD cursor: ${cursor}`);
  return { start: new Date(cursor).toISOString(), startIndex: 0 };
}

function isIso(s: string): boolean {
  return /^\d{4}-\d{2}-\d{2}T/.test(s) && !Number.isNaN(Date.parse(s));
}

const systemClock: Clock = { now: () => new Date() };
const defaultSleep = (ms: number) => new Promise<void>((r) => setTimeout(r, ms));

/**
 * NVD CVE API 2.0 feed (key "nvd").
 *
 * Cursor: an ISO timestamp T means "all CVEs last modified before T have been emitted". Each call fetches one
 * page of the window [T, min(T + windowDays, now)]. While a window is being paged the cursor is
 * `nvd1|<start>|<end>|<startIndex>`, which freezes the window end so paging is deterministic.
 */
export class NvdFeed implements AdvisoryFeed {
  readonly key = 'nvd' as const;
  private readonly http: HttpClient;
  private readonly clock: Clock;
  private readonly logger: Logger | undefined;
  private readonly baseUrl: string;
  private readonly delayMs: number;
  private readonly sleep: (ms: number) => Promise<void>;
  private readonly windowMs: number;
  private readonly bootstrapMs: number;
  private readonly pageSize: number;
  private readonly apiKey: string | undefined;
  private readonly timeoutMs: number;
  private lastRequestAt: number | null = null;

  constructor(opts: NvdFeedOptions) {
    this.http = opts.http;
    this.clock = opts.clock ?? systemClock;
    this.logger = opts.logger?.child({ feed: 'nvd' });
    this.baseUrl = opts.baseUrl ?? NVD_CVE_API_URL;
    this.apiKey = opts.apiKey || undefined;
    this.delayMs = opts.delayMs ?? (this.apiKey ? 600 : 6000);
    this.sleep = opts.sleep ?? defaultSleep;
    const windowDays = opts.windowDays ?? NVD_MAX_WINDOW_DAYS;
    if (!(windowDays > 0 && windowDays <= NVD_MAX_WINDOW_DAYS)) throw new RangeError(`windowDays must be in (0, ${NVD_MAX_WINDOW_DAYS}]`);
    this.windowMs = windowDays * DAY_MS;
    this.bootstrapMs = (opts.bootstrapDays ?? NVD_MAX_WINDOW_DAYS) * DAY_MS;
    this.pageSize = clampPageSize(opts.pageSize ?? NVD_MAX_PAGE_SIZE);
    this.timeoutMs = opts.timeoutMs ?? 60_000;
  }

  async fetchSince(cursor: string | null, opts?: { pageSize?: number }): Promise<AdvisoryFeedPage> {
    const pageSize = clampPageSize(opts?.pageSize ?? this.pageSize);
    const now = this.clock.now().getTime();
    const c: NvdCursor = cursor === null ? { start: new Date(now - this.bootstrapMs).toISOString(), startIndex: 0 } : decodeNvdCursor(cursor);

    const startMs = Date.parse(c.start);
    const endMs = c.end !== undefined ? Date.parse(c.end) : Math.min(startMs + this.windowMs, now);
    if (endMs <= startMs) {
      // Caught up: nothing can have been modified in an empty window.
      return { advisories: [], enrichments: [], nextCursor: encodeNvdCursor({ start: c.start, startIndex: 0 }), hasMore: false };
    }
    const end = new Date(endMs).toISOString();

    const res = await this.get(c.start, end, c.startIndex, pageSize);
    const advisories = res.vulnerabilities.map((v) => mapNvdCve(v.cve));
    const fetched = c.startIndex + res.vulnerabilities.length;

    let next: NvdCursor;
    let hasMore: boolean;
    if (fetched < res.totalResults && res.vulnerabilities.length > 0) {
      next = { start: c.start, end, startIndex: fetched };
      hasMore = true;
    } else {
      next = { start: end, startIndex: 0 };
      hasMore = endMs < now;
    }
    this.logger?.info('nvd page fetched', {
      window_start: c.start,
      window_end: end,
      start_index: c.startIndex,
      count: advisories.length,
      total: res.totalResults,
    });
    return { advisories, enrichments: [], nextCursor: encodeNvdCursor(next), hasMore };
  }

  private async get(start: string, end: string, startIndex: number, pageSize: number): Promise<NvdCveResponse> {
    const params = new URLSearchParams({
      lastModStartDate: start,
      lastModEndDate: end,
      resultsPerPage: String(pageSize),
      startIndex: String(startIndex),
    });
    const url = `${this.baseUrl}?${params.toString()}`;
    await this.throttle();
    const headers: Record<string, string> = { accept: 'application/json' };
    if (this.apiKey) headers.apiKey = this.apiKey;
    const res = await this.http.request({ method: 'GET', url, headers, timeoutMs: this.timeoutMs });
    if (res.status < 200 || res.status >= 300) throw new NvdHttpError(res.status, url);
    const body = JSON.parse(new TextDecoder().decode(res.body)) as NvdCveResponse;
    if (!body || !Array.isArray(body.vulnerabilities) || typeof body.totalResults !== 'number') {
      throw new Error('NVD API returned an unexpected response shape');
    }
    return body;
  }

  private async throttle(): Promise<void> {
    const now = this.clock.now().getTime();
    if (this.lastRequestAt !== null && this.delayMs > 0) {
      const wait = this.delayMs - (now - this.lastRequestAt);
      if (wait > 0) await this.sleep(wait);
    }
    this.lastRequestAt = this.clock.now().getTime();
  }
}

function clampPageSize(n: number): number {
  if (!Number.isFinite(n) || n < 1) return 1;
  return Math.min(Math.floor(n), NVD_MAX_PAGE_SIZE);
}
