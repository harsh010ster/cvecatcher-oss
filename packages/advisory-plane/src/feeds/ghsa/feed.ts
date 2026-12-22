import type { Advisory, AdvisoryFeed, AdvisoryFeedPage, Clock, HttpClient, Logger } from '@cvecatcher/contracts';
import { compareTimestamps, headerValue, noopLogger, timestampKey } from '../osv/common.js';
import { mapGhsaAdvisory, type GhsaAdvisory } from './map.js';

export const GHSA_API_URL = 'https://api.github.com';
export const GHSA_API_VERSION = '2022-11-28';

export interface GhsaFeedOptions {
  http: HttpClient;
  /** Optional GitHub token (raises the rate limit from 60 to 5000 req/h). Never logged. */
  token?: string;
  logger?: Logger;
  /** Advisories per fetchSince call when the caller passes no pageSize. Default 100. */
  pageSize?: number;
  /** HTTP page size (`per_page`, max 100). Default 100. A call follows Link headers until pageSize is reached. */
  perPage?: number;
  baseUrl?: string;
  userAgent?: string;
  /**
   * A null cursor ingests advisories updated in the last N days (same as the OSV feed). Default 30.
   * Set to null to read the whole reviewed database on the first run.
   */
  bootstrapDays?: number | null;
  /** Used only for the bootstrap window. */
  clock?: Clock;
  /**
   * Also read GitHub's UNREVIEWED advisories (`type=unreviewed`, mostly mirrored from NVD; GitHub has not
   * checked the package and range). Their ranges carry `reviewed: false` (matching labels such matches
   * 'unreviewed-source' and never ranks them critical). The cursor becomes `ghsa2|<reviewed>|<unreviewed>`; a plain
   * cursor from before is read as the reviewed cursor, and the unreviewed stream starts at the bootstrap window.
   * The reviewed stream is always read first; the unreviewed one only once the reviewed stream has caught up.
   */
  includeUnreviewed?: boolean;
}

type GhsaType = 'reviewed' | 'unreviewed';
const COMPOSITE_PREFIX = 'ghsa2|';

/** Composite cursor for `includeUnreviewed`: each part is a single-stream cursor (or empty = from the bootstrap window). */
export function encodeGhsaCompositeCursor(reviewed: string | null, unreviewed: string | null): string {
  return `${COMPOSITE_PREFIX}${encodeURIComponent(reviewed ?? '')}|${encodeURIComponent(unreviewed ?? '')}`;
}

export function decodeGhsaCompositeCursor(cursor: string | null): { reviewed: string | null; unreviewed: string | null } {
  if (cursor === null || cursor === '') return { reviewed: null, unreviewed: null };
  if (!cursor.startsWith(COMPOSITE_PREFIX)) return { reviewed: cursor, unreviewed: null };
  const [r = '', u = ''] = cursor.slice(COMPOSITE_PREFIX.length).split('|');
  const dec = (x: string) => (x ? decodeURIComponent(x) : null);
  const out = { reviewed: dec(r), unreviewed: dec(u) };
  parseGhsaCursor(out.reviewed);
  parseGhsaCursor(out.unreviewed);
  return out;
}

/**
 * An ISO timestamp as GitHub's date filters accept it: whole seconds, UTC, `Z` (fraction dropped: the bound is
 * inclusive, so rounding down only re-reads advisories the store already has).
 */
export function ghsaDateBound(iso: string): string {
  const t = Date.parse(iso);
  if (!Number.isFinite(t)) throw new Error('GhsaFeed: invalid timestamp in cursor');
  return new Date(Math.floor(t / 1000) * 1000).toISOString().replace(/\.\d{3}Z$/, 'Z');
}

/** GitHub's error body (`{ message, errors: [{ message | code, field }] }`) as one bounded line; '' when unreadable. */
export function githubErrorMessage(body: Uint8Array): string {
  try {
    const j = JSON.parse(new TextDecoder().decode(body)) as { message?: unknown; errors?: unknown };
    const parts: string[] = [];
    if (typeof j.message === 'string') parts.push(j.message);
    if (Array.isArray(j.errors)) {
      for (const e of j.errors.slice(0, 5)) {
        if (typeof e === 'string') parts.push(e);
        else if (e && typeof e === 'object') {
          const o = e as { message?: unknown; code?: unknown; field?: unknown };
          const text = typeof o.message === 'string' ? o.message : typeof o.code === 'string' ? o.code : '';
          if (text) parts.push(typeof o.field === 'string' ? `${o.field}: ${text}` : text);
        }
      }
    }
    // eslint-disable-next-line no-control-regex
    return parts.join('; ').replace(/[\x00-\x1f\x7f]/g, ' ').slice(0, 300);
  } catch {
    return '';
  }
}

/** Thrown on 403/429 rate limiting. Retryable; `resetAt` (ISO) tells the caller when the window resets, if known. */
export class GhsaRateLimitError extends Error {
  constructor(readonly status: number, readonly resetAt?: string, readonly retryAfterSeconds?: number) {
    super(`GitHub advisories API rate limited (HTTP ${status})${resetAt ? `, resets at ${resetAt}` : ''}`);
    this.name = 'GhsaRateLimitError';
  }
}

/** Parses an RFC 8288 Link header into rel -> url. */
export function parseLinkHeader(header: string | undefined): Record<string, string> {
  const out: Record<string, string> = {};
  if (!header) return out;
  for (const part of header.split(',')) {
    const m = /<([^>]*)>\s*;(.*)/.exec(part.trim());
    if (!m) continue;
    const rel = /rel="?([^";]+)"?/.exec(m[2]!);
    if (rel) for (const r of rel[1]!.trim().split(/\s+/)) out[r] = m[1]!;
  }
  return out;
}

interface GhsaCursor {
  /** Lower bound for `updated` (inclusive, GitHub `updated=>=` filter). */
  updated: string | null;
  /** Opaque `after` pagination token, only used when many advisories share one `updated` timestamp. */
  after?: string;
}

/** Cursor format: "<updated ISO timestamp>" or "<updated>|<after token>". */
export function parseGhsaCursor(cursor: string | null): GhsaCursor {
  if (cursor === null || cursor === '') return { updated: null };
  const bar = cursor.indexOf('|');
  const updated = bar < 0 ? cursor : cursor.slice(0, bar);
  timestampKey(updated); // validates
  return bar < 0 ? { updated } : { updated, after: cursor.slice(bar + 1) };
}

/**
 * GitHub global security advisories feed (reviewed advisories only).
 *
 * `GET /advisories?type=reviewed&sort=updated&direction=asc&updated=>=<cursor>&per_page=N`, following
 * `Link: rel="next"` until `pageSize` advisories are collected. The cursor is the newest `updated_at` seen.
 * Because the filter is inclusive (>=), the boundary advisories are fetched again on the next call; the store's
 * upsert is idempotent, so that is harmless. A null cursor means "from the beginning" (whole database, asc).
 */
export class GhsaFeed implements AdvisoryFeed {
  readonly key = 'ghsa' as const;
  private readonly http: HttpClient;
  private readonly token: string | undefined;
  private readonly logger: Logger;
  private readonly pageSize: number;
  private readonly perPage: number;
  private readonly baseUrl: string;
  private readonly userAgent: string;
  private readonly bootstrapDays: number | null;
  private readonly clock: Clock;
  private readonly includeUnreviewed: boolean;

  constructor(opts: GhsaFeedOptions) {
    this.includeUnreviewed = opts.includeUnreviewed === true;
    this.bootstrapDays = opts.bootstrapDays === undefined ? 30 : opts.bootstrapDays;
    this.clock = opts.clock ?? { now: () => new Date() };
    if (this.bootstrapDays !== null && !(this.bootstrapDays > 0)) throw new Error('GhsaFeed: bootstrapDays must be > 0 or null');
    this.http = opts.http;
    this.token = opts.token && opts.token.length > 0 ? opts.token : undefined;
    this.logger = (opts.logger ?? noopLogger).child({ feed: 'ghsa' });
    this.pageSize = opts.pageSize ?? 100;
    this.perPage = Math.min(100, Math.max(1, Math.floor(opts.perPage ?? 100)));
    this.baseUrl = (opts.baseUrl ?? GHSA_API_URL).replace(/\/+$/, '');
    this.userAgent = opts.userAgent ?? 'cvecatcher-advisory-plane';
    if (!(this.pageSize >= 1)) throw new Error('GhsaFeed: pageSize must be >= 1');
  }

  /**
   * First-page URL for a cursor. Parameter order is fixed so recorded fixtures match. WP-141: the `updated` bound is
   * sent with whole seconds (`YYYY-MM-DDTHH:MM:SSZ`, `ghsaDateBound`): GitHub answered HTTP 422 to the millisecond form
   * the bootstrap window produced (`>=2026-11-03T20:15:00.000Z`), and cursors stored from it carry the fraction too.
   */
  buildUrl(c: GhsaCursor, perPage: number, type: GhsaType = 'reviewed'): string {
    const q = [`type=${type}`, 'sort=updated', 'direction=asc'];
    if (c.updated) q.push(`updated=${encodeURIComponent(`>=${ghsaDateBound(c.updated)}`)}`);
    q.push(`per_page=${perPage}`);
    if (c.after) q.push(`after=${encodeURIComponent(c.after)}`);
    return `${this.baseUrl}/advisories?${q.join('&')}`;
  }

  async fetchSince(cursor: string | null, opts?: { pageSize?: number }): Promise<AdvisoryFeedPage> {
    const pageSize = Math.max(1, Math.floor(opts?.pageSize ?? this.pageSize));
    // A composite cursor stored while unreviewed was on still works after it is turned off (its reviewed part).
    if (!this.includeUnreviewed) return this.fetchStream('reviewed', decodeGhsaCompositeCursor(cursor).reviewed, pageSize);
    const c = decodeGhsaCompositeCursor(cursor);
    const reviewed = await this.fetchStream('reviewed', c.reviewed, pageSize);
    if (reviewed.hasMore) {
      return { ...reviewed, nextCursor: encodeGhsaCompositeCursor(reviewed.nextCursor, c.unreviewed) };
    }
    const unreviewed = await this.fetchStream('unreviewed', c.unreviewed, pageSize);
    return {
      advisories: [...reviewed.advisories, ...unreviewed.advisories],
      enrichments: [],
      nextCursor: encodeGhsaCompositeCursor(reviewed.nextCursor, unreviewed.nextCursor),
      hasMore: unreviewed.hasMore,
    };
  }

  private async fetchStream(type: GhsaType, cursor: string | null, pageSize: number): Promise<AdvisoryFeedPage> {
    const perPage = Math.min(this.perPage, pageSize);
    const parsed = parseGhsaCursor(cursor);
    const c: GhsaCursor = parsed.updated === null && this.bootstrapDays !== null
      ? { updated: new Date(this.clock.now().getTime() - this.bootstrapDays * 86_400_000).toISOString() }
      : parsed;

    let url: string | undefined = this.buildUrl(c, perPage, type);
    const raw: GhsaAdvisory[] = [];
    let requests = 0;
    while (url && raw.length < pageSize) {
      const res = await this.get(url);
      requests++;
      raw.push(...res.items);
      url = res.next;
    }
    const hasMore = url !== undefined;

    // Dedupe by GHSA id (an advisory updated during pagination can appear twice); keep the last copy.
    const byId = new Map<string, GhsaAdvisory>();
    for (const a of raw) byId.set(a.ghsa_id, a);
    const unique = [...byId.values()].sort(
      (a, b) => compareTimestamps(a.updated_at, b.updated_at) || (a.ghsa_id < b.ghsa_id ? -1 : a.ghsa_id > b.ghsa_id ? 1 : 0),
    );

    const advisories: Advisory[] = [];
    let skipped = 0;
    for (const a of unique) {
      const adv = mapGhsaAdvisory(a);
      if (adv) advisories.push(adv);
      else skipped++;
    }

    let maxUpdated: string | null = c.updated;
    for (const a of unique) if (maxUpdated === null || compareTimestamps(a.updated_at, maxUpdated) > 0) maxUpdated = a.updated_at;

    let nextCursor: string | null = maxUpdated;
    if (hasMore && maxUpdated !== null && c.updated !== null && compareTimestamps(maxUpdated, c.updated) === 0) {
      // Every advisory on this page shares the cursor timestamp: advance with the `after` token instead,
      // otherwise the next call would return the same page forever.
      const after = url ? new URL(url).searchParams.get('after') : null;
      if (after) nextCursor = `${maxUpdated}|${after}`;
    }

    this.logger.info('ghsa page fetched', { type, cursor, nextCursor, requests, advisories: advisories.length, skipped, hasMore });
    return { advisories, enrichments: [], nextCursor, hasMore };
  }

  private async get(url: string): Promise<{ items: GhsaAdvisory[]; next?: string }> {
    const headers: Record<string, string> = {
      accept: 'application/vnd.github+json',
      'x-github-api-version': GHSA_API_VERSION,
      'user-agent': this.userAgent,
    };
    if (this.token) headers['authorization'] = `Bearer ${this.token}`;
    const res = await this.http.request({ method: 'GET', url, headers });
    if (res.status === 429 || (res.status === 403 && headerValue(res.headers, 'x-ratelimit-remaining') === '0')) {
      const reset = Number(headerValue(res.headers, 'x-ratelimit-reset'));
      const retryAfter = Number(headerValue(res.headers, 'retry-after'));
      throw new GhsaRateLimitError(
        res.status,
        Number.isFinite(reset) && reset > 0 ? new Date(reset * 1000).toISOString() : undefined,
        Number.isFinite(retryAfter) && retryAfter > 0 ? retryAfter : undefined,
      );
    }
    if (res.status < 200 || res.status >= 300) {
      // A feed that keeps failing must be visible: error level, with GitHub's own explanation (its JSON
      // `message` and validation `errors`, bounded). The URL holds only our query; the token is never logged.
      const reason = githubErrorMessage(res.body);
      const query = new URL(url).search;
      this.logger.error('ghsa request failed', { status: res.status, ...(reason ? { github_message: reason } : {}), query });
      throw new Error(`GhsaFeed: GET /advisories failed with HTTP ${res.status}${reason ? `: ${reason}` : ''}`);
    }
    const body: unknown = JSON.parse(new TextDecoder().decode(res.body));
    if (!Array.isArray(body)) throw new Error('GhsaFeed: expected a JSON array from GET /advisories');
    const next = parseLinkHeader(headerValue(res.headers, 'link'))['next'];
    // Only follow pagination links on the configured API origin (never send the token elsewhere).
    const safeNext = next && new URL(next).origin === new URL(this.baseUrl).origin ? next : undefined;
    if (next && !safeNext) this.logger.warn('ignoring Link rel=next on a foreign origin');
    return { items: body as GhsaAdvisory[], next: safeNext };
  }
}
