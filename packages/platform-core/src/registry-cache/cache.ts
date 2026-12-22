/**
 * PersistentRegistryCache: an HttpClient decorator that shares PUBLIC registry metadata across all tenants.
 *
 * - Only GET requests to allow-listed public registry hosts (see hosts.ts), and never requests carrying credentials
 *   (authorization, cookie, proxy-authorization, userinfo) or the caller's own conditional headers.
 * - Fresh entries are served from the store; stale entries are revalidated with If-None-Match / If-Modified-Since
 *   (304 = refresh the TTL only); 404/410 are cached with a short TTL; 5xx, 429 and network errors serve the stale
 *   entry for up to `maxStaleSec` (stale-while-error).
 * - Concurrent requests for the same key share one in-flight fetch.
 * - The store is best effort: a failing store degrades to pass-through, never to an error for the caller.
 * - Responses carry `x-cvecatcher-cache: hit | negative-hit | miss | revalidated | stale | bypass`.
 * - Logs never include URLs (they hold package names) or bodies.
 */
import { createHash } from 'node:crypto';
import { canonicalJson, sha256Hex, type Clock, type HttpClient, type Logger } from '@cvecatcher/contracts';
import { CACHE_STATUS_HEADER } from '../metering/http.js';
import { DEFAULT_REGISTRY_HOSTS, registryRuleFor, type RegistryHostRule } from './hosts.js';
import type { CachedEntry, RegistryCacheStore } from './store.js';

type Req = Parameters<HttpClient['request']>[0];
type Res = Awaited<ReturnType<HttpClient['request']>>;

export type CacheOutcome = 'hit' | 'negative-hit' | 'miss' | 'revalidated' | 'stale' | 'bypass';

export interface PersistentRegistryCacheOptions {
  store: RegistryCacheStore;
  clock?: Clock;
  logger?: Logger;
  hosts?: readonly RegistryHostRule[];
  /** TTL of 404 / 410 answers unless the host rule says otherwise. Default 10 minutes. */
  negativeTtlSec?: number;
  /** How long past expiry an entry may still be served when the registry fails. Default 7 days. */
  maxStaleSec?: number;
  /** Larger bodies are passed through but not stored. Default 32 MiB. */
  maxEntryBytes?: number;
  /** Size cap for the whole cache (stored bytes). Default 2 GiB. */
  maxTotalBytes?: number;
  /** Run eviction in the background after this many writes. Default 500; 0 disables (call maintenance()). */
  evictEvery?: number;
  /** A hit updates last_used at most this often per entry. Default 300s. */
  touchIntervalSec?: number;
}

export interface CacheStats {
  requests: number;
  bypassed: number;
  hits: number;
  negativeHits: number;
  misses: number;
  revalidated: number;
  staleServed: number;
  deduplicated: number;
  networkRequests: number;
  storeErrors: number;
}

const STORED_HEADERS = ['content-type', 'etag', 'last-modified'] as const;
const CREDENTIAL_HEADERS = new Set(['authorization', 'cookie', 'proxy-authorization', 'x-api-key', 'private-token', 'x-auth-token']);
const CONDITIONAL_HEADERS = new Set(['if-none-match', 'if-modified-since', 'if-match', 'if-unmodified-since', 'range']);
const systemClock: Clock = { now: () => new Date() };

function lower(headers: Record<string, string> | undefined): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(headers ?? {})) out[k.toLowerCase()] = v;
  return out;
}

/** Cache key: URL plus Accept (registries vary on it, e.g. npm's abbreviated "install-v1" documents). */
export function registryCacheKey(url: string, accept?: string): string {
  return sha256Hex(canonicalJson({ url, accept: accept ?? '' }));
}

function bodyHash(status: number, body: Uint8Array): string {
  return createHash('sha256').update(String(status)).update('\n').update(body).digest('hex');
}

export class PersistentRegistryCache implements HttpClient {
  private readonly inflight = new Map<string, Promise<{ res: Res; outcome: CacheOutcome }>>();
  private readonly counters: CacheStats = { requests: 0, bypassed: 0, hits: 0, negativeHits: 0, misses: 0, revalidated: 0, staleServed: 0, deduplicated: 0, networkRequests: 0, storeErrors: 0 };
  private readonly clock: Clock;
  private readonly hosts: readonly RegistryHostRule[];
  private writes = 0;
  private maintenanceRun: Promise<unknown> | null = null;

  constructor(
    private readonly inner: HttpClient,
    private readonly opts: PersistentRegistryCacheOptions,
  ) {
    this.clock = opts.clock ?? systemClock;
    this.hosts = opts.hosts ?? DEFAULT_REGISTRY_HOSTS;
  }

  /** Whether a request may be served from / stored in the shared cache. */
  cacheable(req: Req): RegistryHostRule | null {
    if (req.method !== 'GET' || req.body !== undefined) return null;
    for (const k of Object.keys(req.headers ?? {})) {
      const h = k.toLowerCase();
      if (CREDENTIAL_HEADERS.has(h) || CONDITIONAL_HEADERS.has(h)) return null;
    }
    return registryRuleFor(req.url, this.hosts);
  }

  async request(req: Req): Promise<Res> {
    this.counters.requests++;
    const rule = this.cacheable(req);
    if (!rule) {
      this.counters.bypassed++;
      this.counters.networkRequests++;
      return tag(await this.inner.request(req), 'bypass');
    }
    const key = registryCacheKey(req.url, lower(req.headers)['accept']);
    const pending = this.inflight.get(key);
    if (pending) {
      this.counters.deduplicated++;
      const { res, outcome } = await pending;
      // Served without a network request of its own.
      return copy(tag(res, outcome === 'miss' ? 'hit' : outcome));
    }
    const run = this.resolve(req, key, rule);
    this.inflight.set(key, run);
    try {
      return copy((await run).res);
    } finally {
      this.inflight.delete(key);
    }
  }

  /**
   * Whether the cached content for `url` changed after `since` (status or body hash; revalidations that returned
   * 304 or an identical body do not count). null = not in the cache (unknown). Package-watch calls request() first
   * (which revalidates when the TTL is over), then skips the fan-out when this returns false.
   */
  async changedSince(url: string, since: Date | string, opts: { accept?: string } = {}): Promise<boolean | null> {
    const info = await this.entryInfo(url, opts);
    if (!info) return null;
    return info.changedAt.getTime() > new Date(since).getTime();
  }

  /** Cache metadata for a URL (no body), or null. */
  async entryInfo(url: string, opts: { accept?: string } = {}): Promise<{ status: number; contentHash: string; fetchedAt: Date; changedAt: Date; expiresAt: Date } | null> {
    const e = await this.safeGet(registryCacheKey(url, opts.accept));
    return e ? { status: e.status, contentHash: e.contentHash, fetchedAt: e.fetchedAt, changedAt: e.changedAt, expiresAt: e.expiresAt } : null;
  }

  stats(): CacheStats & { hitRate: number } {
    const served = this.counters.hits + this.counters.negativeHits + this.counters.revalidated + this.counters.staleServed + this.counters.deduplicated;
    const cacheable = this.counters.requests - this.counters.bypassed;
    return { ...this.counters, hitRate: cacheable ? served / cacheable : 0 };
  }

  /** Deletes entries too old to serve even as stale, then least recently used ones above the size cap. */
  async maintenance(): Promise<{ evicted: number; totalBytes: number }> {
    return this.opts.store.evict({ now: this.clock.now(), maxStaleSec: this.maxStaleSec, maxTotalBytes: this.opts.maxTotalBytes ?? 2 * 1024 ** 3 });
  }

  /** Waits for background maintenance (tests, shutdown). */
  async idle(): Promise<void> {
    await this.maintenanceRun;
  }

  private get maxStaleSec(): number {
    return this.opts.maxStaleSec ?? 7 * 24 * 3600;
  }

  private async resolve(req: Req, key: string, rule: RegistryHostRule): Promise<{ res: Res; outcome: CacheOutcome }> {
    const now = this.clock.now();
    const entry = await this.safeGet(key);
    if (entry && entry.expiresAt > now) {
      const negative = entry.status !== 200;
      if (negative) this.counters.negativeHits++;
      else this.counters.hits++;
      const touchEvery = (this.opts.touchIntervalSec ?? 300) * 1000;
      if (now.getTime() - entry.lastUsed.getTime() >= touchEvery) await this.safe(() => this.opts.store.touch(key, { lastUsed: now, hit: true }));
      return { res: fromEntry(entry, negative ? 'negative-hit' : 'hit'), outcome: negative ? 'negative-hit' : 'hit' };
    }

    const headers = { ...(req.headers ?? {}) };
    if (entry && entry.status === 200) {
      if (entry.etag) headers['if-none-match'] = entry.etag;
      if (entry.lastModified) headers['if-modified-since'] = entry.lastModified;
    }
    let res: Res;
    try {
      this.counters.networkRequests++;
      res = await this.inner.request({ ...req, headers });
    } catch (e) {
      const stale = this.staleOrNull(entry, now);
      if (stale) return stale;
      throw e;
    }

    if (res.status === 304 && entry && entry.status === 200) {
      this.counters.revalidated++;
      const fresh = this.expiry(now, rule.ttlSec);
      // A 304 may carry an updated ETag; keep ours otherwise.
      await this.safe(() => this.opts.store.touch(key, { lastUsed: now, fetchedAt: now, expiresAt: fresh }));
      return { res: fromEntry(entry, 'revalidated'), outcome: 'revalidated' };
    }
    if (res.status >= 500 || res.status === 429) {
      const stale = this.staleOrNull(entry, now);
      if (stale) return stale;
      return { res: tag(res, 'miss'), outcome: 'miss' };
    }
    if (res.status === 200 || res.status === 404 || res.status === 410) {
      this.counters.misses++;
      const resHeaders = lower(res.headers);
      const cc = resHeaders['cache-control'] ?? '';
      if (!/\b(no-store|private)\b/i.test(cc) && res.body.byteLength <= (this.opts.maxEntryBytes ?? 32 * 1024 * 1024)) {
        const ttl = res.status === 200 ? rule.ttlSec : (rule.negativeTtlSec ?? this.opts.negativeTtlSec ?? 600);
        const hash = bodyHash(res.status, res.body);
        const stored: Record<string, string> = {};
        for (const h of STORED_HEADERS) if (resHeaders[h] !== undefined) stored[h] = resHeaders[h]!;
        const next: CachedEntry = {
          key,
          url: req.url,
          host: rule.host,
          status: res.status,
          headers: stored,
          body: res.body,
          contentHash: hash,
          etag: res.status === 200 ? (resHeaders['etag'] ?? null) : null,
          lastModified: res.status === 200 ? (resHeaders['last-modified'] ?? null) : null,
          fetchedAt: now,
          changedAt: entry && entry.contentHash === hash ? entry.changedAt : now,
          expiresAt: this.expiry(now, ttl),
          lastUsed: now,
          hits: entry?.hits ?? 0,
        };
        await this.safe(() => this.opts.store.put(next));
        this.afterWrite();
      }
      return { res: tag(res, 'miss'), outcome: 'miss' };
    }
    // Redirects, 4xx other than 404/410: never cached.
    return { res: tag(res, 'miss'), outcome: 'miss' };
  }

  private staleOrNull(entry: CachedEntry | null, now: Date): { res: Res; outcome: CacheOutcome } | null {
    if (!entry || now.getTime() - entry.expiresAt.getTime() > this.maxStaleSec * 1000) return null;
    this.counters.staleServed++;
    this.opts.logger?.warn('registry unavailable; serving stale cache entry', { host: entry.host });
    return { res: fromEntry(entry, 'stale'), outcome: 'stale' };
  }

  private expiry(now: Date, ttlSec: number): Date {
    return new Date(now.getTime() + ttlSec * 1000);
  }

  private afterWrite(): void {
    const every = this.opts.evictEvery ?? 500;
    if (every <= 0 || ++this.writes % every !== 0 || this.maintenanceRun) return;
    this.maintenanceRun = this.maintenance()
      .catch((e) => {
        this.counters.storeErrors++;
        this.opts.logger?.warn('registry cache eviction failed', { error: e instanceof Error ? e.name : 'unknown' });
      })
      .finally(() => {
        this.maintenanceRun = null;
      });
  }

  private async safeGet(key: string): Promise<CachedEntry | null> {
    try {
      return await this.opts.store.get(key);
    } catch (e) {
      this.counters.storeErrors++;
      this.opts.logger?.warn('registry cache read failed', { error: e instanceof Error ? e.name : 'unknown' });
      return null;
    }
  }

  private async safe(fn: () => Promise<void>): Promise<void> {
    try {
      await fn();
    } catch (e) {
      this.counters.storeErrors++;
      this.opts.logger?.warn('registry cache write failed', { error: e instanceof Error ? e.name : 'unknown' });
    }
  }
}

function fromEntry(e: CachedEntry, outcome: CacheOutcome): Res {
  return { status: e.status, headers: { ...e.headers, [CACHE_STATUS_HEADER]: outcome }, body: e.body };
}

function tag(res: Res, outcome: CacheOutcome): Res {
  return { status: res.status, headers: { ...res.headers, [CACHE_STATUS_HEADER]: outcome }, body: res.body };
}

function copy(res: Res): Res {
  return { status: res.status, headers: { ...res.headers }, body: res.body.slice() };
}
