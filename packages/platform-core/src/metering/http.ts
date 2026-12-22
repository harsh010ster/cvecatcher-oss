/**
 * MeteredHttpClient: counts requests and downloaded bytes per host class for the current usage scope.
 * Only the host class is recorded (never the URL, path, query or body). Responses served by the shared registry
 * cache (header `x-cvecatcher-cache`: hit / negative-hit / stale / revalidated) count as "<class>.cached" requests and
 * no bytes, so the decorator can sit inside or outside PersistentRegistryCache.
 */
import type { HttpClient, Meter } from '@cvecatcher/contracts';
import { hostClass } from './host-class.js';
import { currentUsageScope, type UsageScope } from './scope.js';

export const CACHE_STATUS_HEADER = 'x-cvecatcher-cache';
const CACHED = new Set(['hit', 'negative-hit', 'stale', 'revalidated']);

export interface MeteredHttpClientOptions {
  /** Fixed attribution; default: the current usage scope (set by the activity interceptor). */
  scope?: UsageScope;
}

export class MeteredHttpClient implements HttpClient {
  constructor(
    private readonly inner: HttpClient,
    private readonly meter: Meter,
    private readonly opts: MeteredHttpClientOptions = {},
  ) {}

  async request(req: Parameters<HttpClient['request']>[0]): ReturnType<HttpClient['request']> {
    const scope = this.opts.scope ?? currentUsageScope();
    const cls = hostClass(req.url);
    let res: Awaited<ReturnType<HttpClient['request']>> | undefined;
    try {
      res = await this.inner.request(req);
      return res;
    } finally {
      try {
        const cached = res !== undefined && CACHED.has(res.headers[CACHE_STATUS_HEADER] ?? '');
        this.meter.record({ ...scope, kind: 'http_request', label: cached ? `${cls}.cached` : cls, amount: 1 });
        if (res && !cached && res.body.byteLength > 0) this.meter.record({ ...scope, kind: 'bytes_fetched', label: cls, amount: res.body.byteLength });
      } catch {
        /* never break the caller */
      }
    }
  }
}
