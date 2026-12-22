import { randomBytes } from 'node:crypto';
import { createWriteStream } from 'node:fs';
import { rename, rm } from 'node:fs/promises';
import { Readable, Transform } from 'node:stream';
import { pipeline } from 'node:stream/promises';
import type { ReadableStream as WebReadableStream } from 'node:stream/web';
import type { HttpClient } from '@cvecatcher/contracts';

type HttpRequest = Parameters<HttpClient['request']>[0];
type HttpMethod = HttpRequest['method'];

/**
 * Bounded retries for transient failures. Defaults: 3 attempts in total (2 retries), backoff 500 ms then 1 s
 * (each with jitter: 50-100 % of the step), at most 8 s per step, a server's Retry-After honoured up to 30 s.
 *
 * Worst case added by retries per request: ~1.5 s for network errors / 5xx, ~60 s when the server sends a long
 * Retry-After twice. The worker keeps its Temporal activity retries on top of this; with 3 HTTP attempts per activity
 * attempt the two multiply into at most 3 x (activity attempts) requests, seconds per activity attempt, never minutes
 * of hidden HTTP backoff. Keep maxAttempts small for that reason.
 */
export interface RetryPolicy {
  /** Total attempts including the first one. 1 disables retries. */
  maxAttempts: number;
  /** First backoff step; doubles per retry. */
  baseDelayMs: number;
  /** Upper bound of one backoff step. */
  maxDelayMs: number;
  /** Upper bound for a server's Retry-After (longer values are capped, not refused). */
  maxRetryAfterMs: number;
  /** Methods that may be retried. Default: the idempotent ones (GET, PUT, DELETE). POST/PATCH never by default. */
  methods: readonly HttpMethod[];
}

export const DEFAULT_RETRY_POLICY: Readonly<RetryPolicy> = Object.freeze({
  maxAttempts: 3, baseDelayMs: 500, maxDelayMs: 8_000, maxRetryAfterMs: 30_000, methods: Object.freeze(['GET', 'PUT', 'DELETE'] as HttpMethod[]),
});

export interface FetchHttpClientOptions {
  userAgent?: string;
  /** Partial overrides of DEFAULT_RETRY_POLICY, or false for a single attempt. */
  retry?: Partial<RetryPolicy> | false;
  /** Injected for tests: waits between attempts (default setTimeout). */
  sleep?: (ms: number) => Promise<void>;
  /** Injected for tests: jitter source in [0, 1) (default Math.random). */
  random?: () => number;
  /** Injected for tests: the clock used to read an HTTP-date Retry-After (default Date.now). */
  now?: () => number;
  /** Injected for tests: the fetch implementation (default global fetch). */
  fetch?: typeof fetch;
  /** Called before each retry (for logging by the caller; never gets headers or bodies). */
  onRetry?: (e: { url: string; attempt: number; delayMs: number; reason: string }) => void;
}

/** What a streamed download produced: the response status and headers, and the bytes written to `dest` (200 only). */
export interface DownloadResult {
  status: number;
  headers: Record<string, string>;
  bytes: number;
}

/**
 * An HttpClient that can stream a response body to a file instead of buffering it (OSV dumps are hundreds of
 * MB). The body is written to a temp file next to `dest` and renamed over it only after a complete 200 response, so a
 * partial download never replaces a good file. Any other status leaves `dest` untouched (e.g. 304 Not Modified).
 */
export interface DownloadingHttpClient extends HttpClient {
  download(req: HttpRequest, dest: string): Promise<DownloadResult>;
}

export function isDownloadingHttpClient(h: HttpClient): h is DownloadingHttpClient {
  return typeof (h as Partial<DownloadingHttpClient>).download === 'function';
}

/** Status codes worth another attempt: 429 and server-side failures (not 501/505: they will not change). No other 4xx. */
export function isRetryableStatus(status: number): boolean {
  return status === 429 || (status >= 500 && status <= 599 && status !== 501 && status !== 505);
}

/**
 * Network-level failures fetch reports as TypeError ("fetch failed", connection reset/refused, DNS). A timeout
 * (TimeoutError) or caller abort is NOT retried: the request's timeoutMs is the caller's whole budget.
 */
export function isRetryableNetworkError(err: unknown): boolean {
  if (!(err instanceof Error)) return false;
  if (err.name === 'TimeoutError' || err.name === 'AbortError') return false;
  return err.name === 'TypeError' || ['ECONNRESET', 'ECONNREFUSED', 'ETIMEDOUT', 'EPIPE', 'ENOTFOUND', 'EAI_AGAIN', 'UND_ERR_SOCKET'].includes(errorCode(err) ?? '');
}

function errorCode(err: Error): string | undefined {
  const own = (err as { code?: unknown }).code;
  if (typeof own === 'string') return own;
  const cause = (err as { cause?: unknown }).cause;
  const c = cause && typeof cause === 'object' ? (cause as { code?: unknown }).code : undefined;
  return typeof c === 'string' ? c : undefined;
}

/** Retry-After in ms (delta-seconds or HTTP-date), or undefined when absent/unparseable. */
export function parseRetryAfter(value: string | undefined, now: number): number | undefined {
  if (value === undefined) return undefined;
  const v = value.trim();
  if (/^\d+$/.test(v)) return Number(v) * 1000;
  const at = Date.parse(v);
  return Number.isNaN(at) ? undefined : Math.max(0, at - now);
}

/** Backoff before retry number `retry` (1-based): base * 2^(retry-1), capped, with 50-100 % jitter. */
export function backoffDelay(policy: Pick<RetryPolicy, 'baseDelayMs' | 'maxDelayMs'>, retry: number, random: () => number): number {
  const step = Math.min(policy.maxDelayMs, policy.baseDelayMs * 2 ** (retry - 1));
  return Math.round(step * (0.5 + random() * 0.5));
}

const CUSTOM_CREDENTIAL_HEADER = /^(private-token|job-token|x-api-key|apikey|x-auth-token|.*-token)$/i;
const MAX_REDIRECTS = 10;

const realSleep = (ms: number) => new Promise<void>((r) => setTimeout(r, ms));

/** fetch-based HttpClient with bounded retries (see RetryPolicy). Honors HTTPS_PROXY via the platform's global agent when configured by the app. */
export class FetchHttpClient implements DownloadingHttpClient {
  private readonly userAgent: string;
  readonly policy: Readonly<RetryPolicy>;
  private readonly sleep: (ms: number) => Promise<void>;
  private readonly random: () => number;
  private readonly now: () => number;
  private readonly fetchImpl: typeof fetch;
  private readonly onRetry: FetchHttpClientOptions['onRetry'];

  constructor(opts: string | FetchHttpClientOptions = {}) {
    const o: FetchHttpClientOptions = typeof opts === 'string' ? { userAgent: opts } : opts;
    this.userAgent = o.userAgent ?? 'cvecatcher/0.1';
    this.policy = o.retry === false ? { ...DEFAULT_RETRY_POLICY, maxAttempts: 1 } : { ...DEFAULT_RETRY_POLICY, ...o.retry };
    this.sleep = o.sleep ?? realSleep;
    this.random = o.random ?? Math.random;
    this.now = o.now ?? Date.now;
    this.fetchImpl = o.fetch ?? ((input, init) => fetch(input, init));
    this.onRetry = o.onRetry;
  }

  async request(req: HttpRequest) {
    return this.withRetries(req, async (res) => {
      const body = new Uint8Array(await res.arrayBuffer());
      return { status: res.status, headers: headersOf(res), body };
    });
  }

  async download(req: HttpRequest, dest: string): Promise<DownloadResult> {
    return this.withRetries(req, async (res) => {
      if (res.status !== 200 || !res.body) {
        await res.body?.cancel().catch(() => undefined);
        return { status: res.status, headers: headersOf(res), bytes: 0 };
      }
      const tmp = `${dest}.${process.pid}.${randomBytes(4).toString('hex')}.part`;
      let bytes = 0;
      const count = new Transform({ transform(chunk: Buffer, _enc, cb) { bytes += chunk.length; cb(null, chunk); } });
      try {
        await pipeline(Readable.fromWeb(res.body as unknown as WebReadableStream<Uint8Array>), count, createWriteStream(tmp));
        await rename(tmp, dest);
      } catch (err) {
        await rm(tmp, { force: true });
        throw err;
      }
      return { status: res.status, headers: headersOf(res), bytes };
    });
  }

  /**
   * One request with the retry policy. `consume` reads the final response; responses that are retried are drained.
   * The timeout covers one attempt (including reading its body).
   */
  private async withRetries<T>(req: HttpRequest, consume: (res: Response) => Promise<T>): Promise<T> {
    const retryable = this.policy.methods.includes(req.method);
    const attempts = retryable ? Math.max(1, this.policy.maxAttempts) : 1;
    for (let attempt = 1; ; attempt++) {
      const last = attempt >= attempts;
      let res: Response;
      try {
        res = await this.send(req);
      } catch (err) {
        if (last || !isRetryableNetworkError(err)) throw err;
        await this.pause(req.url, attempt, backoffDelay(this.policy, attempt, this.random), errorCode(err as Error) ?? (err as Error).name);
        continue;
      }
      if (last || !isRetryableStatus(res.status)) return consume(res);
      await res.body?.cancel().catch(() => undefined);
      const backoff = backoffDelay(this.policy, attempt, this.random);
      const after = parseRetryAfter(res.headers.get('retry-after') ?? undefined, this.now());
      const delay = after === undefined ? backoff : Math.min(this.policy.maxRetryAfterMs, Math.max(after, 0));
      await this.pause(req.url, attempt, delay, `HTTP ${res.status}`);
    }
  }

  /**
   * fetch drops Authorization and Cookie when a redirect leaves the origin, but not custom credential headers (GitLab's
   * `private-token`). A request that carries one follows redirects here, and drops it at the first other origin.
   */
  private async send(req: HttpRequest): Promise<Response> {
    const init = { method: req.method, body: req.body as BodyInit | undefined, signal: AbortSignal.timeout(req.timeoutMs ?? 30_000) };
    const headers: Record<string, string> = { 'user-agent': this.userAgent, ...req.headers };
    const secret = Object.keys(headers).filter((k) => CUSTOM_CREDENTIAL_HEADER.test(k));
    if (secret.length === 0 || req.method !== 'GET') {
      // A redirected write would carry the credential along: refuse the redirect instead of following it.
      return this.fetchImpl(req.url, { ...init, headers, ...(secret.length ? { redirect: 'error' as const } : {}) });
    }
    let url = req.url;
    for (let hop = 0; hop <= MAX_REDIRECTS; hop++) {
      const res = await this.fetchImpl(url, { ...init, headers, redirect: 'manual' });
      const location = [301, 302, 303, 307, 308].includes(res.status) ? res.headers.get('location') : null;
      if (!location) return res;
      await res.body?.cancel().catch(() => undefined);
      const next = new URL(location, url);
      if (next.origin !== new URL(url).origin) {
        for (const k of Object.keys(headers)) if (CUSTOM_CREDENTIAL_HEADER.test(k) || /^(authorization|cookie)$/i.test(k)) delete headers[k];
      }
      url = next.href;
    }
    throw new Error('too many redirects');
  }

  private async pause(url: string, attempt: number, delayMs: number, reason: string): Promise<void> {
    // Only the origin + path: query strings may carry tokens.
    this.onRetry?.({ url: safeUrl(url), attempt, delayMs, reason });
    await this.sleep(delayMs);
  }
}

function headersOf(res: Response): Record<string, string> {
  const headers: Record<string, string> = {};
  res.headers.forEach((v, k) => { headers[k] = v; });
  return headers;
}

function safeUrl(url: string): string {
  try {
    const u = new URL(url);
    return `${u.origin}${u.pathname}`;
  } catch {
    return '(invalid url)';
  }
}

/** Replays recorded responses keyed by "METHOD URL". Throws on unrecorded requests (tests must be hermetic). */
export class RecordedHttpClient implements HttpClient {
  readonly requests: string[] = [];
  constructor(private readonly recordings: Record<string, { status?: number; body: string | object; headers?: Record<string, string> }>) {}
  async request(req: Parameters<HttpClient['request']>[0]) {
    const key = `${req.method} ${req.url}`;
    this.requests.push(key);
    const r = this.recordings[key];
    if (!r) throw new Error(`RecordedHttpClient: no recording for ${key}`);
    const body = typeof r.body === 'string' ? r.body : JSON.stringify(r.body);
    return { status: r.status ?? 200, headers: r.headers ?? {}, body: new TextEncoder().encode(body) };
  }
}
