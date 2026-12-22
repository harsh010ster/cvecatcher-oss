import type { Clock } from '@cvecatcher/contracts';

export interface GitHubRateLimiterOptions {
  /** Burst size of the local token bucket. Default 60 requests. */
  burst?: number;
  /**
   * Steady rate of the local token bucket. Default 15 requests/second (GitHub's secondary limit for REST is about
   * 900 points/minute per installation; staying under it means we never see a secondary-limit 403).
   */
  perSecond?: number;
  /**
   * Keep this many requests of the installation's primary budget (x-ratelimit-remaining) for everything else that
   * uses the installation (ownership lookups, merges, webhooks). Below it, requests wait for x-ratelimit-reset.
   * Default 100.
   */
  reserve?: number;
  /** Longest single wait we accept (retry-after / reset). Longer waits fail with GitHubRateLimitError. Default 15 minutes. */
  maxWaitMs?: number;
  clock: Clock;
  /** Injected so tests advance a fake clock instead of sleeping. */
  sleep?: (ms: number) => Promise<void>;
}

export class GitHubRateLimitError extends Error {
  constructor(readonly waitMs: number) {
    super(`GitHub rate limit: next request allowed in ${Math.ceil(waitMs / 1000)}s, longer than the configured maximum wait`);
    this.name = 'GitHubRateLimitError';
  }
}

interface Bucket {
  tokens: number;
  at: number;
  /** Primary limit as last reported by GitHub. */
  remaining?: number;
  resetAt?: number;
  /** Earliest time any request may go out (retry-after / secondary limit). */
  blockedUntil: number;
  /** Serialises acquire() so waiting requests are released in order. */
  queue: Promise<void>;
}

const realSleep = (ms: number) => new Promise<void>((r) => setTimeout(r, ms));
const header = (h: Record<string, string>, name: string): string | undefined => {
  const k = Object.keys(h).find((x) => x.toLowerCase() === name);
  return k === undefined ? undefined : h[k];
};

/**
 * Per-installation token bucket plus GitHub's own rate-limit headers. Every REST call of an installation goes through
 * acquire() first and observe() after, so a large checkout or an organisation onboarding never hammers the API:
 * at most `perSecond` steady (bursts of `burst`), never below `reserve` of the primary budget, and a 403/429 with
 * retry-after (or remaining 0) waits and retries instead of failing the activity.
 */
export class GitHubRateLimiter {
  private readonly buckets = new Map<string, Bucket>();
  /** Monotonic time: the clock, but never behind what we already waited (a fixed test clock never hangs a wait). */
  private t = 0;
  private readonly burst: number;
  private readonly perSecond: number;
  private readonly reserve: number;
  private readonly maxWaitMs: number;
  private readonly sleep: (ms: number) => Promise<void>;

  constructor(private readonly opts: GitHubRateLimiterOptions) {
    this.burst = opts.burst ?? 60;
    this.perSecond = opts.perSecond ?? 15;
    this.reserve = opts.reserve ?? 100;
    this.maxWaitMs = opts.maxWaitMs ?? 15 * 60_000;
    this.sleep = opts.sleep ?? realSleep;
  }

  private now(): number {
    this.t = Math.max(this.t, this.opts.clock.now().getTime());
    return this.t;
  }

  private bucket(key: string): Bucket {
    let b = this.buckets.get(key);
    if (!b) {
      b = { tokens: this.burst, at: this.now(), blockedUntil: 0, queue: Promise.resolve() };
      this.buckets.set(key, b);
    }
    return b;
  }

  /** Waits until one request of this installation may go out, then takes a token. */
  acquire(key: string): Promise<void> {
    const b = this.bucket(key);
    const next = b.queue.then(() => this.take(b));
    b.queue = next.catch(() => undefined);
    return next;
  }

  private async take(b: Bucket): Promise<void> {
    for (;;) {
      const now = this.now();
      b.tokens = Math.min(this.burst, b.tokens + ((now - b.at) / 1000) * this.perSecond);
      b.at = now;
      let wait = 0;
      if (b.blockedUntil > now) wait = b.blockedUntil - now;
      else if (b.remaining !== undefined && b.resetAt !== undefined && b.remaining <= this.reserve && b.resetAt > now) wait = b.resetAt - now;
      else if (b.tokens < 1) wait = Math.ceil(((1 - b.tokens) / this.perSecond) * 1000);
      if (wait <= 0) {
        b.tokens -= 1;
        if (b.remaining !== undefined) b.remaining -= 1;
        return;
      }
      if (wait > this.maxWaitMs) throw new GitHubRateLimitError(wait);
      await this.sleep(wait);
      this.t = Math.max(this.t, now + wait);
      // The reported budget is stale once the reset time has passed.
      const after = this.now();
      if (b.resetAt !== undefined && b.resetAt <= after) { b.remaining = undefined; b.resetAt = undefined; }
    }
  }

  /**
   * Records GitHub's rate-limit headers. Returns the time to wait before retrying when the response says the request
   * was rate limited (403/429 with retry-after or remaining 0), else null.
   */
  observe(key: string, res: { status: number; headers: Record<string, string> }): number | null {
    const b = this.bucket(key);
    const now = this.now();
    const remaining = Number(header(res.headers, 'x-ratelimit-remaining'));
    const reset = Number(header(res.headers, 'x-ratelimit-reset'));
    if (header(res.headers, 'x-ratelimit-remaining') !== undefined && Number.isFinite(remaining)) b.remaining = remaining;
    if (header(res.headers, 'x-ratelimit-reset') !== undefined && Number.isFinite(reset)) b.resetAt = reset * 1000;
    if (res.status !== 403 && res.status !== 429) return null;
    const retryAfter = Number(header(res.headers, 'retry-after'));
    let wait: number | null = null;
    if (header(res.headers, 'retry-after') !== undefined && Number.isFinite(retryAfter)) wait = Math.max(1000, retryAfter * 1000);
    else if (b.remaining === 0 && b.resetAt !== undefined) wait = Math.max(1000, b.resetAt - now);
    else if (res.status === 429) wait = 60_000; // secondary limit without retry-after: GitHub asks for at least a minute
    if (wait === null) return null; // a plain 403 (permissions): not a rate limit
    b.blockedUntil = Math.max(b.blockedUntil, now + wait);
    return wait;
  }
}
