/**
 * Fixed-window rate limits for the sign-in routes, keyed by a hash of the client address (never the raw IP) and,
 * for email sign-in, of the address. In memory per API replica: with N replicas the effective limit is N times
 * higher, which is acceptable for abuse damping (the providers and the Mailer have their own limits).
 * Possible later: a shared limiter (Postgres or Redis) if the API runs on more than a few replicas.
 */
import { createHash } from 'node:crypto';
import type { IncomingMessage } from 'node:http';
import { isIP } from 'node:net';
import type { Clock } from '@cvecatcher/contracts';
import { HttpError } from '../http.js';

export interface RateLimit {
  limit: number;
  windowSec: number;
}

/** Defaults per bucket. */
export const AUTH_RATE_LIMITS = {
  start: { limit: 30, windowSec: 60 },
  callback: { limit: 30, windowSec: 60 },
  'email-start': { limit: 5, windowSec: 15 * 60 },
  'email-address': { limit: 3, windowSec: 15 * 60 },
  'email-verify': { limit: 30, windowSec: 60 },
  refresh: { limit: 60, windowSec: 60 },
  // Every request carrying an insights key (valid or not), per client, like sign-in.
  'insights-key': { limit: 30, windowSec: 60 },
} as const satisfies Record<string, RateLimit>;
export type AuthRateBucket = keyof typeof AUTH_RATE_LIMITS;

export class RateLimiter {
  private readonly windows = new Map<string, { start: number; count: number }>();
  private readonly limits: Record<AuthRateBucket, RateLimit>;

  /** `limits` overrides the defaults per bucket (buckets not given keep AUTH_RATE_LIMITS). */
  constructor(
    private readonly clock: Clock,
    limits: Partial<Record<AuthRateBucket, RateLimit>> = {},
    private readonly maxKeys = 50_000,
  ) {
    this.limits = { ...AUTH_RATE_LIMITS, ...limits };
  }

  /** Counts one hit; throws 429 (code rate_limited, retryAfterSec) when the window is full. */
  hit(bucket: AuthRateBucket, key: string): void {
    const { limit, windowSec } = this.limits[bucket];
    const now = Math.floor(this.clock.now().getTime() / 1000);
    const k = `${bucket}|${key}`;
    let w = this.windows.get(k);
    if (!w || now - w.start >= windowSec) {
      if (!w && this.windows.size >= this.maxKeys) this.prune(now);
      w = { start: now, count: 0 };
      this.windows.set(k, w);
    }
    w.count++;
    if (w.count > limit) throw new HttpError(429, 'too many requests; try again later', { code: 'rate_limited', retryAfterSec: w.start + windowSec - now });
  }

  private prune(now: number): void {
    const longest = Math.max(...Object.values(this.limits).map((l) => l.windowSec));
    for (const [k, w] of this.windows) if (now - w.start >= longest) this.windows.delete(k);
    // Still full (an address flood): drop the oldest half rather than grow without bound.
    if (this.windows.size >= this.maxKeys) [...this.windows.keys()].slice(0, Math.floor(this.maxKeys / 2)).forEach((k) => this.windows.delete(k));
  }
}

/**
 * Hashed client address. With `trustProxy`, the last X-Forwarded-For entry (the one our ingress appended) is the
 * client; otherwise the socket address.
 */
export function clientKey(req: IncomingMessage, trustProxy: boolean): string {
  let ip = req.socket.remoteAddress ?? 'unknown';
  if (trustProxy) {
    const xff = req.headers['x-forwarded-for'];
    const last = (Array.isArray(xff) ? xff.join(',') : xff ?? '').split(',').map((s) => s.trim()).filter(Boolean).pop();
    if (last) ip = last;
  }
  return createHash('sha256').update(`client:${networkOf(ip)}`).digest('hex').slice(0, 32);
}

/** One household or server gets a whole IPv6 /64, so IPv6 clients are counted per /64; IPv4 per address. */
function networkOf(ip: string): string {
  const mapped = /^::ffff:(\d+\.\d+\.\d+\.\d+)$/i.exec(ip);
  if (mapped) return mapped[1]!;
  if (isIP(ip) !== 6) return ip;
  const [head = '', tail] = ip.toLowerCase().replace(/%.*$/, '').split('::');
  const h = head ? head.split(':') : [];
  const t = tail ? tail.split(':') : [];
  const groups = tail === undefined ? h : [...h, ...new Array<string>(Math.max(0, 8 - h.length - t.length)).fill('0'), ...t];
  return `${groups.slice(0, 4).map((g) => g.replace(/^0+(?=.)/, '')).join(':')}::/64`;
}
