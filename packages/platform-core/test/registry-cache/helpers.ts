import type { Clock, HttpClient } from '@cvecatcher/contracts';
import { RecordedHttpClient } from '../../src/runtime/http.js';

export type Recording = { status?: number; body: string | object; headers?: Record<string, string> };

export class MutableClock implements Clock {
  private t: number;
  constructor(iso = '2026-11-28T12:00:00.000Z') {
    this.t = Date.parse(iso);
  }
  now(): Date {
    return new Date(this.t);
  }
  advance(sec: number): void {
    this.t += sec * 1000;
  }
}

/**
 * A registry double on top of RecordedHttpClient: answers 304 when the request's If-None-Match matches the recorded
 * ETag (what npm / PyPI / crates do), can be switched to fail, and can delay to expose concurrency.
 */
export class RecordedRegistry implements HttpClient {
  readonly recorded: RecordedHttpClient;
  readonly seen: { url: string; headers: Record<string, string> }[] = [];
  failWith: 'throw' | number | null = null;
  delayMs = 0;

  constructor(readonly recordings: Record<string, Recording>) {
    this.recorded = new RecordedHttpClient(recordings);
  }

  get count(): number {
    return this.seen.length;
  }

  async request(req: Parameters<HttpClient['request']>[0]) {
    this.seen.push({ url: req.url, headers: { ...(req.headers ?? {}) } });
    if (this.delayMs) await new Promise((r) => setTimeout(r, this.delayMs));
    if (this.failWith === 'throw') throw new Error('ECONNRESET');
    if (typeof this.failWith === 'number') return { status: this.failWith, headers: {}, body: new TextEncoder().encode('upstream error') };
    const res = await this.recorded.request(req);
    const etag = Object.entries(res.headers).find(([k]) => k.toLowerCase() === 'etag')?.[1];
    if (etag && req.headers?.['if-none-match'] === etag) return { status: 304, headers: { etag }, body: new Uint8Array() };
    return res;
  }
}

export const text = (b: Uint8Array) => new TextDecoder().decode(b);
