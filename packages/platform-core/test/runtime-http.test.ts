/** FetchHttpClient retries (schedule, Retry-After, non-retryable 4xx, methods) and streamed downloads. Hermetic: fetch is injected. */
import { mkdtemp, readFile, readdir, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { FetchHttpClient, backoffDelay, isDownloadingHttpClient, parseRetryAfter, type FetchHttpClientOptions } from '../src/runtime/http.js';

type Step = { status: number; headers?: Record<string, string>; body?: string } | Error;

function scripted(steps: Step[]) {
  const calls: { url: string; method: string | undefined }[] = [];
  const fetchImpl = (async (input: string | URL | Request, init?: RequestInit) => {
    calls.push({ url: String(input), method: init?.method });
    const s = steps.shift();
    if (!s) throw new Error('no more scripted responses');
    if (s instanceof Error) throw s;
    return new Response(s.status === 304 ? null : (s.body ?? ''), { status: s.status, headers: s.headers ?? {} });
  }) as typeof fetch;
  return { calls, fetchImpl };
}

function client(steps: Step[], extra: FetchHttpClientOptions = {}) {
  const s = scripted(steps);
  const sleeps: number[] = [];
  const c = new FetchHttpClient({ fetch: s.fetchImpl, sleep: async (ms) => { sleeps.push(ms); }, random: () => 0.5, now: () => Date.parse('2026-11-29T12:00:00Z'), ...extra });
  return { c, sleeps, calls: s.calls };
}

const fetchFailed = () => Object.assign(new TypeError('fetch failed'), { cause: { code: 'ECONNRESET' } });

describe('FetchHttpClient retries', () => {
  it('retries 5xx with exponential backoff + jitter, then succeeds', async () => {
    const { c, sleeps, calls } = client([{ status: 503 }, { status: 502 }, { status: 200, body: 'ok' }]);
    const res = await c.request({ method: 'GET', url: 'https://x.test/a' });
    expect(res.status).toBe(200);
    expect(new TextDecoder().decode(res.body)).toBe('ok');
    expect(calls).toHaveLength(3);
    // base 500 ms, doubling; random 0.5 -> 75 % of the step.
    expect(sleeps).toEqual([375, 750]);
  });

  it('gives up after maxAttempts and returns the last response (callers see the real status)', async () => {
    const { c, sleeps, calls } = client([{ status: 500 }, { status: 500 }, { status: 500 }, { status: 200 }]);
    const res = await c.request({ method: 'GET', url: 'https://x.test/a' });
    expect(res.status).toBe(500);
    expect(calls).toHaveLength(3);
    expect(sleeps).toHaveLength(2);
  });

  it('retries network errors and rethrows the last one', async () => {
    const ok = client([fetchFailed(), { status: 200 }]);
    expect((await ok.c.request({ method: 'GET', url: 'https://x.test/a' })).status).toBe(200);
    const bad = client([fetchFailed(), fetchFailed(), fetchFailed()]);
    await expect(bad.c.request({ method: 'GET', url: 'https://x.test/a' })).rejects.toThrow('fetch failed');
    expect(bad.calls).toHaveLength(3);
  });

  it('does not retry a timeout: timeoutMs is the whole budget', async () => {
    const timeout = Object.assign(new Error('timed out'), { name: 'TimeoutError' });
    const { c, calls } = client([timeout, { status: 200 }]);
    await expect(c.request({ method: 'GET', url: 'https://x.test/a' })).rejects.toThrow('timed out');
    expect(calls).toHaveLength(1);
  });

  it('honours Retry-After (seconds and HTTP-date), capped at maxRetryAfterMs', async () => {
    const secs = client([{ status: 429, headers: { 'retry-after': '7' } }, { status: 200 }]);
    await secs.c.request({ method: 'GET', url: 'https://x.test/a' });
    expect(secs.sleeps).toEqual([7000]);

    const date = client([{ status: 503, headers: { 'retry-after': 'Sun, 29 Nov 2026 12:00:04 GMT' } }, { status: 200 }]);
    await date.c.request({ method: 'GET', url: 'https://x.test/a' });
    expect(date.sleeps).toEqual([4000]);

    const long = client([{ status: 429, headers: { 'retry-after': '3600' } }, { status: 200 }]);
    await long.c.request({ method: 'GET', url: 'https://x.test/a' });
    expect(long.sleeps).toEqual([30_000]);
  });

  it('never retries other 4xx (404, 400, 401, 403)', async () => {
    for (const status of [404, 400, 401, 403]) {
      const { c, calls, sleeps } = client([{ status }, { status: 200 }]);
      expect((await c.request({ method: 'GET', url: 'https://x.test/a' })).status).toBe(status);
      expect(calls).toHaveLength(1);
      expect(sleeps).toEqual([]);
    }
  });

  it('retries idempotent methods only by default; POST is opt-in', async () => {
    const post = client([{ status: 503 }, { status: 200 }]);
    expect((await post.c.request({ method: 'POST', url: 'https://x.test/a', body: '{}' })).status).toBe(503);
    expect(post.calls).toHaveLength(1);
    const optIn = client([{ status: 503 }, { status: 200 }], { retry: { methods: ['GET', 'POST'] } });
    expect((await optIn.c.request({ method: 'POST', url: 'https://x.test/a', body: '{}' })).status).toBe(200);
  });

  it('retry: false is a single attempt', async () => {
    const { c, calls } = client([{ status: 503 }, { status: 200 }], { retry: false });
    expect((await c.request({ method: 'GET', url: 'https://x.test/a' })).status).toBe(503);
    expect(calls).toHaveLength(1);
  });

  it('reports retries without query strings (tokens) to onRetry', async () => {
    const seen: string[] = [];
    const { c } = client([{ status: 503 }, { status: 200 }], { onRetry: (e) => seen.push(`${e.url} ${e.attempt} ${e.reason}`) });
    await c.request({ method: 'GET', url: 'https://x.test/a?token=secret' });
    expect(seen).toEqual(['https://x.test/a 1 HTTP 503']);
  });

  it('keeps the worst-case added wait small with the default policy (documented budget)', () => {
    const steps = [1, 2].map((r) => backoffDelay({ baseDelayMs: 500, maxDelayMs: 8000 }, r, () => 0.999));
    expect(steps.reduce((a, b) => a + b, 0)).toBeLessThanOrEqual(1500);
    expect(parseRetryAfter('bogus', 0)).toBeUndefined();
  });
});

describe('FetchHttpClient.download', () => {
  const dirs: string[] = [];
  afterEach(async () => { await Promise.all(dirs.splice(0).map((d) => rm(d, { recursive: true, force: true }))); });
  const dir = async () => { const d = await mkdtemp(join(tmpdir(), 'vc-http-')); dirs.push(d); return d; };

  it('streams a 200 body to dest via a temp file and renames it', async () => {
    const d = await dir();
    const { c } = client([{ status: 503 }, { status: 200, body: 'zipbytes', headers: { etag: '"e1"' } }]);
    expect(isDownloadingHttpClient(c)).toBe(true);
    const res = await c.download({ method: 'GET', url: 'https://x.test/all.zip' }, join(d, 'all.zip'));
    expect(res).toMatchObject({ status: 200, bytes: 8, headers: { etag: '"e1"' } });
    expect(await readFile(join(d, 'all.zip'), 'utf8')).toBe('zipbytes');
    expect(await readdir(d)).toEqual(['all.zip']);
  });

  it('leaves dest untouched on 304 and on errors; no partial file remains', async () => {
    const d = await dir();
    const dest = join(d, 'all.zip');
    await writeFile(dest, 'good');
    const { c } = client([{ status: 304 }]);
    expect((await c.download({ method: 'GET', url: 'https://x.test/all.zip' }, dest)).status).toBe(304);
    // A body that fails mid-stream.
    const broken = new FetchHttpClient({
      retry: false,
      fetch: (async () => new Response(new ReadableStream({ start(ctl) { ctl.enqueue(new TextEncoder().encode('par')); ctl.error(new Error('connection reset')); } }), { status: 200 })) as typeof fetch,
    });
    await expect(broken.download({ method: 'GET', url: 'https://x.test/all.zip' }, dest)).rejects.toThrow('connection reset');
    expect(await readFile(dest, 'utf8')).toBe('good');
    expect(await readdir(d)).toEqual(['all.zip']);
  });
});
