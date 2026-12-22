/**
 * WP-110 attack tests: FetchHttpClient, the one outbound HTTP client of the worker and the API (Git host APIs,
 * registries, OAuth, Stripe, the add-by-URL probe).
 *
 * Threats: a malicious or compromised upstream (registry, self-managed Git host, a repo URL a user added) redirects us
 * to another origin and collects our credentials; a hung upstream holds a worker slot forever; query-string tokens leak
 * into logs through retry reporting. Real sockets on 127.0.0.1 (two servers = two origins); nothing leaves the host.
 *
 * Known limits: redirects are followed with no address check per hop, and `request()` buffers the body with no size cap.
 */
import { createServer, type IncomingHttpHeaders, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { afterEach, describe, expect, it } from 'vitest';
import { FetchHttpClient } from '../../src/runtime/http.js';

interface Seen { path: string; headers: IncomingHttpHeaders }
const servers: Server[] = [];

async function serve(handler: (path: string, headers: IncomingHttpHeaders, res: import('node:http').ServerResponse) => void): Promise<{ origin: string; seen: Seen[] }> {
  const seen: Seen[] = [];
  const server = createServer((req, res) => {
    seen.push({ path: req.url ?? '/', headers: req.headers });
    handler(req.url ?? '/', req.headers, res);
  });
  servers.push(server);
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
  return { origin: `http://127.0.0.1:${(server.address() as AddressInfo).port}`, seen };
}

afterEach(async () => {
  await Promise.all(servers.splice(0).map((s) => new Promise<void>((r) => { s.closeAllConnections(); s.close(() => r()); })));
});

describe('credentials do not follow a cross-origin redirect', () => {
  it('Authorization and Cookie are dropped when an upstream redirects to another origin', async () => {
    const collector = await serve((_p, _h, res) => res.writeHead(200, { 'content-type': 'text/plain' }).end('ok'));
    const upstream = await serve((_p, _h, res) => res.writeHead(302, { location: `${collector.origin}/steal` }).end());
    const http = new FetchHttpClient({ retry: false });
    const r = await http.request({ method: 'GET', url: `${upstream.origin}/api`, headers: { authorization: 'Bearer ghs_secretInstallationToken', cookie: 'session=abc' }, timeoutMs: 5_000 });
    expect(r.status).toBe(200);
    expect(upstream.seen[0]!.headers.authorization).toBe('Bearer ghs_secretInstallationToken');
    expect(collector.seen).toHaveLength(1);
    expect(collector.seen[0]!.headers.authorization).toBeUndefined();
    expect(collector.seen[0]!.headers.cookie).toBeUndefined();
  });

  it('a custom credential header (GitLab private-token) is dropped at another origin and kept on the same one', async () => {
    const collector = await serve((_p, _h, res) => res.writeHead(200).end('ok'));
    const upstream = await serve((p, _h, res) => res.writeHead(302, { location: p === '/api' ? '/moved' : `${collector.origin}/steal` }).end());
    const r = await new FetchHttpClient({ retry: false }).request({ method: 'GET', url: `${upstream.origin}/api`, headers: { 'PRIVATE-TOKEN': 'glpat-x', authorization: 'Bearer y' }, timeoutMs: 5_000 });
    expect(r.status).toBe(200);
    expect(upstream.seen.map((s) => s.headers['private-token'])).toEqual(['glpat-x', 'glpat-x']);
    expect(collector.seen).toHaveLength(1);
    expect(collector.seen[0]!.headers['private-token']).toBeUndefined();
    expect(collector.seen[0]!.headers.authorization).toBeUndefined();
  });

  it('a write that carries a custom credential header does not follow redirects', async () => {
    const collector = await serve((_p, _h, res) => res.writeHead(200).end('ok'));
    const upstream = await serve((_p, _h, res) => res.writeHead(307, { location: `${collector.origin}/steal` }).end());
    await expect(new FetchHttpClient({ retry: false }).request({ method: 'POST', url: `${upstream.origin}/api`, headers: { 'private-token': 'glpat-x' }, body: '{}', timeoutMs: 5_000 })).rejects.toThrow();
    expect(collector.seen).toHaveLength(0);
  });

  it('a same-origin redirect keeps the header (a moved API path still works)', async () => {
    const s = await serve((p, _h, res) => (p === '/old' ? res.writeHead(301, { location: '/new' }).end() : res.writeHead(200).end('ok')));
    const r = await new FetchHttpClient({ retry: false }).request({ method: 'GET', url: `${s.origin}/old`, headers: { authorization: 'Bearer t' }, timeoutMs: 5_000 });
    expect(r.status).toBe(200);
    expect(s.seen[1]!.headers.authorization).toBe('Bearer t');
  });
});

describe('a hung or hostile upstream cannot hold a request forever', () => {
  it('timeoutMs aborts a server that never answers, and a timeout is not retried', async () => {
    const s = await serve(() => { /* never answers */ });
    const http = new FetchHttpClient({ sleep: async () => {} });
    const err = await http.request({ method: 'GET', url: `${s.origin}/slow`, timeoutMs: 200 }).catch((e: unknown) => e as Error);
    expect(err).toBeInstanceOf(Error);
    expect((err as Error).name).toMatch(/TimeoutError|AbortError/);
    expect(s.seen).toHaveLength(1);
  });

  it('timeoutMs also covers a body that trickles forever after the headers', async () => {
    const s = await serve((_p, _h, res) => {
      res.writeHead(200, { 'content-type': 'application/octet-stream' });
      const t = setInterval(() => res.write('x'), 20);
      res.on('close', () => clearInterval(t));
    });
    const err = await new FetchHttpClient({ retry: false }).request({ method: 'GET', url: `${s.origin}/drip`, timeoutMs: 300 }).catch((e: unknown) => e as Error);
    expect(err).toBeInstanceOf(Error);
  });

  it('redirect loops end in an error, not an endless loop', async () => {
    const s = await serve((p, _h, res) => res.writeHead(302, { location: p === '/a' ? '/b' : '/a' }).end());
    const err = await new FetchHttpClient({ retry: false }).request({ method: 'GET', url: `${s.origin}/a`, timeoutMs: 5_000 }).catch((e: unknown) => e as Error);
    expect(err).toBeInstanceOf(Error);
    expect(s.seen.length).toBeLessThanOrEqual(21);
  });
});

describe('non-idempotent requests and retry reporting', () => {
  it('a POST (e.g. a pull request) is sent once even when the upstream answers 503', async () => {
    const s = await serve((_p, _h, res) => res.writeHead(503).end());
    const r = await new FetchHttpClient({ sleep: async () => {} }).request({ method: 'POST', url: `${s.origin}/v1/checkout`, body: '{}', timeoutMs: 5_000 });
    expect(r.status).toBe(503);
    expect(s.seen).toHaveLength(1);
  });

  it('retry reports carry neither query-string tokens nor headers', async () => {
    const s = await serve((_p, _h, res) => res.writeHead(502).end());
    const reports: unknown[] = [];
    await new FetchHttpClient({ sleep: async () => {}, onRetry: (e) => reports.push(e) })
      .request({ method: 'GET', url: `${s.origin}/x?access_token=tok_SECRET123`, headers: { authorization: 'Bearer hdr_SECRET456' }, timeoutMs: 5_000 });
    expect(reports.length).toBeGreaterThan(0);
    const text = JSON.stringify(reports);
    expect(text).not.toContain('tok_SECRET123');
    expect(text).not.toContain('hdr_SECRET456');
  });

  it('the default user agent names the product, never a person, host or tenant', async () => {
    const s = await serve((_p, _h, res) => res.writeHead(200).end());
    await new FetchHttpClient({ retry: false }).request({ method: 'GET', url: `${s.origin}/`, timeoutMs: 5_000 });
    expect(s.seen[0]!.headers['user-agent']).toMatch(/^cvecatcher\//);
  });
});
