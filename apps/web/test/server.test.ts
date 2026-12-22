import { mkdtemp, rm } from 'node:fs/promises';
import type { AddressInfo } from 'node:net';
import type { Server } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { RecordingLogger } from '@cvecatcher/contracts/fakes';
import { RecordedHttpClient } from '@cvecatcher/platform-core';
import { buildStaticBundle, type BuildResult } from '../src/build.js';
import { MockApiClient, createMockUpstream } from '../src/api/mock.js';
import { createWebServer, type WebServerOptions } from '../src/server.js';
import { proxyUpstream } from '../src/upstream.js';
import { proxyHttpClient, startWeb } from '../src/main.js';

let tmp: string;
let bundle: BuildResult;
const servers: Server[] = [];

beforeAll(async () => {
  tmp = await mkdtemp(join(tmpdir(), 'vc-web-server-'));
  bundle = await buildStaticBundle({ outDir: join(tmp, 'public') });
});
afterAll(async () => {
  for (const s of servers) await new Promise((r) => s.close(r));
  await rm(tmp, { recursive: true, force: true });
});

async function serve(opts: Partial<WebServerOptions> = {}): Promise<string> {
  const server = createWebServer({ staticDir: () => bundle.outDir, logger: new RecordingLogger(), ...opts });
  servers.push(server);
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
  return `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
}

describe('web server', () => {
  it('answers /healthz always and /readyz only when built and wired to the api', async () => {
    let dir: string | undefined;
    const notReady = await serve({ staticDir: () => dir });
    expect((await fetch(`${notReady}/healthz`)).status).toBe(200);
    const r1 = await fetch(`${notReady}/readyz`);
    expect(r1.status).toBe(503);
    expect(await r1.json()).toEqual({ status: 'not ready', problems: ['static bundle not built', 'VC_API_URL not configured'] });
    expect((await fetch(`${notReady}/`)).status).toBe(503);
    dir = bundle.outDir;
    expect((await fetch(`${notReady}/readyz`)).status).toBe(503);

    const ready = await serve({ upstream: createMockUpstream(new MockApiClient()) });
    const r2 = await fetch(`${ready}/readyz`);
    expect(r2.status).toBe(200);
    expect(await r2.json()).toEqual({ status: 'ready' });
  });

  it('serves the SPA with strict security headers and falls back to index.html', async () => {
    const base = await serve();
    const res = await fetch(`${base}/`);
    expect(res.status).toBe(200);
    expect(res.headers.get('content-type')).toBe('text/html; charset=utf-8');
    expect(res.headers.get('cache-control')).toBe('no-cache');
    const csp = res.headers.get('content-security-policy')!;
    expect(csp).toContain("script-src 'self'");
    expect(csp).toContain("connect-src 'self'");
    expect(csp).toContain("frame-ancestors 'none'");
    expect(res.headers.get('x-content-type-options')).toBe('nosniff');
    expect(res.headers.get('referrer-policy')).toBe('no-referrer');
    expect(await res.text()).toContain(bundle.script);

    const deep = await fetch(`${base}/findings/anything`);
    expect(deep.status).toBe(200);
    expect(await deep.text()).toContain('<div id="app">');

    const js = await fetch(`${base}/assets/${bundle.script}`);
    expect(js.status).toBe(200);
    expect(js.headers.get('content-type')).toBe('text/javascript; charset=utf-8');
    expect(js.headers.get('cache-control')).toContain('immutable');

    const head = await fetch(`${base}/assets/${bundle.styles}`, { method: 'HEAD' });
    expect(head.status).toBe(200);
    expect(head.headers.get('content-type')).toBe('text/css; charset=utf-8');

    expect((await fetch(`${base}/assets/missing.js`)).status).toBe(404);
    expect((await fetch(`${base}/`, { method: 'POST' })).status).toBe(405);
  });

  it('does not serve files outside the bundle', async () => {
    const base = await serve();
    for (const p of ['/..%2f..%2fpackage.json', '/%2e%2e/%2e%2e/etc/passwd', '/assets/..%2f..%2f..%2fpackage.json', '/a%00.js']) {
      const res = await fetch(`${base}${p}`);
      const body = await res.text();
      // Either refused, or (extension-less paths) the SPA shell; never a file from outside the bundle.
      if (res.status === 200) expect(body).toContain('<div id="app">');
      else expect([400, 404]).toContain(res.status);
      expect(body).not.toContain('"name"');
      expect(body).not.toContain('root:');
    }
  });

  it('forwards /v1 to VC_API_URL with auth headers only, through the platform HttpClient', async () => {
    const http = new RecordedHttpClient({
      'GET http://api.internal:8080/v1/findings?team=payments': { body: { items: [], nextCursor: null }, headers: { 'content-type': 'application/json', 'set-cookie': 'x=1', 'x-internal': 'leak', server: 'api/1.0' } },
      'POST http://api.internal:8080/v1/findings/f1/verdict': { status: 202, body: { ok: true }, headers: { 'content-type': 'application/json' } },
    });
    const logger = new RecordingLogger();
    const base = await serve({ upstream: proxyUpstream('http://api.internal:8080/', http), logger });
    const res = await fetch(`${base}/v1/findings?team=payments`, { headers: { authorization: 'Bearer secret-token', 'x-forwarded-for': '1.2.3.4' } });
    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({ items: [], nextCursor: null });
    expect(res.headers.get('x-internal')).toBeNull();
    expect(res.headers.get('server')).not.toBe('api/1.0');
    // The session cookie of the hosted sign-in travels back to the browser.
    expect(res.headers.get('set-cookie')).toBe('x=1');
    expect(res.headers.get('content-security-policy')).not.toBeNull();

    const post = await fetch(`${base}/v1/findings/f1/verdict`, { method: 'POST', body: '{"verdict":"not_affected"}', headers: { 'content-type': 'application/json', 'x-csrf-token': 'csrf-1' } });
    expect(post.status).toBe(202);
    expect(http.requests).toEqual(['GET http://api.internal:8080/v1/findings?team=payments', 'POST http://api.internal:8080/v1/findings/f1/verdict']);
    // The CSRF token of cookie sessions is forwarded; x-forwarded-for from the browser is not: without a trusted
    // ingress the api sees the socket address (WP-117, sign-in rate limits per client).
    const sent = await captured(base);
    expect(sent['x-csrf-token']).toBe('csrf-1');
    expect(sent['x-forwarded-for']).not.toContain('1.2.3.4');
    // Logs never carry the token or the query string.
    expect(JSON.stringify(logger.lines)).not.toContain('secret-token');
    expect(JSON.stringify(logger.lines)).not.toContain('payments');
  });

  it('answers 502 when the api fails, 503 without an api, and 413 for oversized bodies', async () => {
    const failing = await serve({ upstream: async () => { throw new Error('ECONNREFUSED'); } });
    const r1 = await fetch(`${failing}/v1/me`);
    expect(r1.status).toBe(502);
    expect(await r1.json()).toEqual({ error: 'api unavailable' });

    const none = await serve();
    expect((await fetch(`${none}/v1/me`)).status).toBe(503);

    const small = await serve({ upstream: createMockUpstream(new MockApiClient()), maxBodyBytes: 10 });
    expect((await fetch(`${small}/v1/x`, { method: 'PUT', body: 'x'.repeat(100) })).status).toBe(413);
  });

  it('serves the mock api over the same routes HttpApiClient calls', async () => {
    const base = await serve({ upstream: createMockUpstream(new MockApiClient({ products: ['detect'] })) });
    const page = await (await fetch(`${base}/v1/findings?ownership=default`)).json();
    expect(page.items).toHaveLength(2);
    expect((await fetch(`${base}/v1/findings/nope`)).status).toBe(404);
  });
});

/** Request headers the proxy sends upstream for one POST. */
async function captured(_base: string): Promise<Record<string, string>> {
  let seen: Record<string, string> = {};
  const base = await serve({ upstream: async (req) => ((seen = req.headers), { status: 200, headers: {}, body: new Uint8Array() }) });
  await fetch(`${base}/v1/x`, { method: 'POST', body: '{}', headers: { 'content-type': 'application/json', 'x-csrf-token': 'csrf-1', 'x-forwarded-for': '1.2.3.4' } });
  return seen;
}

describe('hosted sign-in through the web server', () => {
  it('passes the api 302 and its cookie to the browser for provider sign-in', async () => {
    const api = new MockApiClient({ signedIn: false });
    const base = await serve({ upstream: createMockUpstream(api) });
    const res = await fetch(`${base}/v1/auth/github/start?returnTo=%2Frepos`, { redirect: 'manual' });
    expect(res.status).toBe(302);
    expect(res.headers.get('location')).toContain('/v1/auth/github/callback');
    expect(res.headers.get('set-cookie')).toContain('__Secure-vc_login');
    const cb = await fetch(new URL(res.headers.get('location')!, base), { redirect: 'manual' });
    expect(cb.status).toBe(302);
    expect(cb.headers.get('location')).toBe('/repos');
    expect(cb.headers.get('set-cookie')).toContain('__Host-vc_session');
    expect(api.signedIn).toBe(true);
  });

  it('magic link: the landing page POSTs the token; a GET of the emailed URL never uses it', async () => {
    const api = new MockApiClient({ signedIn: false });
    await api.startEmailSignIn('you@acme.example');
    const token = api.lastMagicLink!.token;
    const base = await serve({ upstream: createMockUpstream(api) });
    // A link scanner opening the emailed page gets the SPA shell; the token is still valid.
    const scan = await fetch(`${base}/sign-in/email?token=${token}`);
    expect(scan.status).toBe(200);
    expect(await scan.text()).toContain('<div id="app">');
    expect((await fetch(`${base}/auth/email/verify?token=${token}`)).status).toBe(405);
    expect(api.signedIn).toBe(false);
    // A cross-site form cannot post a token (login CSRF).
    const evil = await fetch(`${base}/auth/email/verify`, { method: 'POST', redirect: 'manual', body: `token=${token}`, headers: { 'content-type': 'application/x-www-form-urlencoded', origin: 'https://evil.example' } });
    expect(evil.status).toBe(403);
    const noOrigin = await fetch(`${base}/auth/email/verify`, { method: 'POST', redirect: 'manual', body: `token=${token}`, headers: { 'content-type': 'application/x-www-form-urlencoded' } });
    expect(noOrigin.status).toBe(403);
    expect(api.signedIn).toBe(false);
    // The click on the landing page.
    const ok = await fetch(`${base}/auth/email/verify`, { method: 'POST', redirect: 'manual', body: `token=${token}`, headers: { 'content-type': 'application/x-www-form-urlencoded', origin: base } });
    expect(ok.status).toBe(303);
    expect(ok.headers.get('location')).toBe('/');
    expect(ok.headers.get('set-cookie')).toContain('__Host-vc_session');
    expect(ok.headers.get('cache-control')).toBe('no-store');
    expect(api.signedIn).toBe(true);
    // Used once: a second click lands on the sign-in page with a plain error.
    const again = await fetch(`${base}/auth/email/verify`, { method: 'POST', redirect: 'manual', body: `token=${token}`, headers: { 'content-type': 'application/x-www-form-urlencoded', origin: base } });
    expect(again.headers.get('location')).toBe('/sign-in?error=link_invalid');
    const bad = await fetch(`${base}/auth/email/verify`, { method: 'POST', redirect: 'manual', body: 'token=%3Cscript%3E', headers: { 'content-type': 'application/x-www-form-urlencoded', origin: base } });
    expect(bad.headers.get('location')).toBe('/sign-in?error=link_invalid');
  });

  it('the production proxy client passes redirects through instead of following them', async () => {
    const { createServer } = await import('node:http');
    const api = createServer((_req, res) => {
      res.writeHead(302, { location: 'https://github.com/login/oauth/authorize?x=1', 'set-cookie': '__Secure-vc_login=s; Path=/v1/auth; HttpOnly; Secure' });
      res.end();
    });
    servers.push(api);
    await new Promise<void>((r) => api.listen(0, '127.0.0.1', r));
    const apiUrl = `http://127.0.0.1:${(api.address() as AddressInfo).port}`;
    const base = await serve({ upstream: proxyUpstream(apiUrl, proxyHttpClient()) });
    const res = await fetch(`${base}/v1/auth/github/start`, { redirect: 'manual' });
    expect(res.status).toBe(302);
    expect(res.headers.get('location')).toBe('https://github.com/login/oauth/authorize?x=1');
    expect(res.headers.get('set-cookie')).toContain('__Secure-vc_login=s');
  });

  it('the mock refuses mutations without the CSRF token, like the session authenticator', async () => {
    const base = await serve({ upstream: createMockUpstream(new MockApiClient()) });
    const res = await fetch(`${base}/v1/triage/assign`, { method: 'POST', body: '{"ids":["x"],"teamId":null}', headers: { 'content-type': 'application/json' } });
    expect(res.status).toBe(403);
    expect((await res.json()).details.code).toBe('csrf_failed');
  });
});

async function freePort(): Promise<number> {
  const { createServer } = await import('node:net');
  return new Promise((resolve) => {
    const s = createServer();
    s.listen(0, '127.0.0.1', () => {
      const port = (s.address() as AddressInfo).port;
      s.close(() => resolve(port));
    });
  });
}

describe('startWeb (main)', () => {
  it('starts from the deployment config, builds the bundle and becomes ready', async () => {
    const logger = new RecordingLogger();
    const http = new RecordedHttpClient({ 'GET http://api.svc:80/v1/me': { body: { tenantName: 'Acme', products: ['detect'], roles: [] } } });
    const ok = await startWeb({ VC_COMPONENT: 'web', VC_TENANT_ID: 't-acme', VC_REGION: 'eu', VC_API_URL: 'http://api.svc:80', PORT: String(await freePort()) }, { logger, http, outDir: join(tmp, 'main-out2'), host: '127.0.0.1' });
    try {
      await ok.ready;
      const base = `http://127.0.0.1:${ok.port}`;
      expect((await fetch(`${base}/readyz`)).status).toBe(200);
      expect(await (await fetch(`${base}/v1/me`)).json()).toEqual({ tenantName: 'Acme', products: ['detect'], roles: [] });
      expect(logger.lines.map((l) => l.msg)).toEqual(expect.arrayContaining(['web starting', 'web listening', 'static bundle built']));
    } finally {
      await ok.close();
    }
  });

  it('rejects an invalid deployment config', async () => {
    await expect(startWeb({ VC_COMPONENT: 'web' }, { logger: new RecordingLogger() })).rejects.toThrow(/VC_TENANT_ID is required/);
  });
});
