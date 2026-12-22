/**
 * WP-110 security self-assessment: the web app server (apps/web/src/server.ts) and its edge (deploy/prod/Caddyfile).
 * Threats: clickjacking and script injection (CSP, frame-ancestors), MIME sniffing, Referer leaks of tokens, reading
 * files outside the static root (path traversal), turning the /v1 proxy into an open proxy (SSRF), leaking upstream
 * headers, and login CSRF on the magic-link form.
 */
import { mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { request as httpRequest, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { RecordingLogger } from '@cvecatcher/contracts/fakes';
import { createWebServer, SECURITY_HEADERS, type WebServerOptions } from '../../src/server.js';
import { proxyUpstream, type UpstreamRequest } from '../../src/upstream.js';

let tmp: string;
let root: string;
const servers: Server[] = [];
const SECRET_OUTSIDE = 'TOP-SECRET-OUTSIDE-STATIC-ROOT';

beforeAll(async () => {
  tmp = await mkdtemp(join(tmpdir(), 'vc-web-sec-'));
  root = join(tmp, 'public');
  await mkdir(join(root, 'assets'), { recursive: true });
  await writeFile(join(root, 'index.html'), '<!doctype html><title>app</title>');
  await writeFile(join(root, 'assets', 'app.js'), 'console.log(1)');
  await writeFile(join(tmp, 'secret.txt'), SECRET_OUTSIDE);
  await writeFile(join(tmp, 'public-evil.txt'), SECRET_OUTSIDE); // sibling dir with the root as a name prefix
});
afterAll(async () => {
  for (const s of servers) await new Promise((r) => s.close(r));
  await rm(tmp, { recursive: true, force: true });
});

async function serve(opts: Partial<WebServerOptions> = {}): Promise<{ host: string; port: number; base: string }> {
  const server = createWebServer({ staticDir: () => root, logger: new RecordingLogger(), ...opts });
  servers.push(server);
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
  const port = (server.address() as AddressInfo).port;
  return { host: '127.0.0.1', port, base: `http://127.0.0.1:${port}` };
}

/** Raw request: the path goes on the wire unnormalised (fetch would resolve "..") */
function raw(port: number, path: string, o: { method?: string; headers?: Record<string, string>; body?: string } = {}): Promise<{ status: number; headers: Record<string, string | string[] | undefined>; body: string }> {
  return new Promise((resolve, reject) => {
    const req = httpRequest({ host: '127.0.0.1', port, path, method: o.method ?? 'GET', headers: o.headers }, (res) => {
      const chunks: Buffer[] = [];
      res.on('data', (c: Buffer) => chunks.push(c));
      res.on('end', () => resolve({ status: res.statusCode ?? 0, headers: res.headers, body: Buffer.concat(chunks).toString('utf8') }));
    });
    req.on('error', reject);
    req.end(o.body);
  });
}

function recordingUpstream() {
  const calls: UpstreamRequest[] = [];
  const upstream = async (r: UpstreamRequest) => {
    calls.push(r);
    return { status: 200, headers: { 'content-type': 'application/json' }, body: new TextEncoder().encode('{"ok":true}') };
  };
  return { calls, upstream };
}

function expectStrictHeaders(h: Record<string, string | string[] | undefined>) {
  const csp = String(h['content-security-policy']);
  expect(csp).toContain("default-src 'none'");
  expect(csp).toContain("script-src 'self'");
  expect(csp).not.toMatch(/script-src[^;]*'unsafe-(inline|eval)'/);
  expect(csp).toContain("frame-ancestors 'none'");
  expect(csp).toContain("base-uri 'none'");
  expect(csp).toContain("form-action 'self'");
  expect(h['x-frame-options']).toBe('DENY');
  expect(h['x-content-type-options']).toBe('nosniff');
  expect(h['referrer-policy']).toBe('no-referrer');
}

describe('security headers on every kind of response', () => {
  it('HTML, static assets, 404, 405, health and proxied API responses all carry CSP, frame-ancestors, nosniff, no-referrer', async () => {
    const { upstream } = recordingUpstream();
    const s = await serve({ upstream });
    for (const [method, path] of [['GET', '/'], ['GET', '/findings'], ['GET', '/assets/app.js'], ['GET', '/missing.js'], ['POST', '/'], ['GET', '/healthz'], ['GET', '/v1/findings'], ['GET', '/auth/email/verify']] as const) {
      const r = await raw(s.port, path, { method });
      expectStrictHeaders(r.headers);
    }
  });

  it('the CSP allows no third-party origin and no inline script anywhere', () => {
    const csp = SECURITY_HEADERS['content-security-policy']!;
    expect(csp).not.toMatch(/https?:|\*|'unsafe-inline'|'unsafe-eval'|data:[^;]*script/);
    expect(csp.split(';').map((d) => d.trim().split(' ')[0])).toEqual(expect.arrayContaining(['default-src', 'script-src', 'connect-src', 'frame-ancestors']));
  });

  it('an upstream response cannot replace the security headers (only allow-listed headers pass)', async () => {
    const hostile = { 'content-security-policy': 'default-src *', 'x-frame-options': 'ALLOWALL', 'access-control-allow-origin': '*', server: 'leaky/1.0', 'content-type': 'application/json' };
    const up = proxyUpstream('http://api.internal', { request: async () => ({ status: 200, headers: hostile, body: new Uint8Array() }) });
    const r = await up({ method: 'GET', path: '/v1/x', headers: {} });
    expect(Object.keys(r.headers).sort()).toEqual(['content-type']);
    const s = await serve({ upstream: up });
    const res = await raw(s.port, '/v1/x');
    expectStrictHeaders(res.headers);
    expect(res.headers['access-control-allow-origin']).toBeUndefined();
  });

  it('HSTS is set at the TLS edge for every public host (Caddyfile common snippet)', async () => {
    const caddy = await readFile(fileURLToPath(new URL('../../../../deploy/prod/Caddyfile', import.meta.url)), 'utf8');
    expect(caddy).toMatch(/\(common\)\s*\{[\s\S]*Strict-Transport-Security "max-age=31536000; includeSubDomains"/);
    const sites = [...caddy.matchAll(/^([a-z]+)\.\{\$VC_DOMAIN\}\s*\{([\s\S]*?)^\}/gm)];
    expect(sites.map((m) => m[1])).toEqual(['app', 'api', 'hooks']);
    for (const m of sites) expect(m[2]).toContain('import common');
    // The edge never logs query strings (magic-link/report tokens) or cookies.
    expect(caddy).toContain('request>headers>Cookie delete');
    expect(caddy).toContain('request>uri regexp');
  });
});

describe('static files: path traversal', () => {
  const ATTACKS = [
    '/../secret.txt',
    '/..%2fsecret.txt',
    '/%2e%2e/secret.txt',
    '/%2e%2e%2fsecret.txt',
    '/assets/../../secret.txt',
    '/assets/..%2f..%2fsecret.txt',
    '/..%5csecret.txt',
    '/%2e%2e%5csecret.txt',
    '/....//secret.txt',
    '/../public-evil.txt',
    '/%2e%2e/public-evil.txt',
    '/secret.txt%00.js',
    '/index.html%00',
    '//etc/passwd',
    '/%2fetc%2fpasswd',
  ];
  it.each(ATTACKS)('%s never serves a file outside the static root', async (path) => {
    const s = await serve();
    const r = await raw(s.port, path);
    expect(r.body).not.toContain(SECRET_OUTSIDE);
    expect(r.body).not.toContain('root:');
    expect([200, 400, 404]).toContain(r.status);
    if (r.status === 200) expect(r.body).toContain('<title>app</title>'); // SPA fallback only
  });

  it('malformed percent-encoding is a 400, not a crash', async () => {
    const s = await serve();
    expect((await raw(s.port, '/%E0%A4%A')).status).toBe(400);
  });
});

describe('/v1 proxy cannot be turned into an open proxy', () => {
  it('absolute-form request lines and Host headers do not change the upstream; only the /v1 path and query are forwarded', async () => {
    const { calls, upstream } = recordingUpstream();
    const s = await serve({ upstream });
    await raw(s.port, 'http://169.254.169.254/v1/findings', { headers: { host: '169.254.169.254' } });
    await raw(s.port, '//evil.example/v1/findings');
    await raw(s.port, '/v1/findings?x=1', { headers: { host: 'evil.example', 'x-forwarded-host': 'evil.example' } });
    expect(calls.map((c) => c.path)).toEqual(['/v1/findings', '/v1/findings', '/v1/findings?x=1']);
    const up = proxyUpstream('http://api.internal:8080', { request: async (r) => ({ status: 200, headers: {}, body: new TextEncoder().encode(r.url) }) });
    for (const path of ['/v1/findings', '/v1@evil.example/x', '/v1/..%2f..%2fadmin']) {
      const r = await up({ method: 'GET', path, headers: {} });
      expect(new URL(new TextDecoder().decode(r.body)).host).toBe('api.internal:8080');
    }
  });

  it('dot segments cannot step out of /v1 to the static server or elsewhere', async () => {
    const { calls, upstream } = recordingUpstream();
    const s = await serve({ upstream });
    await raw(s.port, '/v1/../../secret.txt');
    await raw(s.port, '/v1/%2e%2e/%2e%2e/secret.txt');
    for (const c of calls) expect(c.path.startsWith('/v1/')).toBe(true);
  });

  it('forwards only allow-listed request headers (no hop-by-hop, no X-Forwarded-*, no Host)', async () => {
    const { calls, upstream } = recordingUpstream();
    const s = await serve({ upstream });
    await raw(s.port, '/v1/me', {
      headers: { cookie: '__Host-vc_session=abc', authorization: 'Bearer t', connection: 'keep-alive, x-secret', 'x-secret': '1', 'x-forwarded-for': '10.0.0.1', 'proxy-authorization': 'Basic x', te: 'trailers', 'transfer-encoding': 'chunked', host: 'evil.example' },
    });
    // X-Forwarded-For is the client address the server saw (for the api's sign-in rate limits), never the
    // browser's value.
    expect(Object.keys(calls[0]!.headers).sort()).toEqual(['authorization', 'cookie', 'x-forwarded-for']);
    expect(calls[0]!.headers['x-forwarded-for']).not.toContain('10.0.0.1');
  });

  it('TRACE/CONNECT/OPTIONS are not proxied and request bodies over the limit are refused', async () => {
    const { calls, upstream } = recordingUpstream();
    const s = await serve({ upstream, maxBodyBytes: 16 });
    expect((await raw(s.port, '/v1/me', { method: 'TRACE' })).status).toBe(405);
    expect((await raw(s.port, '/v1/me', { method: 'OPTIONS' })).status).toBe(405);
    expect((await raw(s.port, '/v1/repos', { method: 'POST', body: 'x'.repeat(64), headers: { 'content-type': 'application/json' } })).status).toBe(413);
    expect(calls).toEqual([]);
  });

  it('upstream failures give a generic 502 without the error message', async () => {
    const s = await serve({ upstream: async () => { throw new Error('connect ECONNREFUSED 10.0.0.7:8080 password=hunter2'); } });
    const r = await raw(s.port, '/v1/me');
    expect(r.status).toBe(502);
    expect(r.body).not.toMatch(/10\.0\.0\.7|hunter2|ECONNREFUSED/);
  });
});

describe('magic-link form: login CSRF', () => {
  const form = 'token=abcdefghijklmnop';
  it('a cross-site POST (foreign or missing Origin) is refused before the token reaches the api', async () => {
    const { calls, upstream } = recordingUpstream();
    const s = await serve({ upstream });
    const h = { 'content-type': 'application/x-www-form-urlencoded' };
    expect((await raw(s.port, '/auth/email/verify', { method: 'POST', body: form, headers: h })).status).toBe(403);
    expect((await raw(s.port, '/auth/email/verify', { method: 'POST', body: form, headers: { ...h, origin: 'https://evil.example' } })).status).toBe(403);
    expect((await raw(s.port, '/auth/email/verify', { method: 'POST', body: form, headers: { ...h, origin: 'null' } })).status).toBe(403);
    expect((await raw(s.port, '/auth/email/verify', { method: 'POST', body: form, headers: { ...h, origin: `http://127.0.0.1:${s.port}.evil.example` } })).status).toBe(403);
    expect(calls).toEqual([]);
    const ok = await raw(s.port, '/auth/email/verify', { method: 'POST', body: form, headers: { ...h, origin: `http://127.0.0.1:${s.port}` } });
    expect(ok.status).toBe(200);
    expect(calls).toHaveLength(1);
  });

  it('GET does not consume the token (link scanners)', async () => {
    const { calls, upstream } = recordingUpstream();
    const s = await serve({ upstream });
    expect((await raw(s.port, '/auth/email/verify?token=abcdefghijklmnop')).status).toBe(405);
    expect(calls).toEqual([]);
  });

  it('a token with injection characters is never forwarded', async () => {
    const { calls, upstream } = recordingUpstream();
    const s = await serve({ upstream });
    const r = await raw(s.port, '/auth/email/verify', { method: 'POST', body: 'token=' + encodeURIComponent('abcdefgh&returnTo=//evil'), headers: { 'content-type': 'application/x-www-form-urlencoded', origin: `http://127.0.0.1:${s.port}` } });
    expect(r.status).toBe(303);
    expect(r.headers['location']).toBe('/sign-in?error=link_invalid');
    expect(calls).toEqual([]);
  });
});
