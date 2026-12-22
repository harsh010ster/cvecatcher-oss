/**
 * Sign-in through the web app's origin (PR #104 findings A, B).
 * - An old e-mailed link to GET /v1/auth/email/verify is never forwarded: it goes to the scanner-safe landing page.
 * - WP-120: the landing page's POST reaches the api as POST /v1/auth/email/verify { token }.
 * - The client address reaches the api (X-Forwarded-For), so sign-in rate limits count per person, not per web server.
 */
import type { AddressInfo } from 'node:net';
import type { Server } from 'node:http';
import { afterAll, describe, expect, it } from 'vitest';
import { RecordingLogger } from '@cvecatcher/contracts/fakes';
import { createWebServer, type WebServerOptions } from '../src/server.js';
import type { UpstreamRequest } from '../src/upstream.js';

const servers: Server[] = [];
afterAll(async () => {
  for (const s of servers) await new Promise((r) => s.close(r));
});

function recordingUpstream() {
  const calls: UpstreamRequest[] = [];
  const upstream: NonNullable<WebServerOptions['upstream']> = async (req) => {
    calls.push(req);
    return { status: 302, headers: { location: 'https://app.example/onboarding', 'set-cookie': '__Host-vc_session=x; Path=/; HttpOnly; Secure' }, body: new Uint8Array() };
  };
  return { calls, upstream };
}

async function serve(opts: Partial<WebServerOptions>): Promise<string> {
  const server = createWebServer({ staticDir: () => undefined, logger: new RecordingLogger(), ...opts });
  servers.push(server);
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
  return `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
}

const TOKEN = 'ml_0123456789abcdef0123456789abcdef.AbCdEfGhIjKlMnOpQrStUv';

describe('magic link through the web app (finding B)', () => {
  it('GET /v1/auth/email/verify opens the landing page and never spends the token', async () => {
    const { calls, upstream } = recordingUpstream();
    const base = await serve({ upstream, trustProxy: false });
    const r = await fetch(`${base}/v1/auth/email/verify?token=${TOKEN}`, { redirect: 'manual' });
    expect(r.status).toBe(303);
    expect(r.headers.get('location')).toBe(`/sign-in/email?token=${encodeURIComponent(TOKEN)}`);
    expect(r.headers.get('cache-control')).toBe('no-store');
    expect(r.headers.get('set-cookie')).toBeNull();
    const head = await fetch(`${base}/v1/auth/email/verify?token=${TOKEN}`, { method: 'HEAD', redirect: 'manual' });
    expect(head.status).toBe(303);
    const bad = await fetch(`${base}/v1/auth/email/verify?token=%3Cscript%3E`, { redirect: 'manual' });
    expect(bad.headers.get('location')).toBe('/sign-in?error=link_invalid');
    expect(calls).toEqual([]);
  });

  it('the landing page POST still spends it, server-side', async () => {
    const { calls, upstream } = recordingUpstream();
    const base = await serve({ upstream, trustProxy: false });
    const ok = await fetch(`${base}/auth/email/verify`, { method: 'POST', redirect: 'manual', body: `token=${TOKEN}`, headers: { 'content-type': 'application/x-www-form-urlencoded', origin: base } });
    expect(ok.status).toBe(303);
    expect(ok.headers.get('set-cookie')).toContain('__Host-vc_session');
    // The api's verify is POST { token } (JSON), never a query string the api could log or a GET could spend.
    expect(calls.map((c) => `${c.method} ${c.path}`)).toEqual(['POST /v1/auth/email/verify']);
    expect(calls[0]!.headers['content-type']).toBe('application/json');
    expect(JSON.parse(new TextDecoder().decode(calls[0]!.body))).toEqual({ token: TOKEN });
  });

  it('the mock api behaves like the real one: GET verify never spends, POST does once', async () => {
    const { MockApiClient, createMockUpstream } = await import('../src/api/mock.js');
    const api = new MockApiClient({ signedIn: false });
    await api.startEmailSignIn('you@acme.example');
    const token = api.lastMagicLink!.token;
    const up = createMockUpstream(api);
    const get = await up({ method: 'GET', path: `/v1/auth/email/verify?token=${token}`, headers: {} });
    expect(get.status).toBe(302);
    expect(get.headers['location']).toBe(`/sign-in/email?token=${token}`);
    expect(api.signedIn).toBe(false);
    const body = new TextEncoder().encode(JSON.stringify({ token }));
    const post = await up({ method: 'POST', path: '/v1/auth/email/verify', headers: { 'content-type': 'application/json' }, body });
    expect(post.headers['set-cookie']).toContain('__Host-vc_session');
    expect(api.signedIn).toBe(true);
    const again = await up({ method: 'POST', path: '/v1/auth/email/verify', headers: { 'content-type': 'application/json' }, body });
    expect(again.headers['location']).toBe('/sign-in?error=link_invalid');
  });
});

describe('client address for the api rate limits', () => {
  it('without a trusted proxy: the socket address, and a browser-sent X-Forwarded-For is dropped', async () => {
    const { calls, upstream } = recordingUpstream();
    const base = await serve({ upstream, trustProxy: false });
    await fetch(`${base}/v1/auth/github/callback?code=c&state=s`, { redirect: 'manual', headers: { 'x-forwarded-for': '203.0.113.9' } });
    await fetch(`${base}/auth/email/verify`, { method: 'POST', redirect: 'manual', body: `token=${TOKEN}`, headers: { 'content-type': 'application/x-www-form-urlencoded', origin: base, 'x-forwarded-for': '203.0.113.9' } });
    expect(calls.map((c) => c.headers['x-forwarded-for'])).toEqual(['127.0.0.1', '127.0.0.1']);
  });

  it("behind our ingress: the ingress's X-Forwarded-For passes on unchanged (its last entry is the client)", async () => {
    const { calls, upstream } = recordingUpstream();
    const base = await serve({ upstream, trustProxy: true });
    const cb = await fetch(`${base}/v1/auth/github/callback?code=c&state=s`, { redirect: 'manual', headers: { 'x-forwarded-for': '198.51.100.1, 203.0.113.9' } });
    expect(cb.status).toBe(302);
    expect(cb.headers.get('set-cookie')).toContain('__Host-vc_session'); // the session cookie lands on the app origin
    await fetch(`${base}/auth/email/verify`, { method: 'POST', redirect: 'manual', body: `token=${TOKEN}`, headers: { 'content-type': 'application/x-www-form-urlencoded', origin: base, 'x-forwarded-for': '203.0.113.7' } });
    await fetch(`${base}/v1/me`, { redirect: 'manual' });
    expect(calls.map((c) => c.headers['x-forwarded-for'])).toEqual(['198.51.100.1, 203.0.113.9', '203.0.113.7', '127.0.0.1']);
  });
});
