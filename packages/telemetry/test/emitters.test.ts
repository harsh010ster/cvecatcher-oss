import type { AddressInfo } from 'node:net';
import { createServer } from 'node:http';
import { afterAll, describe, expect, it } from 'vitest';
import { FakeEventSink } from '@cvecatcher/contracts/fakes';
import { DigestLinkSigner, ROUTE_EVENTS, accountEvent, createDigestLinkHandler, createRouteEventHook, validateEvent } from '../src/index.js';
import { NOW, hash } from './helpers.js';

const flush = () => new Promise((r) => setImmediate(r));

describe('apps/api route event hook', () => {
  it('maps successful routes to funnel events with a hashed actor', async () => {
    const sink = new FakeEventSink();
    const hook = createRouteEventHook({ sink, actor: hash, now: () => Date.parse(NOW) });
    hook({ route: 'POST /v1/repos', status: 201, tenantId: 't-a', userId: 'u1' });
    hook({ route: 'POST /v1/connections/callback', status: 200, tenantId: 't-a', userId: 'u1' });
    hook({ route: 'POST /v1/findings/:id/verdict', status: 200, tenantId: 't-a', userId: 'u1' });
    await flush();
    expect(sink.events).toEqual([
      { name: 'repo_added', tenantId: 't-a', at: NOW, actor: hash('u1'), props: { source: 'web' } },
      { name: 'host_connected', tenantId: 't-a', at: NOW, actor: hash('u1') },
      { name: 'finding_triaged', tenantId: 't-a', at: NOW, actor: hash('u1'), props: { state: 'verdict' } },
    ]);
  });

  it('ignores failures, unknown routes and calls without a workspace', async () => {
    const sink = new FakeEventSink();
    const hook = createRouteEventHook({ sink, actor: hash });
    hook({ route: 'POST /v1/repos', status: 402, tenantId: 't-a' });
    hook({ route: 'GET /v1/teams', status: 200, tenantId: 't-a' });
    hook({ route: 'POST /v1/repos', status: 201 });
    hook({ route: 'unmatched', status: 404, tenantId: 't-a' });
    await flush();
    expect(sink.events).toEqual([]);
  });

  it('counts a report view once per person per 30 minutes', async () => {
    const sink = new FakeEventSink();
    let t = Date.parse(NOW);
    const hook = createRouteEventHook({ sink, actor: hash, now: () => t });
    hook({ route: 'GET /v1/findings', status: 200, tenantId: 't-a', userId: 'u1' });
    t += 60_000;
    hook({ route: 'GET /v1/findings', status: 200, tenantId: 't-a', userId: 'u1' });
    hook({ route: 'GET /v1/findings', status: 200, tenantId: 't-a', userId: 'u2' });
    t += 31 * 60_000;
    hook({ route: 'GET /v1/findings', status: 200, tenantId: 't-a', userId: 'u1' });
    await flush();
    expect(sink.events).toHaveLength(3);
  });

  it('never throws, even when the sink rejects', async () => {
    const hook = createRouteEventHook({ sink: { record: () => Promise.reject(new Error('x')) }, actor: hash });
    expect(() => hook({ route: 'POST /v1/repos', status: 201, tenantId: 't-a' })).not.toThrow();
    const bad = createRouteEventHook({ sink: new FakeEventSink(), actor: () => { throw new Error('no pepper'); } });
    expect(() => bad({ route: 'POST /v1/repos', status: 201, tenantId: 't-a', userId: 'u' })).not.toThrow();
  });

  it('every rule produces an event the schema accepts', () => {
    for (const [route, rule] of Object.entries(ROUTE_EVENTS)) {
      expect(() => validateEvent({ name: rule.name, tenantId: 't-a', at: NOW, ...(rule.props ? { props: rule.props } : {}) }), route).not.toThrow();
    }
    expect(validateEvent(accountEvent('signed_up', { tenantId: 't-a', userId: 'u1', provider: 'github', at: NOW }, hash)).props).toEqual({ provider: 'github' });
  });
});

describe('digest link redirects (digest_opened without pixels)', () => {
  const SECRET = 'digest-link-secret-digest-link-secret-01';
  let now = Date.parse(NOW);
  const signer = new DigestLinkSigner({ secret: SECRET, linkBaseUrl: 'https://api.example.test', appBaseUrl: 'https://app.example.test', now: () => now });
  const sink = new FakeEventSink();
  const handler = createDigestLinkHandler({ signer, sink, now: () => now });
  const server = createServer(async (req, res) => {
    const url = new URL(req.url ?? '/', 'http://localhost');
    if (!(await handler(req, res, url))) res.writeHead(404).end();
  });
  const ready = new Promise<string>((r) => server.listen(0, '127.0.0.1', () => r(`http://127.0.0.1:${(server.address() as AddressInfo).port}`)));
  afterAll(() => new Promise<void>((r) => server.close(() => r())));
  const get = async (path: string, method = 'GET') => fetch((await ready) + path, { method, redirect: 'manual' });
  const pathOf = (link: string) => new URL(link).pathname;

  it('counts a click and redirects to the app path', async () => {
    const link = signer.link({ tenantId: 't-a', actor: hash('u1'), link: 'report', path: '/findings?state=NEW' });
    expect(link).toMatch(/^https:\/\/api\.example\.test\/l\//);
    expect(link).not.toContain('t-a');
    const res = await get(pathOf(link));
    expect(res.status).toBe(302);
    expect(res.headers.get('location')).toBe('https://app.example.test/findings?state=NEW');
    await flush();
    expect(sink.events).toEqual([{ name: 'digest_opened', tenantId: 't-a', at: NOW, actor: hash('u1'), props: { link: 'report', source: 'email' } }]);
  });

  it('does not count HEAD requests from link scanners', async () => {
    sink.events.length = 0;
    const link = signer.link({ tenantId: 't-a', link: 'finding', path: '/findings' });
    expect((await get(pathOf(link), 'HEAD')).status).toBe(302);
    await flush();
    expect(sink.events).toEqual([]);
  });

  it('rejects tampered or expired tokens without counting, and is never an open redirect', async () => {
    sink.events.length = 0;
    const link = signer.link({ tenantId: 't-a', link: 'report', path: '/findings' });
    const [body, sig] = pathOf(link).slice(3).split('.');
    const forged = Buffer.from(JSON.stringify({ ...JSON.parse(Buffer.from(body!, 'base64url').toString()), p: '//evil.example' })).toString('base64url');
    const res = await get(`/l/${forged}.${sig}`);
    expect(res.headers.get('location')).toBe('https://app.example.test/');
    now += 61 * 86_400_000;
    expect((await get(pathOf(link))).headers.get('location')).toBe('https://app.example.test/');
    now = Date.parse(NOW);
    await flush();
    expect(sink.events).toEqual([]);
    expect(() => signer.link({ tenantId: 't-a', link: 'report', path: '//evil.example/x' })).toThrow();
    expect(() => signer.link({ tenantId: 't-a', link: 'report', path: 'https://evil.example' })).toThrow();
    expect(() => signer.link({ tenantId: 't-a', actor: 'user-1', link: 'report', path: '/' })).toThrow(/HMAC/);
  });

  it('leaves other paths to the caller', async () => {
    expect((await get('/v1/findings')).status).toBe(404);
  });
});
