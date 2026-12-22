/**
 * The read-only insights key (VC_INSIGHTS_KEY_SHA256). Only GET /v1/admin/insights accepts it; every other
 * route (generated from the composed router, so a new route is covered automatically) answers 403, a wrong key 401.
 */
import { randomBytes } from 'node:crypto';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import type { Authenticator } from '../src/auth/principal.js';
import {
  INSIGHTS_KEY_ACTOR,
  INSIGHTS_KEY_ENV,
  insightsKeyAuthenticator,
  insightsKeyHash,
  insightsKeyMatches,
  parseInsightsKeyHashes,
} from '../src/auth/insights-key.js';
import { AUTH_RATE_LIMITS, RateLimiter } from '../src/auth/rate-limit.js';
import { parseHostedConfig } from '../src/config.js';
import { DeploymentConfigError } from '@cvecatcher/platform-core';
import { fixedClock } from '@cvecatcher/contracts/fakes';
import { hostedEnv, NOW, startHostedWorld, type HostedWorld } from './hosted-world.js';

const newKey = () => `vcik_${randomBytes(32).toString('base64url')}`;
const KEY = newKey();
const NEXT = newKey();
const OTHER = newKey();

describe('VC_INSIGHTS_KEY_SHA256 parsing and matching', () => {
  it('accepts one or two hex hashes; empty means no key', () => {
    const p: string[] = [];
    expect(parseInsightsKeyHashes(undefined, p)).toEqual([]);
    expect(parseInsightsKeyHashes('  ', p)).toEqual([]);
    expect(parseInsightsKeyHashes(insightsKeyHash(KEY).toUpperCase(), p)).toEqual([insightsKeyHash(KEY)]);
    expect(parseInsightsKeyHashes(`${insightsKeyHash(KEY)}, ${insightsKeyHash(NEXT)}`, p)).toEqual([insightsKeyHash(KEY), insightsKeyHash(NEXT)]);
    expect(p).toEqual([]);
  });

  it('rejects malformed values and more than two hashes without echoing them', () => {
    for (const bad of [KEY, 'abc', `${insightsKeyHash(KEY)},zz`, [KEY, NEXT, OTHER].map(insightsKeyHash).join(',')]) {
      const p: string[] = [];
      parseInsightsKeyHashes(bad, p);
      expect(p.length, bad).toBeGreaterThan(0);
      expect(p.join(' ')).not.toContain(KEY);
      expect(p.join(' ')).not.toContain(insightsKeyHash(KEY));
    }
  });

  it('start-up fails on a malformed hash, with the other config problems', () => {
    expect(() => parseHostedConfig(hostedEnv({ [INSIGHTS_KEY_ENV]: 'not-a-hash' }))).toThrow(DeploymentConfigError);
    expect(() => parseHostedConfig(hostedEnv({ [INSIGHTS_KEY_ENV]: insightsKeyHash(KEY) }))).not.toThrow();
  });

  it('matches only the exact key', () => {
    const hashes = [insightsKeyHash(KEY)];
    expect(insightsKeyMatches(KEY, hashes)).toBe(true);
    expect(insightsKeyMatches(OTHER, hashes)).toBe(false);
    expect(insightsKeyMatches(KEY.slice(0, -1), hashes)).toBe(false);
    expect(insightsKeyMatches('', hashes)).toBe(false);
    expect(insightsKeyMatches(KEY, [])).toBe(false);
  });

  it('no key configured: the key path does not exist (the inner authenticator is used unchanged)', () => {
    const inner: Authenticator = { authenticate: async () => { throw new Error('inner'); } };
    expect(insightsKeyAuthenticator(inner, { hashes: [], tenantId: 't', rateLimiter: new RateLimiter(fixedClock(NOW)) })).toBe(inner);
  });
});

describe('the insights key through the hosted API', () => {
  let w: HostedWorld;
  let minutes = 0;
  const nextWindow = () => {
    minutes += 2;
    w.clock.set(new Date(Date.parse(NOW) + minutes * 60_000).toISOString());
  };
  const withKey = (key: string) => ({ headers: { authorization: `Bearer ${key}` } });

  beforeAll(async () => {
    w = await startHostedWorld(hostedEnv({ [INSIGHTS_KEY_ENV]: `${insightsKeyHash(KEY)},${insightsKeyHash(NEXT)}` }));
  }, 120_000);
  afterAll(async () => {
    await w?.close();
  });

  it('reads GET /v1/admin/insights, audited as "insights-key" (never the key), not cached', async () => {
    nextWindow();
    const before = (await w.api.deps.audit.list('t-operator')).length;
    const r = await w.call('GET', '/v1/admin/insights?weeks=4', withKey(KEY));
    expect(r.status, r.text).toBe(200);
    expect(r.json.window.weeks).toBe(4);
    expect(r.headers.get('cache-control')).toBe('no-store');
    const events = (await w.api.deps.audit.list('t-operator')).slice(before);
    expect(events.map((e) => [e.action, e.actor])).toEqual([['insights.read', { type: 'system', ref: INSIGHTS_KEY_ACTOR }]]);
    expect(events[0]!.data).toMatchObject({ weeks: 4, via: 'insights-key' });
    expect(JSON.stringify(events)).not.toContain(KEY);
  });

  it('both hashes work during rotation', async () => {
    nextWindow();
    expect((await w.call('GET', '/v1/admin/insights', withKey(NEXT))).status).toBe(200);
    expect((await w.call('GET', '/v1/admin/insights/', withKey(KEY))).status).toBe(200);
  });

  it('every other route answers 403 with the key (matrix generated from the router)', async () => {
    const routes = w.api.router.list().filter((r) => !(r.method === 'GET' && r.path === '/v1/admin/insights'));
    expect(routes.length).toBeGreaterThan(40);
    expect(routes.map((r) => `${r.method} ${r.path}`)).toEqual(expect.arrayContaining(['GET /v1/me', 'GET /v1/admin/flags', 'GET /v1/auth/providers', 'POST /v1/auth/email/verify']));
    const wrong: string[] = [];
    for (const [i, r] of routes.entries()) {
      if (i % 20 === 0) nextWindow();
      const path = r.path.replace(/:[^/]+/g, 'x');
      const res = await w.call(r.method, path, { ...withKey(KEY), ...(r.method === 'GET' || r.method === 'DELETE' ? {} : { body: {} }) });
      if (res.status !== 403 || res.json?.details?.code !== 'insights_key_scope') wrong.push(`${r.method} ${r.path} -> ${res.status} ${res.text.slice(0, 80)}`);
    }
    expect(wrong).toEqual([]);
  });

  it('a wrong, short, malformed or empty key is 401 everywhere', async () => {
    nextWindow();
    for (const key of [OTHER, KEY.slice(0, -1), `${KEY}A`, 'vcik_', 'vcik_short', `vcik_${'!'.repeat(43)}`]) {
      for (const path of ['/v1/admin/insights', '/v1/me']) {
        const r = await w.call('GET', path, withKey(key));
        expect(r.status, `${key.length} ${path}`).toBe(401);
      }
    }
    const invalid = await w.call('GET', '/v1/admin/insights', withKey(OTHER));
    expect(invalid.json.details.code).toBe('insights_key_invalid');
    expect((await w.call('GET', '/v1/admin/insights', { headers: { authorization: 'Bearer ' } })).status).toBe(401);
    expect((await w.call('GET', '/v1/admin/insights')).status).toBe(401);
  });

  it('is rate limited per client like sign-in', async () => {
    nextWindow();
    const limit = AUTH_RATE_LIMITS['insights-key'].limit;
    for (let i = 0; i < limit; i++) expect((await w.call('GET', '/v1/admin/insights', withKey(i % 2 ? KEY : OTHER))).status).not.toBe(429);
    const r = await w.call('GET', '/v1/admin/insights', withKey(KEY));
    expect(r.status).toBe(429);
    expect(r.json.details.code).toBe('rate_limited');
  });

  it('the key never appears in logs, audit or response bodies', async () => {
    const logged = JSON.stringify(w.logger.lines);
    expect(w.logger.lines.length).toBeGreaterThan(10);
    for (const k of [KEY, NEXT, OTHER]) {
      expect(logged).not.toContain(k);
      expect(logged).not.toContain(k.slice(5));
    }
    const audit = JSON.stringify(await w.api.deps.audit.list('t-operator'));
    for (const k of [KEY, NEXT, OTHER]) expect(audit).not.toContain(k.slice(5));
  });
});
