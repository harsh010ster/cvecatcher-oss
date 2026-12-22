/**
 * WP-110 attack tests: authentication and session handling of the hosted API (real hosted composition, PGlite).
 *
 * Threats and the control each test proves:
 * - Session fixation: an attacker-planted session cookie survives the victim's sign-in -> sign-in always issues a
 *   fresh session; a forged cookie is never accepted; the OAuth state is bound to the browser's login cookie.
 * - CSRF on cookie routes: a cross-site form posts with the victim's cookie -> every cookie-authenticated mutation
 *   needs the session-bound X-CSRF-Token; CORS never grants a foreign origin.
 * - Token replay after logout: a stolen cookie/JWT/refresh token used after sign-out -> revoked server-side.
 * - Role escalation: a member or admin raises their own role or does owner-only actions -> refused.
 * - Forged tokens: alg=none, wrong key, tampered tenant, expired -> 401.
 * - Open redirect via returnTo -> only paths on the configured web app origin.
 * One hosted world for the file (lesson 14).
 */
import { createHmac, randomBytes } from 'node:crypto';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { AUTH_PUBLIC_ROUTES } from '../../src/routes/auth.js';
import { hostedEnv, ALL_FLAGS_ON, APP, NOW, startHostedWorld, type HostedWorld } from '../hosted-world.js';

const SESSION = '__Host-vc_session';
let w: HostedWorld;

interface Who { cookie: string; csrf: Record<string, string>; tenantId: string; userId: string }
let owner: Who;

async function whoAmI(cookie: string): Promise<Who> {
  const me = await w.call('GET', '/v1/me', { cookie });
  expect(me.status, me.text).toBe(200);
  return { cookie, csrf: { 'x-csrf-token': String(me.json.csrfToken) }, tenantId: me.json.tenantId, userId: me.json.user.id };
}

async function emailSignIn(email: string): Promise<Who> {
  const n = w.external.emails.length;
  const s = await w.call('POST', '/v1/auth/email/start', { body: { email } });
  expect(s.status, s.text).toBe(202);
  const token = decodeURIComponent(/https:\/\/app\.cvecatcher\.example\/sign-in\/email\?token=([A-Za-z0-9_.~%-]+)/.exec(w.external.emails[n]!.text)![1]!);
  const v = await w.call('POST', '/v1/auth/email/verify', { body: { token } });
  return whoAmI(v.setCookie(SESSION)!);
}

/** Joins `email`'s person to the owner's workspace with `role` and returns a session in that workspace. */
async function joinOwnerWorkspace(email: string, role: 'admin' | 'member' | 'viewer'): Promise<Who> {
  const { invite, token } = await w.api.modules.accountsStore.issueInvite({
    tenantId: owner.tenantId, email, role, invitedBy: owner.userId, createdAt: NOW, expiresAt: '2026-12-06T12:00:00.000Z',
  });
  const p = await emailSignIn(email);
  const acc = await w.call('POST', `/v1/invites/${invite.id}/accept`, { cookie: p.cookie, headers: p.csrf, body: { token } });
  expect(acc.status, acc.text).toBe(200);
  const sw = await w.call('POST', `/v1/workspaces/${owner.tenantId}/switch`, { cookie: p.cookie, headers: p.csrf, body: {} });
  expect(sw.status, sw.text).toBe(200);
  const who = await whoAmI(sw.setCookie(SESSION)!);
  expect(who.tenantId).toBe(owner.tenantId);
  return who;
}

const jwtOf = (cookie: string) => cookie.slice(`${SESSION}=`.length).split('~')[0]!;
const refreshOf = (cookie: string) => cookie.slice(`${SESSION}=`.length).split('~')[1]!;
const b64 = (v: unknown) => Buffer.from(JSON.stringify(v)).toString('base64url');
const decode = (part: string) => JSON.parse(Buffer.from(part, 'base64url').toString('utf8')) as Record<string, unknown>;

beforeAll(async () => {
  w = await startHostedWorld(hostedEnv(ALL_FLAGS_ON));
  const s = await w.signIn('github');
  owner = await whoAmI(s.cookie);
}, 120_000);

afterAll(async () => {
  await w?.close();
});

describe('session fixation', () => {
  it('an attacker-chosen session cookie is never accepted', async () => {
    for (const v of ['attacker~chosen', 'eyJhbGciOiJIUzI1NiJ9.e30.x~sid.secret', `${jwtOf(owner.cookie)}x~${refreshOf(owner.cookie)}`]) {
      const r = await w.call('GET', '/v1/me', { cookie: `${SESSION}=${v}` });
      expect(r.status).toBe(401);
      expect(r.json.details.code).toBe('session_invalid');
    }
  });

  it('signing in while carrying another session cookie issues a new, different session', async () => {
    const attacker = await w.signIn('github'); // a real session the attacker could plant in the victim's browser
    const start = await w.call('GET', '/v1/auth/github/start');
    const { code, state } = w.external.oauth.approve(start.location!);
    const cb = await w.call('GET', `/v1/auth/github/callback?code=${code}&state=${state}`, { cookie: `${start.setCookie('__Secure-vc_login')!}; ${attacker.cookie}` });
    const fresh = cb.setCookie(SESSION);
    expect(fresh).toBeTruthy();
    expect(fresh).not.toBe(attacker.cookie);
    expect(decode(jwtOf(fresh!).split('.')[1]!)['sid']).not.toBe(decode(jwtOf(attacker.cookie).split('.')[1]!)['sid']);
  });

  it('the OAuth callback is bound to the browser that started it (login state cookie)', async () => {
    const start = await w.call('GET', '/v1/auth/github/start');
    const { code, state } = w.external.oauth.approve(start.location!);
    // Login CSRF: the attacker's code+state replayed in a victim browser that has no (or another) login cookie.
    const other = await w.call('GET', '/v1/auth/github/start');
    for (const cookie of [undefined, other.setCookie('__Secure-vc_login')!, '__Secure-vc_login=forged']) {
      const cb = await w.call('GET', `/v1/auth/github/callback?code=${code}&state=${state}`, cookie ? { cookie } : {});
      expect(cb.status).toBe(302);
      expect(cb.location).toMatch(new RegExp(`^${APP}/sign-in\\?error=`));
      expect(cb.setCookie(SESSION)).toBeUndefined();
    }
    // A provider error parameter never creates a session either.
    const err = await w.call('GET', `/v1/auth/github/callback?error=access_denied&state=${state}`, { cookie: start.setCookie('__Secure-vc_login')! });
    expect(err.setCookie(SESSION)).toBeUndefined();
  });

  it('session cookies are host-only, Secure, HttpOnly, SameSite', async () => {
    const start = await w.call('GET', '/v1/auth/github/start');
    const { code, state } = w.external.oauth.approve(start.location!);
    const cb = await w.call('GET', `/v1/auth/github/callback?code=${code}&state=${state}`, { cookie: start.setCookie('__Secure-vc_login')! });
    const raw = cb.headers.getSetCookie().find((c) => c.startsWith(`${SESSION}=`))!;
    expect(raw).toMatch(/; Path=\/;/);
    expect(raw).toMatch(/; HttpOnly/);
    expect(raw).toMatch(/; Secure/);
    expect(raw).toMatch(/; SameSite=(Lax|Strict)/);
    expect(raw).not.toMatch(/Domain=/i);
    const login = start.headers.getSetCookie().find((c) => c.startsWith('__Secure-vc_login='))!;
    expect(login).toMatch(/Path=\/v1\/auth; Max-Age=\d+; HttpOnly; Secure; SameSite=Lax/);
  });
});

describe('CSRF on cookie-authenticated routes', () => {
  const mutating = () => w.api.router.list().filter((r) => r.method !== 'GET' && !AUTH_PUBLIC_ROUTES.some((p) => p.method === r.method && p.path === r.path));

  it('every mutating route refuses a cookie request without, with a wrong, or with another session\'s CSRF token', async () => {
    const other = await w.signIn('github');
    const otherCsrf = (await whoAmI(other.cookie)).csrf['x-csrf-token']!;
    const routes = mutating();
    expect(routes.length).toBeGreaterThan(20);
    const passed: string[] = [];
    for (const r of routes) {
      const path = r.path.replace(/:([A-Za-z]+)/g, (_m, k: string) => (k === 'id' && r.path.startsWith('/v1/workspaces') ? owner.tenantId : 'x1'));
      const variants: Record<string, string>[] = [{}, { 'x-csrf-token': 'not-the-token' }, { 'x-csrf-token': otherCsrf }, { 'x-csrf-token': '' }];
      for (const headers of variants) {
        const res = await w.call(r.method, path, { cookie: owner.cookie, headers, body: {} });
        if (res.status !== 403 || res.json?.details?.code !== 'csrf_failed') passed.push(`${r.method} ${r.path} ${JSON.stringify(headers)} -> ${res.status}`);
      }
    }
    expect(passed).toEqual([]);
  });

  it('sign-out by cookie also needs the CSRF token (no cross-site logout)', async () => {
    const r = await w.call('POST', '/v1/auth/logout', { cookie: owner.cookie });
    expect(r.status).toBe(403);
    expect((await w.call('GET', '/v1/me', { cookie: owner.cookie })).status).toBe(200);
  });

  it('CORS grants only the configured web app origin, never a foreign or null origin', async () => {
    for (const origin of ['https://evil.example', 'null', 'https://app.cvecatcher.example.evil.example', 'http://app.cvecatcher.example']) {
      const pre = await w.call('OPTIONS', '/v1/repos', { headers: { origin, 'access-control-request-method': 'POST' } });
      expect(pre.status).toBe(403);
      expect(pre.headers.get('access-control-allow-origin')).toBeNull();
      const get = await w.call('GET', '/v1/me', { cookie: owner.cookie, headers: { origin } });
      expect(get.headers.get('access-control-allow-origin')).toBeNull();
      expect(get.headers.get('access-control-allow-credentials')).toBeNull();
    }
    const ok = await w.call('OPTIONS', '/v1/repos', { headers: { origin: APP, 'access-control-request-method': 'POST' } });
    expect(ok.status).toBe(204);
    expect(ok.headers.get('access-control-allow-origin')).toBe(APP);
    expect(ok.headers.get('vary')).toBe('Origin');
  });
});

describe('token replay after logout and refresh-token theft', () => {
  it('after sign-out the old cookie, its access JWT (as bearer) and its refresh token are all refused', async () => {
    const s = await w.signIn('github');
    const me = await whoAmI(s.cookie);
    const out = await w.call('POST', '/v1/auth/logout', { cookie: s.cookie, headers: me.csrf });
    expect(out.status).toBe(200);
    expect(out.headers.getSetCookie().some((c) => c.startsWith(`${SESSION}=;`) && /Max-Age=0/.test(c))).toBe(true);
    expect((await w.call('GET', '/v1/me', { cookie: s.cookie })).status).toBe(401);
    expect((await w.call('GET', '/v1/repos', { headers: { authorization: `Bearer ${jwtOf(s.cookie)}` } })).status).toBe(401);
    const ref = await w.call('POST', '/v1/auth/refresh', { cookie: s.cookie });
    expect(ref.status).toBe(401);
    expect(ref.setCookie(SESSION)).toBeUndefined();
  });

  it('a rotated refresh token presented again (theft) ends every session of that person in the workspace', async () => {
    const s = await w.signIn('github');
    const r1 = await w.call('POST', '/v1/auth/refresh', { cookie: s.cookie });
    expect(r1.status).toBe(200);
    const next = r1.setCookie(SESSION)!;
    expect(next).not.toBe(s.cookie);
    expect((await w.call('GET', '/v1/me', { cookie: s.cookie })).status).toBe(401); // the old access token is gone too
    expect((await w.call('GET', '/v1/me', { cookie: next })).status).toBe(200);
    const replay = await w.call('POST', '/v1/auth/refresh', { cookie: s.cookie }); // the thief replays the old token
    expect(replay.status).toBe(401);
    expect((await w.call('GET', '/v1/me', { cookie: next })).status).toBe(401); // the legitimate session was ended too
    // The fake provider signs in the same person as `owner`, so owner's session was ended as well: sign in again.
    owner = await whoAmI((await w.signIn('github')).cookie);
  });
});

describe('role escalation inside a workspace', () => {
  let member: Who;
  let admin: Who;

  beforeAll(async () => {
    member = await joinOwnerWorkspace('member@victim.example', 'member');
    admin = await joinOwnerWorkspace('admin@victim.example', 'admin');
  }, 60_000);

  it('a member cannot raise their own (or anyone\'s) role, invite, see invites or remove the owner', async () => {
    const t = owner.tenantId;
    const calls: [string, string, unknown?][] = [
      ['PUT', `/v1/workspaces/${t}/members/${member.userId}`, { role: 'owner' }],
      ['PUT', `/v1/workspaces/${t}/members/${member.userId}`, { role: 'admin' }],
      ['PUT', `/v1/workspaces/${t}/members/${admin.userId}`, { role: 'viewer' }],
      ['POST', `/v1/workspaces/${t}/invites`, { email: 'friend@attacker.example', role: 'owner' }],
      ['GET', `/v1/workspaces/${t}/invites`],
      ['DELETE', `/v1/workspaces/${t}/members/${owner.userId}`],
      ['DELETE', `/v1/workspaces/${t}/members/${admin.userId}`],
    ];
    for (const [m, p, body] of calls) {
      const r = await w.call(m, p, { cookie: member.cookie, headers: member.csrf, ...(body !== undefined ? { body } : {}) });
      expect(r.status, `${m} ${p}: ${r.text}`).toBe(403);
    }
    expect((await w.api.modules.accountsStore.membership(t, member.userId))?.role).toBe('member');
    expect((await w.api.modules.accountsStore.membership(t, owner.userId))?.role).toBe('owner');
  });

  it('a member cannot do entitlement, privacy or connection administration', async () => {
    const calls: [string, string, unknown?][] = [
      ['PUT', '/v1/entitlements', { entitlements: [{ product: 'fix' }] }],
      ['POST', '/v1/privacy/erase', { ref: 'pr_0123456789abcdef' }],
      ['GET', '/v1/privacy/export?ref=pr_0123456789abcdef'],
      ['GET', '/v1/comply/audit-export'],
      ['GET', '/v1/admin/usage'],
      ['GET', '/v1/admin/coverage-gaps'],
    ];
    for (const [m, p, body] of calls) {
      const r = await w.call(m, p, { cookie: member.cookie, headers: member.csrf, ...(body !== undefined ? { body } : {}) });
      expect(r.status, `${m} ${p}: ${r.text}`).toBe(403);
    }
  });

  it('an admin cannot make themselves owner, demote or remove the owner, or invite an owner', async () => {
    const t = owner.tenantId;
    const calls: [string, string, unknown?][] = [
      ['PUT', `/v1/workspaces/${t}/members/${admin.userId}`, { role: 'owner' }],
      ['PUT', `/v1/workspaces/${t}/members/${owner.userId}`, { role: 'member' }],
      ['DELETE', `/v1/workspaces/${t}/members/${owner.userId}`],
      ['POST', `/v1/workspaces/${t}/invites`, { email: 'friend@attacker.example', role: 'owner' }],
    ];
    for (const [m, p, body] of calls) {
      const r = await w.call(m, p, { cookie: admin.cookie, headers: admin.csrf, ...(body !== undefined ? { body } : {}) });
      expect(r.status, `${m} ${p}: ${r.text}`).toBe(403);
    }
    expect((await w.api.modules.accountsStore.membership(t, admin.userId))?.role).toBe('admin');
  });

  it('a role in a forged JWT is not honoured, and a demotion revokes the old session at once', async () => {
    const [h, p] = jwtOf(member.cookie).split('.') as [string, string];
    const payload = { ...decode(p), role: 'owner' };
    const forged = `${h}.${b64(payload)}.${jwtOf(member.cookie).split('.')[2]}`;
    expect((await w.call('GET', '/v1/entitlements', { headers: { authorization: `Bearer ${forged}` } })).status).toBe(401);
    const demote = await w.call('PUT', `/v1/workspaces/${owner.tenantId}/members/${member.userId}`, { cookie: owner.cookie, headers: owner.csrf, body: { role: 'viewer' } });
    expect(demote.status, demote.text).toBe(200);
    expect((await w.call('GET', '/v1/me', { cookie: member.cookie })).status).toBe(401);
    // Refresh re-reads the membership: the refreshed session carries the new role, never the old one.
    const ref = await w.call('POST', '/v1/auth/refresh', { cookie: member.cookie });
    expect(ref.status === 401 || ref.json?.role === 'viewer').toBe(true);
  });

  it('a member may leave (remove themselves); a removed member\'s session stops working', async () => {
    const r = await w.call('DELETE', `/v1/workspaces/${owner.tenantId}/members/${admin.userId}`, { cookie: admin.cookie, headers: admin.csrf });
    expect(r.status, r.text).toBe(200);
    expect((await w.call('GET', '/v1/repos', { cookie: admin.cookie })).status).toBe(401);
    expect(await w.api.modules.accountsStore.membership(owner.tenantId, admin.userId)).toBeNull();
  });
});

describe('forged and expired tokens', () => {
  it('alg=none, a wrong signing key, a swapped tenant, an unknown kid and garbage are refused (401)', async () => {
    const token = jwtOf(owner.cookie);
    const [h, p, sig] = token.split('.') as [string, string, string];
    const header = decode(h);
    const payload = decode(p);
    const wrongKey = (() => {
      const input = `${h}.${b64({ ...payload, tenantId: 't-operator' })}`;
      return `${input}.${createHmac('sha256', randomBytes(32)).update(input).digest('base64url')}`;
    })();
    const tokens = [
      `${b64({ alg: 'none', typ: 'JWT' })}.${p}.`,
      `${b64({ ...header, alg: 'none' })}.${p}.${sig}`,
      `${b64({ ...header, alg: 'HS512' })}.${p}.${sig}`,
      `${b64({ ...header, kid: 'other' })}.${p}.${sig}`,
      `${h}.${b64({ ...payload, tenantId: 't-operator' })}.${sig}`,
      `${h}.${b64({ ...payload, exp: (payload['exp'] as number) + 10 * 365 * 86400 })}.${sig}`,
      wrongKey,
      `${h}.${p}`,
      'not-a-jwt',
    ];
    for (const t of tokens) {
      expect((await w.call('GET', '/v1/repos', { headers: { authorization: `Bearer ${t}` } })).status, t.slice(0, 40)).toBe(401);
      expect((await w.call('GET', '/v1/repos', { cookie: `${SESSION}=${t}~${refreshOf(owner.cookie)}` })).status).toBe(401);
    }
    // Malformed Authorization headers are refused rather than falling through to the cookie.
    for (const a of ['Basic Zm9vOmJhcg==', 'Bearer', 'Bearer a b', 'Token x']) {
      expect((await w.call('GET', '/v1/repos', { cookie: owner.cookie, headers: { authorization: a } })).status).toBe(401);
    }
  });

  it('an expired access token is refused (12 h), while the cookie refresh still needs the refresh token', async () => {
    try {
      w.clock.set('2026-11-30T01:00:00.000Z'); // NOW + 13 h
      expect((await w.call('GET', '/v1/me', { cookie: owner.cookie })).status).toBe(401);
      expect((await w.call('GET', '/v1/repos', { headers: { authorization: `Bearer ${jwtOf(owner.cookie)}` } })).status).toBe(401);
      const noRefresh = await w.call('POST', '/v1/auth/refresh', { cookie: `${SESSION}=${jwtOf(owner.cookie)}~sid.wrong-secret` });
      expect(noRefresh.status).toBe(401);
    } finally {
      w.clock.set(NOW);
    }
  });
});

describe('open redirect through returnTo', () => {
  const evil = ['https://evil.example/x', '//evil.example/x', '/\\evil.example', '\\\\evil.example', '/%2F%2Fevil.example', 'javascript:alert(1)', '/\t/evil.example', ' https://evil.example', '/x?next=https://evil.example'];

  it('sign-in only ever redirects to the web app origin, whatever returnTo says', async () => {
    for (const returnTo of evil) {
      const start = await w.call('GET', `/v1/auth/github/start?returnTo=${encodeURIComponent(returnTo)}`);
      expect(start.status).toBe(302);
      const { code, state } = w.external.oauth.approve(start.location!);
      const cb = await w.call('GET', `/v1/auth/github/callback?code=${code}&state=${state}`, { cookie: start.setCookie('__Secure-vc_login')! });
      expect(cb.status).toBe(302);
      const loc = new URL(cb.location!);
      expect(loc.origin, returnTo).toBe(APP);
    }
  });

  it('magic links carry the same rule', async () => {
    const n = w.external.emails.length;
    const s = await w.call('POST', '/v1/auth/email/start', { body: { email: 'redirect@victim.example', returnTo: '//evil.example/steal' } });
    expect(s.status).toBe(202);
    const token = decodeURIComponent(/https:\/\/app\.cvecatcher\.example\/sign-in\/email\?token=([A-Za-z0-9_.~%-]+)/.exec(w.external.emails[n]!.text)![1]!);
    const v = await w.call('POST', '/v1/auth/email/verify', { body: { token } });
    expect(new URL(v.location!).origin).toBe(APP);
    // A magic link is single-use.
    const again = await w.call('POST', '/v1/auth/email/verify', { body: { token } });
    expect(again.setCookie(SESSION)).toBeUndefined();
    expect(again.location).toMatch(new RegExp(`^${APP}/sign-in\\?error=`));
  });
});
