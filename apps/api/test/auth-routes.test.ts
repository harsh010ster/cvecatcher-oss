import { afterEach, describe, expect, it } from 'vitest';
import { T } from '@cvecatcher/contracts/fakes';
import { RateLimiter } from '../src/auth/rate-limit.js';
import { safeReturnPath } from '../src/auth/return-url.js';
import { APP, SELF_MANAGED, startAuthWorld, type AuthWorld } from './auth-world.js';
import { tokenFor } from './helpers.js';

let w: AuthWorld | undefined;
afterEach(async () => {
  await w?.close();
  w = undefined;
});

const PROVIDERS: { provider: string; host?: string; email: string }[] = [
  { provider: 'github', email: 'ada@example.com' },
  { provider: 'gitlab', email: 'grace@example.org' },
  { provider: 'gitlab', host: SELF_MANAGED, email: 'lin@acme.example' },
  { provider: 'bitbucket', email: 'bea@example.net' },
  { provider: 'microsoft', email: 'mo@contoso.example' },
  { provider: 'google', email: 'gia@example.com' },
];

describe('OAuth sign-in through the API', () => {
  it.each(PROVIDERS)('$provider $host: sign-up creates a workspace and a session cookie', async ({ provider, host, email }) => {
    w = await startAuthWorld();
    const start = await w.call('GET', `/v1/auth/${provider}/start?returnTo=/findings&region=us${host ? `&host=${encodeURIComponent(host)}` : ''}`);
    expect(start.status).toBe(302);
    const login = start.headers.getSetCookie()[0]!;
    expect(login).toMatch(/^__Secure-vc_login=[^;]+; Path=\/v1\/auth; Max-Age=600; HttpOnly; Secure; SameSite=Lax$/);

    const { cookie, location, res } = await w.signIn(provider, { returnTo: '/findings', region: 'us', ...(host ? { host } : {}) });
    expect(res.status).toBe(302);
    expect(location).toBe(`${APP}/findings`);
    expect(res.headers.getSetCookie()[0]).toMatch(/^__Host-vc_session=[^;]+; Path=\/; Max-Age=2592000; HttpOnly; Secure; SameSite=Lax$/);

    const me = await w.me(cookie);
    expect(me.status).toBe(200);
    expect(me.json.user.email).toBe(email);
    expect(me.json.identities).toEqual([{ provider, ...(host ? { host } : {}), linkedAt: expect.any(String) }]);
    expect(me.json.workspaces).toHaveLength(1);
    expect(me.json.workspaces[0]).toMatchObject({ role: 'owner', current: true, name: expect.stringContaining("'s workspace") });
    expect(me.json.session.role).toBe('owner');
    expect(me.json.roles).toEqual(['security-admin', 'tenant-admin']);
    expect((await w.tenants.get(me.json.session.tenantId))?.region).toBe('us');
    // The provider secret never shows up in logs.
    expect(JSON.stringify(w.base.logger.lines)).not.toContain('secret-xyz-do-not-log');
  });

  it('a fresh sign-up without returnTo lands on onboarding; a returning user on the dashboard', async () => {
    w = await startAuthWorld();
    expect((await w.signIn('google')).location).toBe(`${APP}/onboarding`);
    expect((await w.signIn('google')).location).toBe(`${APP}/reports`); // dashboard first
  });

  it('rejects a callback whose state does not match, or without the login cookie', async () => {
    w = await startAuthWorld();
    const a = await w.call('GET', '/v1/auth/github/start');
    const b = await w.call('GET', '/v1/auth/github/start');
    const { code } = w.oauth.approve(a.location!);
    const stateB = new URL(b.location!).searchParams.get('state');
    const mismatch = await w.call('GET', `/v1/auth/github/callback?code=${code}&state=${stateB}`, { cookie: a.setCookie('__Secure-vc_login')! });
    expect(mismatch.status).toBe(302);
    expect(mismatch.location).toBe(`${APP}/sign-in?error=state_mismatch`);
    expect(mismatch.setCookie('__Host-vc_session')).toBeUndefined();
    const noCookie = await w.call('GET', `/v1/auth/github/callback?code=${code}&state=${new URL(a.location!).searchParams.get('state')}`);
    expect(noCookie.location).toBe(`${APP}/sign-in?error=state_mismatch`);
  });

  it('a second provider with the same verified email signs into the same account; an unverified one never does', async () => {
    w = await startAuthWorld();
    const gh = await w.me((await w.signIn('github')).cookie);
    w.oauth.overrides.set('GET https://openidconnect.googleapis.com/v1/userinfo', { sub: 'g-ada', email: 'ada@example.com', email_verified: true, name: 'Ada G' });
    const go = await w.me((await w.signIn('google')).cookie);
    expect(go.json.user.id).toBe(gh.json.user.id);
    expect(go.json.identities.map((i: { provider: string }) => i.provider)).toEqual(['github', 'google']);
    expect(go.json.workspaces).toHaveLength(1);

    // Microsoft emails are never treated as verified (multi-tenant Entra): a separate account, not a takeover.
    w.oauth.overrides.set('GET https://graph.microsoft.com/oidc/userinfo', { sub: 'ms-evil', email: 'ada@example.com', name: 'Not Ada' });
    const ms = await w.me((await w.signIn('microsoft')).cookie);
    expect(ms.json.user.id).not.toBe(gh.json.user.id);
    expect(ms.json.user.emailVerified).toBe(false);
  });

  it('return URLs are open-redirect safe', async () => {
    w = await startAuthWorld();
    for (const evil of ['https://evil.example/x', '//evil.example', '/\\evil.example', 'javascript:alert(1)']) {
      const { location } = await w.signIn('gitlab', { returnTo: evil });
      expect(location.startsWith(`${APP}/`)).toBe(true);
      expect(location).not.toContain('evil');
    }
    expect(safeReturnPath('/a/b?x=1#y')).toBe('/a/b?x=1#y');
    expect(safeReturnPath('/%2F%2Fevil.example')).toBe('/%2F%2Fevil.example');
  });

  it('unknown and unconfigured providers fail with stable codes', async () => {
    w = await startAuthWorld();
    expect((await w.call('GET', '/v1/auth/myspace/start')).json).toEqual({ error: 'unknown sign-in provider', details: { code: 'unknown_provider' } });
    expect((await w.call('GET', '/v1/auth/gitlab/start?host=https://evil.example')).json.details.code).toBe('provider_not_configured');
    expect((await w.call('GET', '/v1/auth/email/start')).status).toBe(400);
    const providers = (await w.call('GET', '/v1/auth/providers')).json.providers;
    expect(providers.map((p: { key: string }) => p.key)).toEqual(['github', 'gitlab', 'gitlab', 'bitbucket', 'microsoft', 'google', 'email']);
    const json = await w.call('GET', '/v1/auth/google/start?mode=json');
    expect(json.json.authorizationUrl).toMatch(/^https:\/\/accounts\.google\.com\//);
  });
});

describe('email magic link through the API', () => {
  it('signs in once; the link is single use', async () => {
    w = await startAuthWorld();
    const s = await w.call('POST', '/v1/auth/email/start', { body: { email: 'Erin@Example.com', returnTo: '/settings' } });
    expect(s.status).toBe(202);
    expect(s.json).toEqual({ sent: true, expiresAt: '2026-11-28T12:15:00.000Z' });
    const url = new URL(String(w.mailer.sent[0]!.data['url']));
    expect(url.origin + url.pathname).toBe('https://api.cvecatcher.example/v1/auth/email/verify');
    const token = url.searchParams.get('token')!;
    // GET only redirects to the web app's landing page; it never spends the token.
    for (let i = 0; i < 2; i++) {
      const scanned = await w.call('GET', url.pathname + url.search);
      expect(scanned.location).toBe(`${APP}/sign-in/email?token=${encodeURIComponent(token)}`);
      expect(scanned.setCookie('__Host-vc_session')).toBeUndefined();
    }
    const first = await w.call('POST', '/v1/auth/email/verify', { body: { token } });
    expect(first.status).toBe(302);
    expect(first.location).toBe(`${APP}/settings`);
    const me = await w.me(first.setCookie('__Host-vc_session')!);
    expect(me.json.user).toMatchObject({ email: 'erin@example.com', emailVerified: true });
    expect(me.json.identities).toEqual([{ provider: 'email', linkedAt: expect.any(String) }]);
    const second = await w.call('POST', '/v1/auth/email/verify', { body: { token } });
    expect(second.location).toBe(`${APP}/sign-in?error=link_invalid`);
    expect(second.setCookie('__Host-vc_session')).toBeUndefined();
  });

  it('expires after 15 minutes', async () => {
    w = await startAuthWorld();
    await w.call('POST', '/v1/auth/email/start', { body: { email: 'erin@example.com' } });
    const url = new URL(String(w.mailer.sent[0]!.data['url']));
    w.clock.set('2026-11-28T12:15:01.000Z');
    expect((await w.call('POST', '/v1/auth/email/verify', { body: { token: url.searchParams.get('token') } })).location).toBe(`${APP}/sign-in?error=link_invalid`);
  });

  it('an email sign-in links to the account a verified provider created', async () => {
    w = await startAuthWorld();
    const gh = await w.me((await w.signIn('github')).cookie);
    const em = await w.me((await w.emailSignIn('ada@example.com')).cookie);
    expect(em.json.user.id).toBe(gh.json.user.id);
  });

  it('rejects bad input', async () => {
    w = await startAuthWorld();
    expect((await w.call('POST', '/v1/auth/email/start', { body: { email: 'nope' } })).json.details.code).toBe('link_invalid');
    expect((await w.call('POST', '/v1/auth/email/start', { body: {} })).status).toBe(400);
    expect((await w.call('GET', '/v1/auth/email/verify?token=garbage-token')).location).toBe(`${APP}/sign-in/email?token=garbage-token`);
    expect((await w.call('GET', '/v1/auth/email/verify?token=%3Cscript%3E')).location).toBe(`${APP}/sign-in?error=link_invalid`);
    expect((await w.call('GET', '/v1/auth/email/verify')).location).toBe(`${APP}/sign-in?error=link_invalid`);
    expect((await w.call('POST', '/v1/auth/email/verify', { body: { token: 'garbage' } })).location).toBe(`${APP}/sign-in?error=link_invalid`);
    expect((await w.call('POST', '/v1/auth/email/verify', { body: {} })).location).toBe(`${APP}/sign-in?error=link_invalid`);
    expect((await w.call('POST', '/v1/auth/email/verify', { body: [] })).status).toBe(400);
  });
});

describe('rate limits', () => {
  it('limit email sign-in per client and per address, and start/callback per client', async () => {
    w = await startAuthWorld({ rateLimiter: new RateLimiter((await import('@cvecatcher/contracts/fakes')).fixedClock('2026-11-28T12:00:00.000Z')) });
    for (let i = 0; i < 3; i++) expect((await w.call('POST', '/v1/auth/email/start', { body: { email: 'erin@example.com' } })).status).toBe(202);
    const fourth = await w.call('POST', '/v1/auth/email/start', { body: { email: 'erin@example.com' } });
    expect(fourth.status).toBe(429);
    expect(fourth.json.details).toMatchObject({ code: 'rate_limited', retryAfterSec: 900 });
    expect((await w.call('POST', '/v1/auth/email/start', { body: { email: 'other@example.com' } })).status).toBe(202);
    expect((await w.call('POST', '/v1/auth/email/start', { body: { email: 'third@example.com' } })).status).toBe(429); // 6th from this client
    for (let i = 0; i < 30; i++) await w.call('GET', '/v1/auth/github/start');
    expect((await w.call('GET', '/v1/auth/github/start')).status).toBe(429);
    for (let i = 0; i < 30; i++) await w.call('GET', '/v1/auth/github/callback?code=x&state=y');
    expect((await w.call('GET', '/v1/auth/github/callback?code=x&state=y')).status).toBe(429);
  });
});

describe('sessions: CSRF, refresh, sign-out, OIDC alongside', () => {
  it('cookie mutations need the CSRF token; bearer requests do not', async () => {
    w = await startAuthWorld();
    const { cookie } = await w.signIn('github');
    const me = await w.me(cookie);
    const noCsrf = await w.call('POST', '/v1/workspaces', { cookie, body: { name: 'Second' } });
    expect(noCsrf.status).toBe(403);
    expect(noCsrf.json.details.code).toBe('csrf_failed');
    const wrong = await w.call('POST', '/v1/workspaces', { cookie, body: { name: 'Second' }, headers: { 'x-csrf-token': 'forged' } });
    expect(wrong.status).toBe(403);
    const ok = await w.call('POST', '/v1/workspaces', { cookie, body: { name: 'Second' }, headers: me.csrf });
    expect(ok.status).toBe(201);
    // Bearer: our session token from the cookie, no CSRF header.
    const bearer = decodeURIComponent(ok.setCookie('__Host-vc_session')!.split('=')[1]!).split('~')[0]!;
    const third = await w.call('POST', '/v1/workspaces', { bearer, body: { name: 'Third' } });
    expect(third.status).toBe(201);
    expect(third.json.token).toBeTruthy(); // bearer clients get tokens back, not a cookie
  });

  it('sign-out revokes the session server-side', async () => {
    w = await startAuthWorld();
    const { cookie } = await w.signIn('google');
    const me = await w.me(cookie);
    expect((await w.call('POST', '/v1/auth/logout', { cookie })).status).toBe(403); // CSRF
    const out = await w.call('POST', '/v1/auth/logout', { cookie, headers: me.csrf });
    expect(out.status).toBe(200);
    expect(out.headers.getSetCookie()[0]).toMatch(/^__Host-vc_session=; Path=\/; Max-Age=0;/);
    const after = await w.call('GET', '/v1/me', { cookie });
    expect(after.status).toBe(401);
    expect(after.json.details.code).toBe('session_invalid');
    // Signing out without a session is harmless.
    expect((await w.call('POST', '/v1/auth/logout')).status).toBe(200);
  });

  it('refresh rotates the cookie; the old refresh token then fails', async () => {
    w = await startAuthWorld();
    const { cookie } = await w.signIn('google');
    w.clock.set('2026-11-29T01:00:00.000Z'); // the 12 h access token has expired
    expect((await w.call('GET', '/v1/me', { cookie })).status).toBe(401);
    const r = await w.call('POST', '/v1/auth/refresh', { cookie });
    expect(r.status).toBe(200);
    expect(r.json).toMatchObject({ role: 'owner', csrfToken: expect.any(String) });
    const fresh = r.setCookie('__Host-vc_session')!;
    expect((await w.call('GET', '/v1/me', { cookie: fresh })).status).toBe(200);
    expect((await w.call('POST', '/v1/auth/refresh', { cookie })).status).toBe(401); // reuse: everything revoked
    expect((await w.call('GET', '/v1/me', { cookie: fresh })).status).toBe(401);
  });

  it('the existing OIDC bearer path keeps working; sessions for other workspaces cannot reach deployment routes', async () => {
    w = await startAuthWorld();
    const oidc = await w.call('GET', '/v1/findings', { bearer: tokenFor({ roles: ['viewer'] }) });
    expect(oidc.status).toBe(200);
    expect((await w.call('GET', '/v1/me', { bearer: tokenFor({ roles: ['viewer'] }) })).json).toMatchObject({ tenantId: T, roles: ['viewer'] });
    const { cookie } = await w.signIn('github');
    // This API deployment serves tenant T; the new workspace's session must not read T's findings.
    const cross = await w.call('GET', '/v1/findings', { cookie });
    expect(cross.status).toBe(403);
    expect(cross.json.details.code).toBe('workspace_mismatch');
    expect((await w.call('GET', '/v1/findings')).status).toBe(401);
  });

  it('a session in the deployment tenant gets the mapped RBAC roles', async () => {
    w = await startAuthWorld();
    const { user } = await w.accounts.signIn({ provider: 'google', subject: 's1', email: 'v@example.com', emailVerified: true, displayName: 'V' }, '2026-11-28T12:00:00.000Z');
    await w.db.withTenant(T, (sql) => sql.query(`INSERT INTO memberships (tenant_id, user_id, role, joined_at) VALUES ($1, $2, 'viewer', now())`, [T, user.id]));
    const s = await w.sessions.start({ sub: user.id, tenantId: T, role: 'viewer' }, Date.parse('2026-11-28T12:00:00.000Z') / 1000);
    const findings = await w.call('GET', '/v1/findings', { bearer: s.token });
    expect(findings.status).toBe(200);
    expect((await w.call('PUT', '/v1/teams/x', { bearer: s.token, body: { name: 'x' } })).status).toBe(403); // viewer
  });
});
