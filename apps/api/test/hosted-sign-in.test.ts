/**
 * WP-117 sign-in rules, on the real hosted composition:
 * - A (PR #104): sign-in callbacks go to the web app's origin, which holds the session cookie (api. and app. are
 *   different hosts in production; the web server forwards /v1).
 * - B: the e-mailed magic link opens the web app's scanner-safe landing page, never the API's GET.
 * - F: VC_PLATFORM_ADMIN_EMAILS grants platform-admin to a verified sign-in address; audited.
 * One world for the file, closed in afterAll (lesson 14).
 */
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { DeploymentConfigError } from '@cvecatcher/platform-core';
import { parseHostedConfig } from '../src/config.js';
import { ALL_FLAGS_ON, API, APP, hostedEnv, startHostedWorld, type HostedWorld } from './hosted-world.js';

let w: HostedWorld;
beforeAll(async () => {
  w = await startHostedWorld(hostedEnv({ ...ALL_FLAGS_ON, VC_PLATFORM_ADMIN_EMAILS: ' ada@example.com, ops@cvecatcher.example ' }));
}, 60_000);
afterAll(async () => {
  await w?.close();
});

describe('sign-in across subdomains (PR #104 finding A)', () => {
  it('sign-in callbacks and magic links use the origin that holds the session cookie (the app)', async () => {
    const start = await w.call('GET', '/v1/auth/github/start?returnTo=/onboarding');
    expect(start.status).toBe(302);
    const redirectUri = new URL(start.location!).searchParams.get('redirect_uri')!;
    expect(redirectUri).toBe(`${APP}/v1/auth/github/callback`); // was https://api.cvecatcher.example/...
    expect(redirectUri.startsWith(API)).toBe(false);
    // The login cookie is scoped to /v1/auth on the origin the browser used for start (the app), so the callback on
    // the same origin carries it; the session cookie has no Domain (__Host-), so it lands on the app too.
    const login = start.headers.getSetCookie().find((c) => c.startsWith('__Secure-vc_login='))!;
    expect(login).toMatch(/Path=\/v1\/auth/);
    const { code, state } = w.external.oauth.approve(start.location!);
    const cb = await w.call('GET', `/v1/auth/github/callback?code=${code}&state=${state}`, { cookie: start.setCookie('__Secure-vc_login')! });
    expect(cb.status).toBe(302);
    expect(cb.location).toBe(`${APP}/onboarding`);
    const session = cb.headers.getSetCookie().find((c) => c.startsWith('__Host-vc_session='))!;
    expect(session).toMatch(/Path=\/(;|$)/);
    expect(session).not.toMatch(/Domain=/i);
  });

  it('the magic link opens the web app landing page (finding B), and the token works once through the server-side verify', async () => {
    const n = w.external.emails.length;
    expect((await w.call('POST', '/v1/auth/email/start', { body: { email: 'bob@customer.example' } })).status).toBe(202);
    const mail = w.external.emails[n]!;
    const link = /https?:\/\/\S+token=[A-Za-z0-9_.~%-]+/.exec(mail.text)?.[0];
    expect(link).toBeTruthy();
    const u = new URL(link!);
    expect(u.origin + u.pathname).toBe(`${APP}/sign-in/email`);
    expect(mail.html).not.toContain('/v1/auth/email/verify');
    const token = u.searchParams.get('token')!;
    // A GET (an old link, a scanner) only points at the landing page and never spends the token.
    const scanned = await w.call('GET', `/v1/auth/email/verify?token=${encodeURIComponent(token)}`);
    expect(scanned.status).toBe(302);
    expect(scanned.location).toBe(`${APP}/sign-in/email?token=${encodeURIComponent(token)}`);
    expect(scanned.setCookie('__Host-vc_session')).toBeUndefined();
    const v = await w.call('POST', '/v1/auth/email/verify', { body: { token } });
    expect(v.status).toBe(302);
    expect(v.setCookie('__Host-vc_session')).toBeTruthy();
    const again = await w.call('POST', '/v1/auth/email/verify', { body: { token } });
    expect(again.location).toBe(`${APP}/sign-in?error=link_invalid`);
  });

  it('VC_AUTH_CALLBACK_BASE_URL must be the web app origin; the default is VC_PUBLIC_APP_URL', () => {
    expect(parseHostedConfig(hostedEnv()).signInUrl).toBe(APP);
    expect(parseHostedConfig(hostedEnv({ VC_AUTH_CALLBACK_BASE_URL: `${APP}/` })).signInUrl).toBe(APP);
    expect(() => parseHostedConfig(hostedEnv({ VC_AUTH_CALLBACK_BASE_URL: API }))).toThrow(DeploymentConfigError);
  });
});

describe('operator access without an OIDC issuer (finding F)', () => {
  it('a listed, verified sign-in address holds platform-admin: flags and insights open; audited once per session', async () => {
    const ada = await w.signIn('github'); // fixture: Ada@Example.com, verified by GitHub
    expect(ada.me.json.roles).toContain('platform-admin');
    expect(ada.me.json.roles).toContain('tenant-admin'); // the workspace role stays
    const flags = await w.call('GET', '/v1/admin/flags', { cookie: ada.cookie });
    expect(flags.status, flags.text).toBe(200);
    const insights = await w.call('GET', '/v1/admin/insights', { cookie: ada.cookie });
    expect(insights.status, insights.text).toBe(200);
    const events = (await w.api.deps.audit.list('t-operator')).filter((e) => e.action === 'auth.platform_admin_granted');
    expect(events).toHaveLength(1);
    expect(events[0]!.data).toMatchObject({ via: 'VC_PLATFORM_ADMIN_EMAILS', workspace: ada.me.json.tenantId });
    expect(JSON.stringify(events[0])).not.toMatch(/example\.com/i);
    expect(events[0]!.actor.ref).not.toBe('anonymous');
  });

  it('anyone else is refused', async () => {
    const n = w.external.emails.length;
    await w.call('POST', '/v1/auth/email/start', { body: { email: 'carol@customer.example' } });
    const token = new URL(/https?:\/\/\S+token=[A-Za-z0-9_.~%-]+/.exec(w.external.emails[n]!.text)![0]).searchParams.get('token')!;
    const carol = (await w.call('POST', '/v1/auth/email/verify', { body: { token } })).setCookie('__Host-vc_session')!;
    expect((await w.call('GET', '/v1/me', { cookie: carol })).json.roles).not.toContain('platform-admin');
    expect((await w.call('GET', '/v1/admin/flags', { cookie: carol })).status).toBe(403);
    expect((await w.call('GET', '/v1/admin/insights', { cookie: carol })).status).toBe(403);
    expect((await w.call('GET', '/v1/admin/flags')).status).toBe(401);
  });

  it('rejects malformed VC_PLATFORM_ADMIN_EMAILS without echoing it, and never logs the addresses', () => {
    try {
      parseHostedConfig(hostedEnv({ VC_PLATFORM_ADMIN_EMAILS: 'ops@cvecatcher.example,not-an-address' }));
      expect.unreachable();
    } catch (e) {
      expect(e).toBeInstanceOf(DeploymentConfigError);
      expect(String(e)).toContain('VC_PLATFORM_ADMIN_EMAILS');
      expect(String(e)).not.toContain('not-an-address');
    }
    expect(JSON.stringify(w.logger.lines ?? w.logger)).not.toMatch(/ada@example\.com|ops@cvecatcher\.example/i);
  });
});
