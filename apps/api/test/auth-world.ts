/**
 * WP-89 test world: the real accounts package (PGlite), the fake OAuth server with recorded provider responses,
 * a FakeMailer, and the API router with authRoutes + workspaceRoutes behind the SessionAuthenticator (OIDC fallback).
 */
import { randomBytes } from 'node:crypto';
import type { AddressInfo } from 'node:net';
import type { Server } from 'node:http';
import { fileURLToPath } from 'node:url';
import { FakeMailer, FakeLimitGuard, fixedClock, T } from '@cvecatcher/contracts/fakes';
import { createPgliteDb, migrate, PgTenantRepository, type Db } from '@cvecatcher/platform-core';
// TODO: import from '@cvecatcher/accounts' once apps/api depends on it.
import {
  ACCOUNTS_MIGRATIONS,
  bitbucketProvider,
  githubProvider,
  gitlabProvider,
  googleProvider,
  JwtSessionIssuer,
  LoginFlow,
  LoginProviderRegistry,
  MagicLinkService,
  microsoftProvider,
  PgAccountsStore,
  PgEmailConsentStore,
  PgSessionStore,
} from '../../../packages/accounts/src/index.js';
import { EMAIL_CONSENT_SESSION_ROUTES, emailConsentRoutes } from '../src/routes/email-consent.js';
import { CLIENT, FakeOAuthServer } from '../../../packages/accounts/test/fake-oauth.js';
import { CSRF_HEADER, SESSION_COOKIE } from '../src/auth/cookies.js';
import { RateLimiter } from '../src/auth/rate-limit.js';
import { SessionAuthenticator } from '../src/auth/session-auth.js';
import { Router } from '../src/router.js';
import { AUTH_PUBLIC_ROUTES, AUTH_SESSION_ROUTES, authRoutes } from '../src/routes/auth.js';
import { INVITE_PUBLIC_ROUTES, WORKSPACE_SESSION_ROUTES, workspaceRoutes } from '../src/routes/workspaces.js';
import { ACCOUNT_EXPORT_SESSION_ROUTES, accountExportRoutes } from '../src/routes/data-rights.js';
import { createApiServer, ROUTES } from '../src/server.js';
import { NOW, startWorld, type World } from './helpers.js';

export const PLATFORM_MIGRATIONS = fileURLToPath(new URL('../../../packages/platform-core/migrations', import.meta.url));
export const APP = 'https://app.cvecatcher.example';
export const API = 'https://api.cvecatcher.example';
export const SELF_MANAGED = 'https://gitlab.acme.example';

export interface Res {
  status: number;
  json: any;
  headers: Headers;
  location: string | null;
  /** Value of a cookie set by this response (name=value only). */
  setCookie(name: string): string | undefined;
}

export async function startAuthWorld(opts: {
  rateLimiter?: RateLimiter; mailer?: boolean; allowAnyTenant?: boolean; extraDeps?: Record<string, unknown>;
} = {}) {
  const base: World = await startWorld();
  const db: Db = await createPgliteDb();
  await migrate(db, [PLATFORM_MIGRATIONS, ACCOUNTS_MIGRATIONS]);
  const clock = fixedClock(NOW);
  const tenants = new PgTenantRepository(db);
  const sessionStore = new PgSessionStore(db);
  const accounts = new PgAccountsStore({ db, tenants, sessions: sessionStore, clock });
  const emailConsent = new PgEmailConsentStore(db);
  const key = { kid: 'k1', secret: randomBytes(32) };
  const sessions = new JwtSessionIssuer({ keys: [key], store: sessionStore });
  const oauth = new FakeOAuthServer();
  const providers = new LoginProviderRegistry([
    githubProvider(CLIENT, oauth),
    gitlabProvider(CLIENT, oauth),
    gitlabProvider(CLIENT, oauth, SELF_MANAGED),
    bitbucketProvider(CLIENT, oauth),
    microsoftProvider(CLIENT, oauth),
    googleProvider(CLIENT, oauth),
  ]);
  const loginFlow = new LoginFlow({ providers, secret: key.secret, callbackUrl: (p) => `${API}/v1/auth/${p}/callback` });
  const mailer = new FakeMailer();
  const magicLinks = new MagicLinkService({ store: sessionStore, mailer, verifyUrl: `${API}/v1/auth/email/verify` });
  const limitGuard = new FakeLimitGuard();
  const rateLimiter = opts.rateLimiter ?? new RateLimiter(clock, {
    start: { limit: 1000, windowSec: 60 }, callback: { limit: 1000, windowSec: 60 }, 'email-start': { limit: 1000, windowSec: 60 },
    'email-address': { limit: 1000, windowSec: 60 }, 'email-verify': { limit: 1000, windowSec: 60 }, refresh: { limit: 1000, windowSec: 60 },
  });
  const common = { accounts, sessions, personalRefs: base.personalRefs, appUrl: APP, tenants, rateLimiter };
  const authenticator = new SessionAuthenticator({
    sessions,
    personalRefs: base.personalRefs,
    fallback: base.deps.authenticator,
    publicRoutes: [...AUTH_PUBLIC_ROUTES, ...INVITE_PUBLIC_ROUTES],
    sessionScopedRoutes: [...AUTH_SESSION_ROUTES, ...WORKSPACE_SESSION_ROUTES, ...ACCOUNT_EXPORT_SESSION_ROUTES, ...EMAIL_CONSENT_SESSION_ROUTES],
    ...(opts.allowAnyTenant ? { allowAnyTenant: true } : { tenantId: T }),
    clock,
  });
  const deps = { ...base.deps, ...opts.extraDeps, clock, authenticator };
  const router = new Router([
    ...ROUTES.filter((r) => !(r.method === 'GET' && r.path === '/v1/me')),
    ...authRoutes({ ...common, loginFlow, providers, magicLinks }),
    ...workspaceRoutes({ ...common, ...(opts.mailer === false ? {} : { mailer }), limitGuard }),
    ...accountExportRoutes({ accounts, emailConsent }),
    ...emailConsentRoutes({ store: emailConsent }),
  ]);
  const server: Server = createApiServer(deps, router);
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
  const origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;

  async function call(method: string, path: string, o: { cookie?: string; body?: unknown; headers?: Record<string, string>; bearer?: string } = {}): Promise<Res> {
    const headers: Record<string, string> = { ...o.headers };
    if (o.cookie) headers['cookie'] = o.cookie;
    if (o.bearer) headers['authorization'] = `Bearer ${o.bearer}`;
    let body: string | undefined;
    if (o.body !== undefined) {
      body = JSON.stringify(o.body);
      headers['content-type'] = 'application/json';
    }
    const res = await fetch(origin + path, { method, headers, redirect: 'manual', ...(body !== undefined ? { body } : {}) });
    const text = await res.text();
    let json: unknown = null;
    try { json = text ? JSON.parse(text) : null; } catch { json = null; }
    const cookies = res.headers.getSetCookie();
    return {
      status: res.status,
      json,
      headers: res.headers,
      location: res.headers.get('location'),
      setCookie: (name) => cookies.map((c) => c.split(';')[0]!).find((c) => c.startsWith(`${name}=`)),
    };
  }

  /** Full OAuth sign-in through the API. Returns the session cookie ("name=value") and the final redirect. */
  async function signIn(provider: string, q: Record<string, string> = {}): Promise<{ cookie: string; location: string; res: Res }> {
    const start = await call('GET', `/v1/auth/${provider}/start?${new URLSearchParams(q)}`);
    if (start.status !== 302) throw new Error(`start failed: ${start.status} ${JSON.stringify(start.json)}`);
    const loginCookie = start.setCookie('__Secure-vc_login')!;
    const { code, state } = oauth.approve(start.location!);
    const res = await call('GET', `/v1/auth/${provider}/callback?code=${code}&state=${state}`, { cookie: loginCookie });
    return { cookie: res.setCookie(SESSION_COOKIE) ?? '', location: res.location ?? '', res };
  }

  /** GET /v1/me, plus the CSRF header to use for cookie mutations. */
  async function me(cookie: string) {
    const r = await call('GET', '/v1/me', { cookie });
    return { ...r, csrf: { [CSRF_HEADER]: String(r.json?.csrfToken) } };
  }

  async function emailSignIn(email: string, returnTo?: string): Promise<{ cookie: string; location: string; res: Res }> {
    const n = mailer.sent.length;
    const s = await call('POST', '/v1/auth/email/start', { body: { email, ...(returnTo !== undefined ? { returnTo } : {}) } });
    if (s.status !== 202) throw new Error(`email start failed: ${s.status}`);
    const url = new URL(String(mailer.sent[n]!.data['url']));
    const res = await call('POST', '/v1/auth/email/verify', { body: { token: url.searchParams.get('token') } });
    return { cookie: res.setCookie(SESSION_COOKIE) ?? '', location: res.location ?? '', res };
  }

  return {
    base, db, clock, accounts, emailConsent, sessions, sessionStore, oauth, mailer, limitGuard, tenants, call, signIn, me, emailSignIn,
    async close() {
      await new Promise<void>((r) => server.close(() => r()));
      await base.close();
      await db.close();
    },
  };
}

export type AuthWorld = Awaited<ReturnType<typeof startAuthWorld>>;
