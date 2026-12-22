/**
 * WP-89 sign-in routes (hosted product). JSON unless the route is a browser navigation (start, callback, email
 * verify), which answers 302 to the provider or to the web app.
 *
 *   GET  /v1/auth/providers              public  enabled sign-in methods
 *   GET  /v1/auth/:provider/start        public  302 to the provider (?returnTo=/path&region=eu|us&host=<GitLab URL>&mode=json)
 *   GET  /v1/auth/:provider/callback     public  302 to the web app with the session cookie (errors: /sign-in?error=<code>)
 *   POST /v1/auth/email/start            public  { email, returnTo? } -> 202, sends a magic link (same answer for any address)
 *   GET  /v1/auth/email/verify?token=    public  302 to the web app's landing page ${appUrl}/sign-in/email?token=; never
 *                                                spends the token (mail scanners open old links)
 *   POST /v1/auth/email/verify           public  { token } -> 302 to the web app with the session cookie. Called only by
 *                                                the web server's /sign-in/email page (its button); JSON body only, so a
 *                                                cross-site form cannot post it (login CSRF)
 *   POST /v1/auth/refresh                public  rotates the refresh token from the cookie
 *   POST /v1/auth/logout                 public  revokes the session (CSRF token required when signed in by cookie)
 *   GET  /v1/me                          signed in  user, identities, workspaces, csrfToken, flags, gitHosts (+ the legacy principal fields)
 *
 * WP-105 launch scope: with `flags`, sign-in methods other than GitHub are listed and served only while their
 * `login-*` flag is on (start, callback, email start and verify answer 404 `feature_disabled` otherwise), and GET /v1/me
 * returns the workspace's flag snapshot so the web app shows only enabled features.
 *
 * Registration: `authRoutes(opts)` into the router, replacing the built-in GET /v1/me (this one returns a
 * superset), and `new SessionAuthenticator({ ..., publicRoutes: AUTH_PUBLIC_ROUTES, fallback: <OIDC authenticator> })`
 * as deps.authenticator. Error bodies: { error, details: { code } } with the codes in auth/hosted.ts.
 */
import { scopeView } from '../auth/principal.js';
import type { FeatureFlags, ProviderProfile, Region } from '@cvecatcher/contracts';
import { HttpError, readJson, requireRecord } from '../http.js';
import type { RequestContext, Route } from '../router.js';
import { LOGIN_COOKIE, parseSessionCookie, readCookies, serializeCookie, SESSION_COOKIE, CSRF_HEADER } from '../auth/cookies.js';
import {
  appendWorkspaceAudit,
  auditWorkspace,
  clearSessionCookie,
  mapErrors,
  nowSec,
  parseRegion,
  requireSession,
  sessionCookie,
  type AuthRouteOptions,
} from '../auth/hosted.js';
import { isCodedError } from '../auth/ports.js';
import { clientKey, RateLimiter, type AuthRateBucket } from '../auth/rate-limit.js';
import { appUrl, safeReturnPath } from '../auth/return-url.js';
import { PUBLIC_ROUTE_PERMISSION, type PublicRoute } from '../auth/session-auth.js';
import { featureDisabled, LOGIN_FLAGS } from './flags.js';
import type { ConnectFlowConfig } from './connections.js';

/** Git hosts whose "connect" flow needs an app registered on this server (GitHub App, OAuth apps). */
export const APP_GIT_HOSTS = ['github', 'gitlab', 'bitbucket', 'azure-devops', 'gitea'] as const;
export type AppGitHost = (typeof APP_GIT_HOSTS)[number];

/**
 * Which Git hosts have their app registered on this server (`connectFlows` in the deps: GitHub App slug, OAuth
 * client ids). The web app's onboarding shows an unregistered host as "coming soon" instead of an error after a
 * click. Booleans only: never a slug, client id or secret.
 */
export function gitHostsConfigured(deps: unknown): Record<AppGitHost, boolean> {
  const flows = (deps as { connectFlows?: ConnectFlowConfig } | undefined)?.connectFlows;
  return {
    github: !!flows?.githubAppSlug,
    gitlab: !!flows?.oauth?.gitlab,
    bitbucket: !!flows?.oauth?.bitbucket,
    'azure-devops': !!flows?.oauth?.['azure-devops'],
    gitea: !!flows?.oauth?.gitea,
  };
}

export const AUTH_PUBLIC_ROUTES: readonly PublicRoute[] = [
  { method: 'GET', path: '/v1/auth/providers' },
  { method: 'GET', path: '/v1/auth/:provider/start' },
  { method: 'GET', path: '/v1/auth/:provider/callback' },
  { method: 'POST', path: '/v1/auth/email/start' },
  { method: 'GET', path: '/v1/auth/email/verify' },
  { method: 'POST', path: '/v1/auth/email/verify' },
  { method: 'POST', path: '/v1/auth/refresh' },
  { method: 'POST', path: '/v1/auth/logout' },
];

/** Signed-in routes here that read the session's own workspace (not deps.tenantId). */
export const AUTH_SESSION_ROUTES: readonly PublicRoute[] = [{ method: 'GET', path: '/v1/me' }];

const LOGIN_COOKIE_PATH = '/v1/auth';
/** The web app's scanner-safe magic-link landing page (apps/web/src/server.ts MAGIC_LINK_LANDING_PATH). */
export const MAGIC_LINK_LANDING_PATH = '/sign-in/email';
/** What a magic-link token can look like (same rule as the web server); anything else never reaches the landing page. */
const MAGIC_TOKEN = /^[A-Za-z0-9._~-]{8,512}$/;
const MAX_WORKSPACE_NAME = 200;

function redirect(location: string, cookie?: string) {
  return { status: 302, json: { redirect: location }, headers: { Location: location, ...(cookie ? { 'Set-Cookie': cookie } : {}) } };
}

/** Feature flags for sign-in methods and the /v1/me snapshot. Absent: every configured method is on. */
export interface AuthFlagOptions {
  flags?: Pick<FeatureFlags, 'isEnabled' | 'snapshot'>;
}

export function authRoutes(opts: AuthRouteOptions & AuthFlagOptions): Route[] {
  /** A sign-in method is usable when it has no flag (GitHub) or its login-* flag is on (no workspace yet: global). */
  const loginEnabled = async (provider: string): Promise<boolean> => {
    const flag = LOGIN_FLAGS[provider];
    if (!opts.flags || flag === null) return true;
    if (flag === undefined) return true; // unknown keys are rejected by the provider registry with its own code
    return opts.flags.isEnabled(flag);
  };
  const requireLogin = async (provider: string): Promise<void> => {
    const flag = LOGIN_FLAGS[provider];
    if (flag && !(await loginEnabled(provider))) throw featureDisabled(flag);
  };
  let limiter = opts.rateLimiter;
  const limit = (ctx: RequestContext, bucket: AuthRateBucket, key = clientKey(ctx.req, opts.trustProxy ?? false)) => {
    limiter ??= new RateLimiter(ctx.deps.clock);
    limiter.hit(bucket, key);
  };
  const errorRedirect = (code: string) => redirect(appUrl(opts.appUrl, `/sign-in?error=${encodeURIComponent(code)}`));

  /** After a provider or magic link proved who this is: user, workspace (sign-up creates one), session cookie. */
  async function finishSignIn(ctx: RequestContext, profile: ProviderProfile, returnTo: string | undefined, region: Region) {
    const now = ctx.now();
    const { user, created } = await opts.accounts.signIn(profile, now);
    const memberships = await opts.accounts.memberships(user.id);
    let current = memberships[0];
    let workspaceCreated = false;
    if (!current) {
      const name = `${user.displayName}'s workspace`.slice(0, MAX_WORKSPACE_NAME);
      const { tenantId } = await opts.accounts.createWorkspace({ name, ownerId: user.id, region }, now);
      current = { tenantId, userId: user.id, role: 'owner', joinedAt: now };
      workspaceCreated = true;
    }
    const t = nowSec(ctx);
    const started = await opts.sessions.start({ sub: user.id, tenantId: current.tenantId, role: current.role }, t);
    await appendWorkspaceAudit(ctx, opts, current.tenantId, user.id, 'auth.signed_in', { type: 'user', id: user.id }, {
      provider: profile.provider,
      userCreated: created,
      workspaceCreated,
      session: started.sessionId,
    });
    // A returning user lands on the dashboard (reporting first); a new workspace on onboarding.
    const path = safeReturnPath(returnTo, workspaceCreated ? '/onboarding' : '/reports');
    return redirect(appUrl(opts.appUrl, path), sessionCookie(started, t));
  }

  return [
    {
      method: 'GET',
      path: '/v1/auth/providers',
      permission: PUBLIC_ROUTE_PERMISSION,
      async handler() {
        const all = opts.providers.list().map((p) => ({ key: p.key, ...(p.host ? { host: p.host } : {}) }));
        const listed = opts.magicLinks ? [...all, { key: 'email' }] : all;
        const enabled = await Promise.all(listed.map((p) => loginEnabled(p.key)));
        return { json: { providers: listed.filter((_, i) => enabled[i]) } };
      },
    },
    {
      method: 'GET',
      path: '/v1/auth/:provider/start',
      permission: PUBLIC_ROUTE_PERMISSION,
      async handler(ctx) {
        limit(ctx, 'start');
        const provider = ctx.params['provider']!;
        if (provider === 'email') throw new HttpError(400, 'email sign-in uses POST /v1/auth/email/start', { code: 'invalid_input' });
        await requireLogin(provider);
        const q = ctx.url.searchParams;
        const region = parseRegion(q.get('region'), ctx.deps.region);
        const host = q.get('host') ?? undefined;
        const begun = await mapErrors(async () =>
          opts.loginFlow.begin({ provider, ...(host ? { host } : {}), ...(q.get('returnTo') ? { returnTo: safeReturnPath(q.get('returnTo')) } : {}), region }, nowSec(ctx)),
        );
        const cookie = serializeCookie(LOGIN_COOKIE, begun.stateCookie, { maxAgeSec: begun.maxAgeSec, path: LOGIN_COOKIE_PATH });
        if (q.get('mode') === 'json') return { json: { authorizationUrl: begun.authorizationUrl }, headers: { 'Set-Cookie': cookie } };
        return redirect(begun.authorizationUrl, cookie);
      },
    },
    {
      method: 'GET',
      path: '/v1/auth/:provider/callback',
      permission: PUBLIC_ROUTE_PERMISSION,
      async handler(ctx) {
        limit(ctx, 'callback');
        await requireLogin(ctx.params['provider']!);
        const q = ctx.url.searchParams;
        try {
          const done = await opts.loginFlow.complete(
            { provider: ctx.params['provider']!, stateCookie: readCookies(ctx.req).get(LOGIN_COOKIE), query: { code: q.get('code'), state: q.get('state'), error: q.get('error') } },
            nowSec(ctx),
          );
          return await finishSignIn(ctx, done.profile, done.returnTo, done.region ?? ctx.deps.region);
        } catch (e) {
          // A browser navigation: send the person back to the sign-in page with a stable code, never a JSON error.
          if (isCodedError(e, 'LoginError') || isCodedError(e, 'AccountsError')) {
            ctx.logger.warn('sign-in failed', { route: 'callback', code: e.code });
            return errorRedirect(e.code);
          }
          throw e;
        }
      },
    },
    {
      method: 'POST',
      path: '/v1/auth/email/start',
      permission: PUBLIC_ROUTE_PERMISSION,
      async handler(ctx) {
        if (!opts.magicLinks) throw new HttpError(404, 'email sign-in is not enabled', { code: 'provider_not_configured' });
        await requireLogin('email');
        limit(ctx, 'email-start');
        const body = requireRecord(await readJson(ctx.req, 4096));
        const email = body['email'];
        if (typeof email !== 'string' || !email.trim()) throw new HttpError(400, 'email is required', { code: 'invalid_input' });
        // Per-address limit too, so one inbox cannot be flooded from many addresses.
        limit(ctx, 'email-address', `addr:${email.trim().toLowerCase()}`);
        const returnTo = body['returnTo'] === undefined ? {} : { returnTo: safeReturnPath(body['returnTo']) };
        const sent = await mapErrors(() => opts.magicLinks!.start(email, returnTo, ctx.now()));
        await ctx.audit('auth.magic_link_requested', { type: 'magic-link', id: 'email' });
        return { status: 202, json: { sent: true, expiresAt: sent.expiresAt } };
      },
    },
    {
      // An old e-mailed link (or a scanner) lands here. Never spend the token: send the browser to the landing
      // page, whose button POSTs it through the web server.
      method: 'GET',
      path: '/v1/auth/email/verify',
      permission: PUBLIC_ROUTE_PERMISSION,
      async handler(ctx) {
        if (!opts.magicLinks) throw new HttpError(404, 'email sign-in is not enabled', { code: 'provider_not_configured' });
        await requireLogin('email');
        limit(ctx, 'email-verify');
        const token = ctx.url.searchParams.get('token') ?? '';
        if (!MAGIC_TOKEN.test(token)) return errorRedirect('link_invalid');
        return redirect(appUrl(opts.appUrl, `${MAGIC_LINK_LANDING_PATH}?token=${encodeURIComponent(token)}`));
      },
    },
    {
      method: 'POST',
      path: '/v1/auth/email/verify',
      permission: PUBLIC_ROUTE_PERMISSION,
      async handler(ctx) {
        if (!opts.magicLinks) throw new HttpError(404, 'email sign-in is not enabled', { code: 'provider_not_configured' });
        await requireLogin('email');
        limit(ctx, 'email-verify');
        const body = requireRecord(await readJson(ctx.req, 4096));
        const token = typeof body['token'] === 'string' ? body['token'] : '';
        try {
          const v = await opts.magicLinks.verify(token, ctx.now());
          const reply = await finishSignIn(ctx, v.profile, v.returnTo, ctx.deps.region);
          // The router requires an audit on every POST; the workspace's own log got auth.signed_in above.
          await ctx.audit('auth.magic_link_verified', { type: 'magic-link', id: 'email' }, { ok: true });
          return reply;
        } catch (e) {
          if (isCodedError(e, 'LoginError') || isCodedError(e, 'AccountsError')) {
            ctx.logger.warn('sign-in failed', { route: 'email-verify', code: e.code });
            await ctx.audit('auth.magic_link_verified', { type: 'magic-link', id: 'email' }, { ok: false, code: e.code });
            return errorRedirect(e.code);
          }
          throw e;
        }
      },
    },
    {
      method: 'POST',
      path: '/v1/auth/refresh',
      permission: PUBLIC_ROUTE_PERMISSION,
      async handler(ctx) {
        limit(ctx, 'refresh');
        const parsed = parseSessionCookie(readCookies(ctx.req).get(SESSION_COOKIE));
        if (!parsed) throw new HttpError(401, 'sign-in required', { code: 'session_required' });
        const t = nowSec(ctx);
        const next = await opts.sessions.refresh(parsed.refreshToken, t, async (userId, tenantId) => (await opts.accounts.membership(tenantId, userId))?.role ?? null);
        if (!next) throw new HttpError(401, 'session expired or signed out', { code: 'session_invalid' });
        const claims = (await opts.sessions.verify(next.token, t))!;
        await auditWorkspace(ctx, opts, claims.tenantId, claims.sub, 'auth.session_refreshed', { type: 'session', id: next.sessionId });
        return {
          json: { tenantId: claims.tenantId, role: claims.role, expiresAt: new Date(next.expiresAt * 1000).toISOString(), csrfToken: opts.sessions.csrfToken(next.sessionId) },
          headers: { 'Set-Cookie': sessionCookie(next, t) },
        };
      },
    },
    {
      method: 'POST',
      path: '/v1/auth/logout',
      permission: PUBLIC_ROUTE_PERMISSION,
      async handler(ctx) {
        const s = ctx.principal.session;
        if (s) {
          // Cross-site sign-out is a nuisance attack: cookie sessions must prove the CSRF token here too.
          const csrf = ctx.req.headers[CSRF_HEADER];
          if (s.viaCookie && !opts.sessions.verifyCsrf(s.sessionId, typeof csrf === 'string' ? csrf : undefined)) {
            throw new HttpError(403, 'missing or invalid CSRF token', { code: 'csrf_failed' });
          }
          await opts.sessions.revoke(s.sessionId, nowSec(ctx));
          await auditWorkspace(ctx, opts, s.tenantId, s.userId, 'auth.signed_out', { type: 'session', id: s.sessionId });
        } else {
          await ctx.audit('auth.signed_out', { type: 'session', id: 'none' });
        }
        return { json: { signedOut: true }, headers: { 'Set-Cookie': clearSessionCookie() } };
      },
    },
    {
      method: 'GET',
      path: '/v1/me',
      permission: 'workspace.read',
      async handler(ctx) {
        const p = ctx.principal;
        const flags = opts.flags ? { flags: await opts.flags.snapshot(p.tenantId) } : {};
        const base = { tenantId: p.tenantId, roles: p.roles, permissions: p.permissions, teams: p.teams, findingScope: scopeView(p), ...flags, gitHosts: gitHostsConfigured(ctx.deps) };
        if (!p.session) return { json: base };
        const s = requireSession(ctx);
        const [user, identities, memberships] = await Promise.all([opts.accounts.getUser(s.userId), opts.accounts.identities(s.userId), opts.accounts.memberships(s.userId)]);
        if (!user) throw new HttpError(401, 'session expired or signed out', { code: 'session_invalid' });
        const workspaces = await Promise.all(
          memberships.map(async (m) => ({
            tenantId: m.tenantId,
            name: (await opts.tenants?.get(m.tenantId))?.name ?? null,
            role: m.role,
            joinedAt: m.joinedAt,
            current: m.tenantId === s.tenantId,
          })),
        );
        return {
          json: {
            ...base,
            user: { id: user.id, email: user.email, displayName: user.displayName, emailVerified: !!user.emailVerifiedAt, createdAt: user.createdAt },
            identities: identities.map((i) => ({ provider: i.provider, ...(i.host ? { host: i.host } : {}), linkedAt: i.linkedAt })),
            workspaces,
            session: { tenantId: s.tenantId, role: s.role },
            // The person's pseudonymous id, as assignments and teams store it ("Assigned to: me").
            personRef: await p.actorRef(),
            csrfToken: opts.sessions.csrfToken(s.sessionId),
          },
        };
      },
    },
  ];
}

