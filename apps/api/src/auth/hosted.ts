/**
 * WP-89 shared pieces of the hosted sign-in and workspace routes: options, error mapping to stable codes,
 * workspace-scoped auditing, session cookies.
 */
import type { Mailer, PersonalRefStore, LimitGuard, Region, TenantId, TenantRepository, WorkspaceRole } from '@cvecatcher/contracts';
import { LimitError } from '@cvecatcher/contracts';
import { HttpError } from '../http.js';
import type { RequestContext } from '../router.js';
import { clearCookie, serializeCookie, SESSION_COOKIE, sessionCookieValue } from './cookies.js';
import type { SessionInfo } from './principal.js';
import { isCodedError, type AccountsPort, type LoginFlowPort, type MagicLinkPort, type SessionPort, type StartedSessionLike } from './ports.js';
import type { RateLimiter } from './rate-limit.js';
import { sessionExternalId } from './session-auth.js';

export interface HostedAuthOptions {
  accounts: AccountsPort;
  sessions: SessionPort;
  /** Pseudonymous actor refs for audit events written on behalf of a signed-in person. */
  personalRefs: PersonalRefStore;
  /** Web app origin, e.g. https://app.cvecatcher.example. Every redirect goes here (open-redirect safe). */
  appUrl: string;
  /** Workspace names for /v1/me and invite emails (platform-core PgTenantRepository). */
  tenants?: Pick<TenantRepository, 'get'>;
  rateLimiter?: RateLimiter;
  /** Trust the last X-Forwarded-For entry for rate-limit keys (behind our ingress). */
  trustProxy?: boolean;
}

export interface AuthRouteOptions extends HostedAuthOptions {
  loginFlow: LoginFlowPort;
  /** Enabled providers for GET /v1/auth/providers (accounts LoginProviderRegistry). */
  providers: { list(): { key: string; host?: string }[] };
  /** Email magic links; omit to disable email sign-in. */
  magicLinks?: MagicLinkPort;
}

export interface WorkspaceRouteOptions extends HostedAuthOptions {
  /** Invite emails (template `invite`). Without it, invites are only returned as links to the inviter. */
  mailer?: Mailer;
  /** Member limit per workspace. */
  limitGuard?: LimitGuard;
  /** Default 7 days. */
  inviteTtlDays?: number;
}

const ACCOUNTS_STATUS: Record<string, number> = {
  invalid_input: 400,
  not_found: 404,
  not_member: 404,
  last_owner: 409,
  invite_invalid: 410,
  invite_email_mismatch: 403,
  user_erased: 403,
  signup_not_allowed: 403,
};

const LOGIN_STATUS: Record<string, number> = {
  unknown_provider: 404,
  provider_not_configured: 404,
  link_invalid: 400,
};

/** Maps accounts/login/limit errors to HttpErrors with `details.code`; anything else is rethrown. */
export function toHttpError(e: unknown): never {
  if (e instanceof HttpError) throw e;
  if (isCodedError(e, 'AccountsError')) throw new HttpError(ACCOUNTS_STATUS[e.code] ?? 400, e.message, { code: e.code });
  if (isCodedError(e, 'LoginError')) throw new HttpError(LOGIN_STATUS[e.code] ?? 400, e.message, { code: e.code });
  if (e instanceof LimitError) throw new HttpError(409, e.message, { code: 'limit_reached', resource: e.resource, limit: e.limit });
  throw e;
}

export async function mapErrors<T>(fn: () => Promise<T>): Promise<T> {
  try {
    return await fn();
  } catch (e) {
    return toHttpError(e);
  }
}

/** The caller's session, or 403 for OIDC/anonymous principals (hosted routes need a signed-in person). */
export function requireSession(ctx: RequestContext): SessionInfo {
  const s = ctx.principal.session;
  if (!s || ctx.principal.anonymous) throw new HttpError(ctx.principal.anonymous ? 401 : 403, 'sign in with a cvecatcher account', { code: 'session_required' });
  return s;
}

/**
 * Audit for a workspace. The router requires ctx.audit() on every mutation (it writes to the deployment tenant's
 * log); when the workspace is another tenant (hosted, multi-tenant) the event is also written to that workspace's own
 * audit log, with the person as actor.
 */
export async function auditWorkspace(
  ctx: RequestContext,
  opts: Pick<HostedAuthOptions, 'personalRefs'>,
  tenantId: TenantId,
  actorUserId: string | null,
  action: string,
  subject: { type: string; id: string },
  data: Record<string, unknown> = {},
): Promise<void> {
  await ctx.audit(action, subject, { ...data, workspace: tenantId });
  if (tenantId !== ctx.tenant.tenantId) await appendWorkspaceAudit(ctx, opts, tenantId, actorUserId, action, subject, data);
}

/** Writes only to the workspace's audit log (GET flows such as the OAuth callback, which the router does not audit). */
export async function appendWorkspaceAudit(
  ctx: RequestContext,
  opts: Pick<HostedAuthOptions, 'personalRefs'>,
  tenantId: TenantId,
  actorUserId: string | null,
  action: string,
  subject: { type: string; id: string },
  data: Record<string, unknown> = {},
): Promise<void> {
  const ref = actorUserId ? await opts.personalRefs.ref(tenantId, 'email', sessionExternalId(actorUserId)) : 'anonymous';
  await ctx.deps.audit.append({ tenantId, actor: { type: 'human', ref }, action, subject, data: { ...data, requestId: ctx.requestId } });
}

export function sessionCookie(s: StartedSessionLike, nowSec: number): string {
  return serializeCookie(SESSION_COOKIE, sessionCookieValue(s.token, s.refreshToken), { maxAgeSec: s.refreshExpiresAt - nowSec });
}

export function clearSessionCookie(): string {
  return clearCookie(SESSION_COOKIE);
}

export function nowSec(ctx: RequestContext): number {
  return Math.floor(ctx.deps.clock.now().getTime() / 1000);
}

/** Starts a session in `tenantId` with the person's current role there (404 when not a member). */
export async function startSessionIn(opts: HostedAuthOptions, ctx: RequestContext, userId: string, tenantId: TenantId): Promise<{ started: StartedSessionLike; role: WorkspaceRole }> {
  const m = await opts.accounts.membership(tenantId, userId);
  if (!m) throw new HttpError(404, 'not a member of this workspace', { code: 'not_member' });
  return { started: await opts.sessions.start({ sub: userId, tenantId, role: m.role }, nowSec(ctx)), role: m.role };
}

export function parseRegion(v: unknown, fallback: Region): Region {
  if (v === undefined || v === null || v === '') return fallback;
  if (v !== 'eu' && v !== 'us') throw new HttpError(400, 'region must be eu or us', { code: 'invalid_input' });
  return v;
}
