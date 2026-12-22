/**
 * Authentication for the hosted product, alongside the existing OIDC path (kept for self-hosted Enterprise).
 *
 * SessionAuthenticator, in order:
 * 1. Public sign-in routes (start, callback, email, refresh, logout): an anonymous principal that can only pass the
 *    `workspace.read` gate those routes declare, with the caller's session attached when one is present.
 * 2. `Authorization: Bearer <our session JWT>`.
 * 3. Any other bearer token: the fallback authenticator (OIDC), unchanged.
 * 4. The `__Host-vc_session` cookie. Mutations authenticated by the cookie must carry `X-CSRF-Token` (a token bound
 *    to the session, returned by GET /v1/me); bearer requests are not CSRF-prone and need none.
 * Session principals map WorkspaceRole -> RBAC roles (auth/roles.ts); their actorRef is a personal_refs id.
 */
import type { IncomingMessage } from 'node:http';
import type { Clock, PersonalRefStore, TenantId } from '@cvecatcher/contracts';
import { HttpError } from '../http.js';
import { permissionsFor, TENANT_WIDE_FINDING_ROLES, type Permission } from '../rbac.js';
import { CSRF_HEADER, parseSessionCookie, readCookies, SESSION_COOKIE } from './cookies.js';
import type { Authenticator, Principal, SessionInfo } from './principal.js';
import type { SessionPort, VerifiedSessionLike } from './ports.js';
import { rolesForWorkspaceRole } from './roles.js';

/** The one permission public routes declare; the anonymous principal holds nothing else. */
export const PUBLIC_ROUTE_PERMISSION: Permission = 'workspace.read';

export interface PublicRoute {
  method: string;
  /** Router path pattern (":name" segments). */
  path: string;
}

export interface SessionAuthenticatorOptions {
  sessions: SessionPort;
  personalRefs: PersonalRefStore;
  /** Bearer tokens that are not ours go here (the deployment's OIDC authenticator). Absent: 401. */
  fallback?: Authenticator;
  /** Routes reachable without credentials (routes/auth.ts AUTH_PUBLIC_ROUTES). */
  publicRoutes?: readonly PublicRoute[];
  /**
   * The deployment's tenant. Today every non-WP-89 route reads deps.tenantId rather than principal.tenantId, so a
   * session for another workspace is rejected (403) everywhere except on `sessionScopedRoutes`. Required unless
   * `allowAnyTenant` is set (only once the router builds ctx.tenant from the principal; see the PR notes).
   */
  tenantId?: TenantId;
  allowAnyTenant?: boolean;
  /** Routes that act on principal.session.tenantId explicitly (AUTH_SESSION_ROUTES, WORKSPACE_SESSION_ROUTES). */
  sessionScopedRoutes?: readonly PublicRoute[];
  clock?: Clock;
}

const MUTATING = new Set(['POST', 'PUT', 'PATCH', 'DELETE']);

function compile(r: PublicRoute): { method: string; re: RegExp } {
  const src = r.path
    .split('/')
    .map((s) => (s.startsWith(':') ? '[^/]+' : s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')))
    .join('/');
  return { method: r.method, re: new RegExp(`^${src}/?$`) };
}

/** The personal_refs external id for a hosted user (prefixed so it can never collide with a real address). */
export function sessionExternalId(userId: string): string {
  return `vc-user:${userId}`;
}

export function buildSessionPrincipal(claims: VerifiedSessionLike, viaCookie: boolean, personalRefs: PersonalRefStore): Principal {
  const roles = rolesForWorkspaceRole(claims.role);
  const permissions = permissionsFor(roles);
  const tenantWide = roles.some((r) => TENANT_WIDE_FINDING_ROLES.includes(r));
  const session: SessionInfo = { userId: claims.sub, sessionId: claims.sid, tenantId: claims.tenantId, role: claims.role, viaCookie };
  let ref: Promise<string> | null = null;
  return {
    tenantId: claims.tenantId,
    roles,
    permissions,
    teams: [],
    findingScope: tenantWide ? { kind: 'tenant' } : { kind: 'teams', teamIds: [] },
    actorRef: () => (ref ??= personalRefs.ref(claims.tenantId, 'email', sessionExternalId(claims.sub))),
    can: (p) => permissions.includes(p),
    session,
  };
}

function anonymousPrincipal(tenantId: TenantId, session: Principal | null): Principal {
  return {
    tenantId: session?.tenantId ?? tenantId,
    roles: [],
    permissions: [],
    teams: [],
    findingScope: { kind: 'teams', teamIds: [] },
    // Public mutations (email start, refresh) are audited as anonymous, or as the signed-in person if any.
    actorRef: session ? session.actorRef : async () => 'anonymous',
    can: (p) => p === PUBLIC_ROUTE_PERMISSION,
    anonymous: true,
    ...(session?.session ? { session: session.session } : {}),
  };
}

export class SessionAuthenticator implements Authenticator {
  private readonly publicRoutes: { method: string; re: RegExp }[];
  private readonly scopedRoutes: { method: string; re: RegExp }[];
  private readonly clock: Clock;

  constructor(private readonly opts: SessionAuthenticatorOptions) {
    if (!opts.tenantId && !opts.allowAnyTenant) throw new Error('SessionAuthenticator: set tenantId (or allowAnyTenant once the router is multi-tenant)');
    this.publicRoutes = (opts.publicRoutes ?? []).map(compile);
    this.scopedRoutes = [...(opts.publicRoutes ?? []), ...(opts.sessionScopedRoutes ?? [])].map(compile);
    this.clock = opts.clock ?? { now: () => new Date() };
  }

  private nowSec(): number {
    return Math.floor(this.clock.now().getTime() / 1000);
  }

  async authenticate(req: IncomingMessage): Promise<Principal> {
    const method = req.method ?? 'GET';
    const path = new URL(req.url ?? '/', 'http://api.invalid').pathname;
    const matches = (rs: { method: string; re: RegExp }[]) => rs.some((r) => r.method === method && r.re.test(path));
    const scoped = matches(this.scopedRoutes);
    if (matches(this.publicRoutes)) {
      return anonymousPrincipal(this.opts.tenantId ?? 'anonymous', await this.fromCookie(req, true).catch(() => null));
    }

    const header = req.headers.authorization;
    if (typeof header === 'string' && header.trim()) {
      const m = /^Bearer ([A-Za-z0-9._~+/=-]+)$/i.exec(header.trim());
      if (!m) throw new HttpError(401, 'bearer token required');
      const claims = await this.opts.sessions.verify(m[1]!, this.nowSec());
      if (claims) return this.check(buildSessionPrincipal(claims, false, this.opts.personalRefs), scoped);
      if (this.opts.fallback) return this.opts.fallback.authenticate(req);
      throw new HttpError(401, 'invalid token', { code: 'session_invalid' });
    }

    const fromCookie = await this.fromCookie(req, scoped);
    if (!fromCookie) {
      if (this.opts.fallback) return this.opts.fallback.authenticate(req);
      throw new HttpError(401, 'sign-in required', { code: 'session_required' });
    }
    if (MUTATING.has(method)) {
      const csrf = req.headers[CSRF_HEADER];
      if (!this.opts.sessions.verifyCsrf(fromCookie.session!.sessionId, typeof csrf === 'string' ? csrf : undefined)) {
        throw new HttpError(403, 'missing or invalid CSRF token', { code: 'csrf_failed' });
      }
    }
    return fromCookie;
  }

  /** The cookie session (null when absent; 401 when present but expired, revoked or forged). */
  private async fromCookie(req: IncomingMessage, scoped: boolean): Promise<Principal | null> {
    const raw = readCookies(req).get(SESSION_COOKIE);
    if (raw === undefined) return null;
    const parsed = parseSessionCookie(raw);
    const claims = parsed ? await this.opts.sessions.verify(parsed.token, this.nowSec()) : null;
    if (!claims) throw new HttpError(401, 'session expired or signed out', { code: 'session_invalid' });
    return this.check(buildSessionPrincipal(claims, true, this.opts.personalRefs), scoped);
  }

  private check(p: Principal, scoped: boolean): Principal {
    if (!scoped && !this.opts.allowAnyTenant && p.tenantId !== this.opts.tenantId) {
      throw new HttpError(403, 'this API serves another workspace', { code: 'workspace_mismatch' });
    }
    return p;
  }
}
