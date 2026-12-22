/**
 * Turns a verified OIDC token into a Principal (roles, teams, permissions) and authenticates requests.
 * The raw subject / email never leaves this module except through PersonalRefStore.ref(), which pseudonymises it.
 */
import type { IncomingMessage } from 'node:http';
import type { Finding, PersonalRefStore, TenantId } from '@cvecatcher/contracts';
import type { OidcConfig } from '../config.js';
import { HttpError } from '../http.js';
import { isRole, permissionsFor, TENANT_WIDE_FINDING_ROLES, type Permission, type Role } from '../rbac.js';
import { TokenError, verifyJwt, type JwksSource, type JwtClaims } from './jwt.js';
import type { Clock } from '@cvecatcher/contracts';

/** Who a finding is assigned to (triage store; a person is a personal_refs id). */
export interface FindingAssignee { teamId?: string; userId?: string }
/** Current assignment per finding id (absent = unassigned). Bound to the request's tenant by the router. */
export type AssignmentLookup = (findings: readonly Finding[]) => Promise<ReadonlyMap<string, FindingAssignee>>;

/**
 * What findings a principal may read. `assignments` (set by the router when a triage store is wired) lets a
 * team-scoped principal also see findings assigned to one of its teams or to itself (`personRef`).
 */
export type FindingScope =
  | { kind: 'tenant'; assignments?: AssignmentLookup }
  | { kind: 'teams'; teamIds: readonly string[]; personRef?: string; assignments?: AssignmentLookup };

export interface Principal {
  tenantId: TenantId;
  roles: Role[];
  permissions: Permission[];
  /** Team ids from the token (meaningful for team-owners). */
  teams: string[];
  findingScope: FindingScope;
  /**
   * Pseudonymous personal_refs id of the caller, created on first use. Only call it when the id is needed
   * (mutations, audit), so read-only calls do not create personal data.
   */
  actorRef(): Promise<string>;
  can(p: Permission): boolean;
  /** Set when the caller authenticated with one of our session tokens (hosted product). */
  session?: SessionInfo;
  /** True for the unauthenticated principal on public sign-in routes (see auth/session-auth.ts). */
  anonymous?: boolean;
  /**
   * Set only on the scoped insights-key principal (auth/insights-key.ts). It has no role and never a session;
   * the insights route accepts it as its one allowed caller besides platform admins.
   */
  keyScope?: 'insights.read';
}

/** The signed-in person behind a session principal. */
export interface SessionInfo {
  userId: string;
  sessionId: string;
  tenantId: TenantId;
  role: import('@cvecatcher/contracts').WorkspaceRole;
  /** Authenticated by the session cookie (CSRF-protected) rather than an Authorization header. */
  viaCookie: boolean;
}

export interface Authenticator {
  authenticate(req: IncomingMessage): Promise<Principal>;
}

function claimAt(claims: JwtClaims, path: string): unknown {
  if (path in claims) return claims[path];
  let cur: unknown = claims;
  for (const seg of path.split('.')) {
    if (!cur || typeof cur !== 'object' || Array.isArray(cur)) return undefined;
    cur = (cur as Record<string, unknown>)[seg];
  }
  return cur;
}

function stringList(v: unknown): string[] {
  if (typeof v === 'string') return v.split(/[\s,]+/).filter(Boolean);
  if (Array.isArray(v)) return v.filter((x): x is string => typeof x === 'string' && x.length > 0);
  return [];
}

export function rolesFromClaims(claims: JwtClaims, oidc: Pick<OidcConfig, 'rolesClaim' | 'roleMap'>): Role[] {
  const out = new Set<Role>();
  for (const v of stringList(claimAt(claims, oidc.rolesClaim))) {
    const mapped = oidc.roleMap[v];
    if (mapped) mapped.forEach((r) => out.add(r));
    else if (isRole(v)) out.add(v);
  }
  return [...out].sort();
}

/** Team ids: lower-cased, "org/" prefixes and "@" removed, so IdP group names like "@acme/payments" map to "payments". */
export function teamsFromClaims(claims: JwtClaims, teamsClaim: string): string[] {
  const out = new Set<string>();
  for (const v of stringList(claimAt(claims, teamsClaim))) {
    const id = v.replace(/^@/, '').split('/').pop()!.toLowerCase();
    if (/^[a-z0-9][a-z0-9._-]*$/.test(id)) out.add(id);
  }
  return [...out].sort();
}

export interface OidcAuthenticatorOptions {
  oidc: OidcConfig;
  tenantId: TenantId;
  keys: JwksSource;
  personalRefs: PersonalRefStore;
  clock?: Clock;
}

export class OidcAuthenticator implements Authenticator {
  constructor(private readonly opts: OidcAuthenticatorOptions) {}

  async authenticate(req: IncomingMessage): Promise<Principal> {
    const header = req.headers.authorization;
    const m = typeof header === 'string' ? /^Bearer ([A-Za-z0-9._~+/=-]+)$/i.exec(header.trim()) : null;
    if (!m) throw new HttpError(401, 'bearer token required');
    let claims: JwtClaims;
    try {
      claims = await verifyJwt(m[1]!, this.opts.keys, {
        issuer: this.opts.oidc.issuer,
        audience: this.opts.oidc.audience,
        clockToleranceSec: this.opts.oidc.clockToleranceSec,
        ...(this.opts.clock ? { clock: this.opts.clock } : {}),
      });
    } catch (e) {
      if (e instanceof TokenError) throw new HttpError(401, 'invalid token', { reason: e.reason });
      throw e;
    }
    const { tenantClaim } = this.opts.oidc;
    if (tenantClaim && claimAt(claims, tenantClaim) !== this.opts.tenantId) throw new HttpError(403, 'token is for another tenant');
    return buildPrincipal(this.opts.tenantId, claims, this.opts.oidc, this.opts.personalRefs);
  }
}

export function buildPrincipal(tenantId: TenantId, claims: JwtClaims, oidc: Pick<OidcConfig, 'rolesClaim' | 'roleMap' | 'teamsClaim' | 'issuer'>, personalRefs: PersonalRefStore): Principal {
  const roles = rolesFromClaims(claims, oidc);
  const permissions = permissionsFor(roles);
  const teams = teamsFromClaims(claims, oidc.teamsClaim);
  const tenantWide = roles.some((r) => TENANT_WIDE_FINDING_ROLES.includes(r));
  const email = typeof claims['email'] === 'string' && claims['email_verified'] !== false ? claims['email'] : undefined;
  // TODO(contract-change): PersonalRefProvider has no 'oidc' value; OIDC subjects without an email are stored under
  // 'email' with an "oidc:" prefix so they never collide with a real address.
  const externalId = email ?? `oidc:${oidc.issuer}#${claims.sub}`;
  let ref: Promise<string> | null = null;
  return {
    tenantId,
    roles,
    permissions,
    teams,
    findingScope: tenantWide ? { kind: 'tenant' } : { kind: 'teams', teamIds: teams },
    actorRef: () => (ref ??= personalRefs.ref(tenantId, 'email', externalId)),
    can: (p) => permissions.includes(p),
  };
}

/** The scope as the API returns it (/v1/me, list responses): kind and teams only. */
export function scopeView(p: Principal): { kind: 'tenant' } | { kind: 'teams'; teamIds: string[] } {
  return p.findingScope.kind === 'tenant' ? { kind: 'tenant' } : { kind: 'teams', teamIds: [...p.findingScope.teamIds] };
}

export function canSeeTeam(p: Principal, teamId: string): boolean {
  return p.findingScope.kind === 'tenant' || p.findingScope.teamIds.includes(teamId);
}

/** True when the assignee is one of the principal's teams or the principal itself. */
export function assignedToPrincipal(scope: FindingScope, teams: readonly string[], a: FindingAssignee | undefined): boolean {
  if (!a) return false;
  if (a.teamId !== undefined && teams.includes(a.teamId)) return true;
  return scope.kind === 'teams' && a.userId !== undefined && a.userId === scope.personRef;
}

async function assignmentOf(p: Principal, f: Finding): Promise<FindingAssignee | undefined> {
  const lookup = p.findingScope.assignments;
  return lookup ? (await lookup([f])).get(f.id) : undefined;
}

/** Visible: tenant-wide readers; else the finding's owning team is the caller's, or it is assigned to them or their team. */
export async function canSeeFinding(p: Principal, f: Finding): Promise<boolean> {
  if (canSeeTeam(p, f.owner.teamId)) return true;
  const scope = p.findingScope;
  return scope.kind === 'teams' && assignedToPrincipal(scope, scope.teamIds, await assignmentOf(p, f));
}

/**
 * Deciding on a finding (verdict, snooze, accept, not affected, assign): security-admins on any finding; team-owners
 * (workspace members) on their teams' findings and on findings assigned to them or to one of their teams.
 */
export async function canActOnFinding(p: Principal, f: Finding): Promise<boolean> {
  if (canActOnTeam(p, f.owner.teamId)) return true;
  if (!p.roles.includes('team-owner')) return false;
  return assignedToPrincipal(p.findingScope, p.teams, await assignmentOf(p, f));
}

/**
 * Acting on a finding (verdict, assign): security-admins on any finding, team-owners only on their own teams'
 * findings, even when another role (e.g. viewer) widens what they can read.
 */
export function canActOnTeam(p: Principal, teamId: string): boolean {
  if (p.roles.includes('security-admin')) return true;
  return p.roles.includes('team-owner') && p.teams.includes(teamId);
}
