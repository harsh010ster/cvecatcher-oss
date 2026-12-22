/**
 * What the hosted sign-in routes need from @cvecatcher/accounts, as structural interfaces.
 * apps/api does not depend on the accounts package yet (its package.json is integrator-owned); the accounts
 * implementations satisfy these shapes (checked in apps/api/test/auth-wiring.test.ts):
 *   AccountsPort   <- PgAccountsStore      SessionPort  <- JwtSessionIssuer
 *   LoginFlowPort  <- LoginFlow            MagicLinkPort <- MagicLinkService
 * TODO: add "@cvecatcher/accounts": "workspace:*" to apps/api and import the types from there.
 */
import type { AccountsStore, Invite, Membership, ProviderProfile, Region, SessionClaims, TenantId, WorkspaceRole } from '@cvecatcher/contracts';

export interface AccountsPort extends AccountsStore {
  membership(tenantId: TenantId, userId: string): Promise<Membership | null>;
  issueInvite(invite: Omit<Invite, 'id' | 'acceptedAt'>): Promise<{ invite: Invite; token: string }>;
  invites(tenantId: TenantId): Promise<Invite[]>;
  getInvite(inviteId: string): Promise<Invite | null>;
  acceptInvite(inviteId: string, userId: string, now: string, token?: string): Promise<Membership>;
  /** The invited address and role for the invite page, with the invite token only. */
  previewInvite?(inviteId: string, token: string, now: string): Promise<{ email: string; role: WorkspaceRole; expiresAt: string } | null>;
}

export interface StartedSessionLike {
  token: string;
  refreshToken: string;
  sessionId: string;
  expiresAt: number;
  refreshExpiresAt: number;
}

export type VerifiedSessionLike = SessionClaims & { sid: string };

export interface SessionPort {
  start(claims: Omit<SessionClaims, 'iat' | 'exp'>, now: number): Promise<StartedSessionLike>;
  verify(token: string, now: number): Promise<VerifiedSessionLike | null>;
  refresh(refreshToken: string, now: number, currentRole: (userId: string, tenantId: TenantId) => Promise<WorkspaceRole | null>): Promise<StartedSessionLike | null>;
  revoke(sessionId: string, now: number): Promise<void>;
  csrfToken(sessionId: string): string;
  verifyCsrf(sessionId: string, token: string | undefined): boolean;
}

export interface LoginFlowPort {
  begin(req: { provider: string; host?: string; returnTo?: string; region?: Region }, nowSec: number): { authorizationUrl: string; stateCookie: string; maxAgeSec: number };
  complete(
    req: { provider: string; stateCookie: string | undefined; query: { code?: string | null; state?: string | null; error?: string | null } },
    nowSec: number,
  ): Promise<{ profile: ProviderProfile; returnTo?: string; region?: Region }>;
}

export interface MagicLinkPort {
  start(email: string, opts: { returnTo?: string }, nowIso: string): Promise<{ expiresAt: string }>;
  verify(token: string, nowIso: string): Promise<{ profile: ProviderProfile; returnTo?: string }>;
}

/** Errors from @cvecatcher/accounts carry a stable `code`; matched by name so no import is needed. */
export interface CodedError extends Error {
  code: string;
}

export function isCodedError(e: unknown, name: 'AccountsError' | 'LoginError'): e is CodedError {
  return e instanceof Error && e.name === name && typeof (e as { code?: unknown }).code === 'string';
}
