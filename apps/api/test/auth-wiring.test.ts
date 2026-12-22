import { describe, expect, it } from 'vitest';
import { InMemoryPersonalRefStore } from '@cvecatcher/contracts/fakes';
import type { JwtSessionIssuer, LoginFlow, MagicLinkService, PgAccountsStore } from '../../../packages/accounts/src/index.js';
import { parseSessionCookie, serializeCookie } from '../src/auth/cookies.js';
import type { AccountsPort, LoginFlowPort, MagicLinkPort, SessionPort } from '../src/auth/ports.js';
import { canAssignRole, WORKSPACE_ROLE_MAP } from '../src/auth/roles.js';
import { SessionAuthenticator } from '../src/auth/session-auth.js';
import { permissionsFor } from '../src/rbac.js';

// Compile-time: the accounts implementations satisfy the API's ports (this file fails typecheck otherwise).
type Assert<T extends true> = T;
export type PortsMatch = [
  Assert<PgAccountsStore extends AccountsPort ? true : false>,
  Assert<JwtSessionIssuer extends SessionPort ? true : false>,
  Assert<LoginFlow extends LoginFlowPort ? true : false>,
  Assert<MagicLinkService extends MagicLinkPort ? true : false>,
];

describe('auth wiring', () => {
  it('maps workspace roles onto the existing RBAC roles', () => {
    expect(WORKSPACE_ROLE_MAP).toEqual({ owner: ['security-admin', 'tenant-admin'], admin: ['security-admin', 'tenant-admin'], member: ['team-owner'], viewer: ['viewer'] });
    expect(permissionsFor([...WORKSPACE_ROLE_MAP.owner])).not.toContain('coverage.admin'); // never platform-admin
    expect(permissionsFor([...WORKSPACE_ROLE_MAP.viewer])).toEqual(['findings.read', 'teams.read', 'workspace.read']);
    expect(canAssignRole('admin', 'owner')).toBe(false);
    expect(canAssignRole('owner', 'owner')).toBe(true);
    expect(canAssignRole('member', 'viewer')).toBe(false);
  });

  it('the session authenticator refuses to start without a tenant pin (fail closed)', () => {
    const sessions = {} as SessionPort;
    expect(() => new SessionAuthenticator({ sessions, personalRefs: new InMemoryPersonalRefStore() })).toThrow(/tenantId/);
    expect(() => new SessionAuthenticator({ sessions, personalRefs: new InMemoryPersonalRefStore(), allowAnyTenant: true })).not.toThrow();
  });

  it('cookies are hardened and parsed strictly', () => {
    expect(serializeCookie('__Host-vc_session', 'a.b.c~ses_1.x', { maxAgeSec: 60 })).toBe('__Host-vc_session=a.b.c~ses_1.x; Path=/; Max-Age=60; HttpOnly; Secure; SameSite=Lax');
    expect(() => serializeCookie('x', 'a;b', { maxAgeSec: 1 })).toThrow();
    expect(parseSessionCookie('jwt~ref')).toEqual({ token: 'jwt', refreshToken: 'ref' });
    expect(parseSessionCookie('~ref')).toBeNull();
    expect(parseSessionCookie('jwt~')).toBeNull();
    expect(parseSessionCookie(undefined)).toBeNull();
  });
});
