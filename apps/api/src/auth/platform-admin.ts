/**
 * WP-117 (PR #104 finding F): operator access without an operator OIDC issuer.
 *
 * VC_PLATFORM_ADMIN_EMAILS lists sign-in e-mail addresses. A signed-in session whose user has one of them, VERIFIED
 * (the sign-in provider or the magic link proved it: `emailVerifiedAt`), also holds the `platform-admin` role, which
 * opens the operator pages (feature flags, insights, cross-tenant coverage and usage aggregates). Nothing else changes:
 * the session keeps its workspace and workspace role.
 *
 * Each elevated session is audited once per process in the deployment tenant's log (`auth.platform_admin_granted`,
 * actor = the person's pseudonymous ref, never the address); the routes it opens audit their own actions as before.
 */
import type { AuditLog, Clock, PersonalRefStore, TenantId } from '@cvecatcher/contracts';
import { permissionsFor } from '../rbac.js';
import type { Authenticator, Principal } from './principal.js';
import { sessionExternalId } from './session-auth.js';

/** What the elevation reads of a user (PgAccountsStore.getUser fits). */
export interface PlatformAdminUsers {
  getUser(userId: string): Promise<{ email?: string | null; emailVerifiedAt?: string | null } | null>;
}

export interface PlatformAdminOptions {
  /** Lower-cased addresses (HostedConfig.platformAdminEmails). Empty: the authenticator is returned unchanged. */
  emails: readonly string[];
  users: PlatformAdminUsers;
  audit: AuditLog;
  personalRefs: PersonalRefStore;
  /** The deployment tenant: the audit log of platform actions. */
  tenantId: TenantId;
  clock?: Clock;
  /** How long a user lookup is reused (the address or its verification can change). Default 60 s. */
  cacheSec?: number;
}

/** Adds platform-admin to the principal of a session whose user has a listed, verified e-mail address. */
export function platformAdminAuthenticator(inner: Authenticator, opts: PlatformAdminOptions): Authenticator {
  const emails = new Set(opts.emails.map((e) => e.trim().toLowerCase()).filter(Boolean));
  if (!emails.size) return inner;
  const clock = opts.clock ?? { now: () => new Date() };
  const ttlMs = (opts.cacheSec ?? 60) * 1000;
  const cache = new Map<string, { admin: boolean; at: number }>();
  const audited = new Set<string>();

  const isAdmin = async (userId: string): Promise<boolean> => {
    const now = clock.now().getTime();
    const hit = cache.get(userId);
    if (hit && now - hit.at < ttlMs) return hit.admin;
    const user = await opts.users.getUser(userId);
    const admin = !!user?.email && !!user.emailVerifiedAt && emails.has(user.email.trim().toLowerCase());
    if (cache.size >= 10_000) cache.clear();
    cache.set(userId, { admin, at: now });
    return admin;
  };

  return {
    async authenticate(req) {
      const p = await inner.authenticate(req);
      const s = p.session;
      if (p.anonymous || !s || p.roles.includes('platform-admin') || !(await isAdmin(s.userId))) return p;
      if (!audited.has(s.sessionId)) {
        const ref = await opts.personalRefs.ref(opts.tenantId, 'email', sessionExternalId(s.userId));
        await opts.audit.append({
          tenantId: opts.tenantId,
          actor: { type: 'human', ref },
          action: 'auth.platform_admin_granted',
          subject: { type: 'session', id: s.sessionId },
          data: { via: 'VC_PLATFORM_ADMIN_EMAILS', workspace: s.tenantId },
        });
        if (audited.size >= 10_000) audited.clear();
        audited.add(s.sessionId);
      }
      return elevate(p);
    },
  };
}

function elevate(p: Principal): Principal {
  const roles = [...p.roles, 'platform-admin' as const];
  const permissions = permissionsFor(roles);
  return { ...p, roles, permissions, can: (perm) => permissions.includes(perm) };
}
