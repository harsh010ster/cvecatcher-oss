/** WP-117 finding F: platformAdminAuthenticator units (verification, caching, audit once, untouched principals). */
import type { IncomingMessage } from 'node:http';
import { describe, expect, it } from 'vitest';
import { InMemoryAuditLog, InMemoryPersonalRefStore, fixedClock } from '@cvecatcher/contracts/fakes';
import { platformAdminAuthenticator, type PlatformAdminUsers } from '../src/auth/platform-admin.js';
import type { Authenticator, Principal } from '../src/auth/principal.js';
import { permissionsFor } from '../src/rbac.js';

function session(userId: string, sessionId = `s-${userId}`): Principal {
  const permissions = permissionsFor(['viewer']);
  return {
    tenantId: 't-ws', roles: ['viewer'], permissions, teams: [], findingScope: { kind: 'tenant' },
    actorRef: async () => 'ref', can: (p) => permissions.includes(p),
    session: { userId, sessionId, tenantId: 't-ws', role: 'member', viaCookie: true },
  };
}

function world(users: Record<string, { email: string; emailVerifiedAt: string | null }>) {
  const lookups: string[] = [];
  const store: PlatformAdminUsers = { getUser: async (id) => { lookups.push(id); return users[id] ?? null; } };
  let next: Principal = session('u-ops');
  const inner: Authenticator = { authenticate: async () => next };
  const audit = new InMemoryAuditLog();
  const clock = fixedClock('2026-11-30T10:00:00.000Z');
  const auth = platformAdminAuthenticator(inner, { emails: ['ops@vc.example'], users: store, audit, personalRefs: new InMemoryPersonalRefStore(), tenantId: 't-operator', clock });
  return { auth, audit, lookups, clock, set: (p: Principal) => { next = p; } };
}
const req = {} as IncomingMessage;

describe('platformAdminAuthenticator', () => {
  it('elevates only a verified listed address (case-insensitive) and keeps the workspace role', async () => {
    const w = world({
      'u-ops': { email: 'Ops@VC.example', emailVerifiedAt: '2026-11-01T00:00:00Z' },
      'u-unverified': { email: 'ops@vc.example', emailVerifiedAt: null },
      'u-other': { email: 'dev@vc.example', emailVerifiedAt: '2026-11-01T00:00:00Z' },
    });
    const ops = await w.auth.authenticate(req);
    expect(ops.roles).toEqual(['viewer', 'platform-admin']);
    expect(ops.can('coverage.admin')).toBe(true);
    expect(ops.can('findings.read')).toBe(true);
    expect(ops.tenantId).toBe('t-ws');
    for (const id of ['u-unverified', 'u-other', 'u-missing']) {
      w.set(session(id));
      const p = await w.auth.authenticate(req);
      expect(p.roles).toEqual(['viewer']);
      expect(p.can('coverage.admin')).toBe(false);
    }
  });

  it('audits each elevated session once, in the deployment tenant, without the address', async () => {
    const w = world({ 'u-ops': { email: 'ops@vc.example', emailVerifiedAt: '2026-11-01T00:00:00Z' } });
    await w.auth.authenticate(req);
    await w.auth.authenticate(req);
    w.set(session('u-ops', 's-second'));
    await w.auth.authenticate(req);
    const events = (await w.audit.list('t-operator')).filter((e) => e.action === 'auth.platform_admin_granted');
    expect(events.map((e) => e.subject.id)).toEqual(['s-u-ops', 's-second']);
    expect(JSON.stringify(events)).not.toContain('ops@vc.example');
  });

  it('caches the lookup for a minute, so a removed verification takes effect', async () => {
    const users = { 'u-ops': { email: 'ops@vc.example', emailVerifiedAt: '2026-11-01T00:00:00Z' as string | null } };
    const w = world(users);
    await w.auth.authenticate(req);
    await w.auth.authenticate(req);
    expect(w.lookups).toHaveLength(1);
    users['u-ops'].emailVerifiedAt = null;
    w.clock.set('2026-11-30T10:00:30.000Z');
    expect((await w.auth.authenticate(req)).roles).toContain('platform-admin'); // still cached
    w.clock.set('2026-11-30T10:01:01.000Z');
    expect((await w.auth.authenticate(req)).roles).not.toContain('platform-admin');
  });

  it('leaves anonymous, non-session and already-admin principals alone, and is a no-op with no addresses', async () => {
    const w = world({ 'u-ops': { email: 'ops@vc.example', emailVerifiedAt: '2026-11-01T00:00:00Z' } });
    const anon: Principal = { ...session('u-ops'), anonymous: true };
    w.set(anon);
    expect(await w.auth.authenticate(req)).toBe(anon);
    const { session: _s, ...oidc } = session('u-ops');
    w.set(oidc);
    expect(await w.auth.authenticate(req)).toBe(oidc);
    expect(w.lookups).toEqual([]);
    const inner: Authenticator = { authenticate: async () => session('u-ops') };
    expect(platformAdminAuthenticator(inner, { emails: [], users: { getUser: async () => null }, audit: new InMemoryAuditLog(), personalRefs: new InMemoryPersonalRefStore(), tenantId: 't' })).toBe(inner);
  });
});
