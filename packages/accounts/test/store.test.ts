import { afterEach, describe, expect, it } from 'vitest';
import { accountsWorld, NOW, NOW_SEC, profile } from './helpers.js';

type W = Awaited<ReturnType<typeof accountsWorld>>;
let w: W | undefined;
afterEach(async () => {
  await w?.db.close();
  w = undefined;
});

describe('PgAccountsStore.signIn', () => {
  it('creates a user, then finds it again by identity', async () => {
    w = await accountsWorld();
    const a = await w.store.signIn(profile({ email: 'Ada@Example.com' }), NOW);
    expect(a.created).toBe(true);
    expect(a.user).toMatchObject({ email: 'ada@example.com', displayName: 'Ada', emailVerifiedAt: NOW });
    const b = await w.store.signIn(profile({ email: 'changed@example.com' }), NOW);
    expect(b).toEqual({ user: a.user, created: false });
    expect(await w.store.identities(a.user.id)).toEqual([{ userId: a.user.id, provider: 'github', subject: '583231', linkedAt: NOW }]);
  });

  it('links a second provider with the same VERIFIED email to the existing user', async () => {
    w = await accountsWorld();
    const a = await w.store.signIn(profile(), NOW);
    const g = await w.store.signIn(profile({ provider: 'google', subject: 'g-1', email: 'ADA@example.com' }), NOW);
    expect(g).toEqual({ user: a.user, created: false });
    expect((await w.store.identities(a.user.id)).map((i) => i.provider)).toEqual(['github', 'google']);
  });

  it('never links an unverified email to an existing user', async () => {
    w = await accountsWorld();
    const a = await w.store.signIn(profile(), NOW);
    const ms = await w.store.signIn(profile({ provider: 'microsoft', subject: 'ms-1', emailVerified: false }), NOW);
    expect(ms.created).toBe(true);
    expect(ms.user.id).not.toBe(a.user.id);
    expect(ms.user.emailVerifiedAt).toBeUndefined();
    // ...and a verified sign-in does not link to an UNVERIFIED user with that email either.
    const g = await w.store.signIn(profile({ provider: 'google', subject: 'g-1' }), NOW);
    expect(g.user.id).toBe(a.user.id);
    const other = await w.store.signIn(profile({ provider: 'gitlab', subject: 'gl-1', email: 'x@example.com', emailVerified: false }), NOW);
    const verified = await w.store.signIn(profile({ provider: 'google', subject: 'g-2', email: 'x@example.com' }), NOW);
    expect(verified.user.id).not.toBe(other.user.id);
  });

  it('keeps self-managed GitLab identities apart from gitlab.com', async () => {
    w = await accountsWorld();
    const com = await w.store.signIn(profile({ provider: 'gitlab', subject: '42', email: 'a@x.example', emailVerified: false }), NOW);
    const sm = await w.store.signIn(profile({ provider: 'gitlab', subject: '42', email: 'b@x.example', emailVerified: false, host: 'https://gitlab.acme.example' }), NOW);
    expect(sm.user.id).not.toBe(com.user.id);
    expect((await w.store.identities(sm.user.id))[0]!.host).toBe('https://gitlab.acme.example');
  });

  it('rejects malformed profiles', async () => {
    w = await accountsWorld();
    await expect(w.store.signIn(profile({ email: 'not-an-email' }), NOW)).rejects.toMatchObject({ code: 'invalid_input' });
    await expect(w.store.signIn(profile({ subject: '' }), NOW)).rejects.toMatchObject({ code: 'invalid_input' });
  });
});

describe('workspaces and members', () => {
  it('createWorkspace creates the tenant row on the Free plan and an owner membership', async () => {
    w = await accountsWorld();
    const { user } = await w.store.signIn(profile(), NOW);
    const { tenantId } = await w.store.createWorkspace({ name: '  Acme  ', ownerId: user.id, region: 'us' }, NOW);
    expect(tenantId).toMatch(/^t-[0-9a-f]{20}$/);
    expect(await w.tenants.get(tenantId)).toMatchObject({ id: tenantId, name: 'Acme', region: 'us', entitlements: [{ product: 'detect' }], aiProvider: 'disabled' });
    expect(await w.store.members(tenantId)).toEqual([{ tenantId, userId: user.id, role: 'owner', joinedAt: NOW }]);
    expect(await w.store.memberships(user.id)).toEqual([{ tenantId, userId: user.id, role: 'owner', joinedAt: NOW }]);
    await expect(w.store.createWorkspace({ name: ' ', ownerId: user.id, region: 'us' }, NOW)).rejects.toMatchObject({ code: 'invalid_input' });
    await expect(w.store.createWorkspace({ name: 'x', ownerId: user.id, region: 'mars' as 'eu' }, NOW)).rejects.toMatchObject({ code: 'invalid_input' });
  });

  it('memberships are isolated by tenant (RLS)', async () => {
    w = await accountsWorld();
    const a = (await w.store.signIn(profile(), NOW)).user;
    const b = (await w.store.signIn(profile({ subject: '2', email: 'bo@example.com' }), NOW)).user;
    const ta = (await w.store.createWorkspace({ name: 'A', ownerId: a.id, region: 'eu' }, NOW)).tenantId;
    const tb = (await w.store.createWorkspace({ name: 'B', ownerId: b.id, region: 'eu' }, NOW)).tenantId;
    const seen = await w.db.withTenant(ta, (sql) => sql.query<{ tenant_id: string }>(`SELECT tenant_id FROM memberships`));
    expect(seen.rows.map((r) => r.tenant_id)).toEqual([ta]);
    expect((await w.store.memberships(a.id)).map((m) => m.tenantId)).toEqual([ta]);
    expect((await w.store.members(tb)).map((m) => m.userId)).toEqual([b.id]);
    // No tenant and no user key: nothing.
    expect((await w.db.withPublic((sql) => sql.query(`SELECT 1 FROM memberships`))).rows).toEqual([]);
    expect((await w.db.withPublic((sql) => sql.query(`SELECT 1 FROM invites`))).rows).toEqual([]);
  });

  it('a role change revokes the member’s sessions in that workspace only', async () => {
    w = await accountsWorld();
    const owner = (await w.store.signIn(profile(), NOW)).user;
    const bob = (await w.store.signIn(profile({ subject: '2', email: 'bo@example.com' }), NOW)).user;
    const t1 = (await w.store.createWorkspace({ name: 'A', ownerId: owner.id, region: 'eu' }, NOW)).tenantId;
    const t2 = (await w.store.createWorkspace({ name: 'B', ownerId: bob.id, region: 'eu' }, NOW)).tenantId;
    const { invite, token } = await w.store.issueInvite({ tenantId: t1, email: 'bo@example.com', role: 'admin', invitedBy: owner.id, createdAt: NOW, expiresAt: '2026-12-06T10:00:00.000Z' });
    await w.store.acceptInvite(invite.id, bob.id, NOW, token);
    const s1 = await w.issuer.issue({ sub: bob.id, tenantId: t1, role: 'admin' }, NOW_SEC);
    const s2 = await w.issuer.issue({ sub: bob.id, tenantId: t2, role: 'owner' }, NOW_SEC);
    expect(await w.issuer.verify(s1, NOW_SEC + 1)).not.toBeNull();

    await w.store.setRole(t1, bob.id, 'viewer');
    expect(await w.issuer.verify(s1, NOW_SEC + 1)).toBeNull();
    expect(await w.issuer.verify(s2, NOW_SEC + 1)).not.toBeNull();
    expect((await w.store.members(t1)).find((m) => m.userId === bob.id)!.role).toBe('viewer');

    const s3 = await w.issuer.issue({ sub: bob.id, tenantId: t1, role: 'viewer' }, NOW_SEC);
    await w.store.removeMember(t1, bob.id);
    expect(await w.issuer.verify(s3, NOW_SEC + 1)).toBeNull();
    await expect(w.store.setRole(t1, bob.id, 'admin')).rejects.toMatchObject({ code: 'not_member' });
  });

  it('a workspace keeps at least one owner', async () => {
    w = await accountsWorld();
    const owner = (await w.store.signIn(profile(), NOW)).user;
    const t = (await w.store.createWorkspace({ name: 'A', ownerId: owner.id, region: 'eu' }, NOW)).tenantId;
    await expect(w.store.setRole(t, owner.id, 'admin')).rejects.toMatchObject({ code: 'last_owner' });
    await expect(w.store.removeMember(t, owner.id)).rejects.toMatchObject({ code: 'last_owner' });
  });
});

describe('invites', () => {
  async function setup() {
    w = await accountsWorld();
    const owner = (await w.store.signIn(profile(), NOW)).user;
    const tenantId = (await w.store.createWorkspace({ name: 'A', ownerId: owner.id, region: 'eu' }, NOW)).tenantId;
    const base = { tenantId, email: 'Carol@Example.com', role: 'member' as const, invitedBy: owner.id, createdAt: NOW, expiresAt: '2026-12-06T10:00:00.000Z' };
    return { w, owner, tenantId, base };
  }

  it('the invited (verified) address accepts without the token; the email is dropped after acceptance', async () => {
    const { w, tenantId, base } = await setup();
    const { invite } = await w.store.issueInvite(base);
    expect(invite.email).toBe('carol@example.com');
    const carol = (await w.store.signIn(profile({ provider: 'google', subject: 'c', email: 'carol@example.com' }), NOW)).user;
    const m = await w.store.acceptInvite(invite.id, carol.id, NOW);
    expect(m).toEqual({ tenantId, userId: carol.id, role: 'member', joinedAt: NOW });
    const stored = (await w.store.invites(tenantId))[0]!;
    expect(stored).toMatchObject({ acceptedAt: NOW, email: '' });
    await expect(w.store.acceptInvite(invite.id, carol.id, NOW)).rejects.toMatchObject({ code: 'invite_invalid' });
  });

  it('a different email may accept only with the invite token', async () => {
    const { w, tenantId, base } = await setup();
    const { invite, token } = await w.store.issueInvite(base);
    const dave = (await w.store.signIn(profile({ provider: 'gitlab', subject: 'd', email: 'dave@example.com' }), NOW)).user;
    await expect(w.store.acceptInvite(invite.id, dave.id, NOW)).rejects.toMatchObject({ code: 'invite_email_mismatch' });
    await expect(w.store.acceptInvite(invite.id, dave.id, NOW, 'wrong-token')).rejects.toMatchObject({ code: 'invite_email_mismatch' });
    expect((await w.store.acceptInvite(invite.id, dave.id, NOW, token)).tenantId).toBe(tenantId);
  });

  it('an unverified account with the invited address still needs the token', async () => {
    const { w, base } = await setup();
    const { invite } = await w.store.issueInvite(base);
    const fake = (await w.store.signIn(profile({ provider: 'microsoft', subject: 'm', email: 'carol@example.com', emailVerified: false }), NOW)).user;
    await expect(w.store.acceptInvite(invite.id, fake.id, NOW)).rejects.toMatchObject({ code: 'invite_email_mismatch' });
  });

  it('expired invites cannot be accepted, and tokens are stored hashed', async () => {
    const { w, base } = await setup();
    const { invite, token } = await w.store.issueInvite(base);
    const carol = (await w.store.signIn(profile({ provider: 'google', subject: 'c', email: 'carol@example.com' }), NOW)).user;
    await expect(w.store.acceptInvite(invite.id, carol.id, '2026-12-07T00:00:00.000Z', token)).rejects.toMatchObject({ code: 'invite_invalid' });
    const dump = JSON.stringify((await w.db.admin((sql) => sql.query(`SELECT * FROM invites`))).rows);
    expect(dump).not.toContain(token);
    expect(await w.store.getInvite('inv_unknown')).toBeNull();
  });

  it('createInvite (contract) works without a token: same verified email only', async () => {
    const { w, base } = await setup();
    const invite = await w.store.createInvite(base);
    const dave = (await w.store.signIn(profile({ provider: 'gitlab', subject: 'd', email: 'dave@example.com' }), NOW)).user;
    await expect(w.store.acceptInvite(invite.id, dave.id, NOW, 'anything')).rejects.toMatchObject({ code: 'invite_email_mismatch' });
  });
});

describe('eraseUser (GDPR)', () => {
  it('removes identities, memberships, invites and sessions and anonymises the user row', async () => {
    w = await accountsWorld();
    const owner = (await w.store.signIn(profile(), NOW)).user;
    const t = (await w.store.createWorkspace({ name: 'A', ownerId: owner.id, region: 'eu' }, NOW)).tenantId;
    const carol = (await w.store.signIn(profile({ provider: 'google', subject: 'c', email: 'carol@example.com' }), NOW)).user;
    const inv = await w.store.issueInvite({ tenantId: t, email: 'carol@example.com', role: 'member', invitedBy: owner.id, createdAt: NOW, expiresAt: '2026-12-06T10:00:00.000Z' });
    await w.store.acceptInvite(inv.invite.id, carol.id, NOW);
    await w.store.issueInvite({ tenantId: t, email: 'carol@example.com', role: 'admin', invitedBy: owner.id, createdAt: NOW, expiresAt: '2026-12-06T10:00:00.000Z' });
    const session = await w.issuer.issue({ sub: carol.id, tenantId: t, role: 'member' }, NOW_SEC);

    await w.store.eraseUser(carol.id);

    expect(await w.store.getUser(carol.id)).toEqual({ id: carol.id, email: `erased+${carol.id}@invalid`, displayName: 'Erased user', createdAt: NOW });
    expect(await w.store.identities(carol.id)).toEqual([]);
    expect(await w.store.memberships(carol.id)).toEqual([]);
    expect(await w.store.invites(t)).toEqual([]);
    expect(await w.issuer.verify(session, NOW_SEC + 1)).toBeNull();
    const dump = JSON.stringify(await w.db.admin(async (sql) => [
      (await sql.query(`SELECT * FROM users`)).rows,
      (await sql.query(`SELECT * FROM identities`)).rows,
      (await sql.query(`SELECT * FROM invites`)).rows,
      (await sql.query(`SELECT * FROM sessions`)).rows,
    ]));
    expect(dump).not.toContain('carol');
    // Signing in again with the erased identity starts a fresh account.
    const again = await w.store.signIn(profile({ provider: 'google', subject: 'c', email: 'carol@example.com' }), NOW);
    expect(again.created).toBe(true);
    expect(again.user.id).not.toBe(carol.id);
    // The owner is untouched.
    expect((await w.store.members(t)).map((m) => m.userId)).toEqual([owner.id]);
  });
});
