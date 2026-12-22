/**
 * Sign-in through the Git host only. Existing users (Google or e-mail) keep their account when they sign in with
 * GitHub using the same VERIFIED address; invites go to any address GitHub verified.
 */
import { afterEach, describe, expect, it } from 'vitest';
import { accountsWorld, NOW, profile } from './helpers.js';

type W = Awaited<ReturnType<typeof accountsWorld>>;
let w: W | undefined;
afterEach(async () => {
  await w?.db.close();
  w = undefined;
});

const LATER = '2026-12-03T10:00:00.000Z';

describe('existing accounts are not locked out', () => {
  it.each(['google', 'email'] as const)('a %s account is linked when GitHub verifies the same primary address', async (provider) => {
    w = await accountsWorld();
    const old = await w.store.signIn(profile({ provider, subject: `${provider}-1`, email: 'ada@example.com' }), NOW);
    const gh = await w.store.signIn(profile({ email: 'Ada@Example.com', login: 'octo-ada' }), LATER);
    expect(gh).toEqual({ user: old.user, created: false });
    expect((await w.store.identities(old.user.id)).map((i) => i.provider).sort()).toEqual(['github', provider].sort());
  });

  it('an address GitHub has not verified never links to the existing account', async () => {
    w = await accountsWorld();
    const old = await w.store.signIn(profile({ provider: 'google', subject: 'g-1' }), NOW);
    const gh = await w.store.signIn(profile({ emailVerified: false, verifiedEmails: [] }), LATER);
    expect(gh.created).toBe(true);
    expect(gh.user.id).not.toBe(old.user.id);
  });

  it('keeps the GitHub login and account age on the identity, refreshed at each sign-in', async () => {
    w = await accountsWorld();
    const u = (await w.store.signIn(profile({ login: 'octo-ada', accountCreatedAt: '2011-01-25T18:44:36Z' }), NOW)).user;
    expect(await w.store.hostAccount(u.id)).toEqual({ login: 'octo-ada', accountCreatedAt: '2011-01-25T18:44:36.000Z' });
    await w.store.signIn(profile({ login: 'ada-renamed', accountCreatedAt: '2011-01-25T18:44:36Z' }), LATER);
    expect((await w.store.hostAccount(u.id))?.login).toBe('ada-renamed');
    expect(await w.store.hostAccount(u.id, 'gitlab')).toBeNull();
  });
});

describe('invites accepted by a GitHub account whose verified addresses include the invited one', () => {
  async function setup() {
    w = await accountsWorld();
    const owner = (await w.store.signIn(profile({ subject: 'owner', email: 'owner@example.com' }), NOW)).user;
    const tenantId = (await w.store.createWorkspace({ name: 'A', ownerId: owner.id, region: 'eu' }, NOW)).tenantId;
    const { invite } = await w.store.issueInvite({ tenantId, email: 'carol@work.example', role: 'member', invitedBy: owner.id, createdAt: NOW, expiresAt: '2026-12-06T10:00:00.000Z' });
    return { w, tenantId, invite };
  }

  it('a secondary verified address accepts without the token', async () => {
    const { w, tenantId, invite } = await setup();
    const carol = (await w.store.signIn(profile({ subject: 'c', email: 'carol@home.example', verifiedEmails: ['carol@home.example', 'Carol@Work.example'] }), NOW)).user;
    expect((await w.store.acceptInvite(invite.id, carol.id, NOW)).tenantId).toBe(tenantId);
    const dump = JSON.stringify((await w.db.admin((sql) => sql.query(`SELECT * FROM identities`))).rows);
    expect(dump).not.toContain('work.example'); // hashes only
  });

  it('an address GitHub lists but has not verified does not count', async () => {
    const { w, invite } = await setup();
    // verifiedEmails is what the provider verified; the unverified address is simply absent from it.
    const carol = (await w.store.signIn(profile({ subject: 'c', email: 'carol@home.example', verifiedEmails: ['carol@home.example'] }), NOW)).user;
    await expect(w.store.acceptInvite(invite.id, carol.id, NOW)).rejects.toMatchObject({ code: 'invite_email_mismatch' });
  });
});
