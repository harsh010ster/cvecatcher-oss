import { afterEach, describe, expect, it } from 'vitest';
import { renderEmail } from '@cvecatcher/notify';
import { startAuthWorld, type AuthWorld } from './auth-world.js';

let w: AuthWorld | undefined;
afterEach(async () => {
  await w?.close();
  w = undefined;
});

/** Owner (GitHub, ada@example.com) with a workspace, signed in by cookie. */
async function owner(world: AuthWorld) {
  const { cookie } = await world.signIn('github');
  const me = await world.me(cookie);
  return { cookie, csrf: me.csrf, tenantId: me.json.session.tenantId as string, userId: me.json.user.id as string };
}

/** A second person signed in with Google under `email` (verified). */
async function person(world: AuthWorld, sub: string, email: string) {
  world.oauth.overrides.set('GET https://openidconnect.googleapis.com/v1/userinfo', { sub, email, email_verified: true, name: sub });
  const { cookie } = await world.signIn('google');
  const me = await world.me(cookie);
  return { cookie, csrf: me.csrf, userId: me.json.user.id as string, ownTenant: me.json.session.tenantId as string };
}

async function invite(world: AuthWorld, o: Awaited<ReturnType<typeof owner>>, email: string, role = 'member') {
  const r = await world.call('POST', `/v1/workspaces/${o.tenantId}/invites`, { cookie: o.cookie, headers: o.csrf, body: { email, role } });
  expect(r.status).toBe(201);
  const url = new URL(r.json.inviteUrl as string);
  return { id: r.json.invite.id as string, token: url.searchParams.get('token')!, res: r };
}

/** Accept an invite and switch the person's session into the workspace. Returns the new cookie. */
async function join(world: AuthWorld, p: Awaited<ReturnType<typeof person>>, tenantId: string, inviteId: string, token?: string) {
  const a = await world.call('POST', `/v1/invites/${inviteId}/accept`, { cookie: p.cookie, headers: p.csrf, body: token ? { token } : {} });
  expect(a.status).toBe(200);
  const s = await world.call('POST', `/v1/workspaces/${tenantId}/switch`, { cookie: p.cookie, headers: p.csrf });
  expect(s.status).toBe(200);
  const cookie = s.setCookie('__Host-vc_session')!;
  return { cookie, csrf: { 'x-csrf-token': s.json.csrfToken as string } };
}

describe('workspaces', () => {
  it('create and switch', async () => {
    w = await startAuthWorld();
    const o = await owner(w);
    const created = await w.call('POST', '/v1/workspaces', { cookie: o.cookie, headers: o.csrf, body: { name: 'Side project', region: 'us' } });
    expect(created.status).toBe(201);
    const second = created.json.tenantId as string;
    expect(created.json.role).toBe('owner');
    expect((await w.tenants.get(second))).toMatchObject({ name: 'Side project', region: 'us' });
    const newCookie = created.setCookie('__Host-vc_session')!;
    const me = await w.me(newCookie);
    expect(me.json.session.tenantId).toBe(second);
    const ws = me.json.workspaces as { tenantId: string; current: boolean }[];
    expect(ws.filter((x) => x.current).map((x) => x.tenantId)).toEqual([second]);
    expect(ws.map((x) => x.tenantId).sort()).toEqual([o.tenantId, second].sort());
    // The previous session was replaced.
    expect((await w.call('GET', '/v1/me', { cookie: o.cookie })).status).toBe(401);
    // Back to the first.
    const back = await w.call('POST', `/v1/workspaces/${o.tenantId}/switch`, { cookie: newCookie, headers: me.csrf });
    expect(back.json).toMatchObject({ tenantId: o.tenantId, role: 'owner' });
    // Not a member: 404.
    const stranger = await person(w, 'stranger', 'stranger@example.com');
    expect((await w.call('POST', `/v1/workspaces/${o.tenantId}/switch`, { cookie: stranger.cookie, headers: stranger.csrf })).json.details.code).toBe('not_member');
    expect((await w.call('POST', '/v1/workspaces', { cookie: stranger.cookie, headers: stranger.csrf, body: { name: '' } })).status).toBe(400);
  });

  it('path workspace must be the session workspace', async () => {
    w = await startAuthWorld();
    const o = await owner(w);
    const p = await person(w, 'carol', 'carol@example.com');
    const r = await w.call('GET', `/v1/workspaces/${o.tenantId}/members`, { cookie: p.cookie });
    expect(r.status).toBe(403);
    expect(r.json.details.code).toBe('workspace_mismatch');
  });
});

describe('invites', () => {
  it('invited verified address accepts without the token; the invite email is sent through the Mailer', async () => {
    w = await startAuthWorld();
    const o = await owner(w);
    const inv = await invite(w, o, 'carol@example.com', 'admin');
    expect(inv.res.json).toMatchObject({ invite: { email: 'carol@example.com', role: 'admin' }, emailed: true });
    const mail = w.mailer.sent.find((m) => m.template === 'invite')!;
    expect(mail).toMatchObject({ to: { email: 'carol@example.com' }, data: { role: 'admin', workspaceName: expect.stringContaining('workspace') }, idempotencyKey: `invite:${inv.id}` });
    expect(String(mail.data['url'])).toBe(inv.res.json.inviteUrl);
    // The real template accepts what the route sends (it once lacked inviterName: every invite answered 500).
    const rendered = renderEmail('invite', mail.data, { productName: 'cvecatcher', sender: { companyName: 'cvecatcher' } } as Parameters<typeof renderEmail>[2]);
    expect(rendered.subject).toContain('invited you to');

    const pending = await w.call('GET', `/v1/workspaces/${o.tenantId}/invites`, { cookie: o.cookie });
    expect(pending.json.invites.map((i: { id: string }) => i.id)).toEqual([inv.id]);

    const carol = await person(w, 'carol', 'carol@example.com');
    const joined = await join(w, carol, o.tenantId, inv.id);
    expect((await w.me(joined.cookie)).json.session).toEqual({ tenantId: o.tenantId, role: 'admin' });
    expect((await w.call('GET', `/v1/workspaces/${o.tenantId}/invites`, { cookie: o.cookie })).json.invites).toEqual([]);
  });

  it('a failing mailer does not fail the invite: 201, emailed false, the link to copy', async () => {
    w = await startAuthWorld();
    const o = await owner(w);
    const send = w.mailer.send.bind(w.mailer);
    w.mailer.send = async (m) => {
      if (m.template === 'invite') throw new Error('provider down');
      return send(m);
    };
    const inv = await invite(w, o, 'dave@example.com');
    expect(inv.res.status).toBe(201);
    expect(inv.res.json).toMatchObject({ invite: { email: 'dave@example.com' }, emailed: false });
    expect(String(inv.res.json.inviteUrl)).toContain('/invite/');
  });

  it('a different email may accept only with the invite token', async () => {
    w = await startAuthWorld();
    const o = await owner(w);
    const inv = await invite(w, o, 'carol@example.com');
    const dave = await person(w, 'dave', 'dave@example.com');
    const without = await w.call('POST', `/v1/invites/${inv.id}/accept`, { cookie: dave.cookie, headers: dave.csrf, body: {} });
    expect(without.status).toBe(403);
    expect(without.json.details.code).toBe('invite_email_mismatch');
    const wrong = await w.call('POST', `/v1/invites/${inv.id}/accept`, { cookie: dave.cookie, headers: dave.csrf, body: { token: 'nope' } });
    expect(wrong.json.details.code).toBe('invite_email_mismatch');
    const ok = await w.call('POST', `/v1/invites/${inv.id}/accept`, { cookie: dave.cookie, headers: dave.csrf, body: { token: inv.token } });
    expect(ok.status).toBe(200);
    expect(ok.json.membership).toMatchObject({ tenantId: o.tenantId, role: 'member' });
    const again = await w.call('POST', `/v1/invites/${inv.id}/accept`, { cookie: dave.cookie, headers: dave.csrf, body: { token: inv.token } });
    expect(again.status).toBe(410);
  });

  it('the inviter opening their own invite link: 409 already_member, and the invite stays for the invited person', async () => {
    w = await startAuthWorld();
    const o = await owner(w);
    const inv = await invite(w, o, 'erin@example.com');
    const self = await w.call('POST', `/v1/invites/${inv.id}/accept`, { cookie: o.cookie, headers: o.csrf, body: { token: inv.token } });
    expect(self.status).toBe(409);
    expect(self.json.details).toMatchObject({ code: 'already_member' });
    const pending = await w.call('GET', `/v1/workspaces/${o.tenantId}/invites`, { cookie: o.cookie });
    expect(pending.json.invites.map((i: { id: string }) => i.id)).toEqual([inv.id]);
  });

  it('respects limits and who may invite whom', async () => {
    w = await startAuthWorld();
    const o = await owner(w);
    w.limitGuard.usage.set(`${o.tenantId}|members`, 3); // at the limit of 3 members
    const r = await w.call('POST', `/v1/workspaces/${o.tenantId}/invites`, { cookie: o.cookie, headers: o.csrf, body: { email: 'x@example.com' } });
    expect(r.status).toBe(409); // same status as repos
    expect(r.json.details).toMatchObject({ code: 'limit_reached', resource: 'members' });
    w.limitGuard.usage.set(`${o.tenantId}|members`, 0);

    const adminInv = await invite(w, o, 'carol@example.com', 'admin');
    const carol = await person(w, 'carol', 'carol@example.com');
    const c = await join(w, carol, o.tenantId, adminInv.id);
    // Admins cannot invite owners.
    const ownerInvite = await w.call('POST', `/v1/workspaces/${o.tenantId}/invites`, { cookie: c.cookie, headers: c.csrf, body: { email: 'boss@example.com', role: 'owner' } });
    expect(ownerInvite.status).toBe(403);
    expect((await w.call('POST', `/v1/workspaces/${o.tenantId}/invites`, { cookie: c.cookie, headers: c.csrf, body: { email: 'bad', role: 'member' } })).json.details.code).toBe('invalid_input');
  });

  it('works without a Mailer: the inviter gets the link', async () => {
    w = await startAuthWorld({ mailer: false });
    const o = await owner(w);
    const inv = await invite(w, o, 'carol@example.com');
    expect(inv.res.json.emailed).toBe(false);
    expect(inv.res.json.inviteUrl).toMatch(/^https:\/\/app\.cvecatcher\.example\/invite\/inv_[0-9a-f]+\?token=/);
  });
});

describe('members', () => {
  async function team() {
    w = await startAuthWorld();
    const o = await owner(w);
    const carolInv = await invite(w, o, 'carol@example.com', 'admin');
    const daveInv = await invite(w, o, 'dave@example.com', 'member');
    const carol = await join(w, await person(w, 'carol', 'carol@example.com'), o.tenantId, carolInv.id);
    const daveP = await person(w, 'dave', 'dave@example.com');
    const dave = await join(w, daveP, o.tenantId, daveInv.id);
    return { w, o, carol, dave, daveId: daveP.userId };
  }

  it('lists members with pagination; emails only for owners and admins', async () => {
    const { w, o, dave } = await team();
    const page1 = await w.call('GET', `/v1/workspaces/${o.tenantId}/members?limit=2`, { cookie: o.cookie });
    expect(page1.json.members).toHaveLength(2);
    expect(page1.json).toMatchObject({ total: 3, nextCursor: '2' });
    const page2 = await w.call('GET', `/v1/workspaces/${o.tenantId}/members?limit=2&cursor=2`, { cookie: o.cookie });
    expect(page2.json).toMatchObject({ nextCursor: null });
    expect(page2.json.members).toHaveLength(1);
    const all = [...page1.json.members, ...page2.json.members] as Record<string, unknown>[];
    expect(new Set(all.map((m) => m['userId'])).size).toBe(3);
    expect(all.find((m) => m['role'] === 'owner')).toMatchObject({ email: 'ada@example.com', displayName: 'Ada Octo' });
    expect(all.map((m) => m['email']).sort()).toEqual(['ada@example.com', 'carol@example.com', 'dave@example.com']);
    // A member (team-owner role) can read the member list but not emails.
    const asMember = await w.call('GET', `/v1/workspaces/${o.tenantId}/members`, { cookie: dave.cookie });
    expect(asMember.status).toBe(200);
    expect(asMember.json.members.every((m: Record<string, unknown>) => !('email' in m))).toBe(true);
    expect((await w.call('GET', `/v1/workspaces/${o.tenantId}/members?limit=0`, { cookie: o.cookie })).status).toBe(400);
  });

  it('a role change revokes the member’s sessions immediately', async () => {
    const { w, o, dave, daveId } = await team();
    expect((await w.call('GET', '/v1/me', { cookie: dave.cookie })).status).toBe(200);
    const r = await w.call('PUT', `/v1/workspaces/${o.tenantId}/members/${daveId}`, { cookie: o.cookie, headers: o.csrf, body: { role: 'viewer' } });
    expect(r.status).toBe(200);
    expect(r.json).toMatchObject({ role: 'viewer', sessionsRevoked: true });
    expect((await w.call('GET', '/v1/me', { cookie: dave.cookie })).status).toBe(401);
    // The audit trail of the workspace records it, with pseudonymous actors only.
    const events = (w.base.audit.events.get(o.tenantId) ?? []).filter((e) => e.action === 'workspace.member_role_changed');
    expect(events).toHaveLength(1);
    expect(events[0]!.data).toMatchObject({ from: 'member', to: 'viewer' });
    expect(JSON.stringify([...w.base.audit.events.values()])).not.toMatch(/@example\.com/);
  });

  it('admins cannot touch owners; members cannot change roles; the last owner stays', async () => {
    const { w, o, carol, dave, daveId } = await team();
    expect((await w.call('PUT', `/v1/workspaces/${o.tenantId}/members/${o.userId}`, { cookie: carol.cookie, headers: carol.csrf, body: { role: 'member' } })).status).toBe(403);
    expect((await w.call('PUT', `/v1/workspaces/${o.tenantId}/members/${daveId}`, { cookie: carol.cookie, headers: carol.csrf, body: { role: 'owner' } })).status).toBe(403);
    expect((await w.call('PUT', `/v1/workspaces/${o.tenantId}/members/${daveId}`, { cookie: dave.cookie, headers: dave.csrf, body: { role: 'admin' } })).status).toBe(403);
    expect((await w.call('DELETE', `/v1/workspaces/${o.tenantId}/members/${o.userId}`, { cookie: carol.cookie, headers: carol.csrf })).status).toBe(403);
    const last = await w.call('PUT', `/v1/workspaces/${o.tenantId}/members/${o.userId}`, { cookie: o.cookie, headers: o.csrf, body: { role: 'admin' } });
    expect(last.status).toBe(409);
    expect(last.json.details.code).toBe('last_owner');
    expect((await w.call('PUT', `/v1/workspaces/${o.tenantId}/members/${daveId}`, { cookie: o.cookie, headers: o.csrf, body: { role: 'god' } })).status).toBe(400);
  });

  it('remove a member (sessions revoked) and leave a workspace', async () => {
    const { w, o, carol, dave, daveId } = await team();
    const rm = await w.call('DELETE', `/v1/workspaces/${o.tenantId}/members/${daveId}`, { cookie: carol.cookie, headers: carol.csrf });
    expect(rm.status).toBe(200);
    expect((await w.call('GET', '/v1/me', { cookie: dave.cookie })).status).toBe(401);
    const carolMe = await w.me(carol.cookie);
    const leave = await w.call('DELETE', `/v1/workspaces/${o.tenantId}/members/${carolMe.json.user.id}`, { cookie: carol.cookie, headers: carol.csrf });
    expect(leave.status).toBe(200);
    expect((await w.call('GET', `/v1/workspaces/${o.tenantId}/members`, { cookie: o.cookie })).json.members.map((m: { role: string }) => m.role)).toEqual(['owner']);
    expect((await w.call('DELETE', `/v1/workspaces/${o.tenantId}/members/usr_nobody`, { cookie: o.cookie, headers: o.csrf })).status).toBe(404);
  });
});
