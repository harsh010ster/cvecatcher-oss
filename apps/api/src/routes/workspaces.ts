/**
 * WP-89 workspace routes (hosted product). All need a signed-in person (a session principal). Routes under
 * /v1/workspaces/:id act on the workspace of the current session only; switch first to act on another.
 *
 *   POST   /v1/workspaces                          { name, region? } -> 201, creates a workspace (you are owner) and switches to it
 *   POST   /v1/workspaces/:id/switch               new session in that workspace (cookie, or tokens for bearer clients)
 *   GET    /v1/workspaces/:id/members              ?limit=50&cursor=  members (emails only for owners/admins); personRef is the
 *                                                  member's personal_refs id (what assignments and teams store)
 *   PUT    /v1/workspaces/:id/members/:userId      { role }  owners/admins; only owners touch the owner role
 *   DELETE /v1/workspaces/:id/members/:userId      owners/admins, or yourself (leave)
 *   GET    /v1/workspaces/:id/invites              owners/admins: pending invites
 *   POST   /v1/workspaces/:id/invites              { email, role } -> 201 { invite, inviteUrl }; emails the link when a Mailer is set
 *   POST   /v1/invites/:id/accept                  { token? }  the token from the invite link; not needed when your verified email was invited
 *                                                  (or any address GitHub verified for you)
 *   GET    /v1/invites/:id?token=                  public: { email, role, expiresAt } for the invite page (the token is the credential)
 *
 * PATCH for member roles is served as PUT: the router's Method type has no PATCH (see the PR's out-of-scope notes).
 * Role changes and removals revoke the person's sessions in that workspace (PgAccountsStore + session store).
 */
import type { Invite, TenantId, WorkspaceRole } from '@cvecatcher/contracts';
import { HttpError, intParam, readJson, requireRecord } from '../http.js';
import type { RequestContext, Route } from '../router.js';
import { auditWorkspace, mapErrors, nowSec, parseRegion, requireSession, sessionCookie, startSessionIn, type WorkspaceRouteOptions } from '../auth/hosted.js';
import { canAssignRole, canManageMembers } from '../auth/roles.js';
import { appUrl } from '../auth/return-url.js';
import { PUBLIC_ROUTE_PERMISSION, sessionExternalId, type PublicRoute } from '../auth/session-auth.js';

/** Every route here acts on principal.session.tenantId (for SessionAuthenticator sessionScopedRoutes). */
export const WORKSPACE_SESSION_ROUTES: readonly PublicRoute[] = [
  { method: 'POST', path: '/v1/workspaces' },
  { method: 'POST', path: '/v1/workspaces/:id/switch' },
  { method: 'GET', path: '/v1/workspaces/:id/members' },
  { method: 'PUT', path: '/v1/workspaces/:id/members/:userId' },
  { method: 'DELETE', path: '/v1/workspaces/:id/members/:userId' },
  { method: 'GET', path: '/v1/workspaces/:id/invites' },
  { method: 'POST', path: '/v1/workspaces/:id/invites' },
  { method: 'POST', path: '/v1/invites/:id/accept' },
];

/** The invite page reads the invited address before sign-in (SessionAuthenticator publicRoutes). */
export const INVITE_PUBLIC_ROUTES: readonly PublicRoute[] = [{ method: 'GET', path: '/v1/invites/:id' }];

const ROLES: readonly WorkspaceRole[] = ['owner', 'admin', 'member', 'viewer'];
const DAY_MS = 86_400_000;

function parseRole(v: unknown): WorkspaceRole {
  if (typeof v !== 'string' || !(ROLES as readonly string[]).includes(v)) throw new HttpError(400, `role must be one of ${ROLES.join(', ')}`, { code: 'invalid_input' });
  return v as WorkspaceRole;
}

/** The session's workspace must be the one in the path. */
function inWorkspace(ctx: RequestContext): { userId: string; tenantId: TenantId; role: WorkspaceRole; sessionId: string; viaCookie: boolean } {
  const s = requireSession(ctx);
  if (ctx.params['id'] !== s.tenantId) throw new HttpError(403, 'switch to this workspace first', { code: 'workspace_mismatch' });
  return s;
}

function requireManager(role: WorkspaceRole): void {
  if (!canManageMembers(role)) throw new HttpError(403, 'only owners and admins manage members', { code: 'forbidden' });
}

function publicInvite(i: Invite) {
  return { id: i.id, email: i.email || null, role: i.role, createdAt: i.createdAt, expiresAt: i.expiresAt, ...(i.acceptedAt ? { acceptedAt: i.acceptedAt } : {}) };
}

export function workspaceRoutes(opts: WorkspaceRouteOptions): Route[] {
  const inviteTtlMs = (opts.inviteTtlDays ?? 7) * DAY_MS;

  /** Session in another workspace: cookie for the web app, tokens in the body for bearer (API) clients. */
  async function switchTo(ctx: RequestContext, userId: string, tenantId: TenantId, previous: { sessionId: string; viaCookie: boolean }): Promise<{ body: Record<string, unknown>; headers: Record<string, string> }> {
    const { started, role } = await startSessionIn(opts, ctx, userId, tenantId);
    const t = nowSec(ctx);
    await opts.sessions.revoke(previous.sessionId, t);
    const body = { tenantId, role, expiresAt: new Date(started.expiresAt * 1000).toISOString(), csrfToken: opts.sessions.csrfToken(started.sessionId) };
    if (previous.viaCookie) return { body, headers: { 'Set-Cookie': sessionCookie(started, t) } };
    return { body: { ...body, token: started.token, refreshToken: started.refreshToken }, headers: {} };
  }

  return [
    {
      method: 'POST',
      path: '/v1/workspaces',
      permission: 'workspace.read',
      async handler(ctx) {
        const s = requireSession(ctx);
        const b = requireRecord(await readJson(ctx.req, 4096));
        const name = b['name'];
        if (typeof name !== 'string' || !name.trim() || name.length > 200) throw new HttpError(400, 'name must be a non-empty string (max 200)', { code: 'invalid_input' });
        const region = parseRegion(b['region'], ctx.deps.region);
        const { tenantId } = await mapErrors(() => opts.accounts.createWorkspace({ name, ownerId: s.userId, region }, ctx.now()));
        await auditWorkspace(ctx, opts, tenantId, s.userId, 'workspace.created', { type: 'workspace', id: tenantId }, { region });
        const sw = await mapErrors(() => switchTo(ctx, s.userId, tenantId, s));
        return { status: 201, json: sw.body, headers: sw.headers };
      },
    },
    {
      method: 'POST',
      path: '/v1/workspaces/:id/switch',
      permission: 'workspace.read',
      async handler(ctx) {
        const s = requireSession(ctx);
        const tenantId = ctx.params['id']!;
        const sw = await mapErrors(() => switchTo(ctx, s.userId, tenantId, s));
        await auditWorkspace(ctx, opts, tenantId, s.userId, 'workspace.switched', { type: 'workspace', id: tenantId });
        return { json: sw.body, headers: sw.headers };
      },
    },
    {
      method: 'GET',
      path: '/v1/workspaces/:id/members',
      permission: 'teams.read',
      async handler(ctx) {
        const s = inWorkspace(ctx);
        const limit = intParam(ctx.url, 'limit', 50, 1, 200);
        const offset = intParam(ctx.url, 'cursor', 0, 0, 1_000_000);
        const all = await opts.accounts.members(s.tenantId);
        const page = all.slice(offset, offset + limit);
        const showEmail = canManageMembers(s.role);
        const members = await Promise.all(
          page.map(async (m) => {
            const u = await opts.accounts.getUser(m.userId);
            const personRef = await opts.personalRefs.ref(s.tenantId, 'email', sessionExternalId(m.userId));
            return { userId: m.userId, personRef, role: m.role, joinedAt: m.joinedAt, displayName: u?.displayName ?? null, ...(showEmail ? { email: u?.email ?? null } : {}) };
          }),
        );
        return { json: { members, total: all.length, nextCursor: offset + limit < all.length ? String(offset + limit) : null } };
      },
    },
    {
      method: 'PUT',
      path: '/v1/workspaces/:id/members/:userId',
      permission: 'teams.write',
      async handler(ctx) {
        const s = inWorkspace(ctx);
        requireManager(s.role);
        const userId = ctx.params['userId']!;
        const role = parseRole(requireRecord(await readJson(ctx.req, 4096))['role']);
        const current = await opts.accounts.membership(s.tenantId, userId);
        if (!current) throw new HttpError(404, 'not a member of this workspace', { code: 'not_member' });
        if (!canAssignRole(s.role, current.role) || !canAssignRole(s.role, role)) throw new HttpError(403, 'only owners change the owner role', { code: 'forbidden' });
        await mapErrors(() => opts.accounts.setRole(s.tenantId, userId, role));
        await auditWorkspace(ctx, opts, s.tenantId, s.userId, 'workspace.member_role_changed', { type: 'user', id: userId }, { from: current.role, to: role });
        return { json: { tenantId: s.tenantId, userId, role, sessionsRevoked: current.role !== role } };
      },
    },
    {
      method: 'DELETE',
      path: '/v1/workspaces/:id/members/:userId',
      permission: 'teams.read',
      async handler(ctx) {
        const s = inWorkspace(ctx);
        const userId = ctx.params['userId']!;
        const self = userId === s.userId;
        if (!self) requireManager(s.role);
        const current = await opts.accounts.membership(s.tenantId, userId);
        if (!current) throw new HttpError(404, 'not a member of this workspace', { code: 'not_member' });
        if (!self && !canAssignRole(s.role, current.role)) throw new HttpError(403, 'only owners remove owners', { code: 'forbidden' });
        await mapErrors(() => opts.accounts.removeMember(s.tenantId, userId));
        // A person who leaves is taken out of the workspace's teams too.
        const teamsLeft = ctx.deps.teamMembers ? await ctx.deps.teamMembers.removeMember(ctx.tenant, await opts.personalRefs.ref(s.tenantId, 'email', sessionExternalId(userId))) : 0;
        await auditWorkspace(ctx, opts, s.tenantId, s.userId, self ? 'workspace.member_left' : 'workspace.member_removed', { type: 'user', id: userId }, { role: current.role, teamsLeft });
        return { json: { tenantId: s.tenantId, userId, removed: true } };
      },
    },
    {
      method: 'GET',
      path: '/v1/workspaces/:id/invites',
      permission: 'teams.write',
      async handler(ctx) {
        const s = inWorkspace(ctx);
        requireManager(s.role);
        const now = ctx.now();
        const pending = (await opts.accounts.invites(s.tenantId)).filter((i) => !i.acceptedAt && i.expiresAt > now);
        return { json: { invites: pending.map(publicInvite) } };
      },
    },
    {
      method: 'POST',
      path: '/v1/workspaces/:id/invites',
      permission: 'teams.write',
      async handler(ctx) {
        const s = inWorkspace(ctx);
        requireManager(s.role);
        const b = requireRecord(await readJson(ctx.req, 4096));
        const role = parseRole(b['role'] ?? 'member');
        if (!canAssignRole(s.role, role)) throw new HttpError(403, 'only owners invite owners', { code: 'forbidden' });
        if (typeof b['email'] !== 'string') throw new HttpError(400, 'email is required', { code: 'invalid_input' });
        await mapErrors(async () => opts.limitGuard?.assertCanAdd(s.tenantId, 'members', 1));
        const now = ctx.now();
        const { invite, token } = await mapErrors(() =>
          opts.accounts.issueInvite({ tenantId: s.tenantId, email: b['email'] as string, role, invitedBy: s.userId, createdAt: now, expiresAt: new Date(Date.parse(now) + inviteTtlMs).toISOString() }),
        );
        const inviteUrl = appUrl(opts.appUrl, `/invite/${encodeURIComponent(invite.id)}?token=${encodeURIComponent(token)}`);
        let emailed = false;
        if (opts.mailer) {
          // The invite template needs the workspace and inviter names (it refused the email without inviterName, which
          // failed the whole request with a 500). A failed email no longer fails the invite: the link is shown to copy.
          try {
            const workspaceName = (await opts.tenants?.get(s.tenantId))?.name?.trim() || 'their workspace';
            const inviter = await opts.accounts.getUser(s.userId);
            const inviterName = inviter?.displayName?.trim() || 'A teammate';
            await opts.mailer.send({ to: { email: invite.email }, template: 'invite', data: { url: inviteUrl, role, workspaceName, inviterName, expiresAt: invite.expiresAt }, idempotencyKey: `invite:${invite.id}` });
            emailed = true;
          } catch (e) {
            ctx.logger.warn('invite email not sent', { invite_id: invite.id, error: e instanceof Error ? e.name : 'unknown' });
          }
        }
        await auditWorkspace(ctx, opts, s.tenantId, s.userId, 'workspace.invite_created', { type: 'invite', id: invite.id }, { role, emailed });
        return { status: 201, json: { invite: publicInvite(invite), inviteUrl, emailed } };
      },
    },
    {
      method: 'POST',
      path: '/v1/invites/:id/accept',
      permission: 'workspace.read',
      async handler(ctx) {
        const s = requireSession(ctx);
        const inviteId = ctx.params['id']!;
        const raw = ctx.req.headers['content-length'] === '0' ? {} : requireRecord(await readJson(ctx.req, 4096));
        const token = raw['token'];
        if (token !== undefined && typeof token !== 'string') throw new HttpError(400, 'token must be a string', { code: 'invalid_input' });
        const invite = await opts.accounts.getInvite(inviteId);
        if (!invite) throw new HttpError(410, 'invite is unknown, used or expired', { code: 'invite_invalid' });
        // Opening an invite with an account that is already in the workspace used to "accept" it
        // silently (the invite was used up, nobody new joined). Now it says so and leaves the invite for its person.
        if (invite.acceptedAt || invite.expiresAt <= ctx.now()) throw new HttpError(410, 'invite is unknown, used or expired', { code: 'invite_invalid' });
        if (await opts.accounts.membership(invite.tenantId, s.userId)) {
          throw new HttpError(409, 'you are already a member of this workspace; open the invite in a private window and sign in as the invited person', { code: 'already_member' });
        }
        await mapErrors(async () => opts.limitGuard?.assertCanAdd(invite.tenantId, 'members', 1));
        const m = await mapErrors(() => opts.accounts.acceptInvite(inviteId, s.userId, ctx.now(), token));
        await auditWorkspace(ctx, opts, m.tenantId, s.userId, 'workspace.invite_accepted', { type: 'invite', id: inviteId }, { role: m.role, withToken: token !== undefined });
        return { json: { membership: m } };
      },
    },
    {
      method: 'GET',
      path: '/v1/invites/:id',
      permission: PUBLIC_ROUTE_PERMISSION,
      async handler(ctx) {
        const token = ctx.url.searchParams.get('token') ?? '';
        const gone = new HttpError(410, 'This invite was already used, has expired, or the link is incomplete.', { code: 'invite_invalid' });
        if (!opts.accounts.previewInvite || !token || token.length > 200) throw gone;
        const p = await opts.accounts.previewInvite(ctx.params['id']!, token, ctx.now());
        if (!p) throw gone;
        return { json: { invite: { email: p.email, role: p.role, expiresAt: p.expiresAt } } };
      },
    },
  ];
}
