/**
 * Email wiring of the hosted product: who is on a team (accounts store), deep links into the web app, and
 * the default email channel of teams.
 */
import type { AccountsStore, Team, TeamRepository, TenantContext, WorkspaceRole } from '@cvecatcher/contracts';
import { ensureDefaultTeam } from '@cvecatcher/ownership';
import type { EmailLinks, TeamMemberDirectory } from '@cvecatcher/notify';

/** Workspace roles that receive finding email (viewers read the dashboard only). */
export const EMAILED_ROLES: readonly WorkspaceRole[] = ['owner', 'admin', 'member'];

/**
 * TeamMemberDirectory over the accounts store. Workspaces have no team-to-user assignment yet (contracts v0.8 has
 * workspace memberships only), so every team's members are the workspace's owners, admins and members.
 * TODO(contract-change): AccountsStore team membership (teamId -> userIds); then filter by team here.
 */
export function accountsTeamDirectory(accounts: Pick<AccountsStore, 'members'>): TeamMemberDirectory {
  return {
    async memberUserIds(ctx: TenantContext, _teamId: string): Promise<string[]> {
      const members = await accounts.members(ctx.tenantId);
      return members.filter((m) => m.tenantId === ctx.tenantId && EMAILED_ROLES.includes(m.role)).map((m) => m.userId).sort();
    },
  };
}

/**
 * Links into the web app (VC_APP_BASE_URL). The web app (WP-97, same wave) owns the routes; these paths are the
 * worker's proposal (open question in the PR): the workspace is a query parameter so a link works for any session.
 */
export function appLinks(appBaseUrl: string): EmailLinks {
  const base = appBaseUrl.replace(/\/+$/, '');
  const e = encodeURIComponent;
  return {
    finding: (ctx, findingId) => `${base}/findings/${e(findingId)}?workspace=${e(ctx.tenantId)}`,
    findings: (ctx, teamId) => `${base}/findings?workspace=${e(ctx.tenantId)}&team=${e(teamId)}`,
  };
}

/**
 * Hosted workspaces email by default: a team without an email channel gets `email: 'members'`, so notifyOwner reaches
 * the email notifier. A team that set its own email channel keeps it.
 */
export function withDefaultEmailChannel(teams: TeamRepository): TeamRepository {
  const withEmail = (t: Team | null): Team | null => (t && t.channels.email === undefined ? { ...t, channels: { ...t.channels, email: 'members' } } : t);
  // A workspace that never saved a team gets "Everyone" on its first read here (once per tenant per process),
  // so the first alert after sign-up is not dropped even before the hourly backfill ran.
  const ensured = new Set<string>();
  const ensure = async (ctx: TenantContext): Promise<void> => {
    if (ensured.has(ctx.tenantId)) return;
    if (await ensureDefaultTeam(ctx, teams)) ctx.logger.info('default team created');
    ensured.add(ctx.tenantId);
  };
  return {
    get: async (ctx, id) => { await ensure(ctx); return withEmail(await teams.get(ctx, id)); },
    list: async (ctx) => { await ensure(ctx); return (await teams.list(ctx)).map((t) => withEmail(t)!); },
    upsert: (ctx, t) => teams.upsert(ctx, t),
    defaultTeamId: async (ctx) => { await ensure(ctx); return teams.defaultTeamId(ctx); },
    setDefaultTeamId: (ctx, id) => teams.setDefaultTeamId(ctx, id),
  };
}
