/**
 * GitHub-teams ownership source (last resort before the default): the team with admin
 * permission on the repo.
 */
import type { Asset, OwnerMatch, OwnershipSource, Target, TenantContext } from '@cvecatcher/contracts';
import { normalizeGithubTeam } from './config.js';
import { isGitHostGap, providerOf, type OwnershipGitClient, type OwnershipGitRouter } from './git-hosts.js';
import { mapGithubTeam, type OwnershipConfigProvider } from './providers.js';

export interface GitHubTeamsSourceOptions {
  github: OwnershipGitClient;
  /**
   * The target's own host client. Every host answers listRepoTeams (GitLab: owning/shared groups, Bitbucket:
   * group permissions, Azure DevOps: project teams, Gitea: org teams); ownership.yaml `github_team` maps their slugs.
   */
  git?: OwnershipGitRouter;
  /** ownership.yaml, used to map GitHub team slugs to team ids via `github_team`. */
  config?: OwnershipConfigProvider;
}

/**
 * The host refused to list teams: no permission (the read-only App has no team access), or a personal repository.
 * Retrying cannot help, so ownership falls through to the default team instead of retrying for minutes (2026-12-04:
 * attempt 7 was still running 6 minutes after a scan's matching finished).
 */
export const isTeamsRefused = (e: unknown): boolean => {
  const status = (e as { status?: unknown } | null)?.status;
  return e instanceof Error && typeof status === 'number' && (status === 401 || status === 403 || status === 404);
};

/** How long a refusal is remembered per repository, so one scan asks the host once, not once per finding. */
const REFUSED_TTL_MS = 10 * 60_000;

export class GitHubTeamsSource implements OwnershipSource {
  readonly key = 'github-teams' as const;
  private readonly refused = new Map<string, number>();
  constructor(private readonly opts: GitHubTeamsSourceOptions) {}

  async resolve(ctx: TenantContext, _asset: Asset, target: Target): Promise<OwnerMatch | null> {
    if (target.kind !== 'repo') return null;
    const memo = `${ctx.tenantId}\u0000${target.id}`;
    const until = this.refused.get(memo);
    if (until !== undefined && until > Date.now()) return null;
    let teams: Awaited<ReturnType<OwnershipGitClient['listRepoTeams']>>;
    try {
      teams = await (this.opts.git ? this.opts.git.forTarget(target) : this.opts.github).listRepoTeams(ctx, target.ref);
    } catch (e) {
      if (isTeamsRefused(e)) {
        this.refused.set(memo, Date.now() + REFUSED_TTL_MS);
        ctx.logger.info('repo teams: the host refused the team list; ownership falls through', { target_id: target.id, provider: providerOf(target), status: (e as { status: number }).status });
        return null;
      }
      if (!isGitHostGap(e)) throw e;
      ctx.logger.warn('repo teams: git host unavailable for this target; ownership falls through', { target_id: target.id, provider: providerOf(target), error: (e as Error).name });
      return null;
    }
    const admins = teams.filter((t) => t.permission === 'admin');
    if (admins.length === 0) return null;
    const org = target.ref.includes('/') ? target.ref.slice(0, target.ref.indexOf('/')) : '';
    const config = this.opts.config ? await this.opts.config(ctx, target) : null;
    const configured = new Set((config?.teams ?? []).flatMap((t) => (t.githubTeam ? [t.githubTeam] : [])));
    const handles = admins.map((t) => {
      const slug = normalizeGithubTeam(t.slug);
      return { slug, handle: org ? `${org.toLowerCase()}/${slug}` : slug };
    });
    // Deterministic choice among several admin teams: prefer teams mapped in ownership.yaml, then by slug.
    handles.sort((a, b) => {
      const ca = configured.has(a.handle) || configured.has(a.slug) ? 0 : 1;
      const cb = configured.has(b.handle) || configured.has(b.slug) ? 0 : 1;
      return ca - cb || (a.handle < b.handle ? -1 : a.handle > b.handle ? 1 : 0);
    });
    const chosen = handles[0]!;
    return {
      teamId: mapGithubTeam(chosen.handle, config),
      resolvedBy: 'github-teams',
      matchedRule: `github-teams:@${chosen.handle} (admin on ${target.ref})`,
    };
  }
}
