/**
 * Ownership on every Git host. Sources read CODEOWNERS and repo teams through the target's own host client
 * (GitHostRegistry.forTarget) when one is wired; GitHub targets keep the GitHubClient they always used.
 */
import type { GitHostRegistry, GitProviderKey, Target, TenantContext } from '@cvecatcher/contracts';

/** What ownership needs from a Git host (GitHubClient and GitHostClient both satisfy it). */
export interface OwnershipGitClient {
  readFile(ctx: TenantContext, repo: string, path: string, ref?: string): Promise<string | null>;
  listRepoTeams(ctx: TenantContext, repo: string): Promise<{ slug: string; permission: 'admin' | 'maintain' | 'push' | 'pull' }[]>;
}

/** Resolves a target's client. In apps/worker: the GitHostRegistry (GitHub targets map to the worker's GitHubClient). */
export type OwnershipGitRouter = Pick<GitHostRegistry, 'forTarget'>;

export const providerOf = (target: Pick<Target, 'provider'>): GitProviderKey => target.provider ?? 'github';

/**
 * CODEOWNERS lookup order per host; the first file found is used. GitHub's order is unchanged. GitLab reads
 * `.gitlab/`, Gitea/Forgejo `.gitea/`; Bitbucket Cloud and Azure DevOps have no CODEOWNERS of their own, but repos
 * migrated from GitHub keep theirs, so the GitHub locations are read there too.
 */
export const CODEOWNERS_PATHS_BY_PROVIDER: Readonly<Record<GitProviderKey, readonly string[]>> = {
  github: ['.github/CODEOWNERS', 'CODEOWNERS', 'docs/CODEOWNERS'],
  gitlab: ['CODEOWNERS', 'docs/CODEOWNERS', '.gitlab/CODEOWNERS'],
  gitea: ['.gitea/CODEOWNERS', 'CODEOWNERS', 'docs/CODEOWNERS', '.github/CODEOWNERS'],
  bitbucket: ['.github/CODEOWNERS', 'CODEOWNERS', 'docs/CODEOWNERS'],
  'azure-devops': ['.github/CODEOWNERS', 'CODEOWNERS', 'docs/CODEOWNERS'],
  generic: ['.github/CODEOWNERS', 'CODEOWNERS', 'docs/CODEOWNERS'],
};

/**
 * Errors that mean "this host cannot be asked" (no connection, ambiguous, bad credential, unsupported host). Named here
 * (same names as platform-core GIT_NON_RETRYABLE) so ownership does not depend on the git implementation: the source
 * then yields no match and resolution falls through to the next source or the default team.
 */
const GIT_GAP_ERRORS = new Set(['GitConnectionMissingError', 'GitConnectionAmbiguousError', 'GitCredentialError', 'GitHostUnsupportedError']);
export const isGitHostGap = (e: unknown): boolean => e instanceof Error && GIT_GAP_ERRORS.has(e.name);
