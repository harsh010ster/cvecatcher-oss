/**
 * One place that answers "which Git client serves this target".
 *
 * - GitHub targets (Target.provider absent or 'github') keep the worker's GitHubClient (GitHubAppClient, the dev local
 *   checkouts, or a test double), wrapped as a GitHostClient that only delegates: their behaviour is unchanged (golden
 *   parity). PR opening and commit status come from the registry's GitHub client when the App is configured.
 * - Every other provider goes to platform-core's GitHostRegistry (createGitHostRegistry, WP-90).
 */
import type { GitHostClient, GitHostRegistry, GitHubClient, GitProviderKey, Target, TenantContext } from '@cvecatcher/contracts';
import { GitHostUnsupportedError } from '@cvecatcher/platform-core';

export type GitTarget = Pick<Target, 'provider'> & Partial<Pick<Target, 'host' | 'connectionId'>>;

export const providerOf = (t: Pick<Target, 'provider'>): GitProviderKey => t.provider ?? 'github';
export const isGitHubTarget = (t: Pick<Target, 'provider'>): boolean => providerOf(t) === 'github';

/** A GitHubClient seen as a GitHostClient. Optional methods exist only when the wrapped client (or `extra`) has them. */
export function gitHubClientAsHost(github: GitHubClient, extra?: Pick<GitHostClient, 'listRepos' | 'openPullRequest' | 'commitStatus'>): GitHostClient {
  const host: GitHostClient = {
    key: 'github',
    readFile: (ctx, repo, path, ref) => github.readFile(ctx, repo, path, ref),
    checkout: (ctx, repo, ref) => github.checkout(ctx, repo, ref),
    listRepoTeams: (ctx, repo) => github.listRepoTeams(ctx, repo),
    mergePullRequest: (ctx, repo, n, method) => github.mergePullRequest(ctx, repo, n, method),
    listRepos: extra ? (ctx, c) => extra.listRepos(ctx, c) : async () => { throw new GitHostUnsupportedError('github', 'listRepos'); },
  };
  if (github.checkoutFiles) {
    // contracts: GitHostClient names the blob id `sha`, GitHubClient `blobSha`; both are kept (see hostAsGitHubClient).
    host.checkoutFiles = async (ctx, repo, ref, match) => {
      const co = await github.checkoutFiles!(ctx, repo, ref, match);
      return { ...co, files: co.files.map((f) => ({ ...f, sha: f.blobSha })) };
    };
  }
  if (github.changedPaths) host.changedPaths = (ctx, repo, base, head) => github.changedPaths!(ctx, repo, base, head);
  if (github.getPullRequest) host.getPullRequest = (ctx, repo, n) => github.getPullRequest!(ctx, repo, n);
  if (extra?.openPullRequest) host.openPullRequest = (ctx, repo, pr) => extra.openPullRequest!(ctx, repo, pr);
  if (extra?.commitStatus) host.commitStatus = (ctx, repo, ref) => extra.commitStatus!(ctx, repo, ref);
  return host;
}

/**
 * A GitHostClient seen as a GitHubClient, for packages that take a GitHubClient (inventory's CdxgenRepoSource).
 * Merging is refused on hosts without pull requests.
 */
export function hostAsGitHubClient(host: GitHostClient): GitHubClient {
  const out: GitHubClient = {
    readFile: (ctx, repo, path, ref) => host.readFile(ctx, repo, path, ref),
    checkout: (ctx, repo, ref) => host.checkout(ctx, repo, ref),
    listRepoTeams: (ctx, repo) => host.listRepoTeams(ctx, repo),
    mergePullRequest: async (ctx: TenantContext, repo, n, method) => {
      if (!host.mergePullRequest) throw new GitHostUnsupportedError(host.key, 'mergePullRequest');
      await host.mergePullRequest(ctx, repo, n, method);
    },
  };
  if (host.checkoutFiles) {
    out.checkoutFiles = async (ctx, repo, ref, match) => {
      const co = await host.checkoutFiles!(ctx, repo, ref, match);
      // TODO(contract-change): GitHostClient.checkoutFiles types files as { sha? } while platform-core's clients return
      // RepoFileEntry ({ blobSha }); inventory fingerprints need blobSha, so accept either.
      return {
        ...co,
        files: co.files.map((f) => {
          const blobSha = (f as { blobSha?: string }).blobSha ?? f.sha ?? '';
          return { path: f.path, blobSha, ...(f.size !== undefined ? { size: f.size } : {}) };
        }),
      };
    };
  }
  if (host.changedPaths) out.changedPaths = (ctx, repo, base, head) => host.changedPaths!(ctx, repo, base, head);
  if (host.getPullRequest) out.getPullRequest = (ctx, repo, n) => host.getPullRequest!(ctx, repo, n);
  return out;
}

export interface TargetGitRouterOptions {
  /** The worker's GitHubClient: every GitHub target is served by it. */
  github: GitHubClient;
  /** platform-core GitHostRegistry for the other providers (hosted mode). Absent = only GitHub targets work. */
  registry?: GitHostRegistry;
}

/** GitHostRegistry over the worker's GitHubClient plus the WP-90 registry. */
export class TargetGitRouter implements GitHostRegistry {
  readonly github: GitHostClient;

  constructor(private readonly o: TargetGitRouterOptions) {
    let extra: GitHostClient | undefined;
    try {
      extra = o.registry?.forProvider('github');
    } catch {
      extra = undefined; // no GitHub App in the registry
    }
    this.github = gitHubClientAsHost(o.github, extra);
  }

  forProvider(provider: GitProviderKey): GitHostClient {
    if (provider === 'github') return this.github;
    if (!this.o.registry) throw new GitHostUnsupportedError(provider);
    return this.o.registry.forProvider(provider);
  }

  forTarget(target: GitTarget): GitHostClient {
    if (isGitHubTarget(target)) return this.github;
    if (!this.o.registry) throw new GitHostUnsupportedError(providerOf(target));
    return this.o.registry.forTarget(target as Pick<Target, 'provider' | 'host' | 'connectionId'>);
  }
}
