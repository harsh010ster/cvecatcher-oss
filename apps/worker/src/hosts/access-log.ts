/**
 * Proof of access in hosted mode: every Git host client the worker reads repository content through is wrapped in
 * platform-core's AccessLoggingGitHostClient, one wrapper per purpose, so each file fetched (API blob, partial-clone
 * blob, single-file read, whole-tree checkout) is written to the workspace's repo_access_log, and a read outside the
 * purpose's policy is refused and logged as `denied`.
 *
 *   inventory -> the scan (CdxgenRepoSource: checkoutFiles via the API or a partial clone, or checkout), watch's
 *                manifest reads (declared constraints) and detect's reachability checkout
 *   ownership -> CODEOWNERS reads
 *   fix       -> fix-product host calls (PR status, merge: metadata, passed through)
 *
 * Source code stays behind the `source-analysis` flag: for a workspace that opted in, inventory reads are logged but
 * not refused ('record' mode), so the opt-in keeps working and the log still shows every read. Without the opt-in, a
 * whole-tree checkout or a source-file read is refused and logged as denied.
 */
import type { GitHostClient, GitHostRegistry, GitHubClient, GitProviderKey, Target, TenantContext, TenantId } from '@cvecatcher/contracts';
import { AccessLoggingGitHostClient, type AccessLog, type AccessPurpose } from '@cvecatcher/platform-core';
import { gitHubClientAsHost, hostAsGitHubClient } from './router.js';

export interface AccessLoggedGitOptions {
  log: AccessLog;
  isDependencyFile: (path: string) => boolean;
  /** The workspace's source-analysis opt-in: inventory reads are then recorded, not refused. Absent = always enforce. */
  sourceAllowed?: (tenantId: TenantId) => Promise<boolean>;
  now?: () => string;
}

/**
 * One host client policed for one purpose. The enforce/record choice is made per call from the workspace, so one
 * instance serves every tenant. Optional methods exist only when the wrapped client has them (callers test for them).
 */
export function policedHost(inner: GitHostClient, purpose: AccessPurpose, o: AccessLoggedGitOptions): GitHostClient {
  const base = { log: o.log, purpose, isDependencyFile: o.isDependencyFile, ...(o.now ? { now: o.now } : {}) };
  const enforce = new AccessLoggingGitHostClient(inner, { ...base, mode: 'enforce' });
  const record = new AccessLoggingGitHostClient(inner, { ...base, mode: 'record' });
  const pick = async (ctx: TenantContext): Promise<AccessLoggingGitHostClient> =>
    purpose === 'inventory' && o.sourceAllowed && (await o.sourceAllowed(ctx.tenantId)) ? record : enforce;
  const host: GitHostClient = {
    key: inner.key,
    readFile: async (ctx, repo, path, ref) => (await pick(ctx)).readFile(ctx, repo, path, ref),
    checkout: async (ctx, repo, ref) => (await pick(ctx)).checkout(ctx, repo, ref),
    listRepos: (ctx, c) => enforce.listRepos(ctx, c),
    listRepoTeams: (ctx, repo) => enforce.listRepoTeams(ctx, repo),
  };
  if (enforce.checkoutFiles) host.checkoutFiles = async (ctx, repo, ref, match) => (await pick(ctx)).checkoutFiles!(ctx, repo, ref, match);
  if (enforce.changedPaths) host.changedPaths = enforce.changedPaths;
  if (enforce.openPullRequest) host.openPullRequest = enforce.openPullRequest;
  if (enforce.mergePullRequest) host.mergePullRequest = enforce.mergePullRequest;
  if (enforce.getPullRequest) host.getPullRequest = enforce.getPullRequest;
  if (enforce.commitStatus) host.commitStatus = enforce.commitStatus;
  return host;
}

/** A GitHostRegistry whose clients are policed for one purpose (one wrapper per inner client). */
export class AccessLoggedGitRouter implements GitHostRegistry {
  private readonly wrapped = new WeakMap<GitHostClient, GitHostClient>();

  constructor(private readonly inner: GitHostRegistry, readonly purpose: AccessPurpose, private readonly o: AccessLoggedGitOptions) {}

  private wrap(client: GitHostClient): GitHostClient {
    let w = this.wrapped.get(client);
    if (!w) {
      w = policedHost(client, this.purpose, this.o);
      this.wrapped.set(client, w);
    }
    return w;
  }

  forProvider(provider: GitProviderKey): GitHostClient {
    return this.wrap(this.inner.forProvider(provider));
  }

  forTarget(target: Pick<Target, 'provider' | 'host' | 'connectionId'>): GitHostClient {
    return this.wrap(this.inner.forTarget(target));
  }
}

export interface AccessLoggedGit {
  inventory: AccessLoggedGitRouter;
  ownership: AccessLoggedGitRouter;
  fix: AccessLoggedGitRouter;
  /** The worker's GitHubClient policed for inventory (CdxgenRepoSource for GitHub targets takes a GitHubClient). */
  inventoryGithub: GitHubClient;
}

export function createAccessLoggedGit(router: GitHostRegistry, github: GitHubClient, o: AccessLoggedGitOptions): AccessLoggedGit {
  return {
    inventory: new AccessLoggedGitRouter(router, 'inventory', o),
    ownership: new AccessLoggedGitRouter(router, 'ownership', o),
    fix: new AccessLoggedGitRouter(router, 'fix', o),
    inventoryGithub: hostAsGitHubClient(policedHost(gitHubClientAsHost(github), 'inventory', o)),
  };
}

/** Retention of the access log (docs/trust/data-inventory.md): 1 year, or until the workspace is deleted. */
export const ACCESS_LOG_RETENTION_DAYS = 365;

/** Deletes every workspace's access-log rows older than the retention window. Returns the number of rows removed. */
export async function pruneAccessLog(
  log: { prune(tenantId: TenantId, before: string): Promise<number> },
  tenantIds: readonly TenantId[],
  now: Date,
  retentionDays = ACCESS_LOG_RETENTION_DAYS,
): Promise<number> {
  const before = new Date(now.getTime() - retentionDays * 86_400_000).toISOString();
  let removed = 0;
  for (const id of tenantIds) removed += await log.prune(id, before);
  return removed;
}
