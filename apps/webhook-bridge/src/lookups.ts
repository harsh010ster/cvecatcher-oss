import type { Ecosystem, FindingRepository, Logger, Region, TargetRepository, TenantContext, TenantId } from '@cvecatcher/contracts';

/** Reads a PR body (for check_suite / workflow_run events, whose payloads carry only PR numbers). */
export interface PullRequestReader {
  pullRequestBody(tenantId: TenantId, repo: string, prNumber: number): Promise<string | null>;
}

/** Finds the finding behind a remediation branch (fallback when no PR body / marker is available). */
export interface FindingBranchLocator {
  findingForBranch(tenantId: TenantId, repo: string, branch: string): Promise<string | null>;
}

/** contracts v0.6: paths changed between two commits (GitHubClient.changedPaths); null when the provider cannot say. */
export interface ChangedPathsReader {
  changedPaths(tenantId: TenantId, repo: string, base: string, head: string): Promise<string[] | null>;
}

/** Repo ("owner/name") -> inventory target ids. */
export interface TargetLocator {
  targetIdsForRepo(tenantId: TenantId, repo: string): Promise<string[]>;
  /**
   * contracts v0.13 (pricing 2026-12-02): records a GitHub repo's visibility on the workspace's targets for it (from
   * `repository.publicized` / `privatized` and the `private` flag of every push), so plan limits count it right.
   * Returns how many targets changed. Absent: visibility is left to the worker's re-check on the next rescan.
   */
  setVisibility?(tenantId: TenantId, repo: string, isPrivate: boolean): Promise<number>;
}

/** Package -> findings whose fixWatchWorkflow may be waiting for a release. */
export interface WatchedFindingLocator {
  findingsWatching(tenantId: TenantId, pkg: { ecosystem: Ecosystem; packageName: string }): Promise<string[]>;
}

export type ContextFactory = (tenantId: TenantId) => Promise<TenantContext>;

export function contextFactory(logger: Logger, region: (tenantId: TenantId) => Promise<Region | null>): ContextFactory {
  return async (tenantId) => ({ tenantId, region: (await region(tenantId)) ?? 'eu', logger: logger.child({ tenant_id: tenantId }) });
}

/** GitHub webhooks only: targets on other hosts with the same "owner/name" are never matched (WP-91 finding). */
export class TargetRepositoryLocator implements TargetLocator {
  constructor(private readonly targets: TargetRepository, private readonly ctx: ContextFactory) {}
  async targetIdsForRepo(tenantId: TenantId, repo: string): Promise<string[]> {
    const all = await this.targets.list(await this.ctx(tenantId));
    const want = repo.toLowerCase();
    return all.filter((t) => t.kind === 'repo' && (t.provider ?? 'github') === 'github' && t.ref.toLowerCase() === want).map((t) => t.id).sort();
  }
  async setVisibility(tenantId: TenantId, repo: string, isPrivate: boolean): Promise<number> {
    const ctx = await this.ctx(tenantId);
    const want = repo.toLowerCase();
    const changed = (await this.targets.list(ctx))
      .filter((t) => t.tenantId === tenantId && t.kind === 'repo' && (t.provider ?? 'github') === 'github' && t.ref.toLowerCase() === want && t.private !== isPrivate)
      .sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0));
    // `active` left out: the upsert keeps it (contracts v0.9); only visibility changes.
    for (const t of changed) await this.targets.upsert(ctx, { ...t, private: isPrivate });
    return changed.length;
  }
}

export class FindingRepositoryBranchLocator implements FindingBranchLocator {
  constructor(private readonly findings: FindingRepository, private readonly ctx: ContextFactory) {}
  async findingForBranch(tenantId: TenantId, repo: string, branch: string): Promise<string | null> {
    // contracts v0.2: indexed lookup instead of scanning open findings.
    const f = await this.findings.findByRemediation(await this.ctx(tenantId), { targetRef: repo, branch });
    return f?.id ?? null;
  }
}

export class FindingRepositoryWatchLocator implements WatchedFindingLocator {
  constructor(private readonly findings: FindingRepository, private readonly ctx: ContextFactory) {}
  async findingsWatching(tenantId: TenantId, pkg: { ecosystem: Ecosystem; packageName: string }): Promise<string[]> {
    // contracts v0.2: AFFECTED and FIX_AVAILABLE findings on the package.
    return (await this.findings.findWatching(await this.ctx(tenantId), pkg)).map((f) => f.id).sort();
  }
}
