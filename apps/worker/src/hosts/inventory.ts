/**
 * Repo inventory on every Git host. GitHub targets go to the worker's CdxgenRepoSource exactly as before; a
 * target on another host gets the same source over its own host client. A host that cannot be asked (no connection,
 * ambiguous, unusable credential, unsupported provider) is a coverage gap, never a failed scan and never "0 packages":
 * the previous SBOM's components are kept and the gap is added.
 */
import { canonicalJson, sha256Hex, type Clock, type GenerateSbomOptions, type GitHubClient, type InventorySource, type Sbom, type Target, type TenantContext } from '@cvecatcher/contracts';
import { isGitCoverageGapError } from '@cvecatcher/platform-core';
import type { GitHostRegistry } from '@cvecatcher/contracts';
import { isGitHubTarget, providerOf, hostAsGitHubClient } from './router.js';

export const GIT_GAP_GENERATOR = { name: 'cvecatcher-worker', version: 'git-host-gap' } as const;

/** The SBOM for a target whose host could not be reached: previous components kept, one 'not-inventoried' gap. */
export function gitGapSbom(target: Target, previous: Sbom | null | undefined, err: Error, now: Date): Sbom {
  const provider = providerOf(target);
  const detail = `${target.ref}: not scanned because ${err.message} (${provider}); connect the host in Settings to scan this repository`;
  const coverageGaps = [...new Set([...(previous?.coverageGaps ?? []), detail])].sort();
  const gaps = [...(previous?.gaps ?? []).filter((g) => g.detail !== detail), { kind: 'not-inventoried' as const, count: 1, detail }]
    .sort((a, b) => (a.detail < b.detail ? -1 : a.detail > b.detail ? 1 : 0));
  const generatedAt = now.toISOString();
  return {
    id: `sbom_${sha256Hex(canonicalJson({ tenantId: target.tenantId, targetId: target.id, previous: previous?.id ?? null, gap: detail })).slice(0, 32)}`,
    tenantId: target.tenantId,
    targetId: target.id,
    format: 'cyclonedx-1.6',
    generatedAt,
    generator: { ...GIT_GAP_GENERATOR },
    sourceRevision: previous?.sourceRevision ?? 'unknown',
    components: previous?.components ?? [],
    coverageGaps,
    gaps,
    ...(previous?.dependencyFingerprint ? { dependencyFingerprint: previous.dependencyFingerprint } : {}),
  };
}

export interface HostRoutingInventorySourceOptions {
  /** The worker's CdxgenRepoSource over its GitHubClient (GitHub targets, unchanged). */
  github: InventorySource;
  /** Builds the same source over another client (CdxgenRepoSource with `github` = the host client). */
  sourceFor(client: GitHubClient): InventorySource;
  router: Pick<GitHostRegistry, 'forTarget'>;
  clock: Clock;
}

export class HostRoutingInventorySource implements InventorySource {
  readonly key = 'cdxgen-repo' as const;
  constructor(private readonly o: HostRoutingInventorySourceOptions) {}

  supports(target: Target): boolean {
    return this.o.github.supports(target);
  }

  /** The per-scan options (fixture setting, progress) reach the host's source unchanged. */
  async generateSbom(ctx: TenantContext, target: Target, opts?: GenerateSbomOptions): Promise<Sbom> {
    if (isGitHubTarget(target)) return this.o.github.generateSbom(ctx, target, opts);
    try {
      const client = hostAsGitHubClient(this.o.router.forTarget(target));
      return await this.o.sourceFor(client).generateSbom(ctx, target, opts);
    } catch (e) {
      if (!isGitCoverageGapError(e)) throw e;
      ctx.logger.warn('git host unavailable for target; recorded as a coverage gap', { target_id: target.id, provider: providerOf(target), error: e.name });
      return gitGapSbom(target, opts?.previous, e, this.o.clock.now());
    }
  }
}
