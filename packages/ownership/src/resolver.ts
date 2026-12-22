/**
 * DefaultOwnershipResolver: tries sources in a fixed precedence order, first match wins,
 * then falls back to the tenant's default team. Same contract as OrderedOwnershipResolver
 * in @cvecatcher/contracts/fakes, but the order is enforced rather than taken from the caller.
 */
import type {
  Asset,
  FactoryRegistry,
  OwnerMatch,
  OwnershipResolver,
  OwnershipSource,
  OwnershipSourceKey,
  Target,
  TeamRepository,
  TenantContext,
} from '@cvecatcher/contracts';

/** Fixed precedence. */
export const OWNERSHIP_PRECEDENCE: readonly Exclude<OwnershipSourceKey, 'default'>[] = [
  'codeowners',
  'backstage-catalog',
  'ownership-yaml',
  'github-teams',
];

export class DefaultOwnershipResolver implements OwnershipResolver {
  private readonly sources: OwnershipSource[];

  constructor(
    sources: OwnershipSource[] | FactoryRegistry<OwnershipSourceKey, OwnershipSource>,
    private readonly teams: TeamRepository,
  ) {
    const list = Array.isArray(sources) ? sources : sources.list();
    const seen = new Set<string>();
    for (const s of list) {
      if (s.key === 'default') throw new Error('DefaultOwnershipResolver: the default team comes from TeamRepository, not a source');
      if (seen.has(s.key)) throw new Error(`DefaultOwnershipResolver: duplicate source "${s.key}"`);
      seen.add(s.key);
    }
    const rank = (k: OwnershipSourceKey) => OWNERSHIP_PRECEDENCE.indexOf(k as Exclude<OwnershipSourceKey, 'default'>);
    this.sources = [...list].sort((a, b) => rank(a.key) - rank(b.key));
  }

  /** Source keys in the order they are tried. */
  get order(): OwnershipSourceKey[] {
    return this.sources.map((s) => s.key);
  }

  /**
   * Errors from a source propagate (the calling activity retries): silently skipping a failing
   * source would route the finding to a lower-precedence team and make the result depend on luck.
   */
  async resolve(ctx: TenantContext, asset: Asset, target: Target): Promise<OwnerMatch> {
    for (const source of this.sources) {
      const match = await source.resolve(ctx, asset, target);
      if (match) {
        ctx.logger.debug('ownership resolved', { targetId: target.id, assetId: asset.id, resolvedBy: match.resolvedBy, teamId: match.teamId });
        return match;
      }
    }
    const teamId = await this.teams.defaultTeamId(ctx);
    ctx.logger.info('ownership: unowned asset routed to default team', { targetId: target.id, assetId: asset.id, teamId });
    return { teamId, resolvedBy: 'default', matchedRule: 'default team' };
  }
}
