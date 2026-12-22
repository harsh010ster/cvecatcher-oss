/**
 * Matching proportional to actual usage.
 * - targetsAffectedBy: the advisories' package keys -> SbomRepository.targetsUsing (package -> targets index), so a new
 *   advisory is matched only against the targets that use one of its packages.
 * - matchDeltaPage: matchTargetPage restricted to the assets an InventoryDelta added or changed, so a code change is
 *   matched only for the packages that changed.
 * Both are conservative: whenever the index cannot answer exactly (an advisory names a package by a form the index
 * does not key, the repository has no targetsUsing, a delta is missing), they fall back to the old behaviour (every
 * target / the whole target). Deterministic: inputs are deduplicated and sorted, outputs sorted.
 */
import {
  cpePackageKey, packageKeyString,
  type ActivityContextFactory, type Advisory, type AdvisoryStore, type InventoryDelta, type InventoryDeltaRepository,
  type Matcher, type MatchCandidate, type Sbom, type SbomRepository, type TargetRepository, type TenantContext, type TenantId,
} from '@cvecatcher/contracts';
import { collectCandidateAdvisories, cpeAliasVariants, cpeAttributeValue, parseCpe, parsePurl, purlEcosystem } from '@cvecatcher/matching';
import type { DetectPagingActivities, MatchPageRequest } from '../workflows/paging.js';
import { pagedMatchTarget } from './index.js';
import type { DeltaMatchPage, IncrementalDetectActivities } from '../workflows/signals.js';

/** DetectActivityDeps members WP-75 adds. */
export interface IncrementalDetectDeps {
  /**
   * Stored inventory deltas (contracts v0.6, WP-74's repository). Optional: without it matchDeltaPage matches the whole
   * target, as before.
   */
  inventoryDeltas?: InventoryDeltaRepository;
}

export interface AffectedActivityDeps extends IncrementalDetectDeps {
  contextFor: ActivityContextFactory;
  advisories: AdvisoryStore;
  targets: TargetRepository;
  sboms: SbomRepository;
  matcher: Matcher;
  /** The full-target page activity, used when a delta cannot be read. */
  matchTargetPage: DetectPagingActivities['matchTargetPage'];
  /** Records the SBOM's coverage gaps (createDetectActivities' recordCoverage); called on a delta match's first page. */
  recordCoverage?: (ctx: TenantContext, tenantId: TenantId, targetId: string, sbom: Sbom) => Promise<void>;
}

/** Index keys an advisory can match under, and whether some entry needs a form the index does not key. */
export interface AdvisoryKeys {
  keys: string[];
  /** Reasons an affected entry cannot be looked up in the index (e.g. "cpe-wildcard"); non-empty = use every target. */
  unindexed: string[];
}

/**
 * Package keys of advisories, mirroring how DefaultMatcher identifies an asset (and candidateAdvisoryQueries):
 * - ecosystem + packageName -> packageKeyString (OS entries too: the index holds OS packages under their binary AND
 *   source package names);
 * - purl -> packageKeyString(purl ecosystem, "namespace/name" or Maven "namespace:name");
 * - CPE -> cpePackageKey(vendor, product) for the pattern and every vendor:product alias the matcher accepts.
 * Not keyable (=> `unindexed`): SwiftPM names (the matcher compares repository URLs), purls of types without an
 * ecosystem, CPE patterns whose vendor or product is a wildcard. Withdrawn advisories never match: no keys.
 */
export function advisoryPackageKeys(advisories: readonly Advisory[]): AdvisoryKeys {
  const keys = new Set<string>();
  const unindexed = new Set<string>();
  for (const adv of advisories) {
    if (adv.withdrawn) continue;
    for (const aff of adv.affected) {
      if (aff.ecosystem && aff.packageName !== undefined) {
        if (aff.ecosystem === 'swift') unindexed.add('swift-name');
        else keys.add(packageKeyString(aff.ecosystem, aff.packageName));
      }
      if (aff.purl) {
        const p = parsePurl(aff.purl);
        const eco = p ? purlEcosystem(p) : undefined;
        if (!p || !eco || eco === 'swift') unindexed.add('purl');
        else keys.add(packageKeyString(eco, p.namespace ? `${p.namespace}${eco === 'maven' ? ':' : '/'}${p.name}` : p.name));
      }
      if (aff.cpe) {
        const parsed = parseCpe(aff.cpe);
        if (!parsed) continue; // the matcher cannot use an unparseable pattern either
        if (cpeAttributeValue(parsed, 'vendor') === null || cpeAttributeValue(parsed, 'product') === null) {
          unindexed.add('cpe-wildcard');
          continue;
        }
        for (const variant of cpeAliasVariants(aff.cpe)) {
          const v = parseCpe(variant);
          const vendor = v && cpeAttributeValue(v, 'vendor'), product = v && cpeAttributeValue(v, 'product');
          if (vendor && product) keys.add(cpePackageKey(vendor, product));
        }
      }
    }
  }
  return { keys: [...keys].sort(), unindexed: [...unindexed].sort() };
}

/** Asset ids a delta matching must look at: what it added and the new side of what it changed. Sorted. */
export function deltaAssetIds(deltas: readonly InventoryDelta[]): string[] {
  return [...new Set(deltas.flatMap((d) => [...d.added.map((a) => a.id), ...d.changed.map((c) => c.after.id)]))].sort();
}

export function createAffectedActivities(deps: AffectedActivityDeps): IncrementalDetectActivities {
  const ctxFor = async (tenantId: TenantId, activity: string): Promise<TenantContext> => {
    const ctx = await deps.contextFor(tenantId);
    return { ...ctx, logger: ctx.logger.child({ component: 'detect-activities', activity }) };
  };

  return {
    async targetsAffectedBy(tenantId, advisoryIds) {
      const ctx = await ctxFor(tenantId, 'targetsAffectedBy');
      const advisories: Advisory[] = [];
      for (const id of [...new Set(advisoryIds)].sort()) {
        const a = (await deps.advisories.get(id)) ?? (await deps.advisories.findByAlias(id));
        if (a) advisories.push(a);
      }
      const { keys, unindexed } = advisoryPackageKeys(advisories);
      if (unindexed.length || !deps.sboms.targetsUsing) {
        const all = (await deps.targets.list(ctx)).map((t) => t.id);
        const out = [...new Set(all)].sort();
        ctx.logger.info('affected targets: index cannot answer, using every target', { advisories: advisories.length, targets: out.length, reasons: unindexed.join(',') || 'no-index' });
        return out;
      }
      const out = keys.length ? [...new Set(await deps.sboms.targetsUsing(ctx, keys))].sort() : [];
      ctx.logger.info('affected targets', { advisories: advisories.length, keys: keys.length, targets: out.length });
      return out;
    },

    async matchDeltaPage(tenantId, targetId, deltaIds, page): Promise<DeltaMatchPage> {
      const ctx = await ctxFor(tenantId, 'matchDeltaPage');
      const ids = [...new Set(deltaIds)].sort();
      const deltas: InventoryDelta[] = [];
      for (const id of deps.inventoryDeltas ? ids : []) {
        const d = await deps.inventoryDeltas!.get(ctx, id);
        if (d && d.targetId === targetId) deltas.push(d);
      }
      if (!ids.length || deltas.length !== ids.length) {
        ctx.logger.info('delta not available; matching the whole target', { target_id: targetId, deltas: ids.length, found: deltas.length });
        return { ...(await deps.matchTargetPage(tenantId, targetId, 'all', page)), scope: 'full' };
      }
      const sbom = await deps.sboms.latest(ctx, targetId);
      if (!sbom) return { candidates: [], next: null, total: 0, scope: 'delta' };
      if (page.after === null) await deps.recordCoverage?.(ctx, tenantId, targetId, sbom);
      // The latest SBOM's version of each asset the deltas touched (a later delta may have changed it again; its own
      // signal covers that). Asset ids are stable across SBOMs (tenant|target|manifest|purl).
      const wanted = new Set(deltaAssetIds(deltas));
      const components = sbom.components.filter((c) => wanted.has(c.id));
      const advisories = components.length ? await collectCandidateAdvisories(deps.advisories, components) : [];
      const candidates: MatchCandidate[] = components.length ? deps.matcher.match({ ...sbom, tenantId, components }, advisories) : [];
      ctx.logger.info('delta matched', { target_id: targetId, sbom_id: sbom.id, assets: components.length, advisories: advisories.length, candidates: candidates.length });
      return { ...(await pageOf(candidates, page)), scope: 'delta' };
    },
  };
}

/** Keyset page of a full candidate list (same order and cursor as matchTargetPage). */
function pageOf(candidates: MatchCandidate[], page: MatchPageRequest) {
  // index.ts imports this module too; the cycle is safe: pagedMatchTarget is only called at activity run time.
  return pagedMatchTarget(async () => candidates)('', '', 'all', page);
}
