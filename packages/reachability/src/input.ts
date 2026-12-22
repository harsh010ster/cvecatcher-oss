import { canonicalJson, sha256Hex } from '@cvecatcher/contracts';
import type { Asset, ReachabilityRequest } from '@cvecatcher/contracts';

/**
 * The deterministic, run-independent part of a reachability request.
 *
 * `checkoutPath` is deliberately excluded: it is a per-run temp directory and would
 * defeat caching. `sourceRevision` (contracts v0.2) is included, so two commits of the same
 * target hash differently. Tool analyzers still add a hash of the tool output for requests
 * that arrive without a revision.
 */
export function reachabilityInput(req: ReachabilityRequest): Record<string, unknown> {
  const { finding, advisory } = req;
  const asset = finding.asset;
  return {
    tenantId: finding.tenantId,
    findingId: finding.id,
    targetRef: finding.targetRef,
    sourceRevision: req.sourceRevision ?? null,
    advisory: {
      id: advisory.id,
      aliases: sortedUnique(advisory.aliases),
      modified: advisory.modified,
      vulnerableSymbols: sortedUnique(advisory.affected.flatMap((a) => a.vulnerableSymbols ?? [])),
    },
    asset: {
      purl: asset.purl ?? null,
      ecosystem: asset.ecosystem ?? null,
      name: asset.name,
      version: asset.version,
      manifestPath: asset.location.manifestPath ?? null,
    },
  };
}

/** sha256Hex(canonicalJson(...)) over the analyzer key, the request input and any analyzer-specific extras. */
export function analyzerInputHash(analyzer: string, req: ReachabilityRequest, extra: Record<string, unknown> = {}): string {
  return sha256Hex(canonicalJson({ analyzer, input: reachabilityInput(req), ...extra }));
}

/** All ids the advisory/finding is known by (canonical id, aliases), upper-cased for comparison. */
export function advisoryIdSet(req: ReachabilityRequest): Set<string> {
  return new Set(
    [req.advisory.id, ...req.advisory.aliases, req.finding.advisoryId, ...req.finding.aliases].map((s) => s.trim().toUpperCase()).filter(Boolean),
  );
}

export function sortedUnique(xs: readonly string[]): string[] {
  return [...new Set(xs)].sort();
}

export function purlType(asset: Asset): string | undefined {
  const m = /^pkg:([^/]+)\//.exec(asset.purl ?? '');
  return m?.[1]?.toLowerCase();
}

export function isGoAsset(asset: Asset): boolean {
  return asset.ecosystem === 'go' || purlType(asset) === 'golang';
}
