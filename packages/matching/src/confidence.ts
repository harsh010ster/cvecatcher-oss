/**
 * How certain a match is. Every finding carries one label, so an estimate is never shown as a fact:
 *   - 'exact': the component's exact version is in a range of a reviewed advisory record;
 *   - 'unreviewed-source': the matching range comes from an unreviewed record (GitHub unreviewed advisories): never
 *     "critical" until a reviewed source agrees (`capPriorityForConfidence`);
 *   - 'assumed-toolchain': Go standard library matched at the minimum Go version of a `go` directive, because go.mod
 *     names no `toolchain` (see `assumedGoToolchainVersion`);
 *   - 'cpe-match': identified by CPE (vendored C/C++, NVD configurations) rather than by package identity.
 *
 * contracts v0.12 has no field for it (contract-change request in the WP-130 PR: `MatchCandidate.confidence`).
 * Until it lands the label travels in `MatchReport.confidence` (non-exact matches only) and `LabelledMatchCandidate`.
 * Pure.
 */
import type { Advisory, AffectedRange, Asset, MatchCandidate, Priority } from '@cvecatcher/contracts';
import { TIER_THRESHOLDS, tierFor } from './scorer.js';

export type MatchConfidence = 'exact' | 'unreviewed-source' | 'assumed-toolchain' | 'cpe-match';
export const MATCH_CONFIDENCES: readonly MatchConfidence[] = ['exact', 'unreviewed-source', 'assumed-toolchain', 'cpe-match'];

/** Local type until `MatchCandidate.confidence` is in contracts. */
export type LabelledMatchCandidate = MatchCandidate & { confidence: MatchConfidence; confidenceDetail?: string };

/** A non-exact label in `MatchReport.confidence`. */
export interface MatchConfidenceLabel {
  assetId: string;
  advisoryId: string;
  confidence: Exclude<MatchConfidence, 'exact'>;
  /** Short, secret-free reason, e.g. "go directive 1.22.0; toolchain unknown". */
  detail: string;
}

/**
 * Local extension of `AffectedRange` until contracts carry review status: GitHub unreviewed advisories are imported
 * with `reviewed: false` on their ranges (feeds/ghsa, WP-130). Absent = reviewed (every other source).
 */
export type ReviewedAffectedRange = AffectedRange & { reviewed?: boolean };

export function isUnreviewedRange(aff: AffectedRange | undefined): boolean {
  return (aff as ReviewedAffectedRange | undefined)?.reviewed === false;
}

/** Go stdlib asset whose version is only the `go` directive's minimum (inventory: versionStatus 'range'). */
export function isAssumedGoToolchainAsset(asset: Pick<Asset, 'ecosystem' | 'name' | 'versionStatus' | 'purl'>): boolean {
  const go = asset.ecosystem === 'go' || (asset.purl?.startsWith('pkg:golang/') ?? false);
  return go && asset.name === 'stdlib' && asset.versionStatus === 'range';
}

/**
 * The version an assumed-toolchain match uses: the `go` directive is the MINIMUM Go version that can build the module
 * (Go >= 1.21 refuses older toolchains), so it is a lower bound of what builds it. Rule (stated in the WP-130 PR):
 * a stdlib advisory is reported when it affects that minimum, labelled 'assumed-toolchain', with the advisory's fixed
 * version as the fix; the gap stays, so the user can add a `toolchain` line for an exact answer. null when the
 * asset is not such a component or its version is not a Go version.
 */
export function assumedGoToolchainVersion(asset: Pick<Asset, 'ecosystem' | 'name' | 'versionStatus' | 'purl' | 'version'>): string | null {
  if (!isAssumedGoToolchainAsset(asset)) return null;
  const v = asset.version.replace(/^>=\s*/, '').trim();
  return /^v?\d+\.\d+(?:\.\d+)?$/.test(v) ? v : null;
}

/** The label of one candidate, from the asset, how it matched and the affected entry that matched. */
export function matchConfidence(candidate: MatchCandidate, advisory: Pick<Advisory, 'affected'>): { confidence: MatchConfidence; detail?: string } {
  const a = candidate.asset;
  if (isAssumedGoToolchainAsset(a)) return { confidence: 'assumed-toolchain', detail: `go directive ${a.version.replace(/^>=\s*/, '')}; toolchain unknown` };
  if (isUnreviewedRange(advisory.affected[candidate.affectedIndex])) return { confidence: 'unreviewed-source', detail: 'from an unreviewed advisory record' };
  if (candidate.matchedBy === 'cpe') return { confidence: 'cpe-match', detail: 'identified by CPE' };
  return { confidence: 'exact' };
}

/** Labels every candidate (input order kept). Advisories are looked up by id; an unknown id is labelled 'exact'. */
export function labelCandidates(candidates: readonly MatchCandidate[], advisories: readonly Advisory[]): LabelledMatchCandidate[] {
  const byId = new Map(advisories.map((x) => [x.id, x]));
  return candidates.map((c) => {
    const adv = byId.get(c.advisoryId);
    const l = adv ? matchConfidence(c, adv) : { confidence: 'exact' as const };
    return { ...c, confidence: l.confidence, ...(l.detail ? { confidenceDetail: l.detail } : {}) };
  });
}

/**
 * "Never critical without review": an 'unreviewed-source' match is capped just below the critical threshold (tier
 * 'high') unless it is in KEV or a malicious package, which are facts independent of the record's review. Other labels
 * are unchanged. Pure.
 */
export function capPriorityForConfidence(priority: Priority, confidence: MatchConfidence): Priority {
  if (confidence !== 'unreviewed-source' || priority.factors.kev || priority.factors.malicious) return priority;
  if (priority.score < TIER_THRESHOLDS.critical) return priority;
  const score = TIER_THRESHOLDS.critical - 1;
  return { ...priority, score, tier: tierFor(score) };
}
