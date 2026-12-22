/**
 * The shape every "code without a package manager" detector returns (source fingerprints, bundled binaries,
 * build-script installs), and how it is merged into an SBOM.
 *
 * Certainty labels (owner rule: every uncertainty is labelled):
 *  - 'exact':     the version is written by the component itself (pom.properties, wheel METADATA, Go buildinfo,
 *                 cargo-auditable, a `pip install x==1.2` pin, a gitlink commit).
 *  - 'resolved':  derived from a declared reference (a git tag, a download URL that names the version).
 *  - 'estimated': inferred (source fingerprint best match, a version string found in a native binary).
 * Until contracts carry the label (Contract-change request in the PR), it is mapped onto `Asset.versionStatus`:
 * exact/resolved -> absent (exact), estimated -> exact only when the detector says it is safe to match on
 * (`matchable`), otherwise 'unresolved' plus a named gap.
 */
import type { Asset, Sbom } from '@cvecatcher/contracts';

export type Certainty = 'exact' | 'resolved' | 'estimated';

/** Where and how a component was identified. Never holds file content. */
export interface ComponentEvidence {
  /** Repo-relative path of the file (or directory, ending in "/") the identification came from. */
  path: string;
  /** Short machine label, e.g. "jar:pom.properties", "fingerprint", "dockerfile:pip", "gitlink". */
  how: string;
  /** Human detail (no content), e.g. "23 of 24 files match zlib 1.3.1". */
  detail?: string;
}

export interface IdentifiedComponent {
  asset: Asset;
  certainty: Certainty;
  evidence: ComponentEvidence[];
  /** Upstream commit, when known (git submodule gitlink, CMake GIT_TAG commit, fingerprint release tag commit). */
  commit?: string;
  /** Upstream git repository (OSV GIT ranges), when known. */
  repo?: string;
  /** 0..1 for estimated identifications. */
  confidence?: number;
}

const cmp = (a: string, b: string) => (a < b ? -1 : a > b ? 1 : 0);

export function sortComponents(cs: readonly IdentifiedComponent[]): IdentifiedComponent[] {
  return [...cs].sort((a, b) => cmp(a.asset.location.manifestPath ?? '', b.asset.location.manifestPath ?? '') || cmp(a.asset.name, b.asset.name) || cmp(a.asset.version, b.asset.version) || cmp(a.asset.id, b.asset.id));
}

/**
 * Appends components (deduplicated by asset id, and by purl/cpe+version against what the SBOM already has, so a
 * declared dependency is never doubled by a fingerprint or binary of the same package) and gaps. Components stay sorted
 * by id, gaps sorted and unique. Pure.
 */
export function mergeIdentifiedIntoSbom(sbom: Sbom, components: readonly IdentifiedComponent[], coverageGaps: readonly string[] = []): Sbom {
  const ids = new Set(sbom.components.map((c) => c.id));
  const keys = new Set(sbom.components.map(identityKey));
  const added: Asset[] = [];
  for (const c of components) {
    const k = identityKey(c.asset);
    if (ids.has(c.asset.id) || keys.has(k)) continue;
    ids.add(c.asset.id);
    keys.add(k);
    added.push(c.asset);
  }
  const gaps = [...new Set([...(sbom.coverageGaps ?? []), ...coverageGaps])].sort(cmp);
  return { ...sbom, components: [...sbom.components, ...added].sort((a, b) => cmp(a.id, b.id)), ...(gaps.length ? { coverageGaps: gaps } : {}) };
}

function identityKey(a: Asset): string {
  const purl = a.purl ? a.purl.replace(/[?#].*$/, '').toLowerCase() : '';
  return `${a.location.manifestPath ?? ''}\u0000${purl || a.cpe || a.name}\u0000${a.version}`;
}

/** purl-safe encoding of one segment ("+" becomes %2B, as the purl spec requires). */
export function purlSegment(s: string): string {
  return encodeURIComponent(s);
}

// ------------------------------------------------------------------ commit matching (WP-130 implements the matcher)
/** A component known by upstream commit: what an OSV GIT range matcher needs. */
export interface CommitQuery {
  assetId: string;
  repo: string;
  commit: string;
}

/**
 * Port of WP-130's OSV GIT range matcher: is `commit` of `repo` inside an affected range? Returns advisory ids.
 * Coded against an interface here (fake in tests); WP-130 owns the implementation.
 */
export interface GitCommitMatcher {
  affected(query: { repo: string; commit: string }): Promise<string[]>;
}

/** Components that carry a commit and a repository, sorted and unique. */
export function commitQueries(components: readonly IdentifiedComponent[]): CommitQuery[] {
  const out = new Map<string, CommitQuery>();
  for (const c of components) if (c.commit && c.repo) out.set(`${c.asset.id}\u0000${c.commit}`, { assetId: c.asset.id, repo: c.repo, commit: c.commit });
  return [...out.values()].sort((a, b) => cmp(a.assetId, b.assetId) || cmp(a.commit, b.commit));
}

/** Runs the commit matcher over every commit-identified component: assetId -> advisory ids (sorted). */
export async function matchByCommit(components: readonly IdentifiedComponent[], matcher: GitCommitMatcher): Promise<Map<string, string[]>> {
  const out = new Map<string, string[]>();
  for (const q of commitQueries(components)) {
    const ids = await matcher.affected({ repo: q.repo, commit: q.commit });
    if (ids.length) out.set(q.assetId, [...new Set([...(out.get(q.assetId) ?? []), ...ids])].sort(cmp));
  }
  return out;
}
