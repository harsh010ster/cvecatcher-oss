/**
 * Shared minimal-safe-upgrade selection used by the Maven, Go and OCI adapters.
 * Mirrors FakeEcosystemAdapter.minimalSafeUpgrade from @cvecatcher/contracts/fakes, with three
 * documented refinements:
 *   1. advisory ranges are filtered by ecosystem as well as package name;
 *   2. a per-adapter `toScheme` view lets registry spellings ("v1.2.3", "20.11-alpine") be compared
 *      by the injected VersionScheme while the original spelling is returned;
 *   3. pre-releases are only proposed when the current version is itself a pre-release or no stable
 *      fixed version exists.
 */
import type { Advisory, AffectedRange, Ecosystem, FixCandidate, PackageVersion, VersionScheme } from '@cvecatcher/contracts';

export interface MinimalSafeUpgradeInput {
  packageName: string;
  currentVersion: string;
  constraint?: string;
  advisory: Advisory;
  otherAdvisories: Advisory[];
  now: string;
}

export interface UpgradeView {
  ecosystem: Ecosystem;
  scheme: VersionScheme;
  /** Version string as the scheme should see it. Return null to exclude a candidate. Defaults to identity. */
  toScheme?: (version: string) => string | null;
  /** Pre-release detector applied to the registry spelling. Defaults to "never". */
  isPrerelease?: (version: string) => boolean;
  /** Extra affected check on the registry spelling (e.g. an OSV `versions` list naming full tags). */
  explicitlyAffected?: (version: string, range: AffectedRange) => boolean;
  /** Package-name equality for advisory ranges (e.g. "node" == "docker.io/library/node"). Defaults to ===. */
  samePackage?: (advisoryName: string, packageName: string) => boolean;
}

export function rangesFor(
  advisory: Advisory, ecosystem: Ecosystem, packageName: string,
  same: (advisoryName: string, packageName: string) => boolean = (a, b) => a === b,
): AffectedRange[] {
  return advisory.affected.filter((r) => r.packageName !== undefined && same(r.packageName, packageName) && (r.ecosystem === undefined || r.ecosystem === ecosystem));
}

export function selectMinimalSafeUpgrade(view: UpgradeView, versions: PackageVersion[], i: MinimalSafeUpgradeInput): FixCandidate | null {
  const { scheme, ecosystem } = view;
  const toScheme = view.toScheme ?? ((v: string) => v);
  const isPre = view.isPrerelease ?? (() => false);
  const current = toScheme(i.currentVersion);
  if (current === null || !scheme.isValid(current)) return null;

  const affected = (v: string, s: string, r: AffectedRange) => scheme.isAffected(s, r) || (view.explicitlyAffected?.(v, r) ?? false);
  const ranges = rangesFor(i.advisory, ecosystem, i.packageName, view.samePackage);

  const seen = new Set<string>();
  const all: { v: string; s: string }[] = [];
  for (const pv of versions) {
    if (pv.yanked || seen.has(pv.version)) continue;
    const s = toScheme(pv.version);
    if (s === null || !scheme.isValid(s) || scheme.compare(s, current) <= 0) continue;
    seen.add(pv.version);
    all.push({ v: pv.version, s });
  }
  // Stable sort by scheme order, ties broken by spelling so the output is byte-identical for identical input.
  all.sort((a, b) => scheme.compare(a.s, b.s) || (a.v < b.v ? -1 : a.v > b.v ? 1 : 0));

  const fixedAll = all.filter((c) => !ranges.some((r) => affected(c.v, c.s, r)));
  const fixedStable = isPre(i.currentVersion) ? fixedAll : fixedAll.filter((c) => !isPre(c.v));
  const fixed = fixedStable.length ? fixedStable : fixedAll;
  if (!fixed.length) return null;

  const satisfies = (s: string) => {
    if (!i.constraint) return true;
    try { return scheme.satisfies(s, i.constraint); } catch { return false; }
  };
  const remainingFor = (c: { v: string; s: string }) =>
    i.otherAdvisories
      .filter((a) => rangesFor(a, ecosystem, i.packageName, view.samePackage).some((r) => affected(c.v, c.s, r)))
      .map((a) => a.id)
      .sort();
  const clean = (list: typeof fixed) => list.find((c) => remainingFor(c).length === 0);
  const inConstraint = fixed.filter((c) => satisfies(c.s));
  const target = clean(inConstraint) ?? clean(fixed) ?? fixed[0]!;
  return {
    currentVersion: i.currentVersion,
    targetVersion: target.v,
    bump: scheme.bumpType(current, target.s),
    fixedVersions: fixed.map((c) => c.v),
    remainingAdvisories: remainingFor(target),
    withinConstraint: satisfies(target.s),
    foundAt: i.now,
  };
}

/** Decode an HttpClient body. */
export function bodyText(body: Uint8Array): string {
  return new TextDecoder().decode(body);
}

/** Thrown when a registry answers with an unexpected status. Carries no headers or bodies (they may hold tokens). */
export class RegistryResponseError extends Error {
  constructor(readonly ecosystem: Ecosystem, readonly status: number, readonly url: string) {
    super(`${ecosystem} registry returned HTTP ${status} for ${url}`);
    this.name = 'RegistryResponseError';
  }
}
