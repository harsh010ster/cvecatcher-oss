import type { Advisory, AffectedRange, FixCandidate, PackageVersion, RangeEvent, VersionScheme } from '@cvecatcher/contracts';

/**
 * Input of EcosystemAdapter.minimalSafeUpgrade (kept structurally identical to the contract).
 * Shared by the npm and PyPI adapters.
 */
export interface MinimalSafeUpgradeInput {
  packageName: string;
  currentVersion: string;
  constraint?: string;
  advisory: Advisory;
  otherAdvisories: Advisory[];
  now: string;
}

/**
 * Pure selection of the minimal safe upgrade. Mirrors FakeEcosystemAdapter (contracts/fakes) exactly:
 *  1. candidates = non-yanked, scheme-valid versions strictly greater than current, ascending;
 *  2. fixed = candidates not affected by any range of `advisory` for this package;
 *  3. target = lowest fixed version inside the constraint with no remaining advisories,
 *     else lowest fixed version with no remaining advisories, else lowest fixed version.
 *     Stable versions first: a pre-release (4.0.0-alpha.2) is only the target when no stable version is fixed, or when the
 *     project already runs a pre-release.
 * `samePackage` decides whether an AffectedRange belongs to the package (exact name for npm,
 * PEP 503-normalized for PyPI). Deterministic: output depends only on the inputs.
 * Range bounds the scheme rejects never fail the selection (WP-43, dogfood metabase/woocommerce: OSV `introduced: "13.0"`
 * on next made every next fix lookup throw): see evaluableRanges.
 */
export function computeMinimalSafeUpgrade(
  scheme: VersionScheme,
  versions: readonly PackageVersion[],
  i: MinimalSafeUpgradeInput,
  samePackage: (range: AffectedRange, packageName: string) => boolean,
): FixCandidate | null {
  const ranges = i.advisory.affected.filter((r) => samePackage(r, i.packageName)).flatMap((r) => evaluableRanges(scheme, r));
  if (!scheme.isValid(i.currentVersion)) return null;
  const candidates = [...new Set(
    versions
      .filter((v) => !v.yanked && scheme.isValid(v.version) && scheme.compare(v.version, i.currentVersion) > 0)
      .map((v) => v.version),
  )].sort((a, b) => scheme.compare(a, b));
  const fixed = candidates.filter((v) => !ranges.some((r) => tolerantIsAffected(scheme, v, r)));
  if (!fixed.length) return null;
  const remainingFor = (v: string) =>
    i.otherAdvisories
      .filter((a) => a.affected.some((r) => samePackage(r, i.packageName) && evaluableRanges(scheme, r).some((e) => tolerantIsAffected(scheme, v, e))))
      .map((a) => a.id);
  const inConstraint = fixed.filter((v) => !i.constraint || scheme.satisfies(v, i.constraint));
  const clean = (list: string[]) => list.find((v) => remainingFor(v).length === 0);
  const pick = (keep: (v: string) => boolean) => clean(inConstraint.filter(keep)) ?? clean(fixed.filter(keep)) ?? fixed.find(keep);
  const target = (isPreRelease(scheme.ecosystem, i.currentVersion) ? undefined : pick((v) => !isPreRelease(scheme.ecosystem, v))) ?? pick(() => true)!;
  return {
    currentVersion: i.currentVersion,
    targetVersion: target,
    bump: scheme.bumpType(i.currentVersion, target),
    fixedVersions: fixed,
    remainingAdvisories: remainingFor(target),
    withinConstraint: !i.constraint || scheme.satisfies(target, i.constraint),
    foundAt: i.now,
  };
}

/** npm "1.0.0-beta.1"; PyPI "1.0a1", "1.0rc1", "1.0.dev3" (there "1.0-1" is a post-release). Build metadata is ignored. */
function isPreRelease(ecosystem: string, version: string): boolean {
  const v = version.split('+', 1)[0]!;
  return ecosystem === 'pypi' ? /\d[._-]?(?:a|b|c|rc|alpha|beta|pre|preview|dev)[._-]?\d*(?:$|[._-])/i.test(v) : v.includes('-');
}

/** "13.0" -> "13.0.0", "v2" -> "2.0.0": partial numeric versions as OSV sometimes publishes them for npm. */
function coerceBound(scheme: VersionScheme, value: string): string | undefined {
  if (scheme.isValid(value)) return value;
  const m = /^\s*v?(\d+)(?:\.(\d+))?(?:\.(\d+))?\s*$/.exec(value);
  if (!m) return undefined;
  const coerced = `${m[1]}.${m[2] ?? '0'}.${m[3] ?? '0'}`;
  return scheme.isValid(coerced) ? coerced : undefined;
}

/**
 * The parts of an AffectedRange the scheme can evaluate, one AffectedRange per VersionRange: invalid bounds are coerced
 * ("13.0" -> "13.0.0"); a VersionRange with a bound that cannot be coerced is dropped on its own, so the advisory's
 * other ranges still decide (instead of the whole lookup throwing). Explicit `versions` are kept.
 */
export function evaluableRanges(scheme: VersionScheme, r: AffectedRange): AffectedRange[] {
  const out: AffectedRange[] = [];
  if (r.versions?.length) out.push({ ...r, ranges: [] });
  for (const range of r.ranges) {
    if (range.type === 'GIT') continue;
    let ok = true;
    const events = range.events.map((e): RangeEvent => {
      const [k, v] = Object.entries(e)[0] as [string, string];
      if ((k === 'introduced' && v === '0') || (k === 'limit' && v === '*')) return e;
      const c = coerceBound(scheme, v);
      if (c === undefined) ok = false;
      return { [k]: c ?? v } as RangeEvent;
    });
    if (ok) out.push({ ...r, versions: [], ranges: [{ ...range, events }] });
  }
  return out;
}

/** scheme.isAffected that never throws: an unevaluable range does not affect the version. */
function tolerantIsAffected(scheme: VersionScheme, version: string, r: AffectedRange): boolean {
  try {
    return scheme.isAffected(version, r);
  } catch {
    return false;
  }
}

/** Deterministic ordering for listVersions: valid versions by the scheme, then invalid ones lexicographically. */
export function sortPackageVersions(scheme: VersionScheme, versions: PackageVersion[]): PackageVersion[] {
  const valid = versions.filter((v) => scheme.isValid(v.version)).sort((a, b) => scheme.compare(a.version, b.version) || cmpStr(a.version, b.version));
  const invalid = versions.filter((v) => !scheme.isValid(v.version)).sort((a, b) => cmpStr(a.version, b.version));
  return [...valid, ...invalid];
}

export function cmpStr(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}
