/**
 * How much each coverage gap may hide. A gap that says "dependencies of these 14 packages were not checked"
 * is honest but gives no sense of size; the estimate makes it "~18-39 indirect packages". Every number is labelled
 * with how it was obtained (CoverageGap uncertainty rule: exact vs resolved vs estimated):
 *   - exact:              the gap itself counts what was not checked (unresolved versions: N packages);
 *   - dependency-counts:  per-package transitive dependency counts the caller has cached (deps.dev / registry cache),
 *                         never fetched here;
 *   - ecosystem-median:   indirect-per-direct ratios and per-build sizes measured on the golden corpus
 *                         (35 real repositories, of which apps/cli/test/golden has the permissively licensed ones; see TRANSITIVE_RATIOS).
 * A gap with nothing to estimate from gets no estimate ("size unknown"), never a made-up number.
 *
 * Pure and deterministic. TODO(contracts): CoverageGap.estimate (requested in the WP-134 PR); until then the estimate
 * is returned next to the gap (EstimatedGap) and rendered into the CLI line by formatGapWithEstimate.
 */
import type { CoverageGap, Ecosystem } from '@cvecatcher/contracts';

export interface GapEstimate {
  /** Fewest packages the gap may hide (0 when it may hide nothing). */
  min: number;
  /** Most packages it may hide, at the stated basis. */
  max: number;
  basis: 'exact' | 'dependency-counts' | 'ecosystem-median';
  /** What is counted, e.g. "indirect packages" or "packages". */
  unit: string;
  /** One readable sentence, e.g. "may hide ~18-39 indirect packages (PyPI median 2.5x per pin, golden corpus)". */
  text: string;
}

export type EstimatedGap = CoverageGap & { estimate?: GapEstimate };

/**
 * Total-to-direct component ratio of lockfile-backed manifests, per ecosystem, measured on the golden corpus
 * (2026-12-02, WP-134): one sample per case (sum of components / sum of direct components over the case's manifests
 * that list transitive packages), then the median and the interquartile range by nearest rank over cases (min and max
 * with fewer than 4 cases). `cases` = how many golden repositories the numbers rest on.
 * Re-measure: `npx vitest run test/gap-estimates.golden.test.ts` (packages/inventory) prints the current table.
 */
export const TRANSITIVE_RATIOS: Readonly<Partial<Record<Ecosystem, { low: number; median: number; high: number; cases: number }>>> = {
  npm: { low: 12.25, median: 19.09, high: 29.32, cases: 13 },
  pypi: { low: 2.23, median: 2.49, high: 2.8, cases: 7 },
  maven: { low: 3.31, median: 5.19, high: 6.48, cases: 5 },
  go: { low: 1.74, median: 4.69, high: 7.1, cases: 3 },
  rubygems: { low: 2.41, median: 17.67, high: 104, cases: 3 },
  composer: { low: 4.13, median: 6.17, high: 8.21, cases: 2 },
  nuget: { low: 6.65, median: 32.54, high: 58.43, cases: 2 },
  swift: { low: 2.6, median: 5.8, high: 9, cases: 2 },
  cargo: { low: 6.83, median: 6.83, high: 6.83, cases: 1 },
  cran: { low: 5.14, median: 5.14, high: 5.14, cases: 1 },
  hex: { low: 1.77, median: 1.77, high: 1.77, cases: 1 },
  pub: { low: 3.36, median: 3.36, high: 3.36, cases: 1 },
};

/**
 * Components per Maven module (pom.xml / Gradle project) when statically resolved, golden corpus 2026-12-02: per-case
 * median of components per manifest, then quartiles over the 6 JVM cases. Used for a build whose resolution is off or
 * failed as a whole (nothing of it was inventoried).
 */
/** Fewest golden repositories a ratio must rest on before it is used for an estimate. */
export const MIN_RATIO_CASES = 3;

export const MAVEN_MODULE_SIZE = { low: 22, median: 53, high: 92, cases: 6 } as const;

const LABEL: Partial<Record<Ecosystem, string>> = {
  npm: 'npm', pypi: 'PyPI', maven: 'Maven', go: 'Go', rubygems: 'RubyGems', composer: 'Composer', nuget: 'NuGet', swift: 'SwiftPM',
  cargo: 'Cargo', cran: 'CRAN', hex: 'Hex', pub: 'Pub',
};

/** Ecosystem of a gap: typed field, else the file name or the wording of the line. */
export function gapEcosystem(g: CoverageGap): Ecosystem | undefined {
  if (g.ecosystem) return g.ecosystem;
  const p = g.path ?? '';
  const t = `${p} ${g.detail}`;
  const rules: [RegExp, Ecosystem][] = [
    [/\bPyPI\b|requirements[^/\s]*\.(txt|in)\b|pyproject\.toml|Pipfile|setup\.(py|cfg)\b|uv\.lock|poetry\.lock/, 'pypi'],
    [/\bMaven\b|\bGradle\b|pom\.xml|\.gradle(\.kts)?\b|gradle\.lockfile/, 'maven'],
    [/\bnpm\b|package\.json|package-lock\.json|yarn\.lock|pnpm-lock\.yaml/, 'npm'],
    [/\bgems?\b|Gemfile/, 'rubygems'],
    [/\bComposer\b|composer\.json/, 'composer'],
    [/\bcrates?\b|Cargo\.toml/, 'cargo'],
    [/\bgo\.mod\b|\bGo modules?\b/, 'go'],
    [/\bNuGet\b|\.(cs|fs|vb)proj\b/, 'nuget'],
    [/\bHex\b|mix\.exs/, 'hex'],
  ];
  return rules.find(([re]) => re.test(t))?.[1];
}

/** Transitive dependency counts the caller has cached (deps.dev `:dependencies` node count minus the root, registry cache). */
export type DependencyCountLookup = (ecosystem: Ecosystem, name: string, version: string) => number | undefined;

export interface EstimateOptions {
  dependencyCounts?: DependencyCountLookup;
}

const range = (min: number, max: number) => (min === max ? `${min}` : `${min}-${max}`);
const x = (r: number) => `${Number(r.toFixed(1))}x`;

/** Pins whose indirect dependencies are unknown: from a typed gap's count, or the PyPI line "dependencies of these N packages". */
function pinsOf(g: CoverageGap): number | undefined {
  const m = /dependencies of (these (\d+) packages|this package) were not (checked|resolved)|indirect dependencies of (\d+) /.exec(g.detail);
  if (!m) return undefined;
  return Number(m[2] ?? m[4] ?? 1);
}

/**
 * The estimate for one gap, or undefined when nothing supports one. `packages` (requirementsTransitiveGap) lets cached
 * dependency counts replace the median.
 */
export function estimateGap(g: CoverageGap & { packages?: readonly { name: string; version: string }[] }, o: EstimateOptions = {}): GapEstimate | undefined {
  const eco = gapEcosystem(g);
  const label = eco ? LABEL[eco] ?? eco : undefined;
  // A ratio measured on fewer than 3 repositories is not "typical": no number from it (integrator, wave 23 review).
  const measured = eco ? TRANSITIVE_RATIOS[eco] : undefined;
  const ratio = measured && measured.cases >= MIN_RATIO_CASES ? measured : undefined;

  // 1. Indirect dependencies of pinned packages (requirements files that are not a complete lock).
  const pins = pinsOf(g);
  if (pins !== undefined && pins > 0) {
    if (eco && o.dependencyCounts && g.packages?.length) {
      const counts = g.packages.map((p) => o.dependencyCounts!(eco, p.name, p.version));
      const known = counts.filter((c): c is number => c !== undefined);
      if (known.length === counts.length) {
        // Shared dependencies overlap: at least the largest single closure, at most their sum.
        const min = Math.max(0, ...known), max = known.reduce((a, b) => a + b, 0);
        return { min, max, basis: 'dependency-counts', unit: 'indirect packages', text: `may hide ~${range(min, max)} indirect packages (dependency counts of the ${pins} pinned packages)` };
      }
    }
    if (ratio) {
      const min = Math.round(pins * (ratio.low - 1)), max = Math.round(pins * (ratio.high - 1));
      return {
        min, max, basis: 'ecosystem-median', unit: 'indirect packages',
        text: `may hide ~${range(min, max)} indirect packages (typically ${x(ratio.low)}-${x(ratio.high)} packages per pin for ${label}, golden-corpus median ${x(ratio.median)} over ${ratio.cases} repositories)`,
      };
    }
    return undefined;
  }

  // 2. Versions that are ranges or unknown: exactly these packages were listed but not matched.
  if (g.kind === 'unresolved-version' && g.count > 0) {
    return { min: g.count, max: g.count, basis: 'exact', unit: 'packages', text: `${g.count} package${g.count === 1 ? '' : 's'} not matched (exact count)` };
  }

  // 2b. Gaps that already count the packages they skipped: git/URL/local packages with no registry release, VCS
  // requirements, local or editable projects, lockfile entries of a format we do not read (Podfile.lock pods).
  const counted = /(?:^|: )(\d+) (?:[A-Za-z]+ ){0,3}(packages|crates|gems|pods|dependencies|requirements|projects)\b[^]*?(were not checked|not inventoried|no registry release|have no version)/.exec(g.detail)
    ?? /\((\d+) (entries)\)$/.exec(g.detail);
  if (counted && g.kind !== 'unread-manifest') {
    const n = Number(counted[1]);
    if (n > 0) return { min: n, max: n, basis: 'exact', unit: 'packages', text: `${n} package${n === 1 ? '' : 's'} not checked (exact count; their own dependencies are not counted)` };
  }
  if (counted && counted[2] === 'entries' && /not inventoried yet/.test(g.detail)) {
    const n = Number(counted[1]);
    return { min: n, max: n, basis: 'exact', unit: 'packages', text: `${n} package${n === 1 ? '' : 's'} not checked (exact count from the lockfile)` };
  }

  // 3. A manifest without a lockfile, or a build not resolved: N declared entries plus their indirect dependencies.
  const whole = /not inventoried|transitive resolution is off|static resolution failed|could not be read/.test(g.detail);
  if (eco === 'maven' && (g.kind === 'resolution-failed' || g.kind === 'unread-manifest' || g.kind === 'not-inventoried') && /transitive resolution is off|static resolution failed/.test(g.detail)) {
    const modules = Number(/(\d+) pom\.xml project/.exec(g.detail)?.[1] ?? 1);
    const min = modules * MAVEN_MODULE_SIZE.low, max = modules * MAVEN_MODULE_SIZE.high;
    return {
      min, max, basis: 'ecosystem-median', unit: 'packages',
      text: `may hide ~${range(min, max)} packages (${modules} build${modules === 1 ? '' : 's'}; a statically resolved JVM module has ${MAVEN_MODULE_SIZE.low}-${MAVEN_MODULE_SIZE.high} packages, golden corpus)`,
    };
  }
  if (ratio && g.kind === 'unread-manifest' && whole && g.count > 1) {
    const min = Math.round(g.count * ratio.low), max = Math.round(g.count * ratio.high);
    return {
      min, max, basis: 'ecosystem-median', unit: 'packages',
      text: `may hide ~${range(min, max)} packages (${g.count} declared, typically ${x(ratio.low)}-${x(ratio.high)} with indirect dependencies for ${label}, golden corpus)`,
    };
  }
  return undefined;
}

/** Each gap with its estimate (when one is supported). Order and content of the gaps are unchanged. */
export function withGapEstimates<G extends CoverageGap>(gaps: readonly G[], o: EstimateOptions = {}): (G & { estimate?: GapEstimate })[] {
  return gaps.map((g) => {
    const estimate = estimateGap(g, o);
    return estimate ? { ...g, estimate } : { ...g };
  });
}

/** The CLI / report line: the gap's text plus its estimate, e.g. "<detail> (may hide ~18-39 indirect packages ...)". */
export function formatGapWithEstimate(g: EstimatedGap): string {
  return g.estimate ? `${g.detail} [${g.estimate.text}]` : g.detail;
}

/** Sum of the estimates of a scan's gaps, for a headline ("gaps may hide ~120-480 packages"); exact counts included. */
export function totalEstimate(gaps: readonly EstimatedGap[]): { min: number; max: number; estimated: number; unknown: number } {
  let min = 0, max = 0, estimated = 0, unknown = 0;
  for (const g of gaps) {
    if (g.estimate) { min += g.estimate.min; max += g.estimate.max; estimated++; } else unknown++;
  }
  return { min, max, estimated, unknown };
}
