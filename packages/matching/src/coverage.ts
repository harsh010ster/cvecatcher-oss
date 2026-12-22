// Wave 6 D: ONE definition of "was this component actually checked?", used by the CLI and the worker alike.
// Before, the CLI (unsupportedCoverage: "no OSV name") and the worker (uncheckedComponents: "a scheme exists") disagreed,
// and components with a range/unknown version were never counted anywhere. Pure and deterministic.
import { ECOSYSTEM_INFO, type Asset, type CoverageGap, type CoverageSummary, type Ecosystem } from '@cvecatcher/contracts';
import { parsePurl } from './purl.js';

/** Labels for purl types that map to no ecosystem. */
const PURL_TYPE_LABELS: Record<string, string> = {
  github: 'GitHub Actions', clojars: 'Clojure, Clojars', cocoapods: 'CocoaPods', nix: 'Nix', conan: 'C/C++, Conan',
  generic: 'no package registry', bitbucket: 'Bitbucket', conda: 'Conda', jsr: 'Deno, JSR', swid: 'SWID tag',
};

/** Purl type of a component without an ecosystem ("cpe" for CPE-only, "unknown" for neither). */
export function purlTypeOfAsset(c: Pick<Asset, 'purl' | 'cpe'>): string {
  if (c.purl) {
    try {
      const p = parsePurl(c.purl);
      if (p) return p.type.toLowerCase();
    } catch { /* fall through */ }
    return /^pkg:([^/@?#]+)/i.exec(c.purl)?.[1]?.toLowerCase() ?? 'unknown';
  }
  return c.cpe ? 'cpe' : 'unknown';
}

/**
 * `AssetLocation.configuration` the PyPI reader sets on packages from a requirements file that is not a complete
 * lock (same value as `PYPI_INCOMPLETE_LOCK_CONFIGURATION` in @cvecatcher/ecosystems; matching does not depend on it).
 * Only those packages were inventoried, not their dependencies.
 * TODO(contracts): a dedicated AssetLocation / CoverageSummary field (WP-95 PR, contract-change requests).
 */
export const INCOMPLETE_LOCK_CONFIGURATION = 'requirements file, not a complete lock';

/** Suffix of a `byEcosystem` key whose components were checked without their dependencies ("pypi (direct only)"). */
export const DIRECT_ONLY_SUFFIX = ' (direct only)';

/** Was this component read from a file that lists only direct dependencies (their own dependencies unchecked)? */
export function isDirectOnlyAsset(a: Pick<Asset, 'location'>): boolean {
  return a.location?.configuration === INCOMPLETE_LOCK_CONFIGURATION;
}

export interface CoverageAssessment {
  summary: CoverageSummary;
  /** Sorted: the text lines are the same order as `gaps`. */
  gaps: CoverageGap[];
  lines: string[];
}

type Why = 'ok' | 'unsupported' | 'no-scheme' | 'inexact';

function classify(a: Asset, hasScheme: (e: Ecosystem) => boolean, cpe: boolean): { key: string; why: Why } {
  // CPE-identified components (vendored C/C++, appliances) are checked only where CPE advisories are queried.
  if (!a.ecosystem && (a.cpe || (a.vendor && a.product))) return { key: 'cpe', why: cpe ? 'ok' : 'unsupported' };
  if (a.ecosystem && a.cpe && cpe) return { key: a.ecosystem, why: 'ok' };
  if (!a.ecosystem) return { key: `pkg:${purlTypeOfAsset(a)}`, why: 'unsupported' };
  const e = a.ecosystem;
  if (!ECOSYSTEM_INFO[e].osvNames.length) return { key: e, why: 'unsupported' };
  if (!hasScheme(e)) return { key: e, why: 'no-scheme' };
  if (a.versionStatus && a.versionStatus !== 'exact') return { key: e, why: 'inexact' };
  return { key: e, why: 'ok' };
}

/**
 * What the matcher can evaluate, per ecosystem (or purl type), and a typed gap for everything else.
 * `hasScheme`: the matcher's scheme registry (`schemes.has`).
 */
export function assessCoverage(
  components: readonly Asset[],
  hasScheme: (e: Ecosystem) => boolean,
  opts: { cpeMatching?: boolean } = {},
): CoverageAssessment {
  const per = new Map<string, { checked: number; total: number; unsupported: number; noScheme: number; inexact: number; directOnly: number }>();
  for (const a of components) {
    const { key, why } = classify(a, hasScheme, opts.cpeMatching ?? false);
    const s = per.get(key) ?? { checked: 0, total: 0, unsupported: 0, noScheme: 0, inexact: 0, directOnly: 0 };
    s.total++;
    if (why === 'ok' && isDirectOnlyAsset(a)) { s.checked++; s.directOnly++; }
    else if (why === 'ok') s.checked++;
    else if (why === 'unsupported') s.unsupported++;
    else if (why === 'no-scheme') s.noScheme++;
    else s.inexact++;
    per.set(key, s);
  }
  const keys = [...per.keys()].sort(cmp);
  const gaps: CoverageGap[] = [];
  for (const key of keys) {
    const s = per.get(key)!;
    const isType = key.startsWith('pkg:') || key === 'cpe';
    const eco = isType ? undefined : (key as Ecosystem);
    if (s.unsupported) {
      if (eco) {
        gaps.push({ kind: 'unsupported-ecosystem', ecosystem: eco, count: s.unsupported, detail: `${s.unsupported} ${eco} components were not checked: ${eco} advisories are not supported yet` });
      } else {
        const type = key === 'cpe' ? 'cpe' : key.slice(4);
        if (type === 'cpe') {
          gaps.push({ kind: 'unsupported-ecosystem', purlType: 'cpe', count: s.unsupported, detail: `${s.unsupported} components identified by CPE only were not checked: no CPE advisory lookup in this mode` });
        } else if (type === 'unknown') {
          gaps.push({ kind: 'unsupported-ecosystem', count: s.unsupported, detail: `${s.unsupported} components of an unrecognised type were not checked` });
        } else {
          const label = PURL_TYPE_LABELS[type];
          gaps.push({ kind: 'unsupported-ecosystem', purlType: type, count: s.unsupported, detail: `${s.unsupported} pkg:${type} components${label ? ` (${label})` : ''} were not checked: no advisory source for this package type yet` });
        }
      }
    }
    if (s.noScheme && eco) {
      gaps.push({ kind: 'no-version-scheme', ecosystem: eco, count: s.noScheme, detail: `${s.noScheme} ${eco} components were not checked: no version ordering for ${eco}` });
    }
    if (s.inexact && eco) {
      gaps.push({ kind: 'unresolved-version', ecosystem: eco, count: s.inexact, detail: `${s.inexact} ${ECOSYSTEM_INFO[eco].label} components have no exact version (a range or an unresolved value) and were not matched` });
    }
  }
  // Components checked without their dependencies get their own entry ("pypi (direct only)"), so neither the
  // per-ecosystem line nor the coverage sentence claims the whole dependency tree was checked.
  const byEcosystem = keys.flatMap((key) => {
    const s = per.get(key)!;
    const rest = { key, checked: s.checked - s.directOnly, total: s.total - s.directOnly };
    const direct = { key: `${key}${DIRECT_ONLY_SUFFIX}`, checked: s.directOnly, total: s.directOnly };
    return s.directOnly ? (rest.total ? [rest, direct] : [direct]) : [rest];
  });
  const checked = byEcosystem.reduce((n, x) => n + x.checked, 0);
  return { summary: { checked, total: components.length, byEcosystem }, gaps, lines: gaps.map((g) => g.detail) };
}

/**
 * "checked 1,180 of 1,214 components (97.2%)". With direct-only components: "checked 22 of 22 components
 * (22 without their dependencies: requirements files that are not a complete lock)", never "100%".
 */
export function formatCoverage(s: CoverageSummary): string {
  const pct = s.total ? (Math.floor((s.checked / s.total) * 1000) / 10).toFixed(1) : '100.0';
  const head = `checked ${s.checked.toLocaleString('en-US')} of ${s.total.toLocaleString('en-US')} components`;
  const directOnly = s.byEcosystem.filter((e) => e.key.endsWith(DIRECT_ONLY_SUFFIX)).reduce((n, e) => n + e.checked, 0);
  if (!directOnly) return `${head} (${pct}%)`;
  const why = `${directOnly.toLocaleString('en-US')} without their dependencies: requirements files that are not a complete lock`;
  return pct === '100.0' ? `${head} (${why})` : `${head} (${pct}%; ${why})`;
}

const cmp = (a: string, b: string) => (a < b ? -1 : a > b ? 1 : 0);
