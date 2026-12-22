/**
 * Lossless normalisation of OSV range bounds at ingest. Pure and deterministic.
 *
 * Some SemVer-family records carry bounds that are not strict SemVer: GHSA's npm `next` advisory has
 * `introduced: "13.0"` (dogfood excalidraw), others `fixed: "2026.05.1"`, Go records `"19.03.0"` or `"2.10-rc2"`.
 * A strict scheme rejects them, which used to drop the range in the matcher and make the npm fix lookup throw for
 * the whole package. osv-scanner coerces such bounds; so do we, but only where the rewrite is LOSSLESS (the value
 * means exactly the same version):
 *   - partial versions are zero-padded: "13.0" -> "13.0.0", "4" -> "4.0.0", "2.10-rc2" -> "2.10.0-rc2";
 *   - leading zeros are dropped: "2026.05.1" -> "2026.5.1", "1.0.0-rc.01" -> "1.0.0-rc.1";
 *   - ISO dates become dotted calendar versions: "2018-05-19" -> "2018.5.19".
 * Lossy cases (a 4th component, unknown suffixes, git SHAs) are left untouched: the matcher's tolerant evaluator
 * reads them conservatively and reports them (`@cvecatcher/matching` ranges.ts).
 *
 * Applies to SEMVER ranges in any ecosystem and to ECOSYSTEM ranges of SemVer-ordered ecosystems.
 */
import type { Ecosystem } from '@cvecatcher/contracts';

const NUM = '0|[1-9]\\d*';
const PRE_ID = `(?:${NUM}|\\d*[A-Za-z-][0-9A-Za-z-]*)`;
const BUILD = '[0-9A-Za-z-]+(?:\\.[0-9A-Za-z-]+)*';
const STRICT_RE = new RegExp(`^(?:${NUM})\\.(?:${NUM})\\.(?:${NUM})(?:-${PRE_ID}(?:\\.${PRE_ID})*)?(?:\\+${BUILD})?$`);
const LOOSE_RE = /^(v?)(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?(?:\+([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?$/;
const DATE_RE = /^(\d{4})-(\d{2})-(\d{2})$/;

/** Ecosystems whose ECOSYSTEM ranges are ordered by SemVer (Go: "v" + SemVer). */
export const SEMVER_ORDERED_ECOSYSTEMS: ReadonlySet<Ecosystem> = new Set<Ecosystem>(['npm', 'go', 'cargo', 'hex']);

const stripZeros = (n: string) => n.replace(/^0+(?=\d)/, '');

/** Lossless SemVer normalisation of one bound; returns the input unchanged when no lossless rewrite exists. */
export function normalizeSemverBound(value: string): string {
  if (value === '0' || value === '*' || STRICT_RE.test(value)) return value;
  const d = DATE_RE.exec(value);
  if (d) return `${stripZeros(d[1]!)}.${stripZeros(d[2]!)}.${stripZeros(d[3]!)}`;
  const m = LOOSE_RE.exec(value);
  if (!m) return value;
  const [, v, major, minor, patch, pre, build] = m;
  const core = `${stripZeros(major!)}.${stripZeros(minor ?? '0')}.${stripZeros(patch ?? '0')}`;
  const preOut = pre === undefined ? '' : `-${pre.split('.').map((id) => (/^\d+$/.test(id) ? stripZeros(id) : id)).join('.')}`;
  const out = `${core}${preOut}${build === undefined ? '' : `+${build}`}`;
  if (!STRICT_RE.test(out)) return value;
  return `${v}${out}`;
}

/** True when bounds of this range should be SemVer-normalised. */
export function isSemverRange(ecosystem: Ecosystem, rangeType: string): boolean {
  return rangeType === 'SEMVER' || (rangeType === 'ECOSYSTEM' && SEMVER_ORDERED_ECOSYSTEMS.has(ecosystem));
}
