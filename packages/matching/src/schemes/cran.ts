/**
 * CRAN (R) version scheme.
 *
 * Versions follow R's `package_version` / `numeric_version`:
 *   - a version is a sequence of non-negative integers separated by `.` or `-`; the two separators are equivalent
 *     ("1.2-3" == "1.2.3");
 *   - a package version has at least two components (R's `valid_package_version_regexp`: "[[:digit:]]+[.-][[:digit:]]+...");
 *   - comparison is element-wise on the integer vectors, and when one vector is a prefix of the other the SHORTER
 *     sorts first ("2.0" < "2.0.0", "1.2" < "1.2-1"). There is no zero padding, no pre-release and no build metadata;
 *   - components are integers, so leading zeros do not matter ("1.01" == "1.1").
 * This is `utils::compareVersion` / `package_version` ordering, and it is what osv-scalibr's CRAN comparator does.
 *
 * The generic scheme reads "-N" as a post-release suffix and pads with zeros, which mis-orders mixed separators
 * (dogfood r-renv, bug 3): "0.1-10" vs "0.1.9", "1.2.2-2" vs "1.2.2.1", "2.0" vs "2.0.0". So CRAN never uses the
 * generic fallback.
 *
 * Constraints are DESCRIPTION version requirements as written in `Depends`/`Imports`/`LinkingTo`/`Suggests`:
 * "(>= 1.2.0)", ">= 1.2.0", "== 1.0-3", with operators `>=`, `>`, `==`, `<=`, `<`, `!=`. Several comparators are
 * AND-ed with commas (">= 1.0, < 2.0": R allows a package to be listed twice). "" and "*" (no requirement) match
 * every version.
 *
 * Bumps: CRAN has no SemVer contract. The first component that differs decides: component 1 = major,
 * component 2 = minor, anything later = patch ("1.7" -> "1.9.2" is minor, "0.1-3" -> "0.1-9" is patch).
 */
import type { AffectedRange, Ecosystem, Keyed, VersionScheme } from '@cvecatcher/contracts';
import { InvalidConstraintError, InvalidVersionError } from '../errors.js';
import { isAffectedOsv } from './osv.js';

/** R `valid_package_version_regexp`, anchored. */
const VERSION_RE = /^\d+(?:[.-]\d+)+$/;

/**
 * The integer components of a CRAN version, as decimal strings without leading zeros (so they compare exactly,
 * without the 2^53 limit). Returns null when the version is not a valid R package version.
 */
export function parseCranVersion(input: string): string[] | null {
  if (!VERSION_RE.test(input)) return null;
  return input.split(/[.-]/).map((c) => c.replace(/^0+(?=\d)/, ''));
}

function compareComponent(a: string, b: string): number {
  if (a.length !== b.length) return a.length < b.length ? -1 : 1;
  return a < b ? -1 : a > b ? 1 : 0;
}

/** Element-wise comparison; a prefix sorts first. */
export function compareCranParts(a: readonly string[], b: readonly string[]): number {
  const n = Math.min(a.length, b.length);
  for (let i = 0; i < n; i++) {
    const c = compareComponent(a[i]!, b[i]!);
    if (c !== 0) return c;
  }
  return a.length === b.length ? 0 : a.length < b.length ? -1 : 1;
}

/** `utils::compareVersion` for valid package versions: -1, 0 or 1. Throws InvalidVersionError on invalid input. */
export function compareCranVersions(a: string, b: string): number {
  const pa = parseCranVersion(a);
  if (!pa) throw new InvalidVersionError('cran', a);
  const pb = parseCranVersion(b);
  if (!pb) throw new InvalidVersionError('cran', b);
  return compareCranParts(pa, pb);
}

export type CranOp = '>=' | '>' | '==' | '<=' | '<' | '!=';
export interface CranComparator {
  op: CranOp;
  version: string;
}

const COMPARATOR_RE = /^(?:\(\s*(>=|<=|==|!=|>|<)\s*([^\s()]+)\s*\)|(>=|<=|==|!=|>|<)\s*([^\s()]+))$/;

/**
 * Parses a DESCRIPTION version requirement ("(>= 1.2)", ">= 1.2, < 2", "" or "*" = none). Returns null when it is not
 * valid. The version of each comparator must be a valid package version, except that R itself accepts a single
 * component in requirements ("R (>= 4)"), so one component is accepted here too.
 */
export function parseCranRequirement(req: string): CranComparator[] | null {
  const s = req.trim();
  if (s === '' || s === '*') return [];
  const out: CranComparator[] = [];
  for (const part of s.split(',')) {
    const m = COMPARATOR_RE.exec(part.trim());
    if (!m) return null;
    const op = (m[1] ?? m[3]) as CranOp;
    const version = (m[2] ?? m[4])!;
    if (!/^\d+(?:[.-]\d+)*$/.test(version)) return null;
    out.push({ op, version });
  }
  return out;
}

function requirementParts(v: string): string[] {
  return v.split(/[.-]/).map((c) => c.replace(/^0+(?=\d)/, ''));
}

function comparatorMatches(c: CranComparator, v: readonly string[]): boolean {
  const cmp = compareCranParts(v, requirementParts(c.version));
  switch (c.op) {
    case '>=': return cmp >= 0;
    case '>': return cmp > 0;
    case '==': return cmp === 0;
    case '<=': return cmp <= 0;
    case '<': return cmp < 0;
    case '!=': return cmp !== 0;
  }
}

/** True when `version` meets every comparator. Invalid versions or requirements give false. */
export function cranSatisfies(version: string, requirement: string): boolean {
  const v = parseCranVersion(version);
  const req = parseCranRequirement(requirement);
  return v !== null && req !== null && req.every((c) => comparatorMatches(c, v));
}

/**
 * OSV evaluation view. Package versions are strict (two or more components); range bounds may use one component,
 * which R reads as a one-element vector ("1" < "1.0"). Today's 14 RSEC records only use valid package versions.
 */
const BOUNDS = {
  name: 'cran',
  isValid: (v: string) => /^\d+(?:[.-]\d+)*$/.test(v),
  compare: (a: string, b: string) => compareCranParts(requirementParts(a), requirementParts(b)),
};

export class CranVersionScheme implements VersionScheme, Keyed<Ecosystem> {
  readonly key = 'cran' as const;
  readonly ecosystem = 'cran' as const;
  readonly name = 'cran';

  private parse(v: string): string[] {
    const p = parseCranVersion(v);
    if (!p) throw new InvalidVersionError(this.name, v);
    return p;
  }
  isValid(version: string): boolean {
    return parseCranVersion(version) !== null;
  }
  /** R `package_version` order: integer vectors, `.` == `-`, a prefix sorts first. */
  compare(a: string, b: string): number {
    return compareCranParts(this.parse(a), this.parse(b));
  }
  /** OSV semantics (isAffectedOsv). Throws InvalidVersionError for an invalid version or an unreadable range bound. */
  isAffected(version: string, affected: AffectedRange): boolean {
    if (!this.isValid(version)) throw new InvalidVersionError(this.name, version);
    return isAffectedOsv(BOUNDS, version, affected);
  }
  /** DESCRIPTION requirement matching. Invalid versions give false; an invalid requirement throws InvalidConstraintError. */
  satisfies(version: string, constraint: string): boolean {
    const req = parseCranRequirement(constraint);
    if (!req) throw new InvalidConstraintError(this.name, constraint);
    const v = parseCranVersion(version);
    return v !== null && req.every((c) => comparatorMatches(c, v));
  }
  /** First differing component: 1 = major, 2 = minor, later = patch. Equal versions count as patch. */
  bumpType(from: string, to: string): 'patch' | 'minor' | 'major' {
    const a = this.parse(from);
    const b = this.parse(to);
    const n = Math.max(a.length, b.length);
    for (let i = 0; i < n; i++) {
      if (a[i] !== b[i]) return i === 0 ? 'major' : i === 1 ? 'minor' : 'patch';
    }
    return 'patch';
  }
}
