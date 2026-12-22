/**
 * Pub (Dart/Flutter) version scheme, a port of `package:pub_semver` 2.2.1 (the library `dart pub` uses).
 *
 * Versions: `MAJOR.MINOR.PATCH[-PRE][+BUILD]`. Unlike SemVer 2.0 (and the cargo/npm schemes):
 *   - leading zeros are accepted and ignored ("01.2.3" == "1.2.3", "1.2.3-01" == "1.2.3-1");
 *   - BUILD METADATA TAKES PART IN ORDERING: a version without build sorts before the same version with one
 *     ("1.0.0" < "1.0.0+1" < "1.0.0+2"), and build identifiers compare like pre-release identifiers. Pub packages
 *     use "+N" for real republished releases (http 0.11.3+17, jose 0.3.5+1), and OSV bounds rely on it: the jose
 *     advisory GHSA-vm9r-h74p-hg97 has `fixed: "0.3.5+1"`, so 0.3.5 is affected;
 *   - pre-releases sort before their release ("3.0.0-wip" < "3.0.0"); identifiers that are all digits compare
 *     numerically and before alphanumeric ones ("1.0.0-10" < "1.0.0-0xA", "2.0.0-0" < "2.0.0--1").
 *
 * Constraints: pubspec.yaml `VersionConstraint.parse` syntax:
 *   - "any"; an exact version "1.2.3" (build metadata included in the equality);
 *   - "^1.2.3" == ">=1.2.3 <2.0.0-0"; "^0.2.3" == ">=0.2.3 <0.3.0-0"; "^0.0.3" == ">=0.0.3 <0.1.0-0" (pub's
 *     caret only treats MAJOR, or MINOR for 0.x, as breaking: this differs from Cargo/npm for 0.0.x). "^" cannot be
 *     combined with anything else;
 *   - space-separated (or adjacent) "<", "<=", ">", ">=" comparators, intersected (">=1.0.0 <2.0.0",
 *     ">1.0.0>=1.2.3"). An exclusive release maximum also excludes its pre-releases ("<2.0.0" rejects 2.0.0-dev)
 *     unless the minimum is a pre-release of that same version (">=1.0.0-dev.2 <1.0.0");
 *   - pre-releases inside a range are allowed (">=1.0.0 <2.0.0" accepts 1.5.0-dev); pub's solver merely prefers
 *     stable versions.
 * A missing constraint in pubspec.yaml (`foo:`) means "any"; parsing it is the caller's business.
 *
 * Bump classification follows the caret: a MAJOR change (or a MINOR change on 0.x) is "major", otherwise a MINOR
 * change is "minor" and anything else (patch, pre-release or build) "patch". 0.0.3 -> 0.0.4 is therefore a patch,
 * as `^0.0.3` accepts it.
 */
import type { AffectedRange, Ecosystem, Keyed, VersionScheme } from '@cvecatcher/contracts';
import { InvalidConstraintError, InvalidVersionError } from '../errors.js';
import { isAffectedOsv } from './osv.js';

export interface PubVersion {
  major: bigint;
  minor: bigint;
  patch: bigint;
  /** Dot-separated identifiers; all-digit identifiers are bigint. Empty = release. */
  pre: (bigint | string)[];
  /** Dot-separated build identifiers, same representation. Empty = no build metadata. */
  build: (bigint | string)[];
}

// pub_semver lib/src/patterns.dart (`startVersion` / `completeVersion`).
const ID = '[0-9A-Za-z-]+';
const VERSION_SRC = `(\\d+)\\.(\\d+)\\.(\\d+)(?:-(${ID}(?:\\.${ID})*))?(?:\\+(${ID}(?:\\.${ID})*))?`;
const START_VERSION = new RegExp(`^${VERSION_SRC}`);
const COMPLETE_VERSION = new RegExp(`^${VERSION_SRC}$`);

const splitParts = (s: string | undefined): (bigint | string)[] =>
  s === undefined ? [] : s.split('.').map((p) => (/^\d+$/.test(p) ? BigInt(p) : p));

function fromMatch(m: RegExpExecArray): PubVersion {
  return { major: BigInt(m[1]!), minor: BigInt(m[2]!), patch: BigInt(m[3]!), pre: splitParts(m[4]), build: splitParts(m[5]) };
}

/** `Version.parse`. Returns null when invalid. */
export function parsePubVersion(input: string): PubVersion | null {
  const m = COMPLETE_VERSION.exec(input);
  return m ? fromMatch(m) : null;
}

/**
 * Lenient reading for OSV range bounds only: "MAJOR" / "MAJOR.MINOR" are padded with zeros, as osv-scanner does for
 * other SemVer-like ecosystems. None of the 14 Pub records (2026-11) need it; it keeps a future GHSA record with a
 * short bound from making the whole advisory unmatchable. Package versions stay strict.
 */
export function parsePubBound(input: string): PubVersion | null {
  return parsePubVersion(input) ?? (/^\d+(\.\d+)?$/.test(input) ? parsePubVersion(`${input}${input.includes('.') ? '.0' : '.0.0'}`) : null);
}

const cmpBig = (a: bigint, b: bigint) => (a < b ? -1 : a > b ? 1 : 0);

/** pub_semver `_compareLists`: missing < present, numbers < strings, strings by UTF-16 code units. */
function compareLists(a: readonly (bigint | string)[], b: readonly (bigint | string)[]): number {
  for (let i = 0; i < Math.max(a.length, b.length); i++) {
    const x = a[i], y = b[i];
    if (x === y) continue;
    if (x === undefined) return -1;
    if (y === undefined) return 1;
    const xn = typeof x === 'bigint', yn = typeof y === 'bigint';
    if (xn && yn) return cmpBig(x, y);
    if (xn) return -1;
    if (yn) return 1;
    return x < y ? -1 : x > y ? 1 : 0;
  }
  return 0;
}

/** pub_semver `Version.compareTo` (total order; 0 iff `==`). */
export function comparePubVersions(a: PubVersion, b: PubVersion): number {
  const main = cmpBig(a.major, b.major) || cmpBig(a.minor, b.minor) || cmpBig(a.patch, b.patch);
  if (main !== 0) return main;
  if (a.pre.length === 0 && b.pre.length > 0) return 1;
  if (b.pre.length === 0 && a.pre.length > 0) return -1;
  const pre = compareLists(a.pre, b.pre);
  if (pre !== 0) return pre;
  if (a.build.length === 0 && b.build.length > 0) return -1;
  if (b.build.length === 0 && a.build.length > 0) return 1;
  return compareLists(a.build, b.build);
}

// ---------------------------------------------------------------- constraints
/** A pub VersionRange. `null` bounds are open. `any` = both null. */
export interface PubRange {
  min: PubVersion | null;
  includeMin: boolean;
  max: PubVersion | null;
  includeMax: boolean;
}
/** A parsed constraint: a range, or `empty` (e.g. ">2.0.0 <1.0.0", which pub accepts and which allows nothing). */
export type PubConstraint = PubRange | { empty: true };

const firstPreRelease = (v: PubVersion): PubVersion => ({ major: v.major, minor: v.minor, patch: v.patch, pre: [0n], build: [] });
const sameWithoutPre = (a: PubVersion, b: PubVersion) => a.major === b.major && a.minor === b.minor && a.patch === b.patch;
/** `Version.nextBreaking`: 0.x -> next minor, else next major. */
function nextBreaking(v: PubVersion): PubVersion {
  return v.major === 0n
    ? { major: 0n, minor: v.minor + 1n, patch: 0n, pre: [], build: [] }
    : { major: v.major + 1n, minor: 0n, patch: 0n, pre: [], build: [] };
}

/** The `VersionRange` factory: an exclusive release maximum also excludes its own pre-releases. */
function makeRange(min: PubVersion | null, includeMin: boolean, max: PubVersion | null, includeMax: boolean): PubRange {
  if (!includeMax && max !== null && max.pre.length === 0 && max.build.length === 0
    && (min === null || min.pre.length === 0 || !sameWithoutPre(min, max))) {
    max = firstPreRelease(max);
  }
  return { min, includeMin, max, includeMax };
}

/**
 * `VersionConstraint.parse`. Returns null for text pub rejects ("", "foo", "any 1.0.0", ">=1.0.0 ^1.2.0",
 * "1.0.0foo", "<>1.0.0").
 */
export function parsePubConstraint(input: string): PubConstraint | null {
  let text = input.trim();
  if (text === 'any') return { min: null, includeMin: false, max: null, includeMax: false };
  const matchVersion = (): PubVersion | null => {
    const m = START_VERSION.exec(text);
    if (!m) return null;
    text = text.slice(m[0].length);
    return fromMatch(m);
  };
  if (text.startsWith('^')) {
    text = text.slice(1).trim();
    const v = matchVersion();
    if (!v || text.length > 0) return null;
    // CompatibleWithVersionRange: built with the private constructor, the bound is already a first pre-release.
    return { min: v, includeMin: true, max: firstPreRelease(nextBreaking(v)), includeMax: false };
  }
  let min: PubVersion | null = null, includeMin = false, max: PubVersion | null = null, includeMax = false;
  for (;;) {
    text = text.trim();
    if (text === '') break;
    let lo: PubVersion | null = null, loInc = false, hi: PubVersion | null = null, hiInc = false;
    const exact = matchVersion();
    if (exact) {
      lo = hi = exact;
      loInc = hiInc = true;
    } else {
      const op = /^[<>]=?/.exec(text)?.[0];
      if (!op) return null;
      text = text.slice(op.length).trim();
      const v = matchVersion();
      if (!v) return null;
      if (op === '<=') { hi = v; hiInc = true; }
      else if (op === '<') hi = v; // alwaysIncludeMaxPreRelease here; the final range re-applies the rule.
      else if (op === '>=') { lo = v; loInc = true; }
      else lo = v;
    }
    if (lo !== null) {
      if (min === null || comparePubVersions(lo, min) > 0) { min = lo; includeMin = loInc; }
      else if (comparePubVersions(lo, min) === 0 && !loInc) includeMin = false;
    }
    if (hi !== null) {
      if (max === null || comparePubVersions(hi, max) < 0) { max = hi; includeMax = hiInc; }
      else if (comparePubVersions(hi, max) === 0 && !hiInc) includeMax = false;
    }
  }
  if (min === null && max === null) return null;
  if (min !== null && max !== null) {
    const c = comparePubVersions(min, max);
    if (c > 0) return { empty: true };
    if (c === 0) return includeMin && includeMax ? { min, includeMin: true, max, includeMax: true } : { empty: true };
  }
  return makeRange(min, includeMin, max, includeMax);
}

/** `VersionRange.allows`. */
export function pubConstraintAllows(c: PubConstraint, v: PubVersion): boolean {
  if ('empty' in c) return false;
  if (c.min !== null) {
    const x = comparePubVersions(v, c.min);
    if (x < 0 || (x === 0 && !c.includeMin)) return false;
  }
  if (c.max !== null) {
    const x = comparePubVersions(v, c.max);
    if (x > 0 || (x === 0 && !c.includeMax)) return false;
  }
  return true;
}

/** Parses and matches. Invalid versions or constraints give false. */
export function pubSatisfies(version: string, constraint: string): boolean {
  const v = parsePubVersion(version);
  const c = parsePubConstraint(constraint);
  return v !== null && c !== null && pubConstraintAllows(c, v);
}

/** OSV evaluation view: the version under test is strict (checked by the scheme first), bounds are lenient. */
const LENIENT_BOUNDS = {
  name: 'pub',
  isValid: (v: string) => parsePubBound(v) !== null,
  compare: (a: string, b: string) => comparePubVersions(parsePubBound(a)!, parsePubBound(b)!),
};

// ---------------------------------------------------------------- scheme
export class PubVersionScheme implements VersionScheme, Keyed<Ecosystem> {
  readonly key = 'pub' as const;
  readonly ecosystem = 'pub' as const;
  readonly name = 'pub';

  private parse(v: string): PubVersion {
    const p = parsePubVersion(v);
    if (!p) throw new InvalidVersionError(this.name, v);
    return p;
  }
  isValid(version: string): boolean {
    return parsePubVersion(version) !== null;
  }
  /** pub_semver precedence: pre-release < release < release+build. */
  compare(a: string, b: string): number {
    return comparePubVersions(this.parse(a), this.parse(b));
  }
  /** OSV semantics (isAffectedOsv). Throws InvalidVersionError for an invalid version or an unreadable range bound. */
  isAffected(version: string, affected: AffectedRange): boolean {
    if (!this.isValid(version)) throw new InvalidVersionError(this.name, version);
    return isAffectedOsv(LENIENT_BOUNDS, version, affected);
  }
  /** pubspec constraint matching. Invalid versions give false; an invalid constraint throws InvalidConstraintError. */
  satisfies(version: string, constraint: string): boolean {
    const c = parsePubConstraint(constraint);
    if (!c) throw new InvalidConstraintError(this.name, constraint);
    const v = parsePubVersion(version);
    return v !== null && pubConstraintAllows(c, v);
  }
  bumpType(from: string, to: string): 'patch' | 'minor' | 'major' {
    const a = this.parse(from), b = this.parse(to);
    if (a.major !== b.major) return 'major';
    if (a.minor !== b.minor) return a.major === 0n ? 'major' : 'minor';
    return 'patch';
  }
}
