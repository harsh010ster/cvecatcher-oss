/**
 * SwiftPM version scheme. Ecosystem 'swift', OSV ecosystem "SwiftURL".
 *
 * Package identity: a SwiftPM package is identified by its repository URL, as OSV SwiftURL does
 * ("github.com/weichsel/ZIPFoundation"). OSV and osv-scanner compare those names exactly, so
 * "https://github.com/Weichsel/ZIPFoundation.git" never meets "github.com/weichsel/ZIPFoundation" there (dogfood
 * wordpress-ios §4). `swiftPackageIdentity` strips scheme, credentials, default port, `www.`, `.git` and trailing
 * slashes but keeps the case (the spelling we display and emit); `normalizeSwiftPackageName` also lower-cases it and maps
 * the three non-URL names seen in the SwiftURL dump (`swift-crypto`, `swift-nio-http2`, `CocoaMQTT`) to their
 * repositories. Comparison must go through `normalizeSwiftPackageName` on both sides.
 *
 * Versions: SemVer 2.0.0 precedence (build metadata ignored), read the way SwiftPM reads a git tag
 * (`Version(tag:)`, lenient parsing): an optional leading "v", and missing minor/patch padded with zeros ("1.2" ==
 * "1.2.0", "5" == "5.0.0"). Leading zeros in numeric parts are tolerated ("01.2.3" == "1.2.3"). A git revision (a
 * 40-hex SHA-1 or 64-hex SHA-256 object id) is NOT a version: `isValid` is false, so branch- and commit-pinned
 * packages stay unresolved instead of being range-matched (dogfood gap 5). The same lenient reading applies to OSV
 * bounds: the SwiftURL corpus has "1.20" and "0.7.0-rc1".
 *
 * Requirements: the SwiftPM requirement spellings of `Package.swift`, quotes optional:
 *   - `from: "1.2.3"`, `.upToNextMajor(from: "1.2.3")`  -> 1.2.3 ..< 2.0.0 (SwiftPM does NOT treat 0.x specially:
 *     `from: "0.9.0"` accepts 0.10.0);
 *   - `.upToNextMinor(from: "1.2.3")`                    -> 1.2.3 ..< 1.3.0;
 *   - `exact: "1.2.3"`, `.exact("1.2.3")`, `=1.2.3`      -> exactly 1.2.3;
 *   - `"1.2.3"..<"2.0.0"`, `.range("1.2.3"..<"2.0.0")`   -> half-open range;
 *   - `"1.2.3"..."1.4.0"`                                -> 1.2.3 ..< 1.4.1 (SwiftPM turns a closed range into
 *                                                           lowerBound ..< upper.nextPatch);
 *   - a bare version "1.2.3"                             -> same as `from:` (the dominant Package.swift form);
 *   - comparators ">=1.0.0, <2.0.0" (AND-ed), for requirements written by other tools;
 *   - `branch: "main"`, `revision: "<sha>"`, `.branch(..)`, `.revision(..)` are valid but satisfied by no version.
 * Pre-releases follow SwiftPM's `Range<Version>.contains(version:)`: a pre-release is only inside a range when a bound
 * itself carries pre-release identifiers, and never when it shares MAJOR.MINOR.PATCH with the upper bound.
 *
 * Bump classification: a MAJOR change is "major"; for 0.x a MINOR change is also "major" (SemVer §4: anything may
 * change before 1.0.0, so automation must not treat 0.9 -> 0.10 as safe even though `from:` accepts it); otherwise a
 * MINOR change is "minor" and the rest "patch".
 */
import type { AffectedRange, Ecosystem, Keyed, VersionScheme } from '@cvecatcher/contracts';
import { InvalidConstraintError, InvalidVersionError } from '../errors.js';
import { isAffectedOsv } from './osv.js';
import { compareSemVer, parseSemVer, type SemVer } from './semver.js';

// ---------------------------------------------------------------- package identity

/**
 * OSV SwiftURL records whose `package.name` is not a URL (data quality issue in the 2026-11 dump). Confirmed from the
 * records' advisory URLs. Keys are lower-case.
 */
export const SWIFT_URL_ALIASES: Readonly<Record<string, string>> = Object.freeze({
  'swift-crypto': 'github.com/apple/swift-crypto',
  'swift-nio-http2': 'github.com/apple/swift-nio-http2',
  cocoamqtt: 'github.com/emqx/cocoamqtt',
});

/**
 * Repository URL -> SwiftPM/OSV identity, case preserved: "https://github.com/scinfu/SwiftSoup.git" ->
 * "github.com/scinfu/SwiftSoup". Accepts https/http/ssh/git URLs (with or without "git+" and credentials), scp-like
 * "git@github.com:owner/repo.git", and names that already are identities. Query, fragment, default ports, "www.",
 * ".git" and trailing slashes are removed. Credentials never survive into the result.
 */
export function swiftPackageIdentity(url: string): string {
  let s = url.trim();
  s = s.replace(/^git\+/i, '');
  const scp = /^[^/@\s:]+@([^/:\s]+):(?!\d+(?:\/|$))(.+)$/.exec(s);
  if (scp) s = `${scp[1]}/${scp[2]}`;
  else s = s.replace(/^[a-z][a-z0-9+.-]*:\/\//i, '');
  s = s.replace(/[?#].*$/, '');
  // userinfo (user:token@host) and default ports
  const slash = s.indexOf('/');
  let host = slash >= 0 ? s.slice(0, slash) : s;
  const path = slash >= 0 ? s.slice(slash) : '';
  host = host.slice(host.lastIndexOf('@') + 1).replace(/:(?:443|80|22)$/, '').replace(/^www\./i, '');
  s = `${host}${path}`.replace(/\/+$/, '').replace(/\.git$/i, '').replace(/\/+$/, '');
  return s;
}

/** Comparison key for SwiftURL package names: identity, lower-cased, aliases resolved. */
export function normalizeSwiftPackageName(name: string): string {
  const id = swiftPackageIdentity(name).toLowerCase();
  return SWIFT_URL_ALIASES[id] ?? id;
}

/** True when two SwiftURL package names denote the same repository. */
export function sameSwiftPackage(a: string, b: string): boolean {
  return normalizeSwiftPackageName(a) === normalizeSwiftPackageName(b);
}

// ---------------------------------------------------------------- versions

/** A git object id (SHA-1 or SHA-256), as Package.resolved records for branch and revision pins. */
export function isGitRevision(s: string): boolean {
  return /^[0-9a-f]{40}$/i.test(s) || /^[0-9a-f]{64}$/i.test(s);
}

const LENIENT_RE = /^[vV]?(\d+)(?:\.(\d+))?(?:\.(\d+))?((?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?)$/;
const stripZeros = (n: string) => n.replace(/^0+(?=\d)/, '');

/**
 * SwiftPM `Version(tag:)` reading: optional "v", 1 to 3 numeric components (padded), SemVer pre-release and build.
 * Returns null for git revisions and anything else.
 */
export function parseSwiftVersion(input: string): SemVer | null {
  const s = input.trim();
  if (s === '' || isGitRevision(s)) return null;
  const m = LENIENT_RE.exec(s);
  if (!m) return null;
  // Guard against hex-looking or absurd numbers (e.g. an abbreviated all-digit SHA): at most 18 digits per part.
  if ([m[1], m[2], m[3]].some((p) => p !== undefined && p.length > 18)) return null;
  return parseSemVer(`${stripZeros(m[1]!)}.${stripZeros(m[2] ?? '0')}.${stripZeros(m[3] ?? '0')}${m[4]}`);
}

/** Canonical "MAJOR.MINOR.PATCH[-pre][+build]" spelling of a SwiftPM version ("v1.2" -> "1.2.0"), or null. */
export function formatSwiftVersion(input: string): string | null {
  const v = parseSwiftVersion(input);
  if (!v) return null;
  const pre = v.prerelease.length ? `-${v.prerelease.join('.')}` : '';
  const build = v.build.length ? `+${v.build.join('.')}` : '';
  return `${v.major}.${v.minor}.${v.patch}${pre}${build}`;
}

// ---------------------------------------------------------------- requirements

/** One AND-ed comparator. A SwiftPM range a..<b is two comparators with `swiftRange` set. */
export interface SwiftComparator {
  op: '=' | '>' | '>=' | '<' | '<=';
  version: SemVer;
}

/**
 * A parsed requirement. `none` = a branch or revision requirement (valid, but no version satisfies it).
 * `range` = SwiftPM half-open range semantics including its pre-release rule.
 */
export type SwiftRequirement =
  | { kind: 'range'; lower: SemVer; upper: SemVer }
  | { kind: 'exact'; version: SemVer }
  | { kind: 'comparators'; comparators: SwiftComparator[] }
  | { kind: 'none'; ref: 'branch' | 'revision'; value: string };

const Q = `"?([^"\\s,()]+)"?`;
const unq = (s: string) => s.trim().replace(/^"(.*)"$/, '$1');

function nextMajor(v: SemVer): SemVer {
  return { major: v.major + 1n, minor: 0n, patch: 0n, prerelease: [], build: [] };
}
function nextMinor(v: SemVer): SemVer {
  return { major: v.major, minor: v.minor + 1n, patch: 0n, prerelease: [], build: [] };
}
function nextPatch(v: SemVer): SemVer {
  return { major: v.major, minor: v.minor, patch: v.patch + 1n, prerelease: [], build: [] };
}

/** Parses a SwiftPM requirement (see the module comment). Returns null when it is not one. */
export function parseSwiftRequirement(req: string): SwiftRequirement | null {
  const s = req.trim().replace(/\s+/g, ' ');
  if (s === '') return null;
  let m: RegExpExecArray | null;
  // .branch("x") / branch: "x" / .revision("x") / revision: "x"
  if ((m = /^\.?(branch|revision)(?:\(\s*"?([^")]+?)"?\s*\)|\s*:\s*"?([^"]+?)"?)$/.exec(s))) {
    const value = (m[2] ?? m[3] ?? '').trim();
    return value ? { kind: 'none', ref: m[1] as 'branch' | 'revision', value } : null;
  }
  if ((m = new RegExp(`^\\.?upToNextMajor\\(\\s*from\\s*:\\s*${Q}\\s*\\)$`).exec(s)) || (m = new RegExp(`^from\\s*:\\s*${Q}$`).exec(s))) {
    const v = parseSwiftVersion(m[1]!);
    return v ? { kind: 'range', lower: v, upper: nextMajor(v) } : null;
  }
  if ((m = new RegExp(`^\\.?upToNextMinor\\(\\s*from\\s*:\\s*${Q}\\s*\\)$`).exec(s))) {
    const v = parseSwiftVersion(m[1]!);
    return v ? { kind: 'range', lower: v, upper: nextMinor(v) } : null;
  }
  if ((m = new RegExp(`^(?:\\.exact\\(\\s*${Q}\\s*\\)|exact\\s*:\\s*${Q}|==?\\s*${Q})$`).exec(s))) {
    const v = parseSwiftVersion(m[1] ?? m[2] ?? m[3]!);
    return v ? { kind: 'exact', version: v } : null;
  }
  // "a"..<"b", "a"..."b", optionally wrapped in .range( ) or ( )
  if ((m = /^(?:\.?range)?\(?\s*"?([^"\s.<]+(?:\.[^"\s.<]+)*)"?\s*(\.\.<|\.\.\.)\s*"?([^"\s)]+)"?\s*\)?$/.exec(s))) {
    const lo = parseSwiftVersion(unq(m[1]!));
    const hi = parseSwiftVersion(unq(m[3]!));
    if (!lo || !hi) return null;
    const upper = m[2] === '...' ? nextPatch(hi) : hi;
    if (compareSemVer(lo, upper) > 0) return null; // SwiftPM traps on lowerBound > upperBound
    return { kind: 'range', lower: lo, upper };
  }
  const bare = parseSwiftVersion(unq(s));
  if (bare) return { kind: 'range', lower: bare, upper: nextMajor(bare) };
  const comparators: SwiftComparator[] = [];
  for (const part of s.split(',')) {
    const c = /^\s*(>=|<=|>|<|==|=)\s*"?([^"\s]+)"?\s*$/.exec(part);
    if (!c) return null;
    const v = parseSwiftVersion(c[2]!);
    if (!v) return null;
    comparators.push({ op: (c[1] === '==' ? '=' : c[1]) as SwiftComparator['op'], version: v });
  }
  return comparators.length ? { kind: 'comparators', comparators } : null;
}

const samePatch = (a: SemVer, b: SemVer) => a.major === b.major && a.minor === b.minor && a.patch === b.patch;

/** SwiftPM `Range<Version>.contains(version:)`. */
function rangeContains(lower: SemVer, upper: SemVer, v: SemVer): boolean {
  if (v.prerelease.length > 0) {
    if (lower.prerelease.length === 0 && upper.prerelease.length === 0) return false;
    if (compareSemVer(upper, v) === 0) return false;
    if (samePatch(upper, v)) return false;
  }
  return compareSemVer(v, lower) >= 0 && compareSemVer(v, upper) < 0;
}

function comparatorHolds(c: SwiftComparator, v: SemVer): boolean {
  const r = compareSemVer(v, c.version);
  switch (c.op) {
    case '=': return r === 0;
    case '>': return r > 0;
    case '>=': return r >= 0;
    case '<': return r < 0;
    case '<=': return r <= 0;
  }
}

/** Whether a parsed requirement accepts a version. */
export function swiftRequirementMatches(req: SwiftRequirement, v: SemVer): boolean {
  switch (req.kind) {
    case 'none': return false;
    case 'exact': return compareSemVer(v, req.version) === 0;
    case 'range': return rangeContains(req.lower, req.upper, v);
    case 'comparators':
      if (!req.comparators.every((c) => comparatorHolds(c, v))) return false;
      return v.prerelease.length === 0 || req.comparators.some((c) => c.version.prerelease.length > 0 && samePatch(c.version, v));
  }
}

/** Parses and matches. Invalid versions or requirements give false. */
export function swiftSatisfies(version: string, requirement: string): boolean {
  const v = parseSwiftVersion(version);
  const r = parseSwiftRequirement(requirement);
  return v !== null && r !== null && swiftRequirementMatches(r, v);
}

/** Bump classification (see module comment). */
export function swiftBumpType(from: SemVer, to: SemVer): 'patch' | 'minor' | 'major' {
  if (from.major !== to.major) return 'major';
  if (from.minor !== to.minor) return from.major === 0n ? 'major' : 'minor';
  return 'patch';
}

// ---------------------------------------------------------------- scheme
const LENIENT = {
  name: 'swift',
  isValid: (v: string) => parseSwiftVersion(v) !== null,
  compare: (a: string, b: string) => compareSemVer(parseSwiftVersion(a)!, parseSwiftVersion(b)!),
};

export class SwiftVersionScheme implements VersionScheme, Keyed<Ecosystem> {
  readonly key = 'swift' as const;
  readonly ecosystem = 'swift' as const;
  readonly name = 'swift';

  private parse(v: string): SemVer {
    const p = parseSwiftVersion(v);
    if (!p) throw new InvalidVersionError(this.name, v);
    return p;
  }
  /** False for git revisions (branch/commit pins), which are not versions. */
  isValid(version: string): boolean {
    return parseSwiftVersion(version) !== null;
  }
  /** SemVer precedence; build metadata is ignored; "v1.2" == "1.2.0". */
  compare(a: string, b: string): number {
    return compareSemVer(this.parse(a), this.parse(b));
  }
  /** OSV semantics for SEMVER and ECOSYSTEM ranges alike. Throws InvalidVersionError on an invalid version or bound. */
  isAffected(version: string, affected: AffectedRange): boolean {
    return isAffectedOsv(LENIENT, version, affected);
  }
  /** SwiftPM requirement matching. Invalid versions give false; an unreadable requirement throws InvalidConstraintError. */
  satisfies(version: string, constraint: string): boolean {
    const r = parseSwiftRequirement(constraint);
    if (!r) throw new InvalidConstraintError(this.name, constraint);
    const v = parseSwiftVersion(version);
    return v !== null && swiftRequirementMatches(r, v);
  }
  bumpType(from: string, to: string): 'patch' | 'minor' | 'major' {
    return swiftBumpType(this.parse(from), this.parse(to));
  }
}

