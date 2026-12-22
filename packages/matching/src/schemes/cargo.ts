/**
 * crates.io (Cargo) version scheme.
 *
 * Versions: strict SemVer 2.0.0, exactly as the `semver` crate that Cargo and crates.io use (no "v" prefix, no
 * leading zeros in numeric parts). Precedence ignores build metadata (`0.9.34+deprecated` == `0.9.34`), and a
 * pre-release sorts below its release, so RustSec's `introduced: "X.Y.Z-0"` ("from X.Y.Z including its pre-releases")
 * puts X.Y.Z inside the range. The generic scheme reads `-0` as a post-release and misses it (dogfood alacritty, bug 3).
 *
 * Requirements: Cargo `VersionReq` syntax, matched like `semver::VersionReq::matches` (semver 1.x):
 *   - a bare version is a caret requirement: "1.2.3" == "^1.2.3" == ">=1.2.3, <2.0.0"; "0.2.3" == ">=0.2.3, <0.3.0";
 *     "0.0.3" == "=0.0.3"; "1.2" == ">=1.2.0, <2.0.0"; "0" == ">=0.0.0, <1.0.0";
 *   - "~1.2.3" == ">=1.2.3, <1.3.0"; "~1" == ">=1.0.0, <2.0.0";
 *   - "=", ">", ">=", "<", "<=" with partial versions ("<=1.2" == "<1.3.0", ">1" == ">=2.0.0");
 *   - wildcards "*", "1.*", "1.2.*" (and x / X);
 *   - comma-separated comparators are AND-ed (there is no OR in Cargo);
 *   - a pre-release version only matches when some comparator names a pre-release of the same MAJOR.MINOR.PATCH.
 *
 * Bump classification follows Cargo compatibility: the left-most non-zero component decides "major"
 * (0.37.5 -> 0.41.0 is a breaking, "major" bump; 0.0.3 -> 0.0.4 too).
 *
 * RustSec informational advisories (`unmaintained`, `unsound`, `notice`) are also recognised here so scoring can
 * treat them separately: see `rustsecInformational`.
 */
import type { Advisory, AffectedRange, Ecosystem, Keyed, VersionScheme } from '@cvecatcher/contracts';
import { InvalidConstraintError, InvalidVersionError } from '../errors.js';
import { isAffectedOsv } from './osv.js';
import { comparePrerelease, compareSemVer, parseSemVer, semverBumpType, type SemVer } from './semver.js';

/** Strict SemVer as accepted by crates.io. Returns null when invalid. */
export function parseCargoVersion(input: string): SemVer | null {
  return parseSemVer(input);
}

/**
 * Lenient reading for OSV range bounds only: "MAJOR" / "MAJOR.MINOR" are padded with zeros ("0.65" -> "0.65.0"), as
 * osv-scanner does. 10 GHSA crates.io records (2026-11) use such bounds; strict parsing would make every one of them
 * throw and be skipped by the matcher. Package versions themselves stay strict.
 */
export function parseCargoBound(input: string): SemVer | null {
  return parseSemVer(input) ?? (/^(0|[1-9]\d*)(\.(0|[1-9]\d*))?$/.test(input) ? parseSemVer(`${input}${input.includes('.') ? '.0' : '.0.0'}`) : null);
}

/** OSV evaluation view: the version under test is strict (checked by the scheme first), bounds are lenient. */
const LENIENT_BOUNDS = {
  name: 'cargo',
  isValid: (v: string) => parseCargoBound(v) !== null,
  compare: (a: string, b: string) => compareSemVer(parseCargoBound(a)!, parseCargoBound(b)!),
};

// ---------------------------------------------------------------- requirements
export type CargoOp = '=' | '>' | '>=' | '<' | '<=' | '~' | '^' | '*';

/**
 * One comparator of a VersionReq. `minor`/`patch` are null when omitted or written as a wildcard; `major` is null only
 * for the bare wildcard "*".
 */
export interface CargoComparator {
  op: CargoOp;
  major: bigint | null;
  minor: bigint | null;
  patch: bigint | null;
  pre: SemVer['prerelease'];
}

const NUM = '0|[1-9]\\d*';
const WILD = '\\*|x|X';
const PART = `(?:${NUM}|${WILD})`;
const PRE_ID = `(?:${NUM}|\\d*[A-Za-z-][0-9A-Za-z-]*)`;
const COMPARATOR_RE = new RegExp(
  `^(=|>=|>|<=|<|~|\\^)?\\s*(${PART})(?:\\.(${PART}))?(?:\\.(${PART}))?` +
  `(?:-(${PRE_ID}(?:\\.${PRE_ID})*))?(?:\\+[0-9A-Za-z-]+(?:\\.[0-9A-Za-z-]+)*)?$`,
);
const isWild = (s: string | undefined) => s === '*' || s === 'x' || s === 'X';

function parseComparator(raw: string): CargoComparator | null {
  const m = COMPARATOR_RE.exec(raw.trim());
  if (!m) return null;
  const [, opRaw, M, mi, pa, pre] = m;
  // A part after a wildcard must also be a wildcard ("1.*.3" is invalid), and a pre-release needs all three numbers.
  if (isWild(M)) {
    if ((mi !== undefined && !isWild(mi)) || (pa !== undefined && !isWild(pa)) || pre !== undefined) return null;
    // "*" (optionally "=*"): matches every release. Other operators with a bare wildcard are invalid in Cargo.
    if (opRaw !== undefined && opRaw !== '=') return null;
    return { op: '*', major: null, minor: null, patch: null, pre: [] };
  }
  if (isWild(mi) && pa !== undefined && !isWild(pa)) return null;
  const minor = mi === undefined || isWild(mi) ? null : BigInt(mi);
  const patch = minor === null || pa === undefined || isWild(pa) ? null : BigInt(pa);
  if (pre !== undefined && patch === null) return null;
  const wildcard = isWild(mi) || isWild(pa);
  let op: CargoOp = (opRaw as CargoOp | undefined) ?? '^';
  if (wildcard) {
    // semver: "1.*" / "1.2.*" / "=1.*" are wildcard comparators; other operators before a wildcard are rejected.
    if (opRaw !== undefined && opRaw !== '=') return null;
    op = '*';
  }
  return {
    op, major: BigInt(M!), minor, patch,
    pre: pre === undefined ? [] : pre.split('.').map((id) => (/^\d+$/.test(id) ? BigInt(id) : id)),
  };
}

/** Parses a Cargo VersionReq ("^1.2", ">=1.2, <1.5", "*"). Returns null when it is not valid Cargo syntax. */
export function parseCargoRequirement(req: string): CargoComparator[] | null {
  const s = req.trim();
  if (s === '') return null;
  const parts = s.split(',');
  const out: CargoComparator[] = [];
  for (const p of parts) {
    const c = parseComparator(p);
    if (!c) return null;
    out.push(c);
  }
  return out;
}

/** A comparator other than the bare "*". */
type Bounded = CargoComparator & { major: bigint };

// Ports of semver 1.x `matches_*` (src/eval.rs). They compare component by component, so partial versions behave
// exactly like Cargo (">1.2" accepts 1.3.0-alpha; "=1.2" never accepts a pre-release).
function matchesExact(c: Bounded, v: SemVer): boolean {
  if (v.major !== c.major) return false;
  if (c.minor !== null && v.minor !== c.minor) return false;
  if (c.patch !== null && v.patch !== c.patch) return false;
  return comparePrerelease(v.prerelease, c.pre) === 0;
}

function matchesGreater(c: Bounded, v: SemVer): boolean {
  if (v.major !== c.major) return v.major > c.major;
  if (c.minor === null) return false;
  if (v.minor !== c.minor) return v.minor > c.minor;
  if (c.patch === null) return false;
  if (v.patch !== c.patch) return v.patch > c.patch;
  return comparePrerelease(v.prerelease, c.pre) > 0;
}

function matchesLess(c: Bounded, v: SemVer): boolean {
  if (v.major !== c.major) return v.major < c.major;
  if (c.minor === null) return false;
  if (v.minor !== c.minor) return v.minor < c.minor;
  if (c.patch === null) return false;
  if (v.patch !== c.patch) return v.patch < c.patch;
  return comparePrerelease(v.prerelease, c.pre) < 0;
}

function matchesTilde(c: Bounded, v: SemVer): boolean {
  if (v.major !== c.major) return false;
  if (c.minor !== null && v.minor !== c.minor) return false;
  if (c.patch !== null && v.patch !== c.patch) return v.patch > c.patch;
  return comparePrerelease(v.prerelease, c.pre) >= 0;
}

function matchesCaret(c: Bounded, v: SemVer): boolean {
  if (v.major !== c.major) return false;
  if (c.minor === null) return true;
  if (c.patch === null) return c.major > 0n ? v.minor >= c.minor : v.minor === c.minor;
  if (c.major > 0n) {
    if (v.minor !== c.minor) return v.minor > c.minor;
    if (v.patch !== c.patch) return v.patch > c.patch;
  } else if (c.minor > 0n) {
    if (v.minor !== c.minor) return false;
    if (v.patch !== c.patch) return v.patch > c.patch;
  } else if (v.minor !== c.minor || v.patch !== c.patch) {
    return false;
  }
  return comparePrerelease(v.prerelease, c.pre) >= 0;
}

function matchesWildcard(c: Bounded, v: SemVer): boolean {
  if (v.major !== c.major) return false;
  if (c.minor !== null && v.minor !== c.minor) return false;
  if (c.patch !== null && v.patch !== c.patch) return false;
  return true;
}

function matchesComparator(cmp: CargoComparator, v: SemVer): boolean {
  if (cmp.major === null) return true; // bare "*"
  const c = cmp as Bounded;
  switch (c.op) {
    case '*': return matchesWildcard(c, v);
    case '=': return matchesExact(c, v);
    case '>': return matchesGreater(c, v);
    case '>=': return matchesExact(c, v) || matchesGreater(c, v);
    case '<': return matchesLess(c, v);
    case '<=': return matchesExact(c, v) || matchesLess(c, v);
    case '~': return matchesTilde(c, v);
    case '^': return matchesCaret(c, v);
  }
}

function preIsCompatible(c: CargoComparator, v: SemVer): boolean {
  return c.major === v.major && c.minor === v.minor && c.patch === v.patch && c.pre.length > 0;
}

/** semver `VersionReq::matches`. */
export function cargoRequirementMatches(req: readonly CargoComparator[], v: SemVer): boolean {
  if (!req.every((c) => matchesComparator(c, v))) return false;
  if (v.prerelease.length === 0) return true;
  return req.some((c) => preIsCompatible(c, v));
}

/** Parses and matches. Invalid versions or requirements give false. */
export function cargoSatisfies(version: string, requirement: string): boolean {
  const v = parseCargoVersion(version);
  const req = parseCargoRequirement(requirement);
  return v !== null && req !== null && cargoRequirementMatches(req, v);
}

// ---------------------------------------------------------------- RustSec informational advisories
export type RustsecInformational = 'unmaintained' | 'unsound' | 'notice';
const INFORMATIONAL: ReadonlySet<string> = new Set(['unmaintained', 'unsound', 'notice']);

/**
 * The RustSec `informational` kind of a raw OSV record (`affected[].database_specific.informational`), or undefined
 * for an ordinary vulnerability. Values are taken from every affected entry, sorted, first wins (deterministic).
 * Meant for the OSV mapper until `Advisory.informational` exists in contracts (contract-change request, WP-34).
 */
export function rustsecInformational(osvRecord: unknown): RustsecInformational | undefined {
  if (!isRecord(osvRecord) || !Array.isArray(osvRecord.affected)) return undefined;
  const kinds = new Set<RustsecInformational>();
  for (const a of osvRecord.affected) {
    if (!isRecord(a) || !isRecord(a.database_specific)) continue;
    const k = a.database_specific.informational;
    if (typeof k === 'string' && INFORMATIONAL.has(k)) kinds.add(k as RustsecInformational);
  }
  return [...kinds].sort()[0];
}

/**
 * The informational kind of a mapped Advisory. Reads the proposed `Advisory.informational` field structurally, so it
 * starts working as soon as the contract change lands and the OSV mapper fills it; until then it returns undefined.
 * Scoring policy (proposed): `unmaintained` is hygiene (never above low, no SLA, no auto-fix), `unsound` stays a
 * finding scored low without CVSS, `notice` produces no finding.
 */
export function advisoryInformational(advisory: Advisory): RustsecInformational | undefined {
  const k = (advisory as Advisory & { informational?: unknown }).informational;
  return typeof k === 'string' && INFORMATIONAL.has(k) ? (k as RustsecInformational) : undefined;
}

function isRecord(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

// ---------------------------------------------------------------- scheme
export class CargoVersionScheme implements VersionScheme, Keyed<Ecosystem> {
  readonly key = 'cargo' as const;
  readonly ecosystem = 'cargo' as const;
  readonly name = 'cargo';

  private parse(v: string): SemVer {
    const p = parseCargoVersion(v);
    if (!p) throw new InvalidVersionError(this.name, v);
    return p;
  }
  isValid(version: string): boolean {
    return parseCargoVersion(version) !== null;
  }
  /** SemVer precedence; build metadata is ignored. */
  compare(a: string, b: string): number {
    return compareSemVer(this.parse(a), this.parse(b));
  }
  /** OSV semantics (isAffectedOsv). Throws InvalidVersionError for an invalid version or an unreadable range bound. */
  isAffected(version: string, affected: AffectedRange): boolean {
    if (!this.isValid(version)) throw new InvalidVersionError(this.name, version);
    return isAffectedOsv(LENIENT_BOUNDS, version, affected);
  }
  /** Cargo VersionReq matching. Invalid versions give false; an invalid requirement throws InvalidConstraintError. */
  satisfies(version: string, constraint: string): boolean {
    const req = parseCargoRequirement(constraint);
    if (!req) throw new InvalidConstraintError(this.name, constraint);
    const v = parseCargoVersion(version);
    return v !== null && cargoRequirementMatches(req, v);
  }
  bumpType(from: string, to: string): 'patch' | 'minor' | 'major' {
    return semverBumpType(this.parse(from), this.parse(to));
  }
}
