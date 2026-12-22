import type { AffectedRange, Ecosystem, Keyed, VersionScheme } from '@cvecatcher/contracts';
import { InvalidVersionError } from '../errors.js';
import { isAffectedOsv } from './osv.js';
import { compareSemVer, parseSemVer, semverBumpType, type SemVer } from './semver.js';

/**
 * Hex (Elixir/Erlang) versions follow Elixir's `Version` module, which is strict SemVer 2.0.0:
 *  - MAJOR.MINOR.PATCH is required ("1.0" and "1" are invalid), no "v" prefix, no leading zeros;
 *  - pre-releases ("1.0.0-rc.1") sort below the release, numeric identifiers numerically, below alphanumeric ones;
 *  - build metadata ("+build") is accepted and ignored for ordering ("1.0.0+a" == "1.0.0").
 * Surrounding whitespace is tolerated (mix.lock / OSV never carry any). Returns null when invalid.
 */
export function parseHexVersion(input: string): SemVer | null {
  return parseSemVer(input.trim());
}

// ---------------------------------------------------------------- Elixir requirements
type Op = '==' | '!=' | '>' | '>=' | '<' | '<=';
interface Cond { op: Op; v: SemVer }
/** OR of ANDs. */
type Requirement = Cond[][];

const sv = (major: bigint, minor: bigint, patch: bigint, prerelease: SemVer['prerelease'] = []): SemVer => ({ major, minor, patch, prerelease, build: [] });

/** "MAJOR.MINOR" (only allowed with ~>) or a full version. */
const PARTIAL_RE = /^(0|[1-9]\d*)\.(0|[1-9]\d*)$/;

function parseCondition(tok: string): Cond[] | null {
  const m = /^(~>|==|!=|>=|<=|>|<|=)?\s*(\S+)$/.exec(tok.trim());
  if (!m) return null;
  const op = m[1] ?? '==';
  const raw = m[2]!;
  if (op === '~>') {
    const full = parseSemVer(raw);
    if (full) {
      // ~> 2.1.2 == >= 2.1.2 and < 2.2.0-0
      return [{ op: '>=', v: full }, { op: '<', v: sv(full.major, full.minor + 1n, 0n, [0n]) }];
    }
    const p = PARTIAL_RE.exec(raw);
    if (!p) return null;
    const major = BigInt(p[1]!), minor = BigInt(p[2]!);
    // ~> 2.1 == >= 2.1.0 and < 3.0.0-0
    return [{ op: '>=', v: sv(major, minor, 0n) }, { op: '<', v: sv(major + 1n, 0n, 0n, [0n]) }];
  }
  const v = parseSemVer(raw);
  if (!v) return null;
  return [{ op: op === '=' ? '==' : (op as Op), v }];
}

/**
 * Parses an Elixir/Hex requirement ("~> 1.2", ">= 1.0.0 and < 2.0.0", "~> 1.4 or ~> 2.0", "1.2.3").
 * Returns null when it is not a version requirement (git/path deps, garbage).
 */
export function parseHexRequirement(input: string): Requirement | null {
  const s = input.trim();
  if (!s) return null;
  const out: Requirement = [];
  for (const orPart of s.split(/\s+or\s+/)) {
    const and: Cond[] = [];
    for (const andPart of orPart.split(/\s+and\s+/)) {
      const c = parseCondition(andPart);
      if (!c) return null;
      and.push(...c);
    }
    out.push(and);
  }
  return out;
}

function test(c: Cond, v: SemVer): boolean {
  const r = compareSemVer(v, c.v);
  switch (c.op) {
    case '==': return r === 0;
    case '!=': return r !== 0;
    case '>': return r > 0;
    case '>=': return r >= 0;
    case '<': return r < 0;
    case '<=': return r <= 0;
  }
}

/**
 * Version.match?/3 as Hex's resolver uses it (allow_pre: false): a pre-release version only matches a requirement
 * that itself names a pre-release (the "-0" sentinel of a ~> upper bound does not count).
 */
export function hexSatisfies(version: string, requirement: string): boolean {
  const v = parseHexVersion(version);
  const req = parseHexRequirement(requirement);
  if (!v || !req) return false;
  return req.some((and) => {
    if (!and.every((c) => test(c, v))) return false;
    if (v.prerelease.length === 0) return true;
    return and.some((c) => c.v.prerelease.length > 0 && !(c.op === '<' && c.v.prerelease.length === 1 && c.v.prerelease[0] === 0n));
  });
}

// ---------------------------------------------------------------- scheme
export class HexVersionScheme implements VersionScheme, Keyed<Ecosystem> {
  readonly key = 'hex' as const;
  readonly ecosystem = 'hex' as const;
  readonly name = 'hex';

  private parse(v: string): SemVer {
    const p = parseHexVersion(v);
    if (!p) throw new InvalidVersionError(this.name, v);
    return p;
  }
  isValid(version: string): boolean {
    return parseHexVersion(version) !== null;
  }
  compare(a: string, b: string): number {
    return compareSemVer(this.parse(a), this.parse(b));
  }
  /** OSV Hex ranges are SEMVER (EEF and GHSA records); evaluated with Elixir ordering. */
  isAffected(version: string, affected: AffectedRange): boolean {
    return isAffectedOsv(this, version, affected);
  }
  /** Elixir requirement match (`~>`, `==`, `!=`, `>=`, `and`/`or`), pre-releases only for pre-release requirements. */
  satisfies(version: string, constraint: string): boolean {
    return hexSatisfies(version, constraint);
  }
  /** Same boundaries as `~> MAJOR.MINOR.PATCH` compatibility: for 0.x the minor is the breaking component. */
  bumpType(from: string, to: string): 'patch' | 'minor' | 'major' {
    return semverBumpType(this.parse(from), this.parse(to));
  }
}
