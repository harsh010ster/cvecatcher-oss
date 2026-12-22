import type { AffectedRange, Ecosystem, Keyed, VersionScheme } from '@cvecatcher/contracts';
import { InvalidConstraintError, InvalidVersionError } from '../errors.js';
import { isAffectedOsv } from './osv.js';

/**
 * RubyGems versions, implementing `Gem::Version` (rubygems/lib/rubygems/version.rb) exactly:
 *  - valid: digits, then `.`-separated alphanumeric parts, optionally `-` + alphanumeric parts (blank = "0");
 *  - `-` is rewritten to `.pre.` ("1.0.0-rc1" == "1.0.0.pre.rc1");
 *  - segments are the runs of digits / letters ("1.0.0.rc1" -> 1, 0, 0, "rc", 1);
 *  - any letter makes the version a pre-release; a string segment sorts before a numeric one, so
 *    "1.2.3.a" < "1.2.3" (the generic scheme gets this wrong) and "1.0.0.rc1" < "1.0.0";
 *  - trailing zeros are dropped from the numeric part and from the part after the first string
 *    ("1.0" == "1.0.0", "1.0.0.a" == "1.a"); any number of segments is allowed ("8.1.4.1" > "8.1.4");
 *  - strings compare by byte value (case-sensitive), numbers by value (arbitrary size).
 */
export type GemSegment = bigint | string;

export interface GemVersion {
  /** Normalized string (`-` rewritten to `.pre.`, stripped). */
  version: string;
  segments: GemSegment[];
  /** Segments with trailing zeros dropped (numeric and string parts separately). */
  canonical: GemSegment[];
  prerelease: boolean;
}

// Gem::Version::ANCHORED_VERSION_PATTERN
const VERSION_RE = /^\s*([0-9]+(?:\.[0-9a-zA-Z]+)*(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?)?\s*$/;

export function parseGemVersion(input: string): GemVersion | null {
  if (typeof input !== 'string' || !VERSION_RE.test(input)) return null;
  const trimmed = input.trim();
  const version = trimmed === '' ? '0' : trimmed.replace(/-/g, '.pre.');
  const segments: GemSegment[] = (version.match(/[0-9]+|[a-z]+/gi) ?? []).map((s) => (/^\d+$/.test(s) ? BigInt(s) : s));
  const firstString = segments.findIndex((s) => typeof s === 'string');
  const numeric = firstString < 0 ? segments : segments.slice(0, firstString);
  const strings = firstString < 0 ? [] : segments.slice(firstString);
  const dropZeros = (xs: GemSegment[]) => {
    let n = xs.length;
    while (n > 0 && xs[n - 1] === 0n) n--;
    return xs.slice(0, n);
  };
  return { version, segments, canonical: [...dropZeros(numeric), ...dropZeros(strings)], prerelease: /[a-zA-Z]/.test(version) };
}

/** Gem::Version#<=> */
export function compareGemVersion(a: GemVersion, b: GemVersion): number {
  if (a.version === b.version) return 0;
  const l = a.canonical, r = b.canonical;
  const limit = Math.max(l.length, r.length);
  for (let i = 0; i < limit; i++) {
    const x = l[i] ?? 0n, y = r[i] ?? 0n;
    if (x === y) continue;
    const xs = typeof x === 'string', ys = typeof y === 'string';
    if (xs && !ys) return -1;
    if (!xs && ys) return 1;
    return x < y ? -1 : 1;
  }
  return 0;
}

/** Gem::Version#release: the version with its string segments (and everything after them) removed. */
export function gemRelease(v: GemVersion): GemVersion {
  if (!v.prerelease) return v;
  const segs = [...v.segments];
  while (segs.some((s) => typeof s === 'string')) segs.pop();
  return parseGemVersion(segs.join('.'))!;
}

/** Gem::Version#bump: "1.2.3" -> "1.3", "1.2.3.rc1" -> "1.3", "5" -> "6". */
export function gemBump(v: GemVersion): GemVersion {
  const segs = [...v.segments];
  while (segs.some((s) => typeof s === 'string')) segs.pop();
  if (segs.length > 1) segs.pop();
  segs[segs.length - 1] = (segs[segs.length - 1] as bigint) + 1n;
  return parseGemVersion(segs.join('.'))!;
}

// ---------------------------------------------------------------- Gem::Requirement
type GemOp = '=' | '!=' | '>' | '<' | '>=' | '<=' | '~>';
// Gem::Requirement::PATTERN_RAW, one requirement
const REQ_RE = /^\s*(=|!=|>=|<=|>|<|~>)?\s*([0-9]+(?:\.[0-9a-zA-Z]+)*(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?)\s*$/;

export interface GemRequirement { op: GemOp; version: GemVersion }

/**
 * Parses a requirement list as written in a Gemfile or in Gemfile.lock DEPENDENCIES / specs:
 * "~> 1.2", ">= 1.0, < 2", "(~> 6.1.4)", "!= 1.5.0", "1.2.3" (bare = "="). Blank or "*" = ">= 0".
 * Returns null when any part is not a valid requirement.
 */
export function parseGemRequirement(constraint: string): GemRequirement[] | null {
  let c = constraint.trim();
  if (c.startsWith('(') && c.endsWith(')')) c = c.slice(1, -1).trim();
  if (c === '' || c === '*') return [{ op: '>=', version: parseGemVersion('0')! }];
  const out: GemRequirement[] = [];
  for (const part of c.split(',')) {
    const m = REQ_RE.exec(part.replace(/^\s*["']|["']\s*$/g, ''));
    if (!m) return null;
    out.push({ op: (m[1] ?? '=') as GemOp, version: parseGemVersion(m[2]!)! });
  }
  return out;
}

/** Gem::Requirement#satisfied_by? (no pre-release filtering: that is the resolver's job, not the requirement's). */
export function gemSatisfies(version: GemVersion, reqs: readonly GemRequirement[]): boolean {
  return reqs.every(({ op, version: r }) => {
    const c = compareGemVersion(version, r);
    switch (op) {
      case '=': return c === 0;
      case '!=': return c !== 0;
      case '>': return c > 0;
      case '<': return c < 0;
      case '>=': return c >= 0;
      case '<=': return c <= 0;
      case '~>': return c >= 0 && compareGemVersion(gemRelease(version), gemBump(r)) < 0;
    }
  });
}

// ---------------------------------------------------------------- scheme
export class RubyGemsVersionScheme implements VersionScheme, Keyed<Ecosystem> {
  readonly key = 'rubygems' as const;
  readonly ecosystem = 'rubygems' as const;
  readonly name = 'rubygems';

  private parse(v: string): GemVersion {
    const p = parseGemVersion(v);
    if (!p) throw new InvalidVersionError(this.name, v);
    return p;
  }
  isValid(version: string): boolean {
    return parseGemVersion(version) !== null;
  }
  compare(a: string, b: string): number {
    return compareGemVersion(this.parse(a), this.parse(b));
  }
  isPrerelease(version: string): boolean {
    return this.parse(version).prerelease;
  }
  isAffected(version: string, affected: AffectedRange): boolean {
    return isAffectedOsv(this, version, affected);
  }
  satisfies(version: string, constraint: string): boolean {
    const v = parseGemVersion(version);
    if (!v) return false;
    const reqs = parseGemRequirement(constraint);
    if (!reqs) throw new InvalidConstraintError(this.name, constraint);
    return gemSatisfies(v, reqs);
  }
  /** Over the numeric (release) segments: first differs = major, second = minor, anything else = patch. */
  bumpType(from: string, to: string): 'patch' | 'minor' | 'major' {
    const rel = (v: GemVersion) => { const i = v.segments.findIndex((s) => typeof s === 'string'); return i < 0 ? v.segments : v.segments.slice(0, i); };
    const a = rel(this.parse(from)), b = rel(this.parse(to));
    if ((a[0] ?? 0n) !== (b[0] ?? 0n)) return 'major';
    if ((a[1] ?? 0n) !== (b[1] ?? 0n)) return 'minor';
    return 'patch';
  }
}
