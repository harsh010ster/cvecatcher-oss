/**
 * NuGet version scheme, following NuGet.Versioning (the library `dotnet restore` and nuget.org use):
 *
 *  - Versions: 1 to 4 numeric parts (`1`, `1.0`, `1.0.0`, `1.0.0.0`), missing parts are 0, so `1.0` == `1.0.0.0`.
 *    Leading zeros are allowed and ignored (`01.2` == `1.2`). Each part fits an Int32.
 *  - `-label`: dot-separated identifiers of [0-9A-Za-z-]. ANY label makes a pre-release that sorts below the release
 *    (`1.0.0-final` < `1.0.0`, unlike the generic scheme). Identifiers compare pairwise: numeric vs numeric by value,
 *    numeric below alphanumeric, alphanumeric by case-insensitive ordinal comparison; fewer identifiers sort first.
 *    SemVer 1 labels (`beta2`, `beta10`) are single alphanumeric identifiers and compare as strings, exactly as NuGet
 *    does (`1.0.0-beta10` < `1.0.0-beta2`).
 *  - `+metadata` is ignored for ordering and equality (VersionComparer.Default).
 *  - No `v` prefix (NuGet rejects it).
 *
 * Constraints are NuGet version ranges (VersionRange.Parse): a bare version is a MINIMUM (`1.0` = `>= 1.0`),
 * `[1.0]` is exact, interval notation `[1.0,2.0)`, `(,1.0]`, `(1.0,)`, and floating versions (`1.*`, `1.0.*`,
 * `1.0.0-*`, `1.0.0-beta.*`, `*`, `*-*`, `1.*-*`) which also require the version to match the float pattern
 * (FloatRange.Satisfies). Package ids are case-insensitive: use `normalizeNuGetId` for comparisons.
 */
import type { AffectedRange, Ecosystem, Keyed, VersionScheme } from '@cvecatcher/contracts';
import { InvalidVersionError } from '../errors.js';
import { isAffectedOsv } from './osv.js';

export interface NuGetVersion {
  /** Major, minor, patch, revision (missing parts are 0). */
  parts: readonly [bigint, bigint, bigint, bigint];
  /** Number of numeric parts as written (1-4). */
  partCount: number;
  /** Release label identifiers ([] for a release). */
  release: readonly string[];
  metadata: string | null;
}

const INT32_MAX = 2147483647n;
const IDENT = /^[0-9A-Za-z-]+$/;
const NUMERIC = /^\d+$/;

/** Parses a NuGet version (NuGetVersion.TryParse semantics). Returns null when invalid. */
export function parseNuGetVersion(input: string): NuGetVersion | null {
  const s = input.trim();
  if (!s) return null;
  // The label starts at the first '-' that precedes any '+'; metadata at the first '+'.
  const plus = s.indexOf('+');
  const core = plus >= 0 ? s.slice(0, plus) : s;
  const metadata = plus >= 0 ? s.slice(plus + 1) : null;
  if (metadata !== null && (metadata === '' || !metadata.split('.').every((p) => IDENT.test(p)))) return null;
  const dash = core.indexOf('-');
  const nums = dash >= 0 ? core.slice(0, dash) : core;
  const label = dash >= 0 ? core.slice(dash + 1) : null;
  const numParts = nums.split('.');
  if (numParts.length < 1 || numParts.length > 4) return null;
  const parsed: bigint[] = [];
  for (const p of numParts) {
    if (!NUMERIC.test(p)) return null;
    const n = BigInt(p);
    if (n > INT32_MAX) return null;
    parsed.push(n);
  }
  let release: string[] = [];
  if (label !== null) {
    release = label.split('.');
    if (!release.every((p) => IDENT.test(p))) return null;
  }
  const parts = [parsed[0] ?? 0n, parsed[1] ?? 0n, parsed[2] ?? 0n, parsed[3] ?? 0n] as const;
  return { parts, partCount: numParts.length, release, metadata };
}

export function isNuGetPrerelease(v: NuGetVersion): boolean {
  return v.release.length > 0;
}

const cmpBig = (a: bigint, b: bigint) => (a < b ? -1 : a > b ? 1 : 0);
const cmpOrdinalIgnoreCase = (a: string, b: string) => {
  const x = a.toUpperCase(), y = b.toUpperCase();
  return x < y ? -1 : x > y ? 1 : 0;
};

function compareNumbers(a: NuGetVersion, b: NuGetVersion): number {
  for (let i = 0; i < 4; i++) {
    const r = cmpBig(a.parts[i]!, b.parts[i]!);
    if (r) return r;
  }
  return 0;
}

/** Release label comparison (NuGet VersionComparer.CompareReleaseLabels). */
export function compareNuGetRelease(a: readonly string[], b: readonly string[]): number {
  if (a.length === 0 && b.length === 0) return 0;
  if (a.length === 0) return 1; // a release sorts above any pre-release
  if (b.length === 0) return -1;
  for (let i = 0; i < Math.max(a.length, b.length); i++) {
    const x = a[i], y = b[i];
    if (x === undefined) return -1;
    if (y === undefined) return 1;
    const xn = NUMERIC.test(x), yn = NUMERIC.test(y);
    let r: number;
    if (xn && yn) r = cmpBig(BigInt(x), BigInt(y));
    else if (xn) r = -1;
    else if (yn) r = 1;
    else r = cmpOrdinalIgnoreCase(x, y);
    if (r) return r;
  }
  return 0;
}

/** VersionComparer.Default: numeric parts, then release label; metadata ignored. */
export function compareNuGet(a: NuGetVersion, b: NuGetVersion): number {
  return compareNumbers(a, b) || compareNuGetRelease(a.release, b.release);
}

/**
 * NuGet normalized string (NuGetVersion.ToNormalizedString without metadata): three parts, the revision only when
 * non-zero, leading zeros removed. `1.0` -> `1.0.0`, `1.0.0.0` -> `1.0.0`, `1.2.3.4-Beta` -> `1.2.3.4-Beta`.
 * The flat-container API and packages.lock.json use this form (lower-cased for URLs).
 */
export function normalizeNuGetVersion(v: NuGetVersion | string): string {
  const p = typeof v === 'string' ? parseNuGetVersion(v) : v;
  if (!p) throw new InvalidVersionError('nuget', String(v));
  const [ma, mi, pa, re] = p.parts;
  let s = `${ma}.${mi}.${pa}`;
  if (re !== 0n) s += `.${re}`;
  if (p.release.length) s += `-${p.release.join('.')}`;
  return s;
}

/** NuGet package ids are case-insensitive (nuget.org compares them with invariant lower case). */
export function normalizeNuGetId(id: string): string {
  return id.trim().toLowerCase();
}

// ---------------------------------------------------------------- ranges (VersionRange + FloatRange)
type FloatKind =
  | 'major' | 'minor' | 'patch' | 'revision' | 'prerelease'
  | 'prerelease-minor' | 'prerelease-patch' | 'prerelease-revision' | 'absolute-latest';

export interface NuGetFloat {
  kind: FloatKind;
  /** Lowest version the float can resolve to (its range floor). */
  floor: NuGetVersion | null;
  /** Release-label prefix for pre-release floats (`1.0.0-beta*` -> "beta"). */
  releasePrefix: string;
}

export interface NuGetRange {
  min: NuGetVersion | null;
  minInclusive: boolean;
  max: NuGetVersion | null;
  maxInclusive: boolean;
  float: NuGetFloat | null;
}

const ZERO: NuGetVersion = { parts: [0n, 0n, 0n, 0n], partCount: 3, release: [], metadata: null };

/** FloatRange.TryParse. Returns null for a non-floating or invalid string. */
export function parseNuGetFloat(input: string): NuGetFloat | null {
  const s = input.trim();
  if (!s.includes('*')) return null;
  if (s === '*') return { kind: 'major', floor: ZERO, releasePrefix: '' };
  if (s === '*-*') return { kind: 'absolute-latest', floor: { ...ZERO, release: ['0'] }, releasePrefix: '' };
  const dash = s.indexOf('-');
  const numPart = dash >= 0 ? s.slice(0, dash) : s;
  const relPart = dash >= 0 ? s.slice(dash + 1) : null;
  const nums = numPart.split('.');
  const numFloat = nums[nums.length - 1] === '*';
  if (nums.slice(0, -1).some((p) => p.includes('*')) || (!numFloat && numPart.includes('*'))) return null;
  if (relPart !== null && relPart.indexOf('*') >= 0 && relPart.indexOf('*') !== relPart.length - 1) return null;
  const relFloat = relPart !== null && relPart.endsWith('*');
  if (numFloat) {
    // "1.*", "1.2.*", "1.2.3.*" optionally followed by "-*" or "-beta*" (pre-release + numeric float).
    if (nums.length < 2 || nums.length > 4) return null;
    const fixed = nums.slice(0, -1);
    if (!fixed.every((p) => NUMERIC.test(p))) return null;
    if (relPart !== null && !relFloat) return null;
    const prefix = relFloat ? relPart!.slice(0, -1) : '';
    if (prefix && !prefix.replace(/\.$/, '').split('.').every((p) => IDENT.test(p))) return null;
    const floorNums = [...fixed, '0'].join('.');
    const floor = parseNuGetVersion(relFloat ? `${floorNums}-${prefix.replace(/\.$/, '') || '0'}` : floorNums);
    if (!floor) return null;
    // NuGet: "1.*" Minor, "1.2.*" Patch, "1.2.3.*" Revision; with "-*"/"-beta*" the Prerelease* variants.
    const base = (['minor', 'patch', 'revision'] as const)[nums.length - 2]!;
    return { kind: relFloat ? (`prerelease-${base}` as const) : base, floor, releasePrefix: prefix };
  }
  // "1.0.0-*", "1.0.0-beta*", "1.0.0-beta.*"
  if (!relFloat) return null;
  const prefix = relPart!.slice(0, -1);
  const floor = parseNuGetVersion(`${numPart}-${prefix.replace(/\.$/, '') || '0'}`);
  if (!floor) return null;
  return { kind: 'prerelease', floor, releasePrefix: prefix };
}

/** VersionRange.TryParse (floating allowed). Returns null when invalid. */
export function parseNuGetRange(input: string): NuGetRange | null {
  const s = input.trim();
  if (!s) return null;
  const first = s[0]!, last = s[s.length - 1]!;
  if (first !== '[' && first !== '(') {
    const f = parseNuGetFloat(s);
    if (f) return { min: f.floor, minInclusive: true, max: null, maxInclusive: false, float: f };
    const v = parseNuGetVersion(s);
    return v ? { min: v, minInclusive: true, max: null, maxInclusive: false, float: null } : null;
  }
  if (last !== ']' && last !== ')') return null;
  const inner = s.slice(1, -1);
  const pieces = inner.split(',');
  if (pieces.length > 2) return null;
  const minInclusive = first === '[', maxInclusive = last === ']';
  if (pieces.length === 1) {
    // "[1.0]" exact; "(1.0)" and "[1.0)" are invalid.
    if (!minInclusive || !maxInclusive) return null;
    const v = parseNuGetVersion(pieces[0]!);
    return v ? { min: v, minInclusive: true, max: v, maxInclusive: true, float: null } : null;
  }
  const lo = pieces[0]!.trim(), hi = pieces[1]!.trim();
  if (!lo && !hi) return null; // "(,)" is not a valid NuGet range
  let min: NuGetVersion | null = null, float: NuGetFloat | null = null;
  if (lo) {
    float = parseNuGetFloat(lo);
    min = float ? float.floor : parseNuGetVersion(lo);
    if (!min) return null;
  }
  let max: NuGetVersion | null = null;
  if (hi) {
    max = parseNuGetVersion(hi);
    if (!max) return null;
  }
  if (min && max) {
    const c = compareNuGet(min, max);
    if (c > 0 || (c === 0 && !(minInclusive && maxInclusive))) return null;
  }
  return { min, minInclusive: lo ? minInclusive : false, max, maxInclusive: hi ? maxInclusive : false, float };
}

function floatSatisfies(f: NuGetFloat, v: NuGetVersion): boolean {
  const fl = f.floor ?? ZERO;
  const pre = isNuGetPrerelease(v);
  const prefixOk = !pre || v.release.join('.').toUpperCase().startsWith(f.releasePrefix.toUpperCase());
  const same = (n: number) => fl.parts.slice(0, n).every((p, i) => p === v.parts[i]);
  switch (f.kind) {
    case 'absolute-latest': return true;
    case 'major': return !pre;
    case 'minor': return same(1) && !pre;
    case 'patch': return same(2) && !pre;
    case 'revision': return same(3) && !pre;
    case 'prerelease': return compareNumbers(fl, v) === 0 && prefixOk;
    case 'prerelease-minor': return same(1) && prefixOk;
    case 'prerelease-patch': return same(2) && prefixOk;
    case 'prerelease-revision': return same(3) && prefixOk;
  }
}

export function nugetRangeSatisfies(r: NuGetRange, v: NuGetVersion): boolean {
  if (r.min) {
    const c = compareNuGet(v, r.min);
    if (c < 0 || (c === 0 && !r.minInclusive)) return false;
  }
  if (r.max) {
    const c = compareNuGet(v, r.max);
    if (c > 0 || (c === 0 && !r.maxInclusive)) return false;
  }
  return r.float ? floatSatisfies(r.float, v) : true;
}

/**
 * True if `version` satisfies the NuGet range `constraint`. An empty constraint (version-less PackageReference under
 * central package management) is unconstrained. Invalid versions or ranges give false.
 */
export function nugetSatisfies(version: string, constraint: string): boolean {
  const v = parseNuGetVersion(version);
  if (!v) return false;
  if (constraint.trim() === '') return true;
  const r = parseNuGetRange(constraint);
  return r ? nugetRangeSatisfies(r, v) : false;
}

// ---------------------------------------------------------------- scheme
export class NuGetVersionScheme implements VersionScheme, Keyed<Ecosystem> {
  readonly key = 'nuget' as const;
  readonly ecosystem = 'nuget' as const;
  readonly name = 'nuget';

  private parse(v: string): NuGetVersion {
    const p = parseNuGetVersion(v);
    if (!p) throw new InvalidVersionError(this.name, v);
    return p;
  }
  isValid(version: string): boolean {
    return parseNuGetVersion(version) !== null;
  }
  compare(a: string, b: string): number {
    return compareNuGet(this.parse(a), this.parse(b));
  }
  isAffected(version: string, affected: AffectedRange): boolean {
    return isAffectedOsv(this, version, affected);
  }
  satisfies(version: string, constraint: string): boolean {
    return nugetSatisfies(version, constraint);
  }
  /** Major part change = major; minor part = minor; patch, revision or label = patch. */
  bumpType(from: string, to: string): 'patch' | 'minor' | 'major' {
    const a = this.parse(from), b = this.parse(to);
    if (a.parts[0] !== b.parts[0]) return 'major';
    if (a.parts[1] !== b.parts[1]) return 'minor';
    return 'patch';
  }
}
