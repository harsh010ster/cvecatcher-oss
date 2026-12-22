import type { AffectedRange, Ecosystem, Keyed } from '@cvecatcher/contracts';
import type { VersionScheme } from '@cvecatcher/contracts';
import { InvalidVersionError } from '../errors.js';
import { isAffectedOsv } from './osv.js';
import { compareMain, compareSemVer, parseSemVer, semverBumpType, type SemVer } from './semver.js';

/**
 * npm versions follow node-semver: strict SemVer 2.0.0 with an optional leading "v" (and surrounding whitespace).
 * Returns null when invalid.
 */
export function parseNpmVersion(input: string): SemVer | null {
  const s = input.trim();
  return parseSemVer(s.startsWith('v') || s.startsWith('=') ? s.slice(1) : s);
}

// ---------------------------------------------------------------- node-semver ranges
type Op = '<' | '<=' | '>' | '>=' | '=';
type Comparator = { any: true } | { any: false; op: Op; v: SemVer };
type ComparatorSet = Comparator[];

interface Partial {
  M: bigint | null;
  m: bigint | null;
  p: bigint | null;
  pre: string | undefined;
}

const X = '(?:0|[1-9]\\d*|x|X|\\*)';
const PRE = '(?:-([0-9A-Za-z-]+(?:\\.[0-9A-Za-z-]+)*))';
const BUILD = '(?:\\+[0-9A-Za-z-]+(?:\\.[0-9A-Za-z-]+)*)';
const PARTIAL_SRC = `[v=\\s]*(${X})(?:\\.(${X})(?:\\.(${X})${PRE}?${BUILD}?)?)?`;
const PARTIAL_RE = new RegExp(`^${PARTIAL_SRC}$`);
const HYPHEN_RE = new RegExp(`^\\s*(${PARTIAL_SRC.replace(/\((?!\?)/g, '(?:')})\\s+-\\s+(${PARTIAL_SRC.replace(/\((?!\?)/g, '(?:')})\\s*$`);
const COMPARATOR_RE = /^(~>|~|\^|<=|>=|<|>|=)?(.*)$/;

const ANY: Comparator = { any: true };
const NOTHING: ComparatorSet = [{ any: false, op: '<', v: sv(0n, 0n, 0n, [0n]) }];

function sv(M: bigint, m: bigint, p: bigint, prerelease: SemVer['prerelease'] = []): SemVer {
  return { major: M, minor: m, patch: p, prerelease, build: [] };
}

function parsePartial(s: string): Partial | null {
  const r = PARTIAL_RE.exec(s);
  if (!r) return null;
  const num = (x: string | undefined) => (x === undefined || x === 'x' || x === 'X' || x === '*' ? null : BigInt(x));
  const M = num(r[1]), m = M === null ? null : num(r[2]), p = m === null ? null : num(r[3]);
  return { M, m, p, pre: p === null ? undefined : r[4] };
}

function preIds(pre: string): SemVer['prerelease'] {
  return pre.split('.').map((id) => (/^\d+$/.test(id) ? BigInt(id) : id));
}

const cmp = (op: Op, v: SemVer): Comparator => ({ any: false, op, v });

function desugarCaret(x: Partial): ComparatorSet {
  const { M, m, p, pre } = x;
  if (M === null) return [ANY];
  if (m === null) return [cmp('>=', sv(M, 0n, 0n)), cmp('<', sv(M + 1n, 0n, 0n, [0n]))];
  if (p === null) {
    if (M === 0n) return [cmp('>=', sv(M, m, 0n)), cmp('<', sv(M, m + 1n, 0n, [0n]))];
    return [cmp('>=', sv(M, m, 0n)), cmp('<', sv(M + 1n, 0n, 0n, [0n]))];
  }
  const lo = cmp('>=', sv(M, m, p, pre ? preIds(pre) : []));
  if (M === 0n) {
    if (m === 0n) return [lo, cmp('<', sv(M, m, p + 1n, [0n]))];
    return [lo, cmp('<', sv(M, m + 1n, 0n, [0n]))];
  }
  return [lo, cmp('<', sv(M + 1n, 0n, 0n, [0n]))];
}

function desugarTilde(x: Partial): ComparatorSet {
  const { M, m, p, pre } = x;
  if (M === null) return [ANY];
  if (m === null) return [cmp('>=', sv(M, 0n, 0n)), cmp('<', sv(M + 1n, 0n, 0n, [0n]))];
  if (p === null) return [cmp('>=', sv(M, m, 0n)), cmp('<', sv(M, m + 1n, 0n, [0n]))];
  return [cmp('>=', sv(M, m, p, pre ? preIds(pre) : [])), cmp('<', sv(M, m + 1n, 0n, [0n]))];
}

function desugarPrimitive(opIn: Op | '', x: Partial): ComparatorSet {
  const { M, m, p, pre } = x;
  const anyX = M === null || m === null || p === null;
  let op: Op | '' = opIn === '=' && anyX ? '' : opIn;
  if (M === null) return op === '>' || op === '<' ? NOTHING : [ANY];
  if (!anyX) return [cmp(op === '' ? '=' : op, sv(M, m!, p!, pre ? preIds(pre) : []))];
  if (op !== '') {
    let MM = M, mm = m ?? 0n;
    const pp = 0n;
    if (op === '>') {
      op = '>=';
      if (m === null) { MM = M + 1n; mm = 0n; } else { mm = mm + 1n; }
    } else if (op === '<=') {
      op = '<';
      if (m === null) MM = M + 1n; else mm = mm + 1n;
    }
    return [cmp(op, sv(MM, mm, pp, op === '<' ? [0n] : []))];
  }
  if (m === null) return [cmp('>=', sv(M, 0n, 0n)), cmp('<', sv(M + 1n, 0n, 0n, [0n]))];
  return [cmp('>=', sv(M, m, 0n)), cmp('<', sv(M, m + 1n, 0n, [0n]))];
}

function desugarHyphen(from: Partial, to: Partial): ComparatorSet {
  const out: ComparatorSet = [];
  if (from.M !== null) {
    if (from.m === null) out.push(cmp('>=', sv(from.M, 0n, 0n)));
    else if (from.p === null) out.push(cmp('>=', sv(from.M, from.m, 0n)));
    else out.push(cmp('>=', sv(from.M, from.m, from.p, from.pre ? preIds(from.pre) : [])));
  }
  if (to.M !== null) {
    if (to.m === null) out.push(cmp('<', sv(to.M + 1n, 0n, 0n, [0n])));
    else if (to.p === null) out.push(cmp('<', sv(to.M, to.m + 1n, 0n, [0n])));
    else out.push(cmp('<=', sv(to.M, to.m, to.p, to.pre ? preIds(to.pre) : [])));
  }
  return out.length ? out : [ANY];
}

/** Parses a node-semver range into OR-ed comparator sets. Returns null when the range is not a semver range. */
export function parseNpmRange(range: string): ComparatorSet[] | null {
  let r = range.trim();
  // package.json alias: "npm:other-pkg@^1.2.3"
  const alias = /^npm:(?:@[^/@\s]+\/)?[^@\s]+@(.*)$/.exec(r);
  if (alias) r = alias[1]!.trim();
  const sets: ComparatorSet[] = [];
  for (const part of r.split(/\s*\|\|\s*/)) {
    const set = parseComparatorSet(part.trim());
    if (!set) return null;
    sets.push(set);
  }
  return sets;
}

function parseComparatorSet(s: string): ComparatorSet | null {
  if (s === '') return [ANY];
  const h = HYPHEN_RE.exec(s);
  if (h) {
    const from = parsePartial(h[1]!.trim()), to = parsePartial(h[2]!.trim());
    if (!from || !to) return null;
    return desugarHyphen(from, to);
  }
  // remove whitespace between an operator and its version ("> = " is not valid, ">= 1.2.3" is)
  const normalized = s.replace(/(~>|~|\^|<=|>=|<|>|=)\s+/g, '$1');
  const out: ComparatorSet = [];
  for (const tok of normalized.split(/\s+/)) {
    const c = COMPARATOR_RE.exec(tok)!;
    const op = c[1] ?? '';
    const x = parsePartial(c[2]!);
    if (!x) return null;
    if (op === '^') out.push(...desugarCaret(x));
    else if (op === '~' || op === '~>') out.push(...desugarTilde(x));
    else out.push(...desugarPrimitive(op as Op | '', x));
  }
  return out;
}

function testComparator(c: Comparator, v: SemVer): boolean {
  if (c.any) return true;
  const r = compareSemVer(v, c.v);
  switch (c.op) {
    case '<': return r < 0;
    case '<=': return r <= 0;
    case '>': return r > 0;
    case '>=': return r >= 0;
    case '=': return r === 0;
  }
}

/** node-semver testSet: all comparators match, and a prerelease version only matches a set that names a prerelease of the same [major, minor, patch]. */
function testSet(set: ComparatorSet, v: SemVer): boolean {
  if (!set.every((c) => testComparator(c, v))) return false;
  if (v.prerelease.length === 0) return true;
  return set.some((c) => !c.any && c.v.prerelease.length > 0 && compareMain(c.v, v) === 0);
}

export function npmSatisfies(version: string, range: string): boolean {
  const v = parseNpmVersion(version);
  const sets = parseNpmRange(range);
  if (!v || !sets) return false;
  return sets.some((set) => testSet(set, v));
}

// ---------------------------------------------------------------- scheme
export class NpmVersionScheme implements VersionScheme, Keyed<Ecosystem> {
  readonly key = 'npm' as const;
  readonly ecosystem = 'npm' as const;
  readonly name = 'npm';

  private parse(v: string): SemVer {
    const p = parseNpmVersion(v);
    if (!p) throw new InvalidVersionError(this.name, v);
    return p;
  }
  isValid(version: string): boolean {
    return parseNpmVersion(version) !== null;
  }
  compare(a: string, b: string): number {
    return compareSemVer(this.parse(a), this.parse(b));
  }
  isAffected(version: string, affected: AffectedRange): boolean {
    return isAffectedOsv(this, version, affected);
  }
  /** node-semver `satisfies` without includePrerelease. Unparseable ranges (dist-tags, git/file URLs) and invalid versions give false. */
  satisfies(version: string, constraint: string): boolean {
    return npmSatisfies(version, constraint);
  }
  bumpType(from: string, to: string): 'patch' | 'minor' | 'major' {
    return semverBumpType(this.parse(from), this.parse(to));
  }
}
