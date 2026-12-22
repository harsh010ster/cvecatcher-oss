/**
 * Hackage (Haskell) version scheme.
 *
 * Versions: `Data.Version` as Cabal uses it: a non-empty list of natural numbers ("1", "0.3.9.0", "6.20180626"),
 * compared lexicographically AS LISTS. A shorter list that is a prefix of a longer one sorts first, so
 * `1.0 < 1.0.0 < 1.0.0.0`: these are three distinct Hackage releases (both `3.3` and `3.3.0` can exist). There are no
 * pre-releases and no build metadata (version tags are deprecated and Hackage rejects them). Leading zeros are not
 * allowed by Cabal's parser either ("1.01" is invalid). The generic scheme zero-pads and treats `0.10` and `0.10.0.0` as
 * equal (dogfood pandoc, bug 5: 154 comparable pairs of the Hackage OSV dump order differently).
 *
 * Constraints: Cabal version-range syntax (`build-depends`, `constraints:` in cabal.project / freeze files):
 *   - `==`, `>`, `>=`, `<`, `<=` with a version;
 *   - `==1.2.*` (wildcard: `>=1.2 && <1.3`), `==1.*` (`>=1 && <2`);
 *   - `^>=1.2.3` (PVP major bound: `>=1.2.3 && <1.3`), `^>=1` (`>=1 && <1.1`);
 *   - set notation `== { 1.2, 1.3.1 }` and `^>= { 1.2, 2.0 }` (union of the members);
 *   - `&&` binds tighter than `||`; parentheses group;
 *   - `-any` (and the empty string, as in a bare `build-depends: text`) matches everything; `-none` matches nothing.
 *
 * Bump classification follows the PVP (https://pvp.haskell.org/): `A.B` is the major version (a change of A or B is a
 * breaking "major" bump, so aeson 2.2.x -> 2.3.x is major, unlike SemVer), `C` is the minor version (backwards-
 * compatible additions), and anything after `C` is a patch. Missing components count as 0 for this classification only.
 */
import type { AffectedRange, Ecosystem, Keyed, VersionScheme } from '@cvecatcher/contracts';
import { InvalidConstraintError, InvalidVersionError } from '../errors.js';
import { isAffectedOsv } from './osv.js';

/** A parsed Hackage version: the list of its numeric components. */
export type HackageVersion = readonly bigint[];

const VERSION_RE = /^(?:0|[1-9]\d*)(?:\.(?:0|[1-9]\d*))*$/;

/** Parses a Hackage version ("3.3.10"). Returns null when invalid. */
export function parseHackageVersion(input: string): HackageVersion | null {
  if (!VERSION_RE.test(input)) return null;
  return input.split('.').map((p) => BigInt(p));
}

/** `Data.Version` ordering: lexicographic over the component lists; a proper prefix sorts first. */
export function compareHackageVersions(a: HackageVersion, b: HackageVersion): number {
  const n = Math.min(a.length, b.length);
  for (let i = 0; i < n; i++) {
    if (a[i]! !== b[i]!) return a[i]! < b[i]! ? -1 : 1;
  }
  return a.length === b.length ? 0 : a.length < b.length ? -1 : 1;
}

/** PVP bump: A.B major, C minor, the rest patch. */
export function hackageBumpType(from: HackageVersion, to: HackageVersion): 'patch' | 'minor' | 'major' {
  const at = (v: HackageVersion, i: number) => v[i] ?? 0n;
  if (at(from, 0) !== at(to, 0) || at(from, 1) !== at(to, 1)) return 'major';
  if (at(from, 2) !== at(to, 2)) return 'minor';
  return 'patch';
}

// ---------------------------------------------------------------- version ranges
/** A Cabal version range in normal form: a union (||) of intersections (&&) of primitive bounds. */
export type HackageRange =
  | { kind: 'any' }
  | { kind: 'none' }
  | { kind: 'op'; op: '==' | '>' | '>=' | '<' | '<='; version: HackageVersion }
  | { kind: 'and'; left: HackageRange; right: HackageRange }
  | { kind: 'or'; left: HackageRange; right: HackageRange };

const op = (o: '==' | '>' | '>=' | '<' | '<=', version: HackageVersion): HackageRange => ({ kind: 'op', op: o, version });
const and = (left: HackageRange, right: HackageRange): HackageRange => ({ kind: 'and', left, right });
const or = (left: HackageRange, right: HackageRange): HackageRange => ({ kind: 'or', left, right });

/** Cabal `majorUpperBound`: [] -> 0.1, [a] -> a.1, a.b.. -> a.(b+1). */
function majorUpperBound(v: HackageVersion): HackageVersion {
  if (v.length === 0) return [0n, 1n];
  if (v.length === 1) return [v[0]!, 1n];
  return [v[0]!, v[1]! + 1n];
}
/** Cabal `wildcardUpperBound`: the last component + 1 ("1.2.*" -> <1.3). */
function wildcardUpperBound(v: HackageVersion): HackageVersion {
  return [...v.slice(0, -1), v[v.length - 1]! + 1n];
}

type Tok =
  | { t: 'op'; v: '==' | '>' | '>=' | '<' | '<=' | '^>=' }
  | { t: 'ver'; v: string; wild: boolean }
  | { t: '&&' | '||' | '(' | ')' | '{' | '}' | ',' | 'any' | 'none' };

function tokenize(s: string): Tok[] | null {
  const out: Tok[] = [];
  let i = 0;
  while (i < s.length) {
    const c = s[i]!;
    if (/\s/.test(c)) { i++; continue; }
    const two = s.slice(i, i + 2), three = s.slice(i, i + 3);
    if (three === '^>=') { out.push({ t: 'op', v: '^>=' }); i += 3; continue; }
    if (two === '&&' || two === '||') { out.push({ t: two }); i += 2; continue; }
    if (two === '==' || two === '>=' || two === '<=') { out.push({ t: 'op', v: two }); i += 2; continue; }
    if (c === '>' || c === '<') { out.push({ t: 'op', v: c }); i++; continue; }
    if (c === '(' || c === ')' || c === '{' || c === '}' || c === ',') { out.push({ t: c }); i++; continue; }
    if (s.startsWith('-any', i)) { out.push({ t: 'any' }); i += 4; continue; }
    if (s.startsWith('-none', i)) { out.push({ t: 'none' }); i += 5; continue; }
    const m = /^\d+(?:\.\d+)*(\.\*)?/.exec(s.slice(i));
    if (m) {
      const wild = m[1] !== undefined;
      out.push({ t: 'ver', v: wild ? m[0].slice(0, -2) : m[0], wild });
      i += m[0].length;
      continue;
    }
    return null;
  }
  return out;
}

/**
 * Cabal's version parser accepts leading zeros in range bounds ("1.02" reads as [1,2]); package versions themselves are
 * checked strictly by the scheme. Bounds are therefore read leniently.
 */
function readBound(v: string): HackageVersion {
  return v.split('.').map((p) => BigInt(p));
}

class RangeParser {
  private i = 0;
  constructor(private readonly toks: Tok[]) {}
  parse(): HackageRange | null {
    if (this.toks.length === 0) return { kind: 'any' };
    const r = this.union();
    return r !== null && this.i === this.toks.length ? r : null;
  }
  private peek(): Tok | undefined { return this.toks[this.i]; }
  private union(): HackageRange | null {
    let left = this.inter();
    while (left !== null && this.peek()?.t === '||') {
      this.i++;
      const right = this.inter();
      left = right === null ? null : or(left, right);
    }
    return left;
  }
  private inter(): HackageRange | null {
    let left = this.atom();
    while (left !== null && this.peek()?.t === '&&') {
      this.i++;
      const right = this.atom();
      left = right === null ? null : and(left, right);
    }
    return left;
  }
  private atom(): HackageRange | null {
    const t = this.toks[this.i++];
    if (!t) return null;
    if (t.t === 'any') return { kind: 'any' };
    if (t.t === 'none') return { kind: 'none' };
    if (t.t === '(') {
      const r = this.union();
      if (r === null || this.toks[this.i++]?.t !== ')') return null;
      return r;
    }
    if (t.t !== 'op') return null;
    const next = this.peek();
    if (next?.t === '{') {
      // Set notation (cabal-version 3.0): only `==` and `^>=`.
      if (t.v !== '==' && t.v !== '^>=') return null;
      this.i++;
      const members: HackageVersion[] = [];
      for (;;) {
        const v = this.toks[this.i++];
        if (v?.t !== 'ver' || v.wild) return null;
        members.push(readBound(v.v));
        const sep = this.toks[this.i++];
        if (sep?.t === '}') break;
        if (sep?.t !== ',') return null;
      }
      const one = (m: HackageVersion) => (t.v === '==' ? op('==', m) : and(op('>=', m), op('<', majorUpperBound(m))));
      return members.slice(1).reduce<HackageRange>((acc, m) => or(acc, one(m)), one(members[0]!));
    }
    if (next?.t !== 'ver') return null;
    this.i++;
    const v = readBound(next.v);
    if (next.wild) {
      // Only `==` takes a wildcard.
      if (t.v !== '==') return null;
      return and(op('>=', v), op('<', wildcardUpperBound(v)));
    }
    if (t.v === '^>=') return and(op('>=', v), op('<', majorUpperBound(v)));
    return op(t.v, v);
  }
}

/** Parses a Cabal version range. Returns null when it is not valid Cabal syntax. */
export function parseHackageRange(range: string): HackageRange | null {
  const toks = tokenize(range.trim());
  return toks === null ? null : new RangeParser(toks).parse();
}

/** Evaluates a parsed range. */
export function hackageRangeMatches(r: HackageRange, v: HackageVersion): boolean {
  switch (r.kind) {
    case 'any': return true;
    case 'none': return false;
    case 'and': return hackageRangeMatches(r.left, v) && hackageRangeMatches(r.right, v);
    case 'or': return hackageRangeMatches(r.left, v) || hackageRangeMatches(r.right, v);
    case 'op': {
      const c = compareHackageVersions(v, r.version);
      switch (r.op) {
        case '==': return c === 0;
        case '>': return c > 0;
        case '>=': return c >= 0;
        case '<': return c < 0;
        case '<=': return c <= 0;
      }
    }
  }
}

/** Parses and matches. An invalid version or range gives false. */
export function hackageSatisfies(version: string, range: string): boolean {
  const v = parseHackageVersion(version);
  const r = parseHackageRange(range);
  return v !== null && r !== null && hackageRangeMatches(r, v);
}

// ---------------------------------------------------------------- scheme
export class HackageVersionScheme implements VersionScheme, Keyed<Ecosystem> {
  readonly key = 'hackage' as const;
  readonly ecosystem = 'hackage' as const;
  readonly name = 'hackage';

  private parse(v: string): HackageVersion {
    const p = parseHackageVersion(v);
    if (!p) throw new InvalidVersionError(this.name, v);
    return p;
  }
  isValid(version: string): boolean {
    return parseHackageVersion(version) !== null;
  }
  /** `Data.Version` order: 1.0 < 1.0.0 < 1.0.0.0 < 1.0.1 < 1.1. */
  compare(a: string, b: string): number {
    return compareHackageVersions(this.parse(a), this.parse(b));
  }
  /**
   * OSV semantics (isAffectedOsv) with list ordering. The explicit `versions` list matches by scheme equality, which
   * for Hackage is string equality: `3.3` does not match a listed `3.3.0`. Throws InvalidVersionError for an invalid
   * version or range bound.
   */
  isAffected(version: string, affected: AffectedRange): boolean {
    return isAffectedOsv(this, version, affected);
  }
  /** Cabal version-range matching. Invalid versions give false; an invalid range throws InvalidConstraintError. */
  satisfies(version: string, constraint: string): boolean {
    const r = parseHackageRange(constraint);
    if (!r) throw new InvalidConstraintError(this.name, constraint);
    const v = parseHackageVersion(version);
    return v !== null && hackageRangeMatches(r, v);
  }
  /** PVP: A.B major, C minor, D+ patch. */
  bumpType(from: string, to: string): 'patch' | 'minor' | 'major' {
    return hackageBumpType(this.parse(from), this.parse(to));
  }
}
