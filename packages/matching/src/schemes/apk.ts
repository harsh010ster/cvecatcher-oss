import type { AffectedRange, Ecosystem, Keyed, VersionScheme } from '@cvecatcher/contracts';
import { InvalidVersionError } from '../errors.js';
import { osBumpType } from './deb.js';
import { isAffectedOsv } from './osv.js';

/**
 * Alpine package versions, ported from apk-tools 2.x `src/version.c` (the ordering `apk version -t` uses):
 *   digits{.digits}...[letter]{_suffix[digits]}...[-r<digits>]
 *  - numeric components compare numerically; a component after "." with leading zeros compares as a fraction
 *    ("1.01" < "1.1");
 *  - one lower-case letter may follow the last number ("1.2a" > "1.2");
 *  - pre-release suffixes sort below the plain version: _alpha < _beta < _pre < _rc < (none);
 *    post-release suffixes above it: (none) < _cvs < _svn < _git < _hg < _p;
 *  - "-rN" is the package revision ("3.1.2-r0" < "3.1.6-r0"; "1.0" < "1.0-r0").
 */
enum T { Invalid = -1, DigitOrZero = 0, Digit = 1, Letter = 2, Suffix = 3, SuffixNo = 4, RevisionNo = 5, End = 6 }

const PRE_SUFFIXES = ['alpha', 'beta', 'pre', 'rc'];
const POST_SUFFIXES = ['cvs', 'svn', 'git', 'hg', 'p'];

const isDigit = (c: string | undefined) => c !== undefined && c >= '0' && c <= '9';
const isLower = (c: string | undefined) => c !== undefined && c >= 'a' && c <= 'z';

class Cursor {
  constructor(readonly s: string, public i = 0) {}
  get rest(): number { return this.s.length - this.i; }
  at(k = 0): string | undefined { return this.s[this.i + k]; }
}

function nextToken(type: T, c: Cursor): T {
  let n = T.Invalid;
  if (c.rest <= 0) {
    n = T.End;
  } else if ((type === T.Digit || type === T.DigitOrZero) && isLower(c.at())) {
    n = T.Letter;
  } else if (type === T.Letter && isDigit(c.at())) {
    n = T.Digit;
  } else if (type === T.Suffix && isDigit(c.at())) {
    n = T.SuffixNo;
  } else {
    switch (c.at()) {
      case '.': n = T.DigitOrZero; break;
      case '_': n = T.Suffix; break;
      case '-':
        if (c.rest > 1 && c.at(1) === 'r') { n = T.RevisionNo; c.i++; }
        break;
    }
    c.i++;
  }
  if (n < type) {
    if (!((n === T.DigitOrZero && type === T.Digit) || (n === T.Suffix && type === T.SuffixNo) || (n === T.Digit && type === T.Letter))) n = T.Invalid;
  }
  return n;
}

/** One token: its value and the type of the token that follows. */
function getToken(type: T, c: Cursor): { v: bigint; next: T } {
  if (c.rest <= 0) return { v: 0n, next: T.End };
  let v = 0n;
  let len = 0;
  let nt = T.Invalid;
  const s = c.s.slice(c.i);
  switch (type) {
    case T.DigitOrZero:
      // Leading zeros: all but the last are consumed here and counted negatively; the rest is read as a number.
      if (s[0] === '0') {
        while (len + 1 < s.length && s[len + 1] === '0') len++;
        nt = T.Digit;
        v = BigInt(-len);
        break;
      }
    // falls through
    case T.Digit:
    case T.SuffixNo:
    case T.RevisionNo:
      while (len < s.length && isDigit(s[len])) len++;
      v = len ? BigInt(s.slice(0, len)) : 0n;
      break;
    case T.Letter:
      v = BigInt(s.charCodeAt(0));
      len = 1;
      break;
    case T.Suffix: {
      const pre = PRE_SUFFIXES.findIndex((x) => s.startsWith(x));
      if (pre >= 0) {
        v = BigInt(pre - PRE_SUFFIXES.length);
        len = PRE_SUFFIXES[pre]!.length;
        break;
      }
      const post = POST_SUFFIXES.findIndex((x) => s.startsWith(x));
      if (post >= 0) {
        v = BigInt(post);
        len = POST_SUFFIXES[post]!.length;
        break;
      }
      return { v: -1n, next: T.Invalid };
    }
    default:
      return { v: -1n, next: T.Invalid };
  }
  c.i += len;
  if (c.rest === 0) return { v, next: T.End };
  if (nt !== T.Invalid) return { v, next: nt };
  return { v, next: nextToken(type, c) };
}

/** apk_version_validate, plus: non-empty, starts with a digit, no whitespace. */
export function isValidApkVersion(input: string): boolean {
  const s = input.trim();
  if (!s || !isDigit(s[0]) || /\s/.test(s)) return false;
  const c = new Cursor(s);
  let t = T.Digit;
  while (t !== T.End && t !== T.Invalid) t = getToken(t, c).next;
  return t === T.End;
}

/** apk_version_compare: <0, 0, >0. Inputs must be valid (see isValidApkVersion). */
export function compareApkVersions(a: string, b: string): number {
  const ca = new Cursor(a.trim());
  const cb = new Cursor(b.trim());
  let at = T.Digit;
  let bt = T.Digit;
  let av = 0n;
  let bv = 0n;
  while (at === bt && at !== T.End && at !== T.Invalid && av === bv) {
    const x = getToken(at, ca);
    const y = getToken(bt, cb);
    av = x.v; at = x.next;
    bv = y.v; bt = y.next;
  }
  if (av < bv) return -1;
  if (av > bv) return 1;
  if (at === bt) return 0;
  // Leading components equal: the longer version is greater, unless what follows is a pre-release suffix.
  if (at === T.Suffix && getToken(at, new Cursor(ca.s, ca.i)).v < 0n) return -1;
  if (bt === T.Suffix && getToken(bt, new Cursor(cb.s, cb.i)).v < 0n) return 1;
  if (at > bt) return -1;
  if (bt > at) return 1;
  return 0;
}

const numericOf = (v: string) => (/^\d+(?:\.\d+)*/.exec(v.trim())?.[0] ?? '').split('.').filter(Boolean).map((x) => BigInt(x));

// ---------------------------------------------------------------- constraints (apk world / depends syntax)
/**
 * `>=1.2.3-r0`, `<2`, `=1.0-r1`, `~1.2` (fuzzy: same leading components), `>1.0 <2.0` (AND, space or comma separated),
 * bare version = equality. False for unparseable input.
 */
export function apkSatisfies(version: string, constraint: string): boolean {
  if (!isValidApkVersion(version)) return false;
  const parts = constraint.split(/[\s,]+/).filter(Boolean);
  if (!parts.length) return false;
  return parts.every((p) => {
    const m = /^(>=|<=|=~|~=|~|=|<|>)?(.+)$/.exec(p);
    if (!m || !isValidApkVersion(m[2]!)) return false;
    const bound = m[2]!.trim();
    const c = compareApkVersions(version, bound);
    switch (m[1] ?? '=') {
      case '>=': return c >= 0;
      case '<=': return c <= 0;
      case '>': return c > 0;
      case '<': return c < 0;
      case '=': return c === 0;
      default: return version.trim() === bound || version.trim().startsWith(bound) && /^[._\-a-z]/.test(version.trim().slice(bound.length));
    }
  });
}

// ---------------------------------------------------------------- scheme
/** apk ordering for ecosystem 'apk' (Alpine; OSV "Alpine:v3.20" ranges, filtered by distro release in the matcher). */
export class ApkVersionScheme implements VersionScheme, Keyed<Ecosystem> {
  readonly key = 'apk' as const;
  readonly ecosystem = 'apk' as const;
  readonly name = 'apk';

  private check(v: string): string {
    if (!isValidApkVersion(v)) throw new InvalidVersionError(this.name, v);
    return v;
  }
  isValid(version: string): boolean {
    return isValidApkVersion(version);
  }
  compare(a: string, b: string): number {
    return compareApkVersions(this.check(a), this.check(b));
  }
  isAffected(version: string, affected: AffectedRange): boolean {
    return isAffectedOsv(this, version, affected);
  }
  satisfies(version: string, constraint: string): boolean {
    return apkSatisfies(version, constraint);
  }
  bumpType(from: string, to: string): 'patch' | 'minor' | 'major' {
    return osBumpType(0n, numericOf(this.check(from)), 0n, numericOf(this.check(to)));
  }
}
