import type { AffectedRange, Ecosystem, Keyed, VersionScheme } from '@cvecatcher/contracts';
import { InvalidVersionError } from '../errors.js';
import { evaluateAffected } from '../ranges.js';
import type { CoercedBound } from './semver.js';

/**
 * Port of Maven's org.apache.maven.artifact.versioning.ComparableVersion (3.8/3.9 semantics, incl. MNG-5568 ".X" as "-X"
 * and MNG-6964 list-vs-null comparison). Every non-empty string is a valid Maven version; we additionally require it to
 * start with a digit and contain no whitespace or range syntax, so garbage (e.g. "${project.version}") never matches.
 */
type Item = IntItem | StringItem | ListItem;
interface IntItem { t: 'int'; v: bigint }
interface StringItem { t: 'str'; v: string }
interface ListItem { t: 'list'; items: Item[] }

const QUALIFIERS = ['alpha', 'beta', 'milestone', 'rc', 'snapshot', '', 'sp'];
const ALIASES: Record<string, string> = { ga: '', final: '', release: '', cr: 'rc' };
const RELEASE_VERSION_INDEX = String(QUALIFIERS.indexOf(''));

function stringItem(value: string, followedByDigit: boolean): StringItem {
  let v = value;
  if (followedByDigit && v.length === 1) {
    if (v === 'a') v = 'alpha';
    else if (v === 'b') v = 'beta';
    else if (v === 'm') v = 'milestone';
  }
  v = ALIASES[v] ?? v;
  return { t: 'str', v };
}

function parseItem(isDigit: boolean, buf: string): Item {
  return isDigit ? { t: 'int', v: BigInt(buf) } : stringItem(buf, false);
}

function comparableQualifier(q: string): string {
  const i = QUALIFIERS.indexOf(q);
  return i === -1 ? `${QUALIFIERS.length}-${q}` : String(i);
}

function isNull(it: Item): boolean {
  if (it.t === 'int') return it.v === 0n;
  if (it.t === 'str') return it.v === '';
  return it.items.length === 0;
}

function normalize(list: ListItem): void {
  for (let i = list.items.length - 1; i >= 0; i--) {
    const last = list.items[i]!;
    if (isNull(last)) list.items.splice(i, 1);
    else if (last.t !== 'list') break;
  }
}

export function parseMavenVersion(version: string): ListItem {
  const v = version.toLowerCase();
  const root: ListItem = { t: 'list', items: [] };
  let list = root;
  const stack: ListItem[] = [root];
  const push = () => { const n: ListItem = { t: 'list', items: [] }; list.items.push(n); list = n; stack.push(n); };
  let isDigit = false;
  let start = 0;
  for (let i = 0; i < v.length; i++) {
    const ch = v[i]!;
    if (ch === '.') {
      if (i === start) list.items.push({ t: 'int', v: 0n });
      else list.items.push(parseItem(isDigit, v.slice(start, i)));
      start = i + 1;
    } else if (ch === '-') {
      if (i === start) list.items.push({ t: 'int', v: 0n });
      else list.items.push(parseItem(isDigit, v.slice(start, i)));
      start = i + 1;
      push();
    } else if (ch >= '0' && ch <= '9') {
      if (!isDigit && i > start) {
        // 1.0.0.X1 < 1.0.0-X2: treat .X as -X for any string qualifier X
        if (list.items.length > 0) push();
        list.items.push(stringItem(v.slice(start, i), true));
        start = i;
        push();
      }
      isDigit = true;
    } else {
      if (isDigit && i > start) {
        list.items.push(parseItem(true, v.slice(start, i)));
        start = i;
        push();
      }
      isDigit = false;
    }
  }
  if (v.length > start) {
    if (!isDigit && list.items.length > 0) push();
    list.items.push(parseItem(isDigit, v.slice(start)));
  }
  while (stack.length) normalize(stack.pop()!);
  return root;
}

/** Item.compareTo(other | null). */
function compareItem(a: Item, b: Item | null): number {
  if (a.t === 'int') {
    if (b === null) return a.v === 0n ? 0 : 1;
    if (b.t === 'int') return a.v < b.v ? -1 : a.v > b.v ? 1 : 0;
    return 1; // int > string, int > list
  }
  if (a.t === 'str') {
    if (b === null) return cmpStr(comparableQualifier(a.v), RELEASE_VERSION_INDEX);
    if (b.t === 'int' || b.t === 'list') return -1;
    return cmpStr(comparableQualifier(a.v), comparableQualifier(b.v));
  }
  // list
  if (b === null) {
    for (const it of a.items) { const r = compareItem(it, null); if (r !== 0) return r; }
    return 0;
  }
  if (b.t === 'int') return -1;
  if (b.t === 'str') return 1;
  const n = Math.max(a.items.length, b.items.length);
  for (let i = 0; i < n; i++) {
    const l = a.items[i] ?? null, r = b.items[i] ?? null;
    const res = l === null ? (r === null ? 0 : -compareItem(r, l)) : compareItem(l, r);
    if (res !== 0) return res;
  }
  return 0;
}

function cmpStr(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

export function compareMaven(a: string, b: string): number {
  return compareItem(parseMavenVersion(a), parseMavenVersion(b));
}

const VALID_RE = /^[0-9][0-9A-Za-z._+-]*$/;

/**
 * Lenient coercion of an advisory bound to a Maven version: surrounding whitespace and a "v" prefix are
 * dropped (lossless; ComparableVersion would read "v1.2" as a qualifier). Anything else not starting with a digit is
 * not salvageable. Pure.
 */
export function coerceMavenVersion(input: string): CoercedBound | null {
  const s = input.trim().replace(/^[vV](?=\d)/, '');
  return VALID_RE.test(s) ? { value: s, lossy: false } : null;
}

/** Leading numeric components of the top-level list, for bump classification. */
function numericPrefix(v: string): bigint[] {
  const out: bigint[] = [];
  for (const it of parseMavenVersion(v).items) {
    if (it.t !== 'int') break;
    out.push(it.v);
  }
  return out;
}

// ---------------------------------------------------------------- ranges
interface Restriction { lower: string | null; lowerInclusive: boolean; upper: string | null; upperInclusive: boolean }

/** Parses Maven version range syntax: "[1.0,2.0)", "(,1.0],[1.2,)", "[1.5]". Returns null for a soft requirement or garbage. */
export function parseMavenRange(spec: string): Restriction[] | null {
  const s = spec.replace(/\s+/g, '');
  if (!/^[[(]/.test(s)) return null;
  const out: Restriction[] = [];
  let rest = s;
  while (rest.length) {
    const m = /^([[(])([^\][()]*)([\])])(?:,|$)/.exec(rest);
    if (!m) return null;
    const [, open, body, close] = m;
    rest = rest.slice(m[0].length);
    const parts = body!.split(',');
    if (parts.length === 1) {
      // [1.0] = exactly 1.0
      if (open !== '[' || close !== ']' || !VALID_RE.test(parts[0]!)) return null;
      out.push({ lower: parts[0]!, lowerInclusive: true, upper: parts[0]!, upperInclusive: true });
    } else if (parts.length === 2) {
      const lo = parts[0] || null, hi = parts[1] || null;
      if ((lo && !VALID_RE.test(lo)) || (hi && !VALID_RE.test(hi))) return null;
      if (lo && hi && compareMaven(lo, hi) > 0) return null;
      out.push({ lower: lo, lowerInclusive: open === '[', upper: hi, upperInclusive: close === ']' });
    } else return null;
  }
  return out.length ? out : null;
}

export class MavenVersionScheme implements VersionScheme, Keyed<Ecosystem> {
  readonly key = 'maven' as const;
  readonly ecosystem = 'maven' as const;
  readonly name = 'maven';

  isValid(version: string): boolean {
    return VALID_RE.test(version);
  }
  coerceBound(value: string): CoercedBound | null {
    return coerceMavenVersion(value);
  }
  compare(a: string, b: string): number {
    if (!this.isValid(a)) throw new InvalidVersionError(this.name, a);
    if (!this.isValid(b)) throw new InvalidVersionError(this.name, b);
    return compareMaven(a, b);
  }
  /** OSV evaluation with lenient bounds (see `evaluateAffected`); a range that cannot be decided counts as affected. */
  isAffected(version: string, affected: AffectedRange): boolean {
    return evaluateAffected(this, version, affected).verdict !== 'not-affected';
  }
  /**
   * Maven range syntax ("[1.0,2.0)", "(,1.0],[1.2,)", "[1.5]"). A bare version ("1.5") is a *soft* requirement in Maven;
   * the declared version is what gets resolved, so we treat it as an exact match (changing it means editing the pom).
   * Property placeholders and other garbage give false.
   */
  satisfies(version: string, constraint: string): boolean {
    if (!this.isValid(version)) return false;
    const c = constraint.trim();
    if (c === '' || c === '*') return true;
    if (this.isValid(c)) return compareMaven(version, c) === 0;
    const rs = parseMavenRange(c);
    if (!rs) return false;
    return rs.some((r) => {
      if (r.lower !== null) {
        const x = compareMaven(version, r.lower);
        if (x < 0 || (x === 0 && !r.lowerInclusive)) return false;
      }
      if (r.upper !== null) {
        const x = compareMaven(version, r.upper);
        if (x > 0 || (x === 0 && !r.upperInclusive)) return false;
      }
      return true;
    });
  }
  bumpType(from: string, to: string): 'patch' | 'minor' | 'major' {
    if (!this.isValid(from)) throw new InvalidVersionError(this.name, from);
    if (!this.isValid(to)) throw new InvalidVersionError(this.name, to);
    const a = numericPrefix(from), b = numericPrefix(to);
    if ((a[0] ?? 0n) !== (b[0] ?? 0n)) return 'major';
    if ((a[1] ?? 0n) !== (b[1] ?? 0n)) return 'minor';
    return 'patch';
  }
}
