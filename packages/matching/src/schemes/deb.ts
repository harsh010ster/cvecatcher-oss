import type { AffectedRange, Ecosystem, Keyed, VersionScheme } from '@cvecatcher/contracts';
import { InvalidVersionError } from '../errors.js';
import { isAffectedOsv } from './osv.js';

/**
 * Debian package versions (deb-version(7), dpkg lib/dpkg/version.c): `[epoch:]upstream_version[-debian_revision]`.
 *  - epoch: unsigned integer, absent = 0;
 *  - upstream_version: starts with a digit; letters, digits and `. + ~` (and `-` only when a revision follows, the
 *    revision is everything after the LAST hyphen; `:` only when an epoch is present);
 *  - debian_revision: letters, digits and `+ . ~`; absent = "" (which compares equal to "0").
 * Ubuntu uses the same format and ordering.
 */
export interface DebVersion {
  epoch: bigint;
  upstream: string;
  revision: string;
}

const UPSTREAM_RE = /^[0-9][A-Za-z0-9.+~:-]*$/;
const REVISION_RE = /^[A-Za-z0-9.+~]+$/;

/** Parses a Debian version; null when dpkg would reject it. Surrounding whitespace is tolerated. */
export function parseDebVersion(input: string): DebVersion | null {
  let s = input.trim();
  if (!s || /\s/.test(s)) return null;
  let epoch = 0n;
  const colon = s.indexOf(':');
  if (colon >= 0) {
    const e = s.slice(0, colon);
    if (!/^\d+$/.test(e)) return null;
    epoch = BigInt(e);
    s = s.slice(colon + 1);
  }
  let upstream = s;
  let revision = '';
  const dash = s.lastIndexOf('-');
  if (dash >= 0) {
    upstream = s.slice(0, dash);
    revision = s.slice(dash + 1);
    if (!REVISION_RE.test(revision)) return null;
  }
  if (!UPSTREAM_RE.test(upstream)) return null;
  if (colon < 0 && upstream.includes(':')) return null;
  return { epoch, upstream, revision };
}

/** dpkg `order()`: `~` sorts before everything (even the end of the part), letters before other characters. */
function order(c: string | undefined): number {
  if (c === undefined) return 0;
  if (c >= '0' && c <= '9') return 0;
  if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')) return c.charCodeAt(0);
  if (c === '~') return -1;
  return c.charCodeAt(0) + 256;
}

const isDigit = (c: string | undefined) => c !== undefined && c >= '0' && c <= '9';

/** dpkg `verrevcmp()`: alternating non-digit (by `order`) and digit (numeric) segments. */
export function compareDebPart(a: string, b: string): number {
  let i = 0;
  let j = 0;
  while (i < a.length || j < b.length) {
    let firstDiff = 0;
    while ((i < a.length && !isDigit(a[i])) || (j < b.length && !isDigit(b[j]))) {
      const ac = order(a[i]);
      const bc = order(b[j]);
      if (ac !== bc) return ac - bc;
      i++;
      j++;
    }
    while (a[i] === '0') i++;
    while (b[j] === '0') j++;
    while (isDigit(a[i]) && isDigit(b[j])) {
      if (!firstDiff) firstDiff = a.charCodeAt(i) - b.charCodeAt(j);
      i++;
      j++;
    }
    if (isDigit(a[i])) return 1;
    if (isDigit(b[j])) return -1;
    if (firstDiff) return firstDiff;
  }
  return 0;
}

export function compareDebVersions(a: DebVersion, b: DebVersion): number {
  if (a.epoch !== b.epoch) return a.epoch < b.epoch ? -1 : 1;
  const u = compareDebPart(a.upstream, b.upstream);
  if (u !== 0) return Math.sign(u);
  return Math.sign(compareDebPart(a.revision, b.revision));
}

/** Leading numeric components of an upstream version ("2.36.1+dfsg" -> [2, 36, 1]). */
export function numericComponents(upstream: string): bigint[] {
  const m = /^\d+(?:\.\d+)*/.exec(upstream);
  return m ? m[0].split('.').map((x) => BigInt(x)) : [];
}

/** Bump classification shared by the OS schemes: epoch or first component = major, second = minor, else patch. */
export function osBumpType(fromEpoch: bigint, from: bigint[], toEpoch: bigint, to: bigint[]): 'patch' | 'minor' | 'major' {
  if (fromEpoch !== toEpoch) return 'major';
  if ((from[0] ?? 0n) !== (to[0] ?? 0n)) return 'major';
  if ((from[1] ?? 0n) !== (to[1] ?? 0n)) return 'minor';
  return 'patch';
}

// ---------------------------------------------------------------- relations (Depends: syntax)
type DebOp = '<<' | '<=' | '=' | '>=' | '>>';
const OPS: Record<string, DebOp> = { '<<': '<<', '<=': '<=', '=': '=', '>=': '>=', '>>': '>>', '<': '<=', '>': '>=' };

function relationHolds(v: DebVersion, op: DebOp, bound: DebVersion): boolean {
  const c = compareDebVersions(v, bound);
  switch (op) {
    case '<<': return c < 0;
    case '<=': return c <= 0;
    case '=': return c === 0;
    case '>=': return c >= 0;
    case '>>': return c > 0;
  }
}

/**
 * Debian relation match: `>= 1.2-1`, `(<< 2.0)`, `>= 1.0, << 2.0` (AND), `= 1.0 | >= 3.0` (OR). A bare version means `=`.
 * The deprecated `<` / `>` mean `<=` / `>=` (Debian Policy 7.1). False for unparseable input.
 */
export function debSatisfies(version: string, constraint: string): boolean {
  const v = parseDebVersion(version);
  if (!v || !constraint.trim()) return false;
  return constraint.split('|').some((alt) => {
    const parts = alt.split(',').map((p) => p.trim().replace(/^\((.*)\)$/, '$1').trim()).filter(Boolean);
    if (!parts.length) return false;
    return parts.every((p) => {
      const m = /^(<<|<=|>=|>>|=|<|>)?\s*(\S+)$/.exec(p);
      if (!m) return false;
      const bound = parseDebVersion(m[2]!);
      return bound !== null && relationHolds(v, OPS[m[1] ?? '=']!, bound);
    });
  });
}

// ---------------------------------------------------------------- scheme
/**
 * dpkg ordering for ecosystem 'deb' (Debian and Ubuntu). Advisory ranges are OSV ECOSYSTEM ranges of the distro's
 * security tracker (keyed by SOURCE package and release, see the matcher's distro filter).
 */
export class DebVersionScheme implements VersionScheme, Keyed<Ecosystem> {
  readonly key = 'deb' as const;
  readonly ecosystem = 'deb' as const;
  readonly name = 'deb';

  private parse(v: string): DebVersion {
    const p = parseDebVersion(v);
    if (!p) throw new InvalidVersionError(this.name, v);
    return p;
  }
  isValid(version: string): boolean {
    return parseDebVersion(version) !== null;
  }
  compare(a: string, b: string): number {
    return compareDebVersions(this.parse(a), this.parse(b));
  }
  isAffected(version: string, affected: AffectedRange): boolean {
    return isAffectedOsv(this, version, affected);
  }
  satisfies(version: string, constraint: string): boolean {
    return debSatisfies(version, constraint);
  }
  /** Epoch or upstream major = major, upstream minor = minor; anything else (incl. a revision-only bump) = patch. */
  bumpType(from: string, to: string): 'patch' | 'minor' | 'major' {
    const a = this.parse(from);
    const b = this.parse(to);
    return osBumpType(a.epoch, numericComponents(a.upstream), b.epoch, numericComponents(b.upstream));
  }
}
