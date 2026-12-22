/** SemVer 2.0.0 parsing and precedence, shared by the npm and Go schemes. */

export interface SemVer {
  major: bigint;
  minor: bigint;
  patch: bigint;
  /** Dot-separated identifiers; numeric identifiers are bigint. Empty = release. */
  prerelease: (bigint | string)[];
  build: string[];
}

const NUM = '0|[1-9]\\d*';
const PRE_ID = `(?:${NUM}|\\d*[A-Za-z-][0-9A-Za-z-]*)`;
const BUILD_ID = '[0-9A-Za-z-]+';
const SEMVER_RE = new RegExp(
  `^(${NUM})\\.(${NUM})\\.(${NUM})(?:-(${PRE_ID}(?:\\.${PRE_ID})*))?(?:\\+(${BUILD_ID}(?:\\.${BUILD_ID})*))?$`,
);

/** Strict SemVer 2.0.0 (no "v" prefix, no leading zeros). Returns null when invalid. */
export function parseSemVer(input: string): SemVer | null {
  const m = SEMVER_RE.exec(input);
  if (!m) return null;
  return {
    major: BigInt(m[1]!),
    minor: BigInt(m[2]!),
    patch: BigInt(m[3]!),
    prerelease: m[4] === undefined ? [] : m[4].split('.').map((id) => (/^\d+$/.test(id) ? BigInt(id) : id)),
    build: m[5] === undefined ? [] : m[5].split('.'),
  };
}

function cmpBig(a: bigint, b: bigint): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

function cmpStr(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

export function compareIdentifiers(a: bigint | string, b: bigint | string): number {
  const an = typeof a === 'bigint', bn = typeof b === 'bigint';
  if (an && bn) return cmpBig(a, b);
  if (an) return -1; // numeric identifiers have lower precedence
  if (bn) return 1;
  return cmpStr(a as string, b as string);
}

export function comparePrerelease(a: SemVer['prerelease'], b: SemVer['prerelease']): number {
  if (a.length === 0 && b.length === 0) return 0;
  if (a.length === 0) return 1; // release > prerelease
  if (b.length === 0) return -1;
  for (let i = 0; i < Math.max(a.length, b.length); i++) {
    const x = a[i], y = b[i];
    if (x === undefined) return -1;
    if (y === undefined) return 1;
    const c = compareIdentifiers(x, y);
    if (c !== 0) return c;
  }
  return 0;
}

export function compareMain(a: SemVer, b: SemVer): number {
  return cmpBig(a.major, b.major) || cmpBig(a.minor, b.minor) || cmpBig(a.patch, b.patch);
}

/** SemVer precedence; build metadata is ignored. */
export function compareSemVer(a: SemVer, b: SemVer): number {
  return compareMain(a, b) || comparePrerelease(a.prerelease, b.prerelease);
}

/**
 * Bump classification along caret-compatibility lines: a change in the first non-zero component of `from`
 * (or anything before it) is "major", because for 0.x / 0.0.x versions that is the breaking boundary
 * (^0.2.3 does not accept 0.3.0). Otherwise a minor change is "minor", else "patch".
 */
export function semverBumpType(from: SemVer, to: SemVer): 'patch' | 'minor' | 'major' {
  if (from.major !== to.major) return 'major';
  if (from.major === 0n) {
    if (from.minor !== to.minor) return 'major';
    if (from.minor === 0n && from.patch !== to.patch) return 'major';
    return 'patch';
  }
  if (from.minor !== to.minor) return 'minor';
  return 'patch';
}

// ---------------------------------------------------------------- lenient coercion of advisory bounds

/**
 * Result of coercing a non-canonical advisory bound into a scheme's canonical syntax.
 * `lossy` = information was dropped (e.g. a 4th numeric component or an unknown suffix), so the coerced value is
 * strictly BELOW the original in the scheme's order. Callers use it to stay conservative (a lossy `fixed` becomes an
 * inclusive `last_affected`).
 */
export interface CoercedBound {
  value: string;
  lossy: boolean;
}

/** ISO calendar dates ("2018-05-19") seen as bounds in several OSV databases; read as dotted calendar versions. */
export const ISO_DATE_RE = /^(\d{4})-(\d{2})-(\d{2})$/;

const stripZeros = (n: string) => n.replace(/^0+(?=\d)/, '');
const PRE_KEYWORD_RE = /^(a|alpha|b|beta|c|rc|pre|preview|dev)(\d*)$/i;

/** Normalizes dot-separated pre-release identifiers: numeric identifiers lose leading zeros, empty ones are dropped. */
function cleanPre(pre: string): string | null {
  const ids = pre.split('.').filter((x) => x.length > 0).map((id) => (/^\d+$/.test(id) ? stripZeros(id) : id));
  if (ids.length === 0 || ids.some((id) => !/^[0-9A-Za-z-]+$/.test(id))) return null;
  return ids.join('.');
}

/**
 * Lenient SemVer coercion for advisory bounds, in the spirit of osv-scanner / node-semver `coerce`:
 *  - "13.0" -> "13.0.0", "4" -> "4.0.0" (partial versions, lossless);
 *  - "2026.05.1" -> "2026.5.1", "19.03.0" -> "19.3.0" (leading zeros, lossless);
 *  - "2.10-rc2" -> "2.10.0-rc2", "9.6.0b1" -> "9.6.0-b1" (pre-release on a partial version / glued keyword, lossless);
 *  - "2018-05-19" -> "2018.5.19" (calendar dates, lossless);
 *  - "1.0.25.1" -> "1.0.25", "3.6.40.0.0-2026…" -> "3.6.40" (extra components / unknown glued suffix, LOSSY).
 * Returns the input itself when it already is strict SemVer, and null when nothing numeric can be salvaged
 * (git SHAs, words). Pure.
 */
export function coerceSemVer(input: string): CoercedBound | null {
  let s = input.trim();
  if (parseSemVer(s)) return { value: s, lossy: false };
  if (s.startsWith('v') || s.startsWith('V') || s.startsWith('=')) s = s.slice(1);
  if (parseSemVer(s)) return { value: s, lossy: false };
  const date = ISO_DATE_RE.exec(s);
  if (date) return { value: `${stripZeros(date[1]!)}.${stripZeros(date[2]!)}.${stripZeros(date[3]!)}`, lossy: false };
  const m = /^(\d+)(?:\.(\d+))?(?:\.(\d+))?((?:\.\d+)*)(.*)$/.exec(s);
  if (!m) return null;
  const core = `${stripZeros(m[1]!)}.${stripZeros(m[2] ?? '0')}.${stripZeros(m[3] ?? '0')}`;
  let lossy = m[4]!.length > 0;
  let rest = m[5]!;
  let build = '';
  const plus = rest.indexOf('+');
  if (plus >= 0) { build = rest.slice(plus); rest = rest.slice(0, plus); }
  let pre = '';
  if (rest.startsWith('-')) {
    const c = cleanPre(rest.slice(1));
    if (c === null) lossy = true; else pre = `-${c}`;
  } else if (rest.length > 0) {
    const k = PRE_KEYWORD_RE.exec(rest.replace(/^[._]/, ''));
    if (k && !lossy) pre = `-${k[1]}${k[2] ?? ''}`; else lossy = true;
  }
  if (lossy) return parseSemVer(core) ? { value: core, lossy: true } : null;
  const b = build && /^\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*$/.test(build) ? build : '';
  const value = `${core}${pre}${b}`;
  return parseSemVer(value) ? { value, lossy: false } : parseSemVer(core) ? { value: core, lossy: true } : null;
}
