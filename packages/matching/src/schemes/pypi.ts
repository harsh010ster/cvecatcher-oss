import type { AffectedRange, Ecosystem, Keyed, VersionScheme } from '@cvecatcher/contracts';
import { InvalidVersionError } from '../errors.js';
import { evaluateAffected } from '../ranges.js';
import { ISO_DATE_RE, type CoercedBound } from './semver.js';

/** A parsed, normalized PEP 440 version. */
export interface Pep440Version {
  epoch: bigint;
  release: bigint[];
  pre: { label: 'a' | 'b' | 'rc'; n: bigint } | null;
  post: bigint | null;
  dev: bigint | null;
  /** Normalized local segments ("ubuntu-1" -> ["ubuntu", 1n]). */
  local: (bigint | string)[] | null;
}

// packaging.version.VERSION_PATTERN
const VERSION_PATTERN =
  'v?' +
  '(?:(?:(\\d+)!)?' + // epoch
  '(\\d+(?:\\.\\d+)*)' + // release
  '(?:[-_.]?(alpha|a|beta|b|preview|pre|c|rc)[-_.]?(\\d+)?)?' + // pre
  '(?:(?:-(\\d+))|(?:[-_.]?(post|rev|r)[-_.]?(\\d+)?))?' + // post
  '(?:[-_.]?(dev)[-_.]?(\\d+)?)?' + // dev
  ')' +
  '(?:\\+([a-z0-9]+(?:[-_.][a-z0-9]+)*))?'; // local
const VERSION_RE = new RegExp(`^\\s*${VERSION_PATTERN}\\s*$`, 'i');

export function parsePep440(input: string): Pep440Version | null {
  const m = VERSION_RE.exec(input);
  if (!m) return null;
  const preL = m[3]?.toLowerCase();
  const pre = preL === undefined ? null : {
    label: (preL === 'alpha' || preL === 'a' ? 'a' : preL === 'beta' || preL === 'b' ? 'b' : 'rc') as 'a' | 'b' | 'rc',
    n: BigInt(m[4] ?? '0'),
  };
  const post = m[5] !== undefined ? BigInt(m[5]) : m[6] !== undefined ? BigInt(m[7] ?? '0') : null;
  const dev = m[8] !== undefined ? BigInt(m[9] ?? '0') : null;
  const local = m[10] === undefined ? null : m[10].toLowerCase().split(/[-_.]/).map((p) => (/^\d+$/.test(p) ? BigInt(p) : p));
  return { epoch: BigInt(m[1] ?? '0'), release: m[2]!.split('.').map((x) => BigInt(x)), pre, post, dev, local };
}

/**
 * Lenient coercion of an advisory bound to PEP 440. PyPI OSV records carry distro and build strings that are
 * not PEP 440 ("2.6.0-NA", "0.8.3ubuntu7.5", "7.2.0-12.1", "4.6.0.stable11") and calendar dates ("2019-09-12").
 *  - dates become dotted calendar versions (lossless: "2019-09-12" -> "2019.9.12"; with a suffix, lossy);
 *  - otherwise the longest prefix, cut at a separator or letter boundary, that is valid PEP 440 is kept (LOSSY:
 *    the dropped suffix means the real bound is above the prefix).
 * Returns null when no prefix is valid. Pure.
 */
export function coercePep440(input: string): CoercedBound | null {
  const s = input.trim();
  if (parsePep440(s)) return { value: s, lossy: false };
  const date = ISO_DATE_RE.exec(s);
  if (date) return { value: formatPep440(parsePep440(`${date[1]}.${date[2]}.${date[3]}`)!), lossy: false };
  // a date with a suffix ("2018-04-22b"): PEP 440 would read "2018-04" as a post-release, so cut after the date
  const dated = /^(\d{4})-(\d{2})-(\d{2})\D/.exec(s);
  if (dated) return { value: formatPep440(parsePep440(`${dated[1]}.${dated[2]}.${dated[3]}`)!), lossy: true };
  // candidate cut points: before every separator and at every digit/letter boundary
  for (let i = s.length - 1; i > 0; i--) {
    const a = s[i - 1]!, b = s[i]!;
    const boundary = /[-_.+~\\]/.test(b) || (/\d/.test(a) && /[A-Za-z]/.test(b)) || (/[A-Za-z]/.test(a) && /\d/.test(b));
    if (!boundary) continue;
    const prefix = s.slice(0, i).replace(/[-_.+~\\]+$/, '');
    if (prefix && parsePep440(prefix)) return { value: prefix, lossy: true };
  }
  return null;
}

export function isPrerelease(v: Pep440Version): boolean {
  return v.pre !== null || v.dev !== null;
}

/** Canonical string form, e.g. "1!2.0rc1.post2.dev3+local.7". */
export function formatPep440(v: Pep440Version): string {
  let s = v.epoch !== 0n ? `${v.epoch}!` : '';
  s += v.release.join('.');
  if (v.pre) s += `${v.pre.label}${v.pre.n}`;
  if (v.post !== null) s += `.post${v.post}`;
  if (v.dev !== null) s += `.dev${v.dev}`;
  if (v.local) s += `+${v.local.join('.')}`;
  return s;
}

const c = (a: bigint, b: bigint) => (a < b ? -1 : a > b ? 1 : 0);

function compareRelease(a: bigint[], b: bigint[]): number {
  for (let i = 0; i < Math.max(a.length, b.length); i++) {
    const r = c(a[i] ?? 0n, b[i] ?? 0n);
    if (r) return r;
  }
  return 0;
}

const PRE_RANK = { a: 0, b: 1, rc: 2 } as const;

/** packaging's _cmpkey, without the local segment. */
function comparePublic(a: Pep440Version, b: Pep440Version): number {
  let r = c(a.epoch, b.epoch) || compareRelease(a.release, b.release);
  if (r) return r;
  // pre: a dev-only release (1.0.dev0) sorts before any pre-release of the same release; no pre sorts after all pre.
  const preKey = (v: Pep440Version): [number, number, bigint] => {
    if (v.pre === null && v.post === null && v.dev !== null) return [-1, 0, 0n];
    if (v.pre === null) return [1, 0, 0n];
    return [0, PRE_RANK[v.pre.label], v.pre.n];
  };
  const pa = preKey(a), pb = preKey(b);
  r = pa[0] - pb[0] || pa[1] - pb[1] || c(pa[2], pb[2]);
  if (r) return r;
  // post: none sorts first
  if (a.post !== b.post) {
    if (a.post === null) return -1;
    if (b.post === null) return 1;
    r = c(a.post, b.post);
    if (r) return r;
  }
  // dev: none sorts last
  if (a.dev !== b.dev) {
    if (a.dev === null) return 1;
    if (b.dev === null) return -1;
    return c(a.dev, b.dev);
  }
  return 0;
}

function compareLocal(a: Pep440Version['local'], b: Pep440Version['local']): number {
  if (a === null && b === null) return 0;
  if (a === null) return -1;
  if (b === null) return 1;
  for (let i = 0; i < Math.max(a.length, b.length); i++) {
    const x = a[i], y = b[i];
    if (x === undefined) return -1;
    if (y === undefined) return 1;
    const xn = typeof x === 'bigint', yn = typeof y === 'bigint';
    if (xn && yn) { const r = c(x, y); if (r) return r; continue; }
    if (xn) return 1; // numeric segments sort after alphanumeric ones
    if (yn) return -1;
    if (x !== y) return (x as string) < (y as string) ? -1 : 1;
  }
  return 0;
}

export function comparePep440(a: Pep440Version, b: Pep440Version): number {
  return comparePublic(a, b) || compareLocal(a.local, b.local);
}

// ---------------------------------------------------------------- specifiers (PEP 440 + Poetry extensions)
const withoutLocal = (v: Pep440Version): Pep440Version => ({ ...v, local: null });
const baseOf = (v: Pep440Version): Pep440Version => ({ epoch: v.epoch, release: v.release, pre: null, post: null, dev: null, local: null });

/** Splits a prefix-match spec ("1.2.*") into comparable components after zero-padding. */
function prefixMatches(v: Pep440Version, spec: string): boolean {
  const s = parsePep440(spec);
  if (!s || s.local) return false;
  const cand = withoutLocal(v);
  if (cand.epoch !== s.epoch) return false;
  // release: candidate padded to spec length must start with spec's release
  for (let i = 0; i < s.release.length; i++) if ((cand.release[i] ?? 0n) !== s.release[i]) return false;
  // suffix components present in the spec must equal the candidate's (only meaningful if candidate's release has no extra components)
  const hasSuffix = s.pre !== null || s.post !== null || s.dev !== null;
  if (!hasSuffix) return true;
  if (cand.release.slice(s.release.length).some((x) => x !== 0n)) return false;
  if (s.pre && (!cand.pre || cand.pre.label !== s.pre.label || cand.pre.n !== s.pre.n)) return false;
  if (!s.pre && cand.pre) return false;
  if (s.post !== null && cand.post !== s.post) return false;
  if (s.post === null && s.dev !== null && cand.post !== null) return false;
  if (s.dev !== null && cand.dev !== s.dev) return false;
  return true;
}

interface Spec { op: string; ver: string }

function specAllowsPrerelease(sp: Spec): boolean {
  if (!['==', '>=', '<=', '~=', '===', '>', '<', '^', '~', ''].includes(sp.op)) return false;
  const p = parsePep440(sp.ver.endsWith('.*') ? sp.ver.slice(0, -2) : sp.ver);
  return !!p && isPrerelease(p);
}

function testSpec(v: Pep440Version, raw: string, sp: Spec): boolean {
  const { op, ver } = sp;
  if (op === '===') return raw.trim().toLowerCase() === ver.toLowerCase();
  if ((op === '==' || op === '!=' || op === '') && ver.endsWith('.*')) {
    const r = prefixMatches(v, ver.slice(0, -2));
    return op === '!=' ? !r : r;
  }
  const s = parsePep440(ver);
  if (!s) return false;
  switch (op) {
    case '':
    case '==':
    case '!=': {
      // with no local label in the spec, the candidate's local label is ignored
      const eq = s.local ? comparePep440(v, s) === 0 : comparePep440(withoutLocal(v), s) === 0;
      return op === '!=' ? !eq : eq;
    }
    case '<=': return comparePep440(withoutLocal(v), s) <= 0;
    case '>=': return comparePep440(withoutLocal(v), s) >= 0;
    case '<': {
      if (!(comparePep440(withoutLocal(v), s) < 0)) return false;
      // "<V" excludes pre-releases of V itself unless V is a pre-release
      if (!isPrerelease(s) && isPrerelease(v) && comparePep440(baseOf(v), baseOf(s)) === 0) return false;
      return true;
    }
    case '>': {
      if (!(comparePep440(withoutLocal(v), s) > 0)) return false;
      // ">V" excludes post-releases of V unless V is a post-release, and local versions of V
      if (s.post === null && v.post !== null && comparePep440(baseOf(v), baseOf(s)) === 0) return false;
      if (v.local !== null && comparePep440(baseOf(v), baseOf(s)) === 0) return false;
      return true;
    }
    case '~=': {
      if (s.release.length < 2) return false;
      const prefix = s.release.slice(0, -1).join('.');
      const ep = s.epoch !== 0n ? `${s.epoch}!` : '';
      return comparePep440(withoutLocal(v), s) >= 0 && prefixMatches(v, `${ep}${prefix}`);
    }
    case '^': {
      // Poetry caret: >=V, < next bump of the first non-zero release component
      const rel = s.release;
      const i = rel.findIndex((x) => x !== 0n);
      const idx = i === -1 ? Math.max(0, rel.length - 1) : i;
      const upper = rel.slice(0, idx + 1).map((x, j) => (j === idx ? x + 1n : x));
      return comparePep440(withoutLocal(v), s) >= 0 && comparePep440(withoutLocal(v), { ...baseOf(s), release: upper, dev: 0n }) < 0;
    }
    case '~': {
      // Poetry tilde: ~1.2.3 -> >=1.2.3,<1.3.0 ; ~1.2 -> >=1.2,<1.3 ; ~1 -> >=1,<2
      const rel = s.release;
      const idx = rel.length >= 2 ? 1 : 0;
      const upper = rel.slice(0, idx + 1).map((x, j) => (j === idx ? x + 1n : x));
      return comparePep440(withoutLocal(v), s) >= 0 && comparePep440(withoutLocal(v), { ...baseOf(s), release: upper, dev: 0n }) < 0;
    }
    default:
      return false;
  }
}

const SPEC_TOKEN = /^\s*(===|~=|==|!=|<=|>=|<|>|\^|~)?\s*([^\s,]+)\s*$/;

/** Parses one AND-group ("a,b,c"). Poetry also allows space separation (">=1.2 <2.0"). */
function parseGroup(group: string): Spec[] | null {
  const normalized = group.replace(/(===|~=|==|!=|<=|>=|<|>|\^|~)\s+/g, '$1');
  const parts = normalized.split(/[\s,]+/).filter(Boolean);
  const out: Spec[] = [];
  for (const p of parts) {
    const m = SPEC_TOKEN.exec(p);
    if (!m) return null;
    out.push({ op: m[1] ?? '', ver: m[2]! });
  }
  return out;
}

/**
 * PEP 440 specifier sets ("~=2.2", ">=2.25,<3", "==1.4.*", "!=1.5.0", "===foo") as found in requirements files,
 * setup.cfg and PEP 621 metadata, plus Poetry extensions (^1.2, ~1.2, bare "1.2.3" = exact, "*" = any, "||" / "|" = OR).
 * A leading project name / extras and trailing environment markers (PEP 508) are stripped.
 * Pre-releases (including dev releases) only satisfy a set in which some specifier names a pre-release, as in
 * `packaging.specifiers.SpecifierSet.contains` with prereleases=None.
 */
export function pep440Satisfies(version: string, constraint: string): boolean {
  const v = parsePep440(version);
  if (!v) return false;
  let c = constraint.split(';')[0]!.trim();
  const named = /^([A-Za-z0-9][A-Za-z0-9._-]*)\s*(\[[^\]]*\])?\s*(?=[<>=!~^(]|$)/.exec(c); // "requests[socks] >=2"
  if (named && parsePep440(named[1]!) === null) c = c.slice(named[0].length).trim();
  if (c.startsWith('(') && c.endsWith(')')) c = c.slice(1, -1).trim();
  if (c === '' || c === '*') return !isPrerelease(v);
  return c.split(/\s*\|\|?\s*/).some((alt) => {
    const specs = parseGroup(alt);
    if (!specs || specs.length === 0) return false;
    if (specs.some((s) => s.ver === '*')) {
      const rest = specs.filter((s) => s.ver !== '*');
      if (rest.length === 0) return !isPrerelease(v);
      specs.splice(0, specs.length, ...rest);
    }
    if (isPrerelease(v) && !specs.some(specAllowsPrerelease)) return false;
    return specs.every((s) => testSpec(v, version, s));
  });
}

// ---------------------------------------------------------------- scheme
export class PypiVersionScheme implements VersionScheme, Keyed<Ecosystem> {
  readonly key = 'pypi' as const;
  readonly ecosystem = 'pypi' as const;
  readonly name = 'pypi';

  private parse(v: string): Pep440Version {
    const p = parsePep440(v);
    if (!p) throw new InvalidVersionError(this.name, v);
    return p;
  }
  isValid(version: string): boolean {
    return parsePep440(version) !== null;
  }
  compare(a: string, b: string): number {
    return comparePep440(this.parse(a), this.parse(b));
  }
  /** OSV evaluation with lenient bounds (see `evaluateAffected`); a range that cannot be decided counts as affected. */
  isAffected(version: string, affected: AffectedRange): boolean {
    return evaluateAffected(this, version, affected).verdict !== 'not-affected';
  }
  coerceBound(value: string): CoercedBound | null {
    return coercePep440(value);
  }
  satisfies(version: string, constraint: string): boolean {
    return pep440Satisfies(version, constraint);
  }
  /** Epoch or first release component change = major; second = minor; anything else = patch. */
  bumpType(from: string, to: string): 'patch' | 'minor' | 'major' {
    const a = this.parse(from), b = this.parse(to);
    if (a.epoch !== b.epoch || (a.release[0] ?? 0n) !== (b.release[0] ?? 0n)) return 'major';
    if ((a.release[1] ?? 0n) !== (b.release[1] ?? 0n)) return 'minor';
    return 'patch';
  }
}
