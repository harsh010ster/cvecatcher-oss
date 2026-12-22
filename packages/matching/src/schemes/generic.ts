import type { AffectedRange, Ecosystem, Keyed, VersionScheme } from '@cvecatcher/contracts';
import { InvalidVersionError } from '../errors.js';
import { evaluateAffected } from '../ranges.js';
import { parseSemVer, type CoercedBound } from './semver.js';

/**
 * Generic versions (CPE / vendor products / ecosystems without a dedicated scheme):
 *   version := ["v"] release [suffix]      release := digits ("." digits)*
 * Ordering:
 *   1. release, numerically, zero-padded ("1.0" == "1.0.0" < "1.0.1" < "1.10");
 *   2. suffix class: pre-release keyword (dev, snapshot, alpha, beta, pre, preview, rc, ea) < none < any other suffix.
 *      "Other" suffixes are post-releases: OpenSSL letters ("1.1.1k"), "_p1", "-1", "sp2", "update3";
 *   3. within a class, the suffix token by token: numbers numerically, words lexically (case-insensitive),
 *      a number sorts after a word, and a missing token sorts first. Pre-release keywords rank
 *      dev < snapshot < alpha < beta < pre/preview < rc/ea.
 * SemVer-shaped input ("X.Y.Z-pre+build", WP-33, dogfood alacritty):
 *   - build metadata is ignored ("1.0.0+a" == "1.0.0+b" == "1.0.0");
 *   - a pre-release whose first identifier is numeric ("1.0.0-0", "1.0.0-1") sorts BELOW every keyword pre-release,
 *     as in SemVer: RustSec writes `introduced: "X.Y.Z-0"` to mean "from X.Y.Z including its pre-releases", so
 *     "1.0.0-0" < "1.0.0-alpha" < "1.0.0";
 *   - with `semverPrerelease` (the fallback for SemVer ecosystems: cargo, nuget) EVERY "-" suffix on X.Y.Z is a
 *     pre-release ("1.0.0-foo" < "1.0.0"); without it, unknown words keep the post-release reading ("5.7.30-log").
 * This is a total order (lexicographic over totally ordered keys), so sorting is deterministic.
 */
interface GenericVersion {
  release: bigint[];
  cls: 0 | 1 | 2; // 0 = pre, 1 = release, 2 = post
  tokens: (bigint | string)[];
}

const VALID_RE = /^v?(\d+(?:\.\d+)*)((?:[._\-+~]?[0-9A-Za-z])*)$/;
const MAX_LEN = 128;
const PRE_KEYWORDS: Record<string, number> = { dev: 0, snapshot: 1, alpha: 2, beta: 3, pre: 4, preview: 4, rc: 5, ea: 5 };

/** Rank of a numeric-led SemVer pre-release ("-0", "-1"): below every keyword rank (dev = 0). */
const NUMERIC_PRE_RANK = -1n;
/** Rank of an unknown-word SemVer pre-release in `semverPrerelease` mode: above every keyword rank (rc = 5). */
const OTHER_PRE_RANK = 6n;

const tokenize = (suffix: string): (bigint | string)[] =>
  (suffix.toLowerCase().match(/\d+|[a-z]+/g) ?? []).map((t) => (/^\d/.test(t) ? BigInt(t) : t));

export function parseGenericVersion(input: string, opts: { semverPrerelease?: boolean } = {}): GenericVersion | null {
  const s = input.trim();
  if (s.length > MAX_LEN) return null;
  const m = VALID_RE.exec(s);
  if (!m) return null;
  const release = m[1]!.split('.').map((x) => BigInt(x));
  const sv = parseSemVer(s.startsWith('v') ? s.slice(1) : s);
  if (sv) {
    if (sv.prerelease.length === 0) return { release, cls: 1, tokens: [] };
    const pre = tokenize(sv.prerelease.join('.'));
    const first = pre[0];
    if (typeof first === 'bigint') return { release, cls: 0, tokens: [NUMERIC_PRE_RANK, ...pre] };
    if (first !== undefined && first in PRE_KEYWORDS) return { release, cls: 0, tokens: [BigInt(PRE_KEYWORDS[first]!), ...pre.slice(1)] };
    if (opts.semverPrerelease) return { release, cls: 0, tokens: [OTHER_PRE_RANK, ...pre] };
    return { release, cls: 2, tokens: pre };
  }
  const tokens = tokenize(m[2]!);
  const first = tokens[0];
  let cls: GenericVersion['cls'] = 1;
  if (first !== undefined) {
    if (typeof first === 'string' && first in PRE_KEYWORDS) {
      cls = 0;
      tokens[0] = BigInt(PRE_KEYWORDS[first]!);
    } else cls = 2;
  }
  return { release, cls, tokens };
}

function cmpBig(a: bigint, b: bigint) { return a < b ? -1 : a > b ? 1 : 0; }

export function compareGeneric(a: GenericVersion, b: GenericVersion): number {
  for (let i = 0; i < Math.max(a.release.length, b.release.length); i++) {
    const r = cmpBig(a.release[i] ?? 0n, b.release[i] ?? 0n);
    if (r) return r;
  }
  if (a.cls !== b.cls) return a.cls - b.cls;
  for (let i = 0; i < Math.max(a.tokens.length, b.tokens.length); i++) {
    const x = a.tokens[i], y = b.tokens[i];
    if (x === undefined) return -1;
    if (y === undefined) return 1;
    const xn = typeof x === 'bigint', yn = typeof y === 'bigint';
    if (xn && yn) { const r = cmpBig(x, y); if (r) return r; continue; }
    if (xn) return 1;
    if (yn) return -1;
    if (x !== y) return (x as string) < (y as string) ? -1 : 1;
  }
  return 0;
}

/**
 * Lenient coercion of an advisory bound to a generic version: the longest valid prefix cut at a separator is kept (LOSSY). Pure.
 */
export function coerceGenericVersion(input: string): CoercedBound | null {
  const s = input.trim();
  if (parseGenericVersion(s)) return { value: s, lossy: false };
  for (let i = s.length - 1; i > 0; i--) {
    if (!/[-_.+~\s]/.test(s[i]!)) continue;
    const prefix = s.slice(0, i).replace(/[-_.+~\s]+$/, '');
    if (prefix && parseGenericVersion(prefix)) return { value: prefix, lossy: true };
  }
  return null;
}

export class GenericVersionScheme implements VersionScheme, Keyed<Ecosystem> {
  readonly key: Ecosystem;
  readonly name = 'generic';

  /**
   * Defaults to the 'generic' ecosystem (CPE / vendor assets). When registered as the fallback for an ecosystem without a
   * dedicated scheme (cargo, nuget, ...), it carries that ecosystem as its key.
   */
  constructor(readonly ecosystem: Ecosystem = 'generic') {
    this.key = ecosystem;
    this.semverPrerelease = ecosystem === 'cargo' || ecosystem === 'nuget';
  }

  private readonly semverPrerelease: boolean;

  private parse(v: string): GenericVersion {
    const p = parseGenericVersion(v, { semverPrerelease: this.semverPrerelease });
    if (!p) throw new InvalidVersionError(this.name, v);
    return p;
  }
  isValid(version: string): boolean {
    return parseGenericVersion(version) !== null;
  }
  coerceBound(value: string): CoercedBound | null {
    return coerceGenericVersion(value);
  }
  compare(a: string, b: string): number {
    return compareGeneric(this.parse(a), this.parse(b));
  }
  /** OSV evaluation with lenient bounds (see `evaluateAffected`); a range that cannot be decided counts as affected. */
  isAffected(version: string, affected: AffectedRange): boolean {
    return evaluateAffected(this, version, affected).verdict !== 'not-affected';
  }
  /** Comparator lists: ">=1.2, <2.0" or ">=1.2 <2.0" (AND), "||" (OR), "*" (any). A bare version means "=". */
  satisfies(version: string, constraint: string): boolean {
    const v = parseGenericVersion(version, { semverPrerelease: this.semverPrerelease });
    if (!v) return false;
    const c = constraint.trim();
    if (c === '' || c === '*') return true;
    return c.split(/\s*\|\|\s*/).some((alt) => {
      const toks = alt.replace(/(<=|>=|==|!=|<|>|=)\s+/g, '$1').split(/[\s,]+/).filter(Boolean);
      if (toks.length === 0) return false;
      return toks.every((t) => {
        const m = /^(<=|>=|==|!=|<|>|=)?(.+)$/.exec(t)!;
        const b = parseGenericVersion(m[2]!, { semverPrerelease: this.semverPrerelease });
        if (!b) return false;
        const r = compareGeneric(v, b);
        switch (m[1]) {
          case '<': return r < 0;
          case '<=': return r <= 0;
          case '>': return r > 0;
          case '>=': return r >= 0;
          case '!=': return r !== 0;
          default: return r === 0;
        }
      });
    });
  }
  bumpType(from: string, to: string): 'patch' | 'minor' | 'major' {
    const a = this.parse(from), b = this.parse(to);
    if ((a.release[0] ?? 0n) !== (b.release[0] ?? 0n)) return 'major';
    if ((a.release[1] ?? 0n) !== (b.release[1] ?? 0n)) return 'minor';
    return 'patch';
  }
}
