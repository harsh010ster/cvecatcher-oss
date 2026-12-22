import type { AffectedRange, Ecosystem, Keyed, VersionScheme } from '@cvecatcher/contracts';
import { InvalidVersionError } from '../errors.js';
import { evaluateAffected } from '../ranges.js';
import { coerceSemVer, compareSemVer, parseSemVer, semverBumpType, type CoercedBound, type SemVer } from './semver.js';

/**
 * Go module versions (golang.org/x/mod/semver): "v" + SemVer. go.mod always uses the "v" form, OSV omits it,
 * so both are accepted. Shorthands "v1" / "v1.2" are accepted (canonical v1.0.0 / v1.2.0) like x/mod/semver.
 * Build metadata (notably "+incompatible") is ignored for ordering. Pseudo-versions are ordinary prereleases and
 * therefore order correctly without special handling.
 */
export function parseGoVersion(input: string): SemVer | null {
  const s = input.startsWith('v') ? input.slice(1) : input;
  const short = /^(0|[1-9]\d*)(?:\.(0|[1-9]\d*))?$/.exec(s);
  if (short) return { major: BigInt(short[1]!), minor: BigInt(short[2] ?? '0'), patch: 0n, prerelease: [], build: [] };
  return parseSemVer(s);
}

/**
 * Lenient coercion of an advisory bound to a Go version. Go vulndb is clean, but GHSA-sourced Go records carry
 * Docker-style "19.03.0", four-component "0.4.4.3", "2.10-rc2" and dates. See `coerceSemVer` for the rules.
 */
export function coerceGoVersion(input: string): CoercedBound | null {
  const s = input.trim();
  if (parseGoVersion(s)) return { value: s, lossy: false };
  return coerceSemVer(s);
}

const PSEUDO_RE = /^v?[0-9]+\.(?:0\.0-|\d+\.\d+-(?:[^+]*\.)?0\.)\d{14}-[A-Za-z0-9]+(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$/;

/** True for Go pseudo-versions such as v0.0.0-20191109021931-daa7c04131f5 or v1.2.4-0.20191109021931-daa7c04131f5. */
export function isGoPseudoVersion(v: string): boolean {
  return PSEUDO_RE.test(v) && parseGoVersion(v) !== null;
}

/** Major-version "bucket" a version lives in: v0/v1 and +incompatible versions share the base module path. */
function pathMajor(v: SemVer): bigint {
  if (v.major <= 1n || v.build.includes('incompatible')) return 1n;
  return v.major;
}

export class GoVersionScheme implements VersionScheme, Keyed<Ecosystem> {
  readonly key = 'go' as const;
  readonly ecosystem = 'go' as const;
  readonly name = 'go';

  private parse(v: string): SemVer {
    const p = parseGoVersion(v);
    if (!p) throw new InvalidVersionError(this.name, v);
    return p;
  }
  isValid(version: string): boolean {
    return parseGoVersion(version) !== null;
  }
  coerceBound(value: string): CoercedBound | null {
    return coerceGoVersion(value);
  }
  compare(a: string, b: string): number {
    return compareSemVer(this.parse(a), this.parse(b));
  }
  /** OSV evaluation with lenient bounds (see `evaluateAffected`); a range that cannot be decided counts as affected. */
  isAffected(version: string, affected: AffectedRange): boolean {
    return evaluateAffected(this, version, affected).verdict !== 'not-affected';
  }
  /**
   * go.mod has no ranges: `require m v1.2.3` is a minimum (MVS), satisfied by any version >= v1.2.3 under the same
   * module path (same major for v2+). Comparator lists (">=v1.2.0, <v1.5.0", "||" for OR, bare version = exact
   * inside a list) are accepted for callers that need explicit bounds. "" and "*" match everything.
   */
  satisfies(version: string, constraint: string): boolean {
    const v = parseGoVersion(version.trim());
    if (!v) return false;
    const c = constraint.trim();
    if (c === '' || c === '*') return true;
    const single = parseGoVersion(c);
    if (single) return pathMajor(single) === pathMajor(v) && compareSemVer(v, single) >= 0;
    return c.split(/\s*\|\|\s*/).some((alt) => {
      const toks = alt.replace(/(<=|>=|==|!=|<|>|=)\s+/g, '$1').split(/[\s,]+/).filter(Boolean);
      if (toks.length === 0) return false;
      return toks.every((t) => {
        const m = /^(<=|>=|==|!=|<|>|=)?(.+)$/.exec(t)!;
        const b = parseGoVersion(m[2]!);
        if (!b) return false;
        const r = compareSemVer(v, b);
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
    return semverBumpType(this.parse(from), this.parse(to));
  }
}
