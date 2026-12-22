import type { AffectedRange, Ecosystem, Keyed, VersionScheme } from '@cvecatcher/contracts';
import { InvalidVersionError } from '../errors.js';
import { osBumpType } from './deb.js';
import { isAffectedOsv } from './osv.js';

/**
 * RPM EVR versions (`[epoch:]version[-release]`), ordered like rpm's `rpmvercmp()` (rpmio/rpmvercmp.c) and
 * `rpmVersionCompare`: epoch numerically (absent = 0), then version, then release.
 * rpmvercmp: separators (anything not alphanumeric, `~` or `^`) only split segments; numeric segments compare
 * numerically and beat alphabetic ones; `~` sorts before everything (even the end: "1.0~rc1" < "1.0");
 * `^` sorts after the end but before anything else ("1.0" < "1.0^git1" < "1.0.1").
 */
export interface RpmVersion {
  epoch: bigint;
  version: string;
  /** null when absent; an absent release sorts below any release. */
  release: string | null;
}

const PART_RE = /^[A-Za-z0-9._+~^]+$/;

export function parseRpmVersion(input: string): RpmVersion | null {
  let s = input.trim();
  if (!s) return null;
  let epoch = 0n;
  const colon = s.indexOf(':');
  if (colon >= 0) {
    const e = s.slice(0, colon);
    if (!/^\d+$/.test(e)) return null;
    epoch = BigInt(e);
    s = s.slice(colon + 1);
  }
  let version = s;
  let release: string | null = null;
  const dash = s.lastIndexOf('-');
  if (dash >= 0) {
    version = s.slice(0, dash);
    release = s.slice(dash + 1);
    if (!PART_RE.test(release)) return null;
  }
  if (!PART_RE.test(version) || !/[A-Za-z0-9]/.test(version)) return null;
  return { epoch, version, release };
}

const isDigit = (c: string | undefined) => c !== undefined && c >= '0' && c <= '9';
const isAlpha = (c: string | undefined) => c !== undefined && ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z'));
const isAlnum = (c: string | undefined) => isDigit(c) || isAlpha(c);

/** rpmvercmp() for one EVR component. */
export function rpmvercmp(a: string, b: string): number {
  if (a === b) return 0;
  let i = 0;
  let j = 0;
  while (i < a.length || j < b.length) {
    while (i < a.length && !isAlnum(a[i]) && a[i] !== '~' && a[i] !== '^') i++;
    while (j < b.length && !isAlnum(b[j]) && b[j] !== '~' && b[j] !== '^') j++;
    if (a[i] === '~' || b[j] === '~') {
      if (a[i] !== '~') return 1;
      if (b[j] !== '~') return -1;
      i++; j++;
      continue;
    }
    if (a[i] === '^' || b[j] === '^') {
      if (i >= a.length) return -1;
      if (j >= b.length) return 1;
      if (a[i] !== '^') return 1;
      if (b[j] !== '^') return -1;
      i++; j++;
      continue;
    }
    if (!(i < a.length && j < b.length)) break;
    let ei = i;
    let ej = j;
    const isNum = isDigit(a[i]);
    if (isNum) {
      while (isDigit(a[ei])) ei++;
      while (isDigit(b[ej])) ej++;
    } else {
      while (isAlpha(a[ei])) ei++;
      while (isAlpha(b[ej])) ej++;
    }
    if (ej === j) return isNum ? 1 : -1; // numeric beats alpha
    let sa = a.slice(i, ei);
    let sb = b.slice(j, ej);
    if (isNum) {
      sa = sa.replace(/^0+/, '');
      sb = sb.replace(/^0+/, '');
      if (sa.length !== sb.length) return sa.length > sb.length ? 1 : -1;
    }
    if (sa !== sb) return sa < sb ? -1 : 1;
    i = ei;
    j = ej;
  }
  if (i >= a.length && j >= b.length) return 0;
  return i >= a.length ? -1 : 1;
}

export function compareRpmVersions(a: RpmVersion, b: RpmVersion): number {
  if (a.epoch !== b.epoch) return a.epoch < b.epoch ? -1 : 1;
  const v = rpmvercmp(a.version, b.version);
  if (v !== 0) return v;
  if (a.release === null || b.release === null) return a.release === b.release ? 0 : a.release === null ? -1 : 1;
  return rpmvercmp(a.release, b.release);
}

const numericOf = (v: string) => (/^\d+(?:\.\d+)*/.exec(v)?.[0] ?? '').split('.').filter(Boolean).map((x) => BigInt(x));

/**
 * RPM dependency comparison: `>= 1.2-3`, `< 2.0`, `= 1:1.0-1.el9`; several `op EVR` pairs (comma or whitespace
 * separated) must all hold. A bare EVR means `=`. When the bound has no release, the release is not compared (rpm
 * semantics: "openssl >= 3.0.7" is satisfied by every 3.0.7-N).
 */
export function rpmSatisfies(version: string, constraint: string): boolean {
  const v = parseRpmVersion(version);
  if (!v) return false;
  const toks = constraint.trim().split(/[\s,]+/).filter(Boolean);
  if (!toks.length) return false;
  const pairs: [string, string][] = [];
  for (let k = 0; k < toks.length; k++) {
    const t = toks[k]!;
    const glued = /^(>=|<=|=|<|>)(.+)$/.exec(t);
    if (/^(>=|<=|=|<|>)$/.test(t)) {
      const next = toks[++k];
      if (next === undefined) return false;
      pairs.push([t, next]);
    } else if (glued) pairs.push(/^[=]/.test(glued[2]!) ? [t.slice(0, 2), t.slice(2)] : [glued[1]!, glued[2]!]);
    else pairs.push(['=', t]);
  }
  return pairs.every(([op, raw]) => {
    const bound = parseRpmVersion(raw);
    if (!bound) return false;
    const c = bound.release === null ? (v.epoch !== bound.epoch ? (v.epoch < bound.epoch ? -1 : 1) : rpmvercmp(v.version, bound.version)) : compareRpmVersions(v, bound);
    switch (op) {
      case '>=': return c >= 0;
      case '<=': return c <= 0;
      case '>': return c > 0;
      case '<': return c < 0;
      default: return c === 0;
    }
  });
}

// ---------------------------------------------------------------- scheme
/** rpm ordering for ecosystem 'rpm' (Red Hat, Rocky Linux, AlmaLinux; OSV ranges filtered by distro release). */
export class RpmVersionScheme implements VersionScheme, Keyed<Ecosystem> {
  readonly key = 'rpm' as const;
  readonly ecosystem = 'rpm' as const;
  readonly name = 'rpm';

  private parse(v: string): RpmVersion {
    const p = parseRpmVersion(v);
    if (!p) throw new InvalidVersionError(this.name, v);
    return p;
  }
  isValid(version: string): boolean {
    return parseRpmVersion(version) !== null;
  }
  compare(a: string, b: string): number {
    return compareRpmVersions(this.parse(a), this.parse(b));
  }
  isAffected(version: string, affected: AffectedRange): boolean {
    return isAffectedOsv(this, version, affected);
  }
  satisfies(version: string, constraint: string): boolean {
    return rpmSatisfies(version, constraint);
  }
  bumpType(from: string, to: string): 'patch' | 'minor' | 'major' {
    const a = this.parse(from);
    const b = this.parse(to);
    return osBumpType(a.epoch, numericOf(a.version), b.epoch, numericOf(b.version));
  }
}
