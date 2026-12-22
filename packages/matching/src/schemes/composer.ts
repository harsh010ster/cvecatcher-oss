import type { AffectedRange, Ecosystem, Keyed, VersionScheme } from '@cvecatcher/contracts';
import { InvalidVersionError } from '../errors.js';
import { isAffectedOsv } from './osv.js';

/**
 * Composer / Packagist versions, following composer/semver's VersionParser and Comparator:
 *
 *   normalize: trim; drop an "as" alias ("1.0.x-dev as 1.0.5" -> left side) and an "@stability" flag; "master",
 *     "trunk", "default" and "dev-*" are branches; drop "+build"; then
 *     classical  v?N(.N)?(.N)?(.N)? [._-]? (stable|beta|b|RC|alpha|a|patch|pl|p)(N)? ([.-]?dev)?   -> padded to 4 parts
 *     date-based v?YYYY(.MM...)                                                              -> separators become "."
 *     "1.2.x-dev" / "2.x-dev"                                                                -> numeric branch
 *     Stabilities are expanded (a -> alpha, b -> beta, p/pl -> patch, rc -> RC):
 *     "v1.2-beta2" -> "1.2.0.0-beta2", "1.0.0-p1" -> "1.0.0.0-patch1".
 *   compare: PHP version_compare on the normalized strings, i.e. numbers numerically and
 *     dev < alpha < beta < RC < (number / release) < patch, so "1.0.0-beta2" < "1.0.0-RC1" < "1.0.0" < "1.0.0-p1".
 *
 * Branches ("dev-master", "2.x-dev", "1.0.x-dev") are NOT valid versions here: Composer itself never matches a branch
 * against a version range (Constraint::versionCompare returns false), so a branch install is listed as unresolved
 * instead of being matched. A dev-stability version of a concrete release ("1.0.0-dev", "1.0.0-beta1-dev") is valid
 * and sorts before the alpha of that release.
 */

const MODIFIER = '[._-]?(?:(stable|beta|b|RC|alpha|a|patch|pl|p)((?:[.-]?\\d+)*+)?)?([.-]?dev)?';
// JS has no possessive quantifiers; "*+" above is rewritten to "*" (no behavioural difference for these anchored patterns).
const MOD = MODIFIER.replace(/\*\+/g, '*');
const CLASSICAL_RE = new RegExp(`^v?(\\d{1,5})(\\.\\d+)?(\\.\\d+)?(\\.\\d+)?${MOD}$`, 'i');
const DATE_RE = new RegExp(`^v?(\\d{4}(?:[.:-]?\\d{2}){1,6}(?:[.:-]?\\d{1,3}){0,2})${MOD}$`, 'i');
const STABILITY_FLAG_RE = /@(?:stable|RC|beta|alpha|dev)$/i;
const ALIAS_RE = /^([^,\s]+) +as +([^,\s]+)$/;
const MAX_LEN = 128;

function expandStability(s: string): string {
  switch (s.toLowerCase()) {
    case 'a': return 'alpha';
    case 'b': return 'beta';
    case 'p':
    case 'pl': return 'patch';
    case 'rc': return 'RC';
    default: return s.toLowerCase();
  }
}

function applyModifiers(base: string, m: RegExpExecArray, index: number): string {
  let v = base;
  const stab = m[index];
  if (stab) {
    if (stab === 'stable') return v;
    const n = m[index + 1];
    v += `-${expandStability(stab)}${n ? n.replace(/^[.-]+/, '') : ''}`;
  }
  if (m[index + 2]) v += '-dev';
  return v;
}

/** composer VersionParser::normalizeBranch: "1.2.x" -> "1.2.9999999.9999999-dev"; anything else -> "dev-<name>". */
function normalizeBranch(name: string): string {
  const n = name.trim();
  if (n === 'master' || n === 'trunk' || n === 'default') return `dev-${n}`;
  const m = /^v?(\d+)(\.(?:\d+|[xX*]))?(\.(?:\d+|[xX*]))?(\.(?:\d+|[xX*]))?$/i.exec(n);
  if (m) {
    const parts: string[] = [];
    for (let i = 1; i < 5; i++) parts.push(m[i] ? m[i]!.replace(/^\./, '').replace(/[xX*]/, '9999999') : '9999999');
    return `${parts.join('.')}-dev`;
  }
  return `dev-${n}`;
}

/**
 * composer VersionParser::normalize. Returns the normalized string ("1.2.0.0-beta2", "dev-master",
 * "2.0.9999999.9999999-dev") or null when Composer would reject the string.
 */
export function normalizeComposerVersion(input: string): string | null {
  let v = input.trim();
  if (v.length === 0 || v.length > MAX_LEN) return null;
  const alias = ALIAS_RE.exec(v);
  if (alias) v = alias[1]!;
  const flag = STABILITY_FLAG_RE.exec(v);
  if (flag) v = v.slice(0, v.length - flag[0].length);
  if (v === 'master' || v === 'trunk' || v === 'default') v = `dev-${v}`;
  if (v.toLowerCase().startsWith('dev-')) return v.length > 4 ? `dev-${v.slice(4)}` : null;
  const build = /^([^,\s+]+)\+\S+$/.exec(v);
  if (build) v = build[1]!;
  let m = CLASSICAL_RE.exec(v);
  if (m) return applyModifiers(`${m[1]}${m[2] ?? '.0'}${m[3] ?? '.0'}${m[4] ?? '.0'}`, m, 5);
  m = DATE_RE.exec(v);
  if (m) return applyModifiers(m[1]!.replace(/\D/g, '.'), m, 2);
  const dev = /^(.*?)[.-]?dev$/i.exec(v);
  if (dev) {
    const b = normalizeBranch(dev[1]!);
    if (!b.startsWith('dev-')) return b;
  }
  return null;
}

/** True for branch versions Composer never matches against ranges: "dev-*" and numeric branches like "2.x-dev". */
export function isComposerBranch(normalized: string): boolean {
  return normalized.startsWith('dev-') || /(^|\.)9999999(\.|-)/.test(normalized);
}

/** Stability of a normalized version, as composer VersionParser::parseStability. */
export function composerStability(normalized: string): 'dev' | 'alpha' | 'beta' | 'RC' | 'stable' {
  if (isComposerBranch(normalized) || /-dev$/i.test(normalized)) return 'dev';
  const m = /-(alpha|beta|RC|patch)/i.exec(normalized);
  if (!m || m[1]!.toLowerCase() === 'patch') return 'stable';
  const s = m[1]!.toLowerCase();
  return s === 'alpha' ? 'alpha' : s === 'beta' ? 'beta' : 'RC';
}

// ---------------------------------------------------------------- PHP version_compare

/** php_canonicalize_version + split: "1.0.0.0-beta2" -> ["1","0","0","0","beta","2"]. */
function phpTokens(v: string): string[] {
  let out = '';
  let prev = '';
  for (const ch of v) {
    const special = ch === '-' || ch === '_' || ch === '+';
    if (special || ch === '.') {
      if (out.length && out[out.length - 1] !== '.') out += '.';
    } else {
      const isD = ch >= '0' && ch <= '9';
      const prevD = prev >= '0' && prev <= '9';
      if (out.length && prev !== '.' && prev !== '' && isD !== prevD && out[out.length - 1] !== '.') out += '.';
      out += ch;
    }
    prev = special ? '.' : ch;
  }
  return out.split('.').filter((t) => t.length > 0);
}

const SPECIAL_FORMS: [string, number][] = [['dev', 0], ['alpha', 1], ['a', 1], ['beta', 2], ['b', 2], ['RC', 3], ['rc', 3], ['#', 4], ['pl', 5], ['p', 5]];
function specialRank(form: string): number {
  for (const [name, order] of SPECIAL_FORMS) if (form.startsWith(name)) return order;
  return -1;
}
const isDigitTok = (t: string) => t.length > 0 && t[0]! >= '0' && t[0]! <= '9';
const sign = (n: number) => (n < 0 ? -1 : n > 0 ? 1 : 0);

function cmpNumeric(a: string, b: string): number {
  const x = BigInt(a.replace(/\D.*$/, '') || '0');
  const y = BigInt(b.replace(/\D.*$/, '') || '0');
  return x < y ? -1 : x > y ? 1 : 0;
}

/** PHP's version_compare(a, b) (without operator), on already-normalized strings. */
export function phpVersionCompare(a: string, b: string): number {
  const ta = phpTokens(a), tb = phpTokens(b);
  const n = Math.min(ta.length, tb.length);
  for (let i = 0; i < n; i++) {
    const x = ta[i]!, y = tb[i]!;
    const xd = isDigitTok(x), yd = isDigitTok(y);
    let r: number;
    if (xd && yd) r = cmpNumeric(x, y);
    else if (!xd && !yd) r = sign(specialRank(x) - specialRank(y));
    else if (xd) r = sign(specialRank('#') - specialRank(y));
    else r = sign(specialRank(x) - specialRank('#'));
    if (r) return r;
  }
  if (ta.length > n) {
    const t = ta[n]!;
    return isDigitTok(t) ? 1 : sign(specialRank(t) - specialRank('#'));
  }
  if (tb.length > n) {
    const t = tb[n]!;
    return isDigitTok(t) ? -1 : sign(specialRank('#') - specialRank(t));
  }
  return 0;
}

/** Normalized, non-branch version or null. */
function parseRelease(v: string): string | null {
  const n = normalizeComposerVersion(v);
  return n === null || isComposerBranch(n) ? null : n;
}

/** Numeric release parts of a normalized version ("1.2.0.0-beta2" -> [1n, 2n, 0n, 0n]). */
function releaseParts(normalized: string): bigint[] {
  return normalized.split('-')[0]!.split('.').map((p) => BigInt(/^\d+$/.test(p) ? p : '0'));
}

// ---------------------------------------------------------------- constraints (composer VersionParser::parseConstraints)

type Op = '=' | '!=' | '<' | '<=' | '>' | '>=';
interface Bound { op: Op; version: string }
/** One AND-group of bounds; `null` means "matches nothing" (e.g. a branch constraint). */
type Group = Bound[] | null;

const VERSION_RE_SRC = `v?(\\d+)(?:\\.(\\d+|[xX*]))?(?:\\.(\\d+|[xX*]))?(?:\\.(\\d+|[xX*]))?${MOD}(?:\\+[^\\s]+)?`;
const TILDE_RE = new RegExp(`^~>?${VERSION_RE_SRC}$`, 'i');
const CARET_RE = new RegExp(`^\\^${VERSION_RE_SRC}$`, 'i');
const WILDCARD_RE = /^v?(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:\.[xX*])+$/;
const HYPHEN_RE = new RegExp(`^(${VERSION_RE_SRC}) +- +(${VERSION_RE_SRC})$`, 'i');
const BASIC_RE = /^(<>|!=|>=?|<=?|==?)?\s*(.*)$/;

const has = (s: string | undefined) => s !== undefined && s !== '';

/** composer VersionParser::manipulateVersionString. `parts` are the 4 matched release parts (missing = undefined). */
function manipulate(parts: (string | undefined)[], position: number, increment = 0): string | null {
  const p = [0, 1, 2, 3].map((i) => parts[i]);
  for (let i = 4; i > 0; i--) {
    if (i > position) p[i - 1] = '0';
    else if (i === position && increment) {
      const n = BigInt(/^\d+$/.test(p[i - 1] ?? '') ? p[i - 1]! : '0') + BigInt(increment);
      if (n < 0n) { if (i === 1) return null; p[i - 1] = '0'; position--; } else p[i - 1] = n.toString();
    }
  }
  return p.map((x) => (x === undefined || x === '' || /[xX*]/.test(x) ? '0' : x)).join('.');
}

/** Release parts of a version-regex match that are concrete numbers (wildcards end the version). */
function concreteParts(m: RegExpExecArray, offset = 0): (string | undefined)[] {
  const out: (string | undefined)[] = [];
  for (let i = 1; i <= 4; i++) {
    const x = m[offset + i];
    if (x === undefined || /[xX*]/.test(x)) break;
    out.push(x);
  }
  return out;
}

function parseAtomic(raw: string): Group {
  let c = raw.trim();
  // "dev-master#abc123" commit refs and "@stability" flags do not narrow the version range.
  c = c.replace(/#.+$/, '');
  const flag = STABILITY_FLAG_RE.exec(c);
  if (flag) c = c.slice(0, c.length - flag[0].length);
  if (c === '' || /^v?[xX*](\.[xX*])*$/.test(c)) return [];
  const alias = ALIAS_RE.exec(c);
  if (alias) c = alias[1]!;

  let m = TILDE_RE.exec(c);
  if (m) {
    const parts = concreteParts(m);
    let position = parts.length;
    const wildcard = parts.length < 4 && has(m[parts.length + 1]);
    if (wildcard) position++;
    const suffix = !has(m[5]) && !has(m[7]) ? '-dev' : '';
    const low = parseRelease(c.replace(/^~>?/, '').replace(/(\.[xX*])+/, '') + suffix);
    const high = manipulate(parts, Math.max(1, position - 1), 1);
    if (low === null || high === null) return null;
    return [{ op: '>=', version: low }, { op: '<', version: `${high}-dev` }];
  }
  m = CARET_RE.exec(c);
  if (m) {
    const position = m[1] !== '0' || !has(m[2]) ? 1 : m[2] !== '0' || !has(m[3]) ? 2 : 3;
    const suffix = !has(m[5]) && !has(m[7]) ? '-dev' : '';
    const low = parseRelease(c.slice(1).replace(/(\.[xX*])+/, '') + suffix);
    const high = manipulate(concreteParts(m), position, 1);
    if (low === null || high === null) return null;
    return [{ op: '>=', version: low }, { op: '<', version: `${high}-dev` }];
  }
  m = WILDCARD_RE.exec(c);
  if (m) {
    const position = has(m[3]) ? 3 : has(m[2]) ? 2 : 1;
    const parts = [m[1], m[2], m[3]];
    const low = `${manipulate(parts, position)}-dev`;
    const high = manipulate(parts, position, 1);
    if (high === null) return null;
    return low === '0.0.0.0-dev' ? [{ op: '<', version: `${high}-dev` }] : [{ op: '>=', version: low }, { op: '<', version: `${high}-dev` }];
  }
  m = HYPHEN_RE.exec(c);
  if (m) {
    // group layout: 1 = from, 2..5 from parts, 6..8 from modifiers, 9 = to, 10..13 to parts, 14..16 to modifiers
    const lowSuffix = !has(m[6]) && !has(m[8]) ? '-dev' : '';
    const low = parseRelease(m[1]!);
    if (low === null) return null;
    const lower: Bound = { op: '>=', version: low + lowSuffix };
    const toFull = (has(m[11]) && has(m[12])) || has(m[14]) || has(m[16]);
    if (toFull) {
      const high = parseRelease(m[9]!);
      return high === null ? null : [lower, { op: '<=', version: high }];
    }
    if (parseRelease(m[9]!) === null) return null;
    const high = manipulate([m[10], m[11], m[12], m[13]], has(m[11]) ? 2 : 1, 1);
    return high === null ? null : [lower, { op: '<', version: `${high}-dev` }];
  }
  m = BASIC_RE.exec(c);
  if (m) {
    const n = normalizeComposerVersion(m[2]!);
    if (n === null || isComposerBranch(n)) return null; // branch constraints never match a release version
    const opRaw = m[1] ?? '=';
    const op: Op = opRaw === '==' ? '=' : opRaw === '<>' ? '!=' : (opRaw as Op);
    let version = n;
    if ((op === '<' || op === '>=') && !new RegExp(`-${MOD}$`, 'i').test(m[2]!.toLowerCase().replace(/^v/, '')) ) {
      if (!/-dev$/.test(version)) version += '-dev';
    }
    return [{ op, version }];
  }
  return null;
}

/** Splits an AND-group into atomic constraints: spaces or commas, keeping "a - b" hyphen ranges together. */
function splitAnd(group: string): string[] {
  const g = group.trim().replace(/(<>|!=|>=|<=|==|>|<|=)\s+/g, '$1').replace(/\s+-\s+/g, '\u0000');
  return g.split(/\s*,\s*|\s+/).filter(Boolean).map((t) => t.replace(/\u0000/g, ' - '));
}

/** Parses a Composer constraint into OR-of-AND groups. Throws nothing; unparseable atoms match nothing. */
export function parseComposerConstraint(constraint: string): Group[] {
  const c = constraint.trim();
  if (c === '') return [[]];
  return c.split(/\s*\|\|?\s*/).map((alt) => {
    const atoms = splitAnd(alt);
    if (atoms.length === 0) return null;
    const out: Bound[] = [];
    for (const a of atoms) {
      const g = parseAtomic(a);
      if (g === null) return null;
      out.push(...g);
    }
    return out;
  });
}

function testBound(v: string, b: Bound): boolean {
  const r = phpVersionCompare(v, b.version);
  switch (b.op) {
    case '=': return r === 0;
    case '!=': return r !== 0;
    case '<': return r < 0;
    case '<=': return r <= 0;
    case '>': return r > 0;
    case '>=': return r >= 0;
  }
}

/**
 * True if `version` satisfies a composer.json constraint: "^1.2", "~1.2.3", "1.2.*", "1.0 - 2.0", ">=1.0 <2.0",
 * "^5.4 || ^6.0", "1.0.0", "*". Stability flags ("@dev") and aliases are stripped. Like Composer's Constraint, this is
 * pure version arithmetic: minimum-stability filtering is the caller's job. Branch versions never satisfy anything.
 */
export function composerSatisfies(version: string, constraint: string): boolean {
  const v = parseRelease(version);
  if (v === null) return false;
  return parseComposerConstraint(constraint).some((g) => g !== null && g.every((b) => testBound(v, b)));
}

// ---------------------------------------------------------------- scheme
export class ComposerVersionScheme implements VersionScheme, Keyed<Ecosystem> {
  readonly key = 'composer' as const;
  readonly ecosystem = 'composer' as const;
  readonly name = 'composer';

  private parse(v: string): string {
    const n = parseRelease(v);
    if (n === null) throw new InvalidVersionError(this.name, v);
    return n;
  }
  isValid(version: string): boolean {
    return parseRelease(version) !== null;
  }
  compare(a: string, b: string): number {
    return phpVersionCompare(this.parse(a), this.parse(b));
  }
  isAffected(version: string, affected: AffectedRange): boolean {
    return isAffectedOsv(this, version, affected);
  }
  satisfies(version: string, constraint: string): boolean {
    return composerSatisfies(version, constraint);
  }
  /** First release part change = major; second = minor; anything else (incl. stability) = patch. */
  bumpType(from: string, to: string): 'patch' | 'minor' | 'major' {
    const a = releaseParts(this.parse(from)), b = releaseParts(this.parse(to));
    if (a[0] !== b[0]) return 'major';
    if (a[1] !== b[1]) return 'minor';
    return 'patch';
  }
}
