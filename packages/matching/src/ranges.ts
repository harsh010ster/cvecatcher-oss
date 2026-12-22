/**
 * Tolerant OSV range evaluation: no silent false negatives from unusual advisory data.
 *
 * Real advisory data is messy (dogfood excalidraw, alacritty and the OSV dump sweep in the WP-33 PR):
 *  - bounds that are not valid in the ecosystem's scheme: npm `introduced: "13.0"`, `fixed: "2026.05.1"`,
 *    Go `"19.03.0"`, PyPI `"2.6.0-NA"`, `"0.8.3ubuntu7.5"`, dates;
 *  - ranges whose sorted events do not alternate introduced/closer: PYSEC lists every affected release as a
 *    `last_affected` after one `introduced: "0"`, or several branch fixes after one `introduced`, and overlapping
 *    pairs (`0..2.0.0` and `2.0.0..2.11.2`). Replaying such a range strictly by the OSV algorithm closes it at the
 *    FIRST closer, so e.g. 2.5 is "not affected" by `{0, fixed 2.0.0, 2.0.0, fixed 2.11.2}`.
 *
 * What this module does instead of throwing or dropping the range:
 *  1. Every bound is normalised with the scheme's lenient `coerceBound` (SemVer coercion for npm). A lossless
 *     coercion ("13.0" -> "13.0.0") is used as is. A LOSSY one (a suffix was dropped, so the value is below the real
 *     bound) is used conservatively: `introduced` keeps the lower value, `fixed X.Y.Z.w` becomes `last_affected X.Y.Z`.
 *  2. Events are sorted (introduced "0" first, then by version, ties introduced < fixed < last_affected <
 *     introduced_exclusive) and paired into intervals: every closer closes all open intervals. A closer that finds no
 *     open interval (an "orphan") extends the closed interval it most plausibly belongs to: the one with the greatest
 *     lower bound <= the closer. For well-formed ranges this is exactly the OSV replay; for the malformed ones above it
 *     is the reading the publisher intended.
 *  3. Bounds that cannot be coerced at all (git SHAs, words) make the range three-valued: it is evaluated once with
 *     the widest reading (unparseable introduced = "0", unparseable closer = absent) and once with the narrowest
 *     (unparseable introduced = absent, unparseable closer = right after the preceding event). Agreement is a
 *     definite verdict; disagreement is `unknown`, which callers must surface (never read as "not affected").
 *
 * Pure and deterministic: identical input gives identical output, including the order of `issues`.
 */
import { ECOSYSTEM_INFO, ECOSYSTEMS, type AffectedRange, type RangeEvent } from '@cvecatcher/contracts';
import { InvalidVersionError } from './errors.js';
import { coerceSemVer, type CoercedBound } from './schemes/semver.js';

/**
 * The parts of a version scheme the evaluator needs. Every `VersionScheme` is one; `coerceBound` is the scheme's
 * optional lenient bound parser (without it, SemVer ecosystems use `coerceSemVer`, others accept only valid bounds).
 */
export interface RangeScheme {
  readonly name?: string;
  readonly ecosystem?: string;
  isValid(version: string): boolean;
  compare(a: string, b: string): number;
  coerceBound?(value: string): CoercedBound | null;
}

export type RangeVerdict = 'affected' | 'not-affected' | 'unknown';

export type RangeEventKind = 'introduced' | 'introduced_exclusive' | 'fixed' | 'last_affected' | 'limit';

/**
 * Something unusual found while evaluating. `coerced`: normalised without loss. `coerced-lossy`: normalised by dropping
 * a suffix (evaluated conservatively). `unparseable`: no reading in the scheme. `orphan-closer`: a closer without an
 * open interval extended an earlier interval.
 */
export interface RangeIssue {
  rangeIndex: number;
  kind: 'coerced' | 'coerced-lossy' | 'unparseable' | 'orphan-closer';
  event: RangeEventKind;
  value: string;
  /** The value used for evaluation (coerced issues only). */
  normalized?: string;
}

export interface AffectedEvaluation {
  verdict: RangeVerdict;
  /** In range order, then event order. Empty for clean data. */
  issues: RangeIssue[];
}

/** Ecosystem schemes that use SemVer but expose no `coerceBound` of their own (npm's scheme file is outside WP-33). */
const SEMVER_SCHEMES: ReadonlySet<string> = new Set(ECOSYSTEMS.filter((e) => ECOSYSTEM_INFO[e].semverLike));

/** Lenient parse of one advisory bound: the value itself when valid, else the scheme's coercion, else null. */
export function coerceBoundFor(s: RangeScheme, value: string): CoercedBound | null {
  if (s.isValid(value)) return { value, lossy: false };
  const c = s.coerceBound ? s.coerceBound(value) : SEMVER_SCHEMES.has(s.name ?? s.ecosystem ?? '') ? coerceSemVer(value) : null;
  return c && s.isValid(c.value) ? c : null;
}

// ---------------------------------------------------------------- internals
type Closer = 'fixed' | 'last_affected';
interface Bound {
  kind: Exclude<RangeEventKind, 'limit'>;
  /** null = unparseable; '' with zero = introduced "0". */
  value: string | null;
  zero: boolean;
}
interface NormalizedRange {
  bounds: Bound[];
  /** null entries are unparseable; undefined = no limit events. */
  limits: (string | null)[] | undefined;
  hasUnparseable: boolean;
}
interface Interval {
  lo: { value: string | null; excl: boolean }; // value null = -infinity
  hi: { value: string; incl: boolean } | null; // null = open-ended
}

const KIND_ORDER: Record<Bound['kind'], number> = { introduced: 0, fixed: 1, last_affected: 2, introduced_exclusive: 3 };

function eventOf(e: RangeEvent): [RangeEventKind, string] {
  if ('introduced' in e) return ['introduced', e.introduced];
  if ('introduced_exclusive' in e) return ['introduced_exclusive', e.introduced_exclusive];
  if ('fixed' in e) return ['fixed', e.fixed];
  if ('last_affected' in e) return ['last_affected', e.last_affected];
  return ['limit', e.limit];
}

function normalizeRange(s: RangeScheme, events: readonly RangeEvent[], rangeIndex: number, issues: RangeIssue[]): NormalizedRange {
  const bounds: Bound[] = [];
  let limits: (string | null)[] | undefined;
  let hasUnparseable = false;
  for (const e of events) {
    const [kind, raw] = eventOf(e);
    if (kind === 'introduced' && raw === '0') { bounds.push({ kind, value: '', zero: true }); continue; }
    if (kind === 'limit' && raw === '*') { (limits ??= []).push('*'); continue; }
    const c = coerceBoundFor(s, raw);
    if (!c) {
      issues.push({ rangeIndex, kind: 'unparseable', event: kind, value: raw });
      hasUnparseable = true;
      if (kind === 'limit') (limits ??= []).push(null);
      else bounds.push({ kind, value: null, zero: false });
      continue;
    }
    if (c.value !== raw) issues.push({ rangeIndex, kind: c.lossy ? 'coerced-lossy' : 'coerced', event: kind, value: raw, normalized: c.value });
    if (kind === 'limit') {
      // a lossy limit is below the real one: dropping it is the conservative reading
      if (c.lossy) { hasUnparseable = true; (limits ??= []).push(null); } else (limits ??= []).push(c.value);
      continue;
    }
    let k: Bound['kind'] = kind;
    if (c.lossy && kind === 'fixed') k = 'last_affected'; // the coerced value is below the fix, so it is still affected
    if (c.lossy && kind === 'introduced_exclusive') k = 'introduced'; // inclusive at a lower value is wider
    bounds.push({ kind: k, value: c.value, zero: false });
  }
  return { bounds, limits, hasUnparseable };
}

/** Sorts known bounds and pairs them into intervals (see the module doc). Unknown (null) bounds must be resolved first. */
function intervalsOf(s: RangeScheme, bounds: readonly Bound[], onOrphan?: (closer: Bound) => void): Interval[] {
  const sorted = bounds
    .map((b, i) => ({ b, i }))
    .sort((x, y) => {
      if (x.b.zero !== y.b.zero) return x.b.zero ? -1 : 1;
      const c = x.b.zero ? 0 : s.compare(x.b.value!, y.b.value!);
      return c || KIND_ORDER[x.b.kind] - KIND_ORDER[y.b.kind] || x.i - y.i;
    })
    .map((x) => x.b);
  const closed: Interval[] = [];
  let open: Interval[] = [];
  for (const b of sorted) {
    if (b.kind === 'introduced' || b.kind === 'introduced_exclusive') {
      open.push({ lo: { value: b.zero ? null : b.value, excl: b.kind === 'introduced_exclusive' }, hi: null });
      continue;
    }
    const hi = { value: b.value!, incl: (b.kind as Closer) === 'last_affected' };
    if (open.length > 0) {
      for (const o of open) closed.push({ ...o, hi });
      open = [];
      continue;
    }
    // orphan closer: extend the closed interval with the greatest lower bound <= the closer (latest on ties)
    let best: Interval | undefined;
    for (const iv of closed) {
      if (iv.lo.value !== null && s.compare(iv.lo.value, hi.value) > 0) continue;
      if (!best || best.lo.value === null || (iv.lo.value !== null && s.compare(iv.lo.value, best.lo.value) >= 0)) best = iv;
    }
    if (!best || !best.hi) continue; // a leading closer with nothing before it is a no-op, as in the OSV replay
    const c = s.compare(hi.value, best.hi.value);
    if (c > 0 || (c === 0 && hi.incl && !best.hi.incl)) { best.hi = hi; onOrphan?.(b); }
  }
  return [...closed, ...open];
}

function inInterval(s: RangeScheme, v: string, iv: Interval): boolean {
  if (iv.lo.value !== null) {
    const c = s.compare(v, iv.lo.value);
    if (c < 0 || (c === 0 && iv.lo.excl)) return false;
  }
  if (iv.hi) {
    const c = s.compare(v, iv.hi.value);
    if (c > 0 || (c === 0 && !iv.hi.incl)) return false;
  }
  return true;
}

function belowLimits(s: RangeScheme, v: string, limits: readonly (string | null)[] | undefined, unknownPasses: boolean): boolean {
  if (limits === undefined || limits.length === 0) return true;
  return limits.some((l) => (l === null ? unknownPasses : l === '*' || s.compare(v, l) < 0));
}

function rangeAffects(s: RangeScheme, v: string, bounds: readonly Bound[], onOrphan?: (closer: Bound) => void): boolean {
  return intervalsOf(s, bounds, onOrphan).some((iv) => inInterval(s, v, iv));
}

/** Widest reading: unparseable introduced = "0", unparseable closer = absent. */
function widest(bounds: readonly Bound[]): Bound[] {
  return bounds.flatMap((b): Bound[] => {
    if (b.value !== null) return [b];
    return b.kind === 'introduced' || b.kind === 'introduced_exclusive' ? [{ kind: 'introduced', value: '', zero: true }] : [];
  });
}

/**
 * Narrowest reading: unparseable introduced = absent; unparseable closer = closes right where it stands in source
 * order, i.e. the introduced just before it opens an empty interval (both are dropped).
 */
function narrowest(bounds: readonly Bound[]): Bound[] {
  const out: Bound[] = [];
  for (const b of bounds) {
    if (b.value !== null) { out.push(b); continue; }
    if (b.kind === 'introduced' || b.kind === 'introduced_exclusive') continue;
    const last = out[out.length - 1];
    if (last && (last.kind === 'introduced' || last.kind === 'introduced_exclusive')) out.pop();
  }
  return out;
}

/**
 * Evaluates `version` against an affected entry with lenient bounds and tolerant pairing (see the module doc).
 * Throws InvalidVersionError only when `version` itself is invalid for the scheme: that is an inventory problem the
 * caller must report, not an advisory one.
 */
export function evaluateAffected(s: RangeScheme, version: string, affected: AffectedRange): AffectedEvaluation {
  if (!s.isValid(version)) throw new InvalidVersionError(s.name ?? s.ecosystem ?? 'unknown', version);
  const issues: RangeIssue[] = [];
  let verdict: RangeVerdict = 'not-affected';
  for (const v of affected.versions ?? []) {
    if (v === version) { verdict = 'affected'; break; }
    const c = coerceBoundFor(s, v);
    if (c && !c.lossy && s.compare(c.value, version) === 0) { verdict = 'affected'; break; }
  }
  affected.ranges.forEach((range, rangeIndex) => {
    if (range.type === 'GIT') return; // commit hashes are not versions
    const n = normalizeRange(s, range.events, rangeIndex, issues);
    const onOrphan = orphanRecorder(rangeIndex, issues);
    let r: RangeVerdict;
    if (!n.hasUnparseable) {
      r = belowLimits(s, version, n.limits, true) && rangeAffects(s, version, n.bounds, onOrphan) ? 'affected' : 'not-affected';
    } else {
      const narrow = belowLimits(s, version, n.limits, false) && rangeAffects(s, version, narrowest(n.bounds));
      const wide = belowLimits(s, version, n.limits, true) && rangeAffects(s, version, widest(n.bounds), onOrphan);
      r = narrow ? 'affected' : wide ? 'unknown' : 'not-affected';
    }
    if (r === 'affected') verdict = 'affected';
    else if (r === 'unknown' && verdict === 'not-affected') verdict = 'unknown';
  });
  return { verdict, issues };
}

function orphanRecorder(rangeIndex: number, issues: RangeIssue[]): (closer: Bound) => void {
  return (b) => { issues.push({ rangeIndex, kind: 'orphan-closer', event: b.kind, value: b.value ?? '' }); };
}

/** Conservative boolean form for `VersionScheme.isAffected`: a range that cannot be decided counts as affected. */
export function isAffectedTolerant(s: RangeScheme, version: string, affected: AffectedRange): boolean {
  return evaluateAffected(s, version, affected).verdict !== 'not-affected';
}

/** Summary of the advisory-data problems in one affected entry, independent of any asset version. */
export function rangeIssuesOf(s: RangeScheme, affected: AffectedRange): RangeIssue[] {
  const issues: RangeIssue[] = [];
  affected.ranges.forEach((range, rangeIndex) => {
    if (range.type === 'GIT') return;
    const n = normalizeRange(s, range.events, rangeIndex, issues);
    intervalsOf(s, n.hasUnparseable ? widest(n.bounds) : n.bounds, orphanRecorder(rangeIndex, issues));
  });
  return issues;
}
