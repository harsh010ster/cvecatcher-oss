/**
 * The `oci` VersionScheme (image tags). Pure; depends only on contracts.
 *
 * A tag is ["v"] numeric [suffix] ("20.11-alpine", "v1.13.1-distroless", "20230617_a144551"). Ordering compares the
 * numeric part component by component (missing components are 0), then the "v" prefix, then the suffix as text, then
 * the precision ("20.11" < "20.11.0"), so the order is total and deterministic. Tags without a leading number ("latest", "lts-alpine") are not valid
 * versions: they cannot be ordered, and nothing is ever reported or proposed for them.
 *
 * Advisory ranges are evaluated on the numeric part (`fixed: "20.12"` fixes "20.12-alpine"); an OSV `versions` list
 * may name either full tags or numeric parts.
 */
import type { AffectedRange, Ecosystem, RangeEvent, VersionScheme } from '@cvecatcher/contracts';
import { tagFamily } from './reference.js';

interface ParsedTag { v: boolean; nums: bigint[]; suffix: string }

function parseTag(tag: string): ParsedTag | null {
  const t = tag.trim();
  if (!t || t.length > 128) return null;
  const f = tagFamily(t);
  if (!f) return null;
  return { v: t.startsWith('v') || t.startsWith('V'), nums: f.version.split('.').map((x) => BigInt(x)), suffix: t.slice((t.match(/^[vV]?\d+(?:\.\d+)*/)?.[0] ?? '').length) };
}

function cmpNums(a: bigint[], b: bigint[]): number {
  for (let i = 0; i < Math.max(a.length, b.length); i++) {
    const x = a[i] ?? 0n, y = b[i] ?? 0n;
    if (x !== y) return x < y ? -1 : 1;
  }
  return 0;
}

export class InvalidTagError extends Error {
  constructor(readonly tag: string) {
    super(`oci: "${tag}" is not a versioned image tag`);
    this.name = 'InvalidTagError';
  }
}

function eventVersion(e: RangeEvent): { kind: 'introduced' | 'introduced_exclusive' | 'fixed' | 'last_affected' | 'limit'; value: string } {
  if ('introduced' in e) return { kind: 'introduced', value: e.introduced };
  if ('introduced_exclusive' in e) return { kind: 'introduced_exclusive', value: e.introduced_exclusive };
  if ('fixed' in e) return { kind: 'fixed', value: e.fixed };
  if ('last_affected' in e) return { kind: 'last_affected', value: e.last_affected };
  return { kind: 'limit', value: e.limit };
}

export class OciVersionScheme implements VersionScheme {
  readonly key: Ecosystem = 'oci';
  readonly ecosystem: Ecosystem = 'oci';
  readonly name = 'oci-tag';

  private parse(v: string): ParsedTag {
    const p = parseTag(v);
    if (!p) throw new InvalidTagError(v);
    return p;
  }

  isValid(version: string): boolean {
    return parseTag(version) !== null;
  }

  compare(a: string, b: string): number {
    const x = this.parse(a), y = this.parse(b);
    const n = cmpNums(x.nums, y.nums);
    if (n) return n;
    if (x.v !== y.v) return x.v ? 1 : -1;
    if (x.suffix !== y.suffix) return x.suffix < y.suffix ? -1 : 1;
    return x.nums.length - y.nums.length; // "20.11" before "20.11.0": distinct tags never compare equal

  }

  /** Numeric-only comparison (what advisory bounds mean for a tag). */
  private cmpVersion(tag: ParsedTag, bound: string): number | null {
    if (bound === '0') return 1;
    const b = parseTag(bound);
    return b ? cmpNums(tag.nums, b.nums) : null;
  }

  /**
   * OSV semantics per range: sorted events, affected from `introduced` up to `fixed` (exclusive) or `last_affected`
   * (inclusive). An unparsable bound makes that range count as affected (never silently "not affected").
   */
  isAffected(version: string, affected: AffectedRange): boolean {
    const tag = parseTag(version);
    if (!tag) return false;
    const listed = affected.versions ?? [];
    const numeric = tag.nums.join('.');
    if (listed.includes(version) || listed.includes(numeric)) return true;
    for (const r of affected.ranges) {
      if (r.type === 'GIT') continue;
      let inRange = false;
      let undecidable = false;
      // OSV: walk the events in version order; the last event at or below `version` decides.
      const events = r.events.map(eventVersion).filter((e) => e.kind !== 'limit');
      const sortKey = (e: { value: string }) => (e.value === '0' ? null : parseTag(e.value));
      const sorted = events
        .map((e) => ({ e, p: sortKey(e) }))
        .sort((a, b) => (a.p === null ? (b.p === null ? 0 : -1) : b.p === null ? 1 : cmpNums(a.p.nums, b.p.nums)));
      for (const { e, p } of sorted) {
        if (e.value !== '0' && p === null) { undecidable = true; continue; }
        const c = this.cmpVersion(tag, e.value)!;
        if (e.kind === 'introduced' && c >= 0) inRange = true;
        else if (e.kind === 'introduced_exclusive' && c > 0) inRange = true;
        else if (e.kind === 'fixed' && c >= 0) inRange = false;
        else if (e.kind === 'last_affected' && c > 0) inRange = false;
      }
      if (inRange || (undecidable && events.length > 0)) return true;
    }
    return false;
  }

  /** "" / "*" match anything; otherwise the exact tag, or comparators on the numeric part (">=1.2 <2", "||"). */
  satisfies(version: string, constraint: string): boolean {
    const c = constraint.trim();
    if (c === '' || c === '*') return true;
    if (c === version) return true;
    const tag = parseTag(version);
    if (!tag) return false;
    return c.split(/\s*\|\|\s*/).some((alt) => {
      const toks = alt.replace(/(<=|>=|==|!=|<|>|=)\s+/g, '$1').split(/[\s,]+/).filter(Boolean);
      if (!toks.length) return false;
      return toks.every((t) => {
        const m = /^(<=|>=|==|!=|<|>|=)?(.+)$/.exec(t)!;
        if (!m[1]) return t === version;
        const r = this.cmpVersion(tag, m[2]!);
        if (r === null) return false;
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
    if ((a.nums[0] ?? 0n) !== (b.nums[0] ?? 0n)) return 'major';
    if ((a.nums[1] ?? 0n) !== (b.nums[1] ?? 0n)) return 'minor';
    return 'patch';
  }
}
