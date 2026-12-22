/**
 * A version scheme for fixtures that tolerates the qualifiers real advisories contain ("2.0-beta9",
 * "1.0.0.rc.1", "v0.3.7", "1.2.1.2-jre17"). The contracts' SimpleSemverScheme throws on those.
 * NOT a production scheme: the real per-ecosystem schemes live in packages/matching.
 */
import type { AffectedRange, Ecosystem, VersionScheme } from '@cvecatcher/contracts';

const RE = /^v?(\d+(?:\.\d+)*)(?:[-.+_]?([0-9A-Za-z][0-9A-Za-z.+_-]*))?$/;
/** Qualifiers that mean "release", everything else sorts before the release. */
const RELEASE_QUALIFIERS = new Set(['final', 'ga', 'release', 'r']);

interface Parsed {
  nums: number[];
  qualifier: string | null;
}

export class LenientVersionScheme implements VersionScheme {
  constructor(readonly ecosystem: Ecosystem = 'npm') {}
  get key(): Ecosystem { return this.ecosystem; }

  private parse(v: string): Parsed {
    const m = RE.exec(v.trim());
    if (!m) throw new Error(`invalid version: ${v}`);
    const q = m[2]?.toLowerCase() ?? null;
    return { nums: m[1]!.split('.').map(Number), qualifier: q && !RELEASE_QUALIFIERS.has(q) ? q : null };
  }

  isValid(v: string): boolean {
    return RE.test(v.trim());
  }

  compare(a: string, b: string): number {
    const pa = this.parse(a), pb = this.parse(b);
    for (let i = 0; i < Math.max(pa.nums.length, pb.nums.length); i++) {
      const d = (pa.nums[i] ?? 0) - (pb.nums[i] ?? 0);
      if (d) return d < 0 ? -1 : 1;
    }
    if (pa.qualifier === pb.qualifier) return 0;
    if (pa.qualifier === null) return 1;
    if (pb.qualifier === null) return -1;
    const c = pa.qualifier.localeCompare(pb.qualifier, 'en', { numeric: true });
    return c < 0 ? -1 : c > 0 ? 1 : 0;
  }

  isAffected(version: string, affected: AffectedRange): boolean {
    if (affected.versions?.includes(version)) return true;
    const ge = (v: string, lo: string) => lo === '0' || this.compare(v, lo) >= 0;
    for (const r of affected.ranges) {
      if (r.type === 'GIT') continue;
      let lo: string | null = null;
      for (const ev of r.events) {
        if ('introduced' in ev) lo = ev.introduced;
        else if (lo !== null && 'fixed' in ev) {
          if (ge(version, lo) && this.compare(version, ev.fixed) < 0) return true;
          lo = null;
        } else if (lo !== null && 'last_affected' in ev) {
          if (ge(version, lo) && this.compare(version, ev.last_affected) <= 0) return true;
          lo = null;
        } else if (lo !== null && 'limit' in ev) {
          if (ge(version, lo) && this.compare(version, ev.limit) < 0) return true;
          lo = null;
        }
      }
      if (lo !== null && ge(version, lo)) return true;
    }
    return false;
  }

  /** Supports "*", "^x", "~x", exact versions and comma/space separated comparator lists (">=2.3,<3", "== 2.25.0"). */
  satisfies(version: string, constraint: string): boolean {
    const c = constraint.trim();
    if (c === '*' || c === '' || c === 'latest') return true;
    const v = this.parse(version);
    if (c.startsWith('^') || c.startsWith('~')) {
      const base = c.slice(1).trim();
      const b = this.parse(base);
      if (this.compare(version, base) < 0) return false;
      if (c.startsWith('^')) {
        const firstNonZero = b.nums.findIndex((n) => n !== 0);
        const k = firstNonZero < 0 ? b.nums.length - 1 : Math.min(firstNonZero, b.nums.length - 1);
        return b.nums.slice(0, k + 1).every((n, i) => (v.nums[i] ?? 0) === n);
      }
      return (v.nums[0] ?? 0) === (b.nums[0] ?? 0) && (b.nums.length < 2 || (v.nums[1] ?? 0) === (b.nums[1] ?? 0));
    }
    return c.split(/\s*,\s*|\s+(?=[<>=!])/).filter(Boolean).every((part) => {
      const m = /^(>=|<=|>|<|===|==|=|!=)?\s*(.+)$/.exec(part.trim());
      if (!m || !this.isValid(m[2]!)) return false;
      const cmp = this.compare(version, m[2]!);
      switch (m[1]) {
        case '>=': return cmp >= 0;
        case '<=': return cmp <= 0;
        case '>': return cmp > 0;
        case '<': return cmp < 0;
        case '!=': return cmp !== 0;
        default: return cmp === 0;
      }
    });
  }

  bumpType(from: string, to: string): 'patch' | 'minor' | 'major' {
    const a = this.parse(from).nums, b = this.parse(to).nums;
    if ((a[0] ?? 0) !== (b[0] ?? 0)) return 'major';
    if ((a[1] ?? 0) !== (b[1] ?? 0)) return 'minor';
    return 'patch';
  }
}
