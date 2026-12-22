/**
 * Test-only VersionScheme that understands qualifiers ("2.0-rc1", "1.2.0-beta.1"): numeric parts first,
 * then a qualified version sorts BEFORE its release. Real schemes live in packages/matching (another WP).
 */
import type { AffectedRange, Ecosystem, VersionScheme } from '@cvecatcher/contracts';
import { SimpleSemverScheme } from '@cvecatcher/contracts/fakes';

export class LooseScheme implements VersionScheme {
  private readonly simple: SimpleSemverScheme;
  constructor(readonly ecosystem: Ecosystem) { this.simple = new SimpleSemverScheme(ecosystem); }
  get key(): Ecosystem { return this.ecosystem; }
  private split(v: string): { nums: number[]; qual: string } {
    const m = /^(\d+(?:\.\d+)*)(?:[-.]?([A-Za-z][\w.-]*))?$/.exec(v);
    if (!m) throw new Error(`invalid version: ${v}`);
    return { nums: m[1]!.split('.').map(Number), qual: m[2] ?? '' };
  }
  isValid(v: string) { return /^(\d+(?:\.\d+)*)(?:[-.]?([A-Za-z][\w.-]*))?$/.test(v); }
  compare(a: string, b: string) {
    const x = this.split(a), y = this.split(b);
    for (let i = 0; i < Math.max(x.nums.length, y.nums.length); i++) {
      const d = (x.nums[i] ?? 0) - (y.nums[i] ?? 0);
      if (d) return d;
    }
    if (x.qual === y.qual) return 0;
    if (!x.qual) return 1;
    if (!y.qual) return -1;
    return x.qual < y.qual ? -1 : 1;
  }
  isAffected(version: string, affected: AffectedRange) {
    if (affected.versions?.includes(version)) return true;
    const ge = (lo: string) => lo === '0' || this.compare(version, lo) >= 0;
    for (const r of affected.ranges) {
      if (r.type === 'GIT') continue;
      let lo: string | null = null;
      for (const ev of r.events) {
        if ('introduced' in ev) lo = ev.introduced;
        else if (lo !== null && 'fixed' in ev) { if (ge(lo) && this.compare(version, ev.fixed) < 0) return true; lo = null; }
        else if (lo !== null && 'last_affected' in ev) { if (ge(lo) && this.compare(version, ev.last_affected) <= 0) return true; lo = null; }
      }
      if (lo !== null && ge(lo)) return true;
    }
    return false;
  }
  /** Comma-separated comparator list only (">=2,<3"). */
  satisfies(version: string, constraint: string) {
    return constraint.split(',').every((part) => {
      const m = /^(>=|<=|>|<|==|=)?\s*(.+)$/.exec(part.trim());
      if (!m) return false;
      const c = this.compare(version, m[2]!);
      switch (m[1]) { case '>=': return c >= 0; case '<=': return c <= 0; case '>': return c > 0; case '<': return c < 0; default: return c === 0; }
    });
  }
  bumpType(from: string, to: string) {
    return this.simple.bumpType(this.split(from).nums.join('.'), this.split(to).nums.join('.'));
  }
}
