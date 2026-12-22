/**
 * OSV range evaluation against an independent model, for every registered scheme.
 *
 * Generated advisories use only valid bounds in well-formed shape (introduced / fixed / last_affected intervals in
 * increasing order, "introduced: 0", several ranges, `limit` events, explicit `versions`, SEMVER and ECOSYSTEM types,
 * events listed in any order). For such input the OSV spec leaves no room for interpretation, so:
 *  - model: a version is affected iff it equals a listed version, or for some range it lies below one of the range's
 *    limits (if any) and inside one of its intervals, according to the scheme's own order;
 *  - `scheme.isAffected`, `evaluateAffected` (tolerant), `isAffectedOsv` (strict replay) and the memoized scheme all
 *    agree with the model;
 *  - monotone between events: two versions with no event value between them (inclusive) get the same answer;
 *  - the answer does not depend on event order or on SEMVER vs ECOSYSTEM.
 */
import { describe, it } from 'vitest';
import type { AffectedRange, Ecosystem, RangeEvent, VersionScheme } from '@cvecatcher/contracts';
import { createSchemeRegistry, evaluateAffected, isAffectedOsv, memoizeScheme } from '../../src/index.js';
import { EQUIVALENT, REALISTIC } from './generators.js';
import { forAll, type Rng } from './rng.js';

const schemes = createSchemeRegistry({ genericFallback: true }).list().sort((a, b) => (a.key < b.key ? -1 : 1));

/** Same domain restriction as scheme-laws.test.ts: Maven's order is a preorder only on conventional versions. */
const MAVEN_CONVENTIONAL = /^\d+(\.\d+)*(-(alpha|beta|milestone|rc|cr|a|b|m|sp|jre|android|incubating|redhat)\d*(-snapshot)?|-(ga|final|release)|-snapshot)?$/i;
const inDomain = (e: Ecosystem, v: string) => e !== 'maven' || MAVEN_CONVENTIONAL.test(v);

interface Interval { lo: string | null; hi: { v: string; incl: boolean } | null }
interface ModelRange { intervals: Interval[]; limits: string[] | null }
interface Case {
  /** Distinct (non-equivalent) versions, ascending. */
  ladder: string[];
  affected: AffectedRange;
  model: { ranges: ModelRange[]; versions: string[] };
  /** Versions to evaluate: the ladder plus fresh ones. */
  probes: string[];
}

function ladderOf(s: VersionScheme, r: Rng, size: number): string[] {
  const gen = REALISTIC[s.ecosystem]!;
  const out: string[] = [];
  for (let guard = 0; out.length < size && guard < size * 50; guard++) {
    const v = gen(r);
    // the literal "0" is OSV's "since the beginning" sentinel when introduced, not the version 0
    if (v === '0' || !s.isValid(v) || !inDomain(s.ecosystem, v)) continue;
    if (out.some((x) => s.compare(x, v) === 0)) continue;
    out.push(v);
  }
  return out.sort((a, b) => s.compare(a, b));
}

function caseGen(s: VersionScheme): (r: Rng) => Case {
  return (r) => {
    const ladder = ladderOf(s, r, r.int(6, 14));
    const ranges: ModelRange[] = [];
    const osvRanges: AffectedRange['ranges'] = [];
    for (let k = r.int(1, 3); k > 0; k--) {
      // strictly increasing ladder positions; an interval may be empty (introduced X, fixed X)
      const events: RangeEvent[] = [];
      const intervals: Interval[] = [];
      let i = r.int(-1, Math.min(2, ladder.length - 1)); // -1 = introduced "0"
      while (i < ladder.length) {
        const lo = i < 0 ? null : ladder[i]!;
        events.push({ introduced: lo ?? '0' });
        const j = r.bool(0.1) ? Math.max(i, 0) : i + r.int(1, 4);
        if (j >= ladder.length || r.bool(0.12)) { intervals.push({ lo, hi: null }); break; }
        const incl = r.bool(0.35);
        if (incl && j === i && lo === null) { intervals.push({ lo, hi: null }); break; } // keep it simple: no last_affected at "0"
        events.push(incl ? { last_affected: ladder[j]! } : { fixed: ladder[j]! });
        intervals.push({ lo, hi: { v: ladder[j]!, incl } });
        i = j + r.int(1, 3);
      }
      let limits: string[] | null = null;
      if (r.bool(0.2)) {
        limits = [];
        for (let m = r.int(1, 2); m > 0; m--) {
          const l = r.bool(0.15) ? '*' : r.pick(ladder);
          limits.push(l);
          events.push({ limit: l });
        }
      }
      ranges.push({ intervals, limits });
      osvRanges.push({ type: r.bool() ? 'SEMVER' : 'ECOSYSTEM', events: r.shuffle(events) });
    }
    const versions: string[] = [];
    if (r.bool(0.25)) {
      for (let m = r.int(1, 3); m > 0; m--) {
        let v = r.pick(ladder);
        const rw = r.bool(0.5) ? EQUIVALENT[s.ecosystem]?.[0]?.(v, r) : null;
        if (rw && s.isValid(rw) && s.compare(rw, v) === 0) v = rw;
        versions.push(v);
      }
    }
    const probes = [...ladder, ...ladderOf(s, r, 6)];
    const affected: AffectedRange = { ranges: osvRanges, ...(versions.length ? { versions } : {}) };
    return { ladder, affected, model: { ranges, versions }, probes };
  };
}

function modelAffected(s: VersionScheme, m: Case['model'], v: string): boolean {
  if (m.versions.some((x) => s.compare(x, v) === 0)) return true;
  return m.ranges.some((rg) => {
    if (rg.limits && !rg.limits.some((l) => l === '*' || s.compare(v, l) < 0)) return false;
    return rg.intervals.some((iv) => {
      if (iv.lo !== null && s.compare(v, iv.lo) < 0) return false;
      if (iv.hi) {
        const c = s.compare(v, iv.hi.v);
        if (c > 0 || (c === 0 && !iv.hi.incl)) return false;
      }
      return true;
    });
  });
}

function eventValues(a: AffectedRange): string[] {
  const out: string[] = [];
  for (const rg of a.ranges) for (const e of rg.events) {
    const v = Object.values(e)[0] as string;
    if (v !== '0' && v !== '*') out.push(v);
  }
  return [...out, ...(a.versions ?? [])];
}

describe.each(schemes.map((s) => [s.key, s] as const))('%s: OSV range evaluation', (_key: Ecosystem, s: VersionScheme) => {
  const memo = memoizeScheme(s);

  it('isAffected = model (strict replay, tolerant evaluator and memoized scheme agree)', () => {
    forAll(`${s.key}: isAffected = model`, caseGen(s), (c) => {
      for (const v of c.probes) {
        const want = modelAffected(s, c.model, v);
        const got = s.isAffected(v, c.affected);
        if (got !== want) return `isAffected(${v}) = ${got}, model says ${want}`;
        const tol = evaluateAffected(s, v, c.affected);
        if (tol.verdict !== (want ? 'affected' : 'not-affected')) return `evaluateAffected(${v}) = ${tol.verdict}, model says ${want}`;
        if (tol.issues.length) return `clean range reported issues: ${JSON.stringify(tol.issues)}`;
        if (isAffectedOsv({ name: s.key, isValid: (x) => s.isValid(x), compare: (a, b) => s.compare(a, b) }, v, c.affected) !== want) return `isAffectedOsv(${v}) = ${!want}, model says ${want}`;
        if (memo.isAffected(v, c.affected) !== want) return `memoized isAffected(${v}) = ${!want}`;
      }
    }, { runs: 150 });
  });

  it('isAffected is constant between consecutive event values', () => {
    forAll(`${s.key}: monotone between events`, caseGen(s), (c) => {
      const bps = eventValues(c.affected);
      const probes = [...c.probes].sort((a, b) => s.compare(a, b));
      for (let i = 0; i + 1 < probes.length; i++) {
        const p = probes[i]!, q = probes[i + 1]!;
        if (bps.some((b) => s.compare(p, b) <= 0 && s.compare(b, q) <= 0)) continue;
        const a = s.isAffected(p, c.affected), b = s.isAffected(q, c.affected);
        if (a !== b) return `${p} -> ${a}, ${q} -> ${b} with no event between them`;
      }
    }, { runs: 150 });
  });

  it('answer is independent of event order and range type', () => {
    forAll(`${s.key}: order/type independent`, caseGen(s), (c, r) => {
      const flipped: AffectedRange = {
        ...c.affected,
        ranges: c.affected.ranges.map((rg) => ({ ...rg, type: rg.type === 'SEMVER' ? 'ECOSYSTEM' : 'SEMVER', events: r.shuffle(rg.events) })),
      };
      for (const v of c.probes) {
        if (s.isAffected(v, c.affected) !== s.isAffected(v, flipped)) return `event order / range type changed the answer for ${v}`;
      }
    }, { runs: 80 });
  });
});
