/**
 * Algebraic laws every registered VersionScheme must satisfy, checked on generated input.
 *
 *  - parse is total: `isValid` never throws, on anything; `compare` on an invalid input throws InvalidVersionError
 *    (never a TypeError, RangeError or a silent number);
 *  - `compare` is a total preorder on valid versions: reflexive, antisymmetric up to equivalence (sign(a,b) =
 *    -sign(b,a)), transitive (including through equivalence classes);
 *  - equivalence is consistent: spellings the ecosystem defines as equal compare 0, and equal versions are
 *    interchangeable against every third version;
 *  - sorting is deterministic and stable: any permutation sorts to the same order of equivalence classes, and the
 *    same input gives byte-identical output.
 *
 * Pools mix realistic versions, near-miss mutations that happen to be valid and arbitrary strings that happen to be
 * valid, because the edge cases of a parser are exactly what a hand-written generator does not produce.
 */
import { describe, expect, it } from 'vitest';
import type { Ecosystem, VersionScheme } from '@cvecatcher/contracts';
import { InvalidVersionError, createSchemeRegistry, memoizeScheme } from '../../src/index.js';
import { EQUIVALENT, REALISTIC, arbitraryString, mutate } from './generators.js';
import { forAll, sign, type Gen, type Rng } from './rng.js';

const schemes = createSchemeRegistry({ genericFallback: true }).list().sort((a, b) => (a.key < b.key ? -1 : 1));

/**
 * Maven's ComparableVersion is NOT transitive on arbitrary strings: our port agrees with Maven 3.9.11 on every recorded
 * pair (reference/maven.json and the pinned triples in reference.test.ts), and Maven itself orders
 * "1.0-a1-beta-RC" > "1.ga.1" although "1.0-a1-beta-RC" < "1" < "1.ga.1". Fidelity to Maven wins over the algebra
 * (a "fixed" order would disagree with what Maven resolves), so the order laws are checked on Maven's conventional
 * shape N(.N)*[-qualifier[N]][-SNAPSHOT], where it is a total preorder; the other laws run on everything. Shapes that
 * already break transitivity in Maven: "1.0.cr-2" / "1.jre4" / "1.0", "1.M.100-SNAPSHOT" / "1-b2" / "1",
 * "1.RELEASE.10", "7.ga.2" (a qualifier after "." followed by more components).
 */
const MAVEN_CONVENTIONAL = /^\d+(\.\d+)*(-(alpha|beta|milestone|rc|cr|a|b|m|sp|jre|android|incubating|redhat)\d*(-snapshot)?|-(ga|final|release)|-snapshot)?$/i;
const ORDER_DOMAIN: Partial<Record<Ecosystem, (v: string) => boolean>> = { maven: (v) => MAVEN_CONVENTIONAL.test(v) };

function orderPoolGen(s: VersionScheme, size: number): Gen<string[]> {
  const inDomain = ORDER_DOMAIN[s.ecosystem];
  if (!inDomain) return poolGen(s, size);
  const base = poolGen(s, size * 6);
  return (r) => base(r).filter(inDomain).slice(0, size);
}

function poolGen(s: VersionScheme, size: number): Gen<string[]> {
  const real = REALISTIC[s.ecosystem]!;
  const near = mutate(real);
  return (r: Rng) => {
    const out: string[] = [];
    let guard = 0;
    while (out.length < size && guard++ < size * 40) {
      const k = r.next();
      const v = k < 0.7 ? real(r) : k < 0.95 ? near(r) : arbitraryString(r);
      if (s.isValid(v)) out.push(v);
      if (k < 0.7 && r.bool(0.15)) {
        // equivalent spellings make the equivalence classes non-trivial
        for (const f of EQUIVALENT[s.ecosystem] ?? []) {
          const e = f(v, r);
          if (e !== null && s.isValid(e) && r.bool(0.5)) out.push(e);
        }
      }
    }
    return out;
  };
}

const cmp = (s: VersionScheme) => (a: string, b: string) => sign(s.compare(a, b));
const show = (a: string, b: string, c: number) => `${JSON.stringify(a)} ${c < 0 ? '<' : c > 0 ? '>' : '='} ${JSON.stringify(b)}`;

describe.each(schemes.map((s) => [s.key, s] as const))('%s: VersionScheme laws', (_key: Ecosystem, s: VersionScheme) => {
  it('has a realistic generator whose output is valid', () => {
    expect(REALISTIC[s.ecosystem], `no generator for ${s.ecosystem}`).toBeTypeOf('function');
    forAll(`${s.key}: realistic is valid`, REALISTIC[s.ecosystem]!, (v) => s.isValid(v) || `invalid: ${v}`, { runs: 500 });
  });

  it('isValid never throws; compare throws InvalidVersionError (only) for invalid input', () => {
    const real = REALISTIC[s.ecosystem]!;
    const anything: Gen<string> = (r) => (r.bool(0.5) ? arbitraryString(r) : mutate(real)(r));
    forAll(`${s.key}: parse is total`, anything, (x, r) => {
      const ok = s.isValid(x);
      if (typeof ok !== 'boolean') return `isValid returned ${typeof ok}`;
      let y = real(r);
      while (!s.isValid(y)) y = real(r);
      for (const [a, b] of [[x, y], [y, x], [x, x]] as const) {
        try {
          const c = s.compare(a, b);
          if (!ok) return `compare accepted invalid ${JSON.stringify(x)} (returned ${c})`;
          if (!Number.isFinite(c)) return `compare returned ${c}`;
        } catch (e) {
          if (!(e instanceof InvalidVersionError)) return `compare threw ${e instanceof Error ? e.name : typeof e}: ${String(e)}`;
          if (ok) return `compare threw for valid ${JSON.stringify(x)}`;
        }
      }
      return true;
    }, { runs: 1500 });
  });

  it('compare is reflexive and antisymmetric', () => {
    const c = cmp(s);
    forAll(`${s.key}: reflexive+antisymmetric`, poolGen(s, 24), (pool) => {
      for (const a of pool) {
        if (c(a, a) !== 0) return `not reflexive: ${show(a, a, c(a, a))}`;
        for (const b of pool) {
          const ab = c(a, b), ba = c(b, a);
          if (ab !== -ba) return `not antisymmetric: ${show(a, b, ab)} but ${show(b, a, ba)}`;
        }
      }
    }, { runs: 60 });
  });

  it('compare is transitive (sorted pools are pairwise ordered; triples)', () => {
    const c = cmp(s);
    forAll(`${s.key}: transitive`, orderPoolGen(s, 30), (pool, r) => {
      const sorted = [...pool].sort(c);
      for (let i = 0; i < sorted.length; i++) {
        for (let j = i + 1; j < sorted.length; j++) {
          const x = c(sorted[i]!, sorted[j]!);
          if (x > 0) return `not transitive: after sorting, ${show(sorted[i]!, sorted[j]!, x)} at positions ${i} < ${j}`;
        }
      }
      for (let k = 0; k < 200 && pool.length > 0; k++) {
        const a = r.pick(pool), b = r.pick(pool), d = r.pick(pool);
        if (c(a, b) <= 0 && c(b, d) <= 0 && c(a, d) > 0) return `not transitive: ${show(a, b, c(a, b))}, ${show(b, d, c(b, d))}, ${show(a, d, c(a, d))}`;
      }
    }, { runs: 60 });
  });

  it('equivalent spellings compare 0 and are interchangeable against every other version', () => {
    const c = cmp(s);
    const rewrites = EQUIVALENT[s.ecosystem] ?? [];
    forAll(`${s.key}: equivalence`, poolGen(s, 20), (pool, r) => {
      for (const a of pool) {
        for (const f of rewrites) {
          const e = f(a, r);
          if (e === null || !s.isValid(e)) continue;
          if (c(a, e) !== 0) return `equivalent spellings differ: ${show(a, e, c(a, e))}`;
        }
      }
      // substitutability: a ~ b => sign(a, x) = sign(b, x) for all x
      for (const a of pool) {
        for (const b of pool) {
          if (a === b || c(a, b) !== 0) continue;
          for (const x of pool) if (c(a, x) !== c(b, x)) return `${show(a, b, 0)} but ${show(a, x, c(a, x))} and ${show(b, x, c(b, x))}`;
        }
      }
    }, { runs: 60 });
  });

  it('sorting is deterministic and stable', () => {
    const c = cmp(s);
    forAll(`${s.key}: sort`, orderPoolGen(s, 30), (pool, r) => {
      const once = [...pool].sort(c);
      const twice = [...pool].sort(c);
      if (JSON.stringify(once) !== JSON.stringify(twice)) return 'same input sorted twice differs';
      // stability: equal elements keep their input order
      const byIndex = pool.map((v, i) => [v, i] as const).sort((x, y) => c(x[0], y[0]));
      for (let i = 1; i < byIndex.length; i++) {
        const [pv, pi] = byIndex[i - 1]!, [v, vi] = byIndex[i]!;
        if (c(pv, v) === 0 && pi > vi) return `not stable at ${i}: ${pv}@${pi} before ${v}@${vi}`;
      }
      // permutation invariance up to equivalence classes
      const other = r.shuffle(pool).sort(c);
      for (let i = 0; i < once.length; i++) if (c(once[i]!, other[i]!) !== 0) return `permutation changed the order at ${i}: ${once[i]} vs ${other[i]}`;
      // compare itself is deterministic and memoization does not change it
      const m = memoizeScheme(s);
      for (let i = 0; i + 1 < pool.length; i++) {
        const a = pool[i]!, b = pool[i + 1]!;
        if (s.compare(a, b) !== s.compare(a, b) || sign(m.compare(a, b)) !== c(a, b)) return `compare not deterministic for ${a}, ${b}`;
      }
    }, { runs: 40 });
  });
});
