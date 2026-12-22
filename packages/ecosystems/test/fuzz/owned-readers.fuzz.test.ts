/**
 * The readers this package fixes (Cargo, Composer, Bundler, Mix) hold every property strictly: no finding is
 * tolerated. CI runs a small budget; FUZZ_ITERATIONS=2000 (and FUZZ_SEED=<n>) runs a large one locally.
 */
import { describe, expect, it } from 'vitest';
import { seedsFor } from './corpus.js';
import { envNumber, fuzz } from './engine.js';
import { genericScaleInputs, ownedNestingCases, ownedScaleCases, type ScaleCase } from './generators.js';
import { checkCase, type FuzzTarget } from './harness.js';
import { OWNED, fuzzTargets } from './targets.js';

const targets = fuzzTargets().filter((t) => OWNED.has(t.ecosystem));
const verbose = process.env.FUZZ_VERBOSE ? (m: string) => process.stderr.write(`${m}\n`) : undefined;
const local = process.env.FUZZ_ITERATIONS !== undefined;

/** Targets that read this file name (the adapter's own dispatch decides; unrelated readers are skipped). */
const ECO_OF: Record<string, string> = {
  'Cargo.lock': 'cargo', 'Cargo.toml': 'cargo', 'composer.lock': 'composer', 'composer.json': 'composer',
  'Gemfile.lock': 'rubygems', Gemfile: 'rubygems', 'mix.lock': 'hex', 'mix.exs': 'hex',
};
const targetsFor = (path: string): FuzzTarget[] => targets.filter((t) => t.ecosystem === ECO_OF[path.slice(path.lastIndexOf('/') + 1)]);

function expectClean(t: FuzzTarget, c: ScaleCase): void {
  const v = checkCase(t, c.path, c.content, new Map(Object.entries({ [c.path]: c.content, ...(c.siblings ?? {}) })));
  expect(v.map((x) => `${x.signature}: ${x.detail}`), `${t.id} on ${c.name}`).toEqual([]);
}

describe('owned readers: mutation fuzzing (cargo, composer, rubygems, hex)', () => {
  const seeds = seedsFor(targets);

  it('every owned reader entry point has seeds from the fixtures and golden repos', () => {
    const seeded = new Set(seeds.map((s) => s.target.id));
    expect(targets.map((t) => t.id).filter((id) => !seeded.has(id))).toEqual([]);
  });

  for (const t of targets) {
    it(`${t.id} holds every property on mutated seeds`, () => {
      const r = fuzz(seeds.filter((s) => s.target === t), {
        iterations: envNumber('FUZZ_ITERATIONS', 10),
        seed: envNumber('FUZZ_SEED', 67),
        heavyRate: local ? 0.2 : 0.1,
        ...(local ? {} : { maxSeedChars: 24_000, perTargetMs: 800 }),
        minimise: true,
        ...(verbose ? { log: verbose } : {}),
      });
      expect(r.cases).toBeGreaterThan(0);
      expect(r.findings.map((f) => `${f.signature}: ${f.detail} (seed ${f.origin}, ${f.ops.join('+')}, case ${f.caseSeed}) minimised=${JSON.stringify(f.minimised?.slice(0, 200))}`)).toEqual([]);
    });
  }
});

/** Best of two runs, in ms. */
function timeOf(t: FuzzTarget, c: ScaleCase): number {
  const files = new Map(Object.entries({ [c.path]: c.content, ...(c.siblings ?? {}) }));
  let best = Infinity;
  for (let i = 0; i < 3; i++) {
    const t0 = performance.now();
    try { t.run(c.path, c.content, { read: (p) => files.get(p), listDirs: () => [] }); } catch { /* the error is property 1's business */ }
    best = Math.min(best, performance.now() - t0);
  }
  return best;
}

describe('owned readers: scale, nesting and huge values', () => {
  // 10^5 entries locally (FUZZ_ITERATIONS set or FUZZ_SCALE_N); in CI 10^4 plus a growth check, which tells
  // linear from quadratic without paying for 10^5-entry files on every push.
  const n = envNumber('FUZZ_SCALE_N', local ? 100_000 : 10_000);
  const small = ownedScaleCases(Math.floor(n / 4));
  ownedScaleCases(n).forEach((c, i) => {
    it(`${c.name.replace('10^5', n === 100_000 ? '10^5' : String(n))}: holds every property and grows linearly`, () => {
      const ts = targetsFor(c.path);
      expect(ts.length).toBeGreaterThan(0);
      for (const t of ts) {
        expectClean(t, c);
        // Linear: about 4x for 4x the input; quadratic: about 16x. Timings under 100 ms are noise, and so is a
        // quarter-size time under 20 ms (a 10 ms baseline turns one GC pause into a 30x "ratio": CI 2026-11-29).
        // A load spike (CI runs every package in parallel) must not fail the check: keep the best of up to 3 rounds.
        // Real quadratic growth (the defects took 12-1000x) stays above 10 in every round.
        const NOISE_FLOOR_MS = 20;
        let best = { ratio: Infinity, quarter: 0, big: 0 };
        for (let round = 0; round < 3 && best.ratio >= 10; round++) {
          const big = timeOf(t, c);
          const quarter = timeOf(t, small[i]!);
          const ratio = big > 100 ? big / Math.max(quarter, NOISE_FLOOR_MS) : 0;
          if (ratio < best.ratio) best = { ratio, quarter, big };
        }
        expect(best.ratio, `${t.id}: ${Math.round(best.quarter)} ms -> ${Math.round(best.big)} ms`).toBeLessThan(10);
      }
    });
  });
  for (const c of ownedNestingCases()) {
    it(c.name, () => {
      const ts = targetsFor(c.path);
      expect(ts.length).toBeGreaterThan(0);
      for (const t of ts) expectClean(t, c);
    });
  }

  it('a long Packagist name is checked in linear time (no regex backtracking)', () => {
    const name = `${'a'.repeat(5_000)}/${'b-'.repeat(5_000)}!`;
    const c: ScaleCase = { name: 'redos', path: 'composer.lock', content: JSON.stringify({ packages: [{ name, version: '1.0.0' }, { name: 'a/b', version: '1.0.0', require: { [name]: '*' } }] }) };
    for (const t of targetsFor(c.path)) expectClean(t, c);
  });

  it('format-agnostic hostile inputs under every owned file name', () => {
    // CI: the lockfile name of each format; locally every owned file name.
    for (const path of Object.keys(ECO_OF).filter((p) => local || /lock$/.test(p))) {
      for (const g of genericScaleInputs()) for (const t of targetsFor(path)) expectClean(t, { name: g.name, path, content: g.content });
    }
  });
});
