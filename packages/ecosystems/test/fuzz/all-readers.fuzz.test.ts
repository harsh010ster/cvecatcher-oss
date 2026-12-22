/**
 * Every other reader (npm, PyPI, NuGet, Maven, Go, SwiftPM, Pub, CRAN, Hackage, OCI) under the same properties.
 * Their defects belong to their Wave 7 owners: a finding whose signature is in known-findings.ts is reported, not
 * failed; any new finding fails. CI budget is small; FUZZ_ITERATIONS=<n> runs n mutations per seed locally.
 */
import { describe, expect, it } from 'vitest';
import { seedsFor } from './corpus.js';
import { envNumber, fuzz } from './engine.js';
import { KNOWN_FINDINGS } from './known-findings.js';
import { OWNED, fuzzTargets } from './targets.js';

const targets = fuzzTargets().filter((t) => !OWNED.has(t.ecosystem));
const local = process.env.FUZZ_ITERATIONS !== undefined;
const verbose = process.env.FUZZ_VERBOSE ? (m: string) => process.stderr.write(`${m}\n`) : undefined;
const known = new Set(KNOWN_FINDINGS.flatMap((k) => [k.signature, ...(k.also ?? [])]));

describe('all other readers: mutation fuzzing', () => {
  const seeds = seedsFor(targets);

  it('every reader entry point has at least one seed', () => {
    const seeded = new Set(seeds.map((s) => s.target.id));
    expect(targets.map((t) => t.id).filter((id) => !seeded.has(id))).toEqual([]);
  });

  it('every known finding names a target that exists and an owner other than WP-67', () => {
    const ids = new Set(targets.map((t) => t.id));
    for (const k of KNOWN_FINDINGS) {
      expect(ids.has(k.signature.split('|')[0]!), k.signature).toBe(true);
      expect(k.owner).not.toBe('WP-67');
    }
  });

  for (const t of targets) {
    it(`${t.id}: no finding beyond the known ones`, () => {
      const r = fuzz(seeds.filter((s) => s.target === t), {
        iterations: envNumber('FUZZ_ITERATIONS', 6),
        seed: envNumber('FUZZ_SEED', 67),
        heavyRate: local ? 0.2 : 0.05,
        ...(local ? {} : { maxSeedChars: 16_000, perTargetMs: 500 }),
        minimise: local,
        ...(verbose ? { log: verbose } : {}),
      });
      const fresh = r.findings.filter((f) => !known.has(f.signature));
      expect(fresh.map((f) => `${f.owner} ${f.signature}: ${f.detail} (seed ${f.origin}, ${f.ops.join('+')}, case ${f.caseSeed})${f.minimised !== undefined ? ` minimised=${JSON.stringify(f.minimised.slice(0, 300))}` : ''}`)).toEqual([]);
    });
  }
});
