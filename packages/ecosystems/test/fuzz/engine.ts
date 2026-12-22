/** The fuzz loop: seeds x mutations, deduplicated by violation signature, minimised on request. */
import { checkCase, minimise, type Violation } from './harness.js';
import { mutate } from './mutators.js';
import { Rng, hash32 } from './prng.js';
import type { Seed } from './corpus.js';

export interface Finding {
  signature: string;
  target: string;
  owner: string;
  kind: Violation['kind'];
  detail: string;
  origin: string;
  path: string;
  ops: string[];
  /** Reproduce: same FUZZ_SEED, this case number for this seed. */
  caseSeed: number;
  input: string;
  /** Set when the case mutated a sibling file (composer.json, mix.exs, package.json) instead of the file itself. */
  sibling?: { path: string; content: string };
  minimised?: string;
}

export interface FuzzOptions {
  /** Mutations per seed. */
  iterations: number;
  /** Master seed (FUZZ_SEED). */
  seed: number;
  /** Share of cases that start with a heavy mutation (10^5 entries, 1 MB strings, deep nesting). */
  heavyRate: number;
  /** Seeds larger than this are cut to their first `maxSeedChars` (at a line break); keeps CI fast. */
  maxSeedChars?: number;
  minimise?: boolean;
  /** Stop mutating a target after this much wall time (ms); the CI budget guard. */
  perTargetMs?: number;
  /** Progress callback (new target, new finding); FUZZ_VERBOSE=1 in the suites prints these. */
  log?: (msg: string) => void;
}

export const envNumber = (name: string, dflt: number): number => {
  const v = Number(process.env[name]);
  return Number.isFinite(v) && v > 0 ? v : dflt;
};

function cut(s: string, max: number | undefined): string {
  if (!max || s.length <= max) return s;
  const nl = s.lastIndexOf('\n', max);
  return s.slice(0, nl > 0 ? nl + 1 : max);
}

/** Runs the fuzzer over `seeds`; returns one finding per distinct signature (the first case that hit it). */
export function fuzz(seeds: readonly Seed[], o: FuzzOptions): { findings: Finding[]; cases: number } {
  const found = new Map<string, Finding>();
  let cases = 0;
  const started = new Map<string, number>();
  const ran = new Map<string, number>();
  for (const s of seeds) {
    const t = s.target;
    if (!started.has(t.id)) o.log?.(`target ${t.id}`);
    const t0 = started.get(t.id) ?? performance.now();
    started.set(t.id, t0);
    const seedText = cut(s.content, o.maxSeedChars);
    // The unmutated seed must hold the properties too.
    const inputs: { input: string; ops: string[]; caseSeed: number }[] = [{ input: seedText, ops: [], caseSeed: 0 }];
    for (let i = 1; i <= o.iterations; i++) {
      const caseSeed = hash32(`${o.seed}|${t.id}|${s.origin}|${i}`);
      inputs.push({ ...mutate(new Rng(caseSeed), seedText, o.heavyRate), caseSeed });
    }
    for (const c of inputs) {
      // The time box never stops a target before its first case (input generation alone can use it up on a slow runner).
      if (o.perTargetMs && (ran.get(t.id) ?? 0) > 0 && performance.now() - t0 > o.perTargetMs) break;
      ran.set(t.id, (ran.get(t.id) ?? 0) + 1);
      // Mutate the sibling manifest instead of the file itself in a quarter of the cases (workspace globs, mix.exs).
      let siblings = s.siblings;
      const path = s.path;
      let content = c.input;
      let sibling: Finding['sibling'];
      const others = [...s.siblings.keys()].filter((k) => k !== s.path);
      if (c.caseSeed && others.length && c.caseSeed % 4 === 0) {
        const rng = new Rng(c.caseSeed ^ 0x9e3779b9);
        const k = rng.pick(others);
        const mutated = new Map(s.siblings);
        mutated.set(k, mutate(rng, cut(s.siblings.get(k)!, o.maxSeedChars), o.heavyRate).input);
        siblings = mutated;
        content = seedText;
        sibling = { path: k, content: siblings.get(k)! };
      }
      cases++;
      if (process.env.FUZZ_TRACE) o.log?.(`    case ${s.origin} #${c.caseSeed} ${c.ops.join('+')}${sibling ? ` (sibling ${sibling.path})` : ''} ${content.length} chars`);
      for (const v of checkCase(t, path, content, siblings)) {
        if (found.has(v.signature)) continue;
        o.log?.(`  ${v.signature} :: ${v.detail} :: ${s.origin} ${c.ops.join('+')}`);
        found.set(v.signature, {
          signature: v.signature, target: t.id, owner: t.owner, kind: v.kind, detail: v.detail, origin: s.origin, path,
          ops: c.ops, caseSeed: c.caseSeed, input: content, ...(sibling ? { sibling } : {}),
          ...(o.minimise && v.kind !== 'slow' && !sibling ? { minimised: minimise(t, path, content, siblings, v.signature) } : {}),
        });
      }
    }
  }
  return { findings: [...found.values()].sort((a, b) => (a.signature < b.signature ? -1 : 1)), cases };
}
