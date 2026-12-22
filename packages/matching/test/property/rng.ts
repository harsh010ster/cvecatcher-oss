/**
 * A tiny seeded property-testing kit (vendored instead of fast-check: `package.json` is outside this work
 * package; see the PR's contract-change request). Deterministic: the same seed gives the same cases on every machine,
 * so a failure is reproducible from the seed printed in the message. Set `VC_PROPERTY_SEED` to explore other seeds
 * locally and `VC_PROPERTY_RUNS` to scale the number of cases.
 */

/** mulberry32: small, fast, good enough for test-case generation. */
export class Rng {
  private s: number;
  constructor(readonly seed: number) {
    this.s = seed >>> 0;
  }
  /** Uniform float in [0, 1). */
  next(): number {
    this.s = (this.s + 0x6d2b79f5) >>> 0;
    let t = this.s;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  }
  /** Integer in [lo, hi] (inclusive). */
  int(lo: number, hi: number): number {
    return lo + Math.floor(this.next() * (hi - lo + 1));
  }
  bool(p = 0.5): boolean {
    return this.next() < p;
  }
  pick<T>(xs: readonly T[]): T {
    if (xs.length === 0) throw new Error('pick from empty list');
    return xs[this.int(0, xs.length - 1)]!;
  }
  /** Small numbers are much likelier than big ones (versions are mostly 0..20), with the odd huge one. */
  num(): number {
    const r = this.next();
    if (r < 0.35) return this.int(0, 2);
    if (r < 0.8) return this.int(0, 12);
    if (r < 0.97) return this.int(0, 300);
    return this.int(0, 2_000_000_000);
  }
  /** Fisher-Yates on a copy. */
  shuffle<T>(xs: readonly T[]): T[] {
    const a = [...xs];
    for (let i = a.length - 1; i > 0; i--) {
      const j = this.int(0, i);
      [a[i], a[j]] = [a[j]!, a[i]!];
    }
    return a;
  }
  /** Independent child stream (so adding a draw in one generator does not shift every later case). */
  fork(label: string): Rng {
    let h = this.s ^ 0x9e3779b9;
    for (let i = 0; i < label.length; i++) h = Math.imul(h ^ label.charCodeAt(i), 0x01000193) >>> 0;
    return new Rng(h);
  }
}

export type Gen<T> = (r: Rng) => T;

function envInt(name: string, dflt: number): number {
  const v = typeof process !== 'undefined' ? process.env[name] : undefined;
  const n = v === undefined ? NaN : Number(v);
  return Number.isFinite(n) && n > 0 ? Math.floor(n) : dflt;
}

/** Base seed of every property in this suite. Fixed so CI is deterministic. */
export const BASE_SEED = envInt('VC_PROPERTY_SEED', 0x5eed_0068);
/** Multiplier for the number of cases (default 1). */
export const RUNS_SCALE = envInt('VC_PROPERTY_RUNS', 1);

export class PropertyFailure extends Error {}

/**
 * Runs `prop` on `runs` generated cases. `prop` returns `true`/`undefined` for a pass, or a string / `false` for a
 * failure (a thrown error is a failure too). The failure message names the property, the seed and the case, which is
 * all that is needed to replay it.
 */
export function forAll<T>(name: string, gen: Gen<T>, prop: (x: T, r: Rng) => boolean | string | void, opts: { runs?: number; seed?: number } = {}): void {
  const runs = (opts.runs ?? 200) * RUNS_SCALE;
  const root = new Rng(opts.seed ?? BASE_SEED).fork(name);
  for (let i = 0; i < runs; i++) {
    const caseRng = root.fork(String(i));
    const x = gen(caseRng);
    let out: boolean | string | void;
    try {
      out = prop(x, caseRng.fork('prop'));
    } catch (e) {
      out = `threw ${e instanceof Error ? `${e.name}: ${e.message}` : String(e)}`;
    }
    if (out === true || out === undefined) continue;
    const why = typeof out === 'string' ? out : 'returned false';
    throw new PropertyFailure(`property "${name}" failed on case #${i} (seed ${BASE_SEED}): ${why}\n  input: ${JSON.stringify(x)}`);
  }
}

export const sign = (n: number): -1 | 0 | 1 => (n < 0 ? -1 : n > 0 ? 1 : 0);
