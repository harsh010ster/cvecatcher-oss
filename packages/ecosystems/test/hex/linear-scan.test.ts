/** The Mix term reader's linear-time changes agree with the original algorithm (differential tests). */
import { describe, expect, it } from 'vitest';
import { Rng } from '../fuzz/prng.js';
import { MAX_TERM_DEPTH, parseTerm, tokenize, TermSyntaxError } from '../../src/hex/terms.js';
import { parseMixExs } from '../../src/hex/manifest.js';

const random = (rng: Rng, alphabet: readonly string[], max: number) => {
  let s = '';
  for (let n = rng.int(max); n > 0; n--) s += rng.pick(alphabet);
  return s;
};

describe('tokenize: memoised unterminated strings', () => {
  it('gives the same tokens as rescanning every quote, on 20000 random inputs', () => {
    const rng = new Rng(67);
    const alphabet = ['"', '"', '\\', '#{', '}', 'a', ' ', '\n', ':', ':"', '#', '[', ']', ','];
    for (let i = 0; i < 20_000; i++) {
      const src = random(rng, alphabet, 24);
      let slow: unknown, fast: unknown;
      try { slow = tokenize(src, { memo: false }); } catch (e) { slow = (e as Error).message; }
      try { fast = tokenize(src); } catch (e) { fast = (e as Error).message; }
      expect(fast, JSON.stringify(src)).toEqual(slow);
    }
  });

  it('tokenizes 10^5 unterminated quotes in linear time', () => {
    // `"\"\"\...`: every quote starts a string whose escaped quotes run to the end of the input.
    // Ratio, not an absolute budget (lesson 7; 5,063 ms vs a 5,000 ms bound under the full parallel run): 10x the input
    // must cost about 10x, never the ~100x of the quadratic bug (30-72 s before the fix).
    // Paired rounds (Wave 16 verify: small and large measured apart gave 39 ms vs 3,022 ms under load, 77x): each round
    // times both sizes back to back, so both see the same load; the best round's ratio counts.
    const time = (n: number) => { const t0 = performance.now(); tokenize('"\\'.repeat(n)); return performance.now() - t0; };
    let best = Infinity;
    for (let i = 0; i < 5; i++) {
      const small = time(10_000);
      const large = time(100_000);
      best = Math.min(best, large / Math.max(small, 1));
    }
    expect(best).toBeLessThan(30);
  });
});

describe('nesting limit', () => {
  it(`reads ${MAX_TERM_DEPTH} levels and rejects deeper input with a TermSyntaxError`, () => {
    expect(parseTerm(`${'['.repeat(MAX_TERM_DEPTH)}${']'.repeat(MAX_TERM_DEPTH)}`).t).toBe('list');
    expect(() => parseTerm('['.repeat(100_000))).toThrow(TermSyntaxError);
  });
});

describe('parseMixExs: one tokenization for every deps list', () => {
  it('reads a deps list after an unterminated atom string and inside odd positions as before', () => {
    expect(parseMixExs('mix.exs', 'x = :"oops\ndefp deps do\n  [{:a, "~> 1.0"}]\nend\n').map((d) => d.app)).toEqual(['a']);
    expect(parseMixExs('mix.exs', '# deps: [{:c, "1"}]\ndefp deps, do: [{:b, "~> 1.0"}]\n').map((d) => d.app)).toEqual(['b', 'c']);
  });

  it('reads 10^4 deps: keys in linear time', () => {
    const src = `def project, do: [${Array.from({ length: 10_000 }, (_, i) => `deps: [{:d${i}, "~> 1.0"}]`).join(', ')}]`;
    const t0 = performance.now();
    expect(parseMixExs('mix.exs', src).length).toBe(64);
    expect(performance.now() - t0).toBeLessThan(5_000); // was 30-72 s before the fix; 5 s absorbs parallel CI load
  });
});
