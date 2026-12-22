/** The Packagist name pattern without nested optional quantifiers accepts exactly what the original did. */
import { describe, expect, it } from 'vitest';
import { Rng } from '../fuzz/prng.js';
import { normalizeComposerName } from '../../src/composer/manifest.js';

const ORIGINAL = /^[a-z0-9]([_.-]?[a-z0-9]+)*\/[a-z0-9](([_.]|-{1,2})?[a-z0-9]+)*$/;

describe('normalizeComposerName', () => {
  it('agrees with the original pattern on 50000 random names', () => {
    const rng = new Rng(67);
    const alphabet = ['a', 'b', '0', '-', '--', '_', '.', '/', 'A', ' ', '!'];
    for (let i = 0; i < 50_000; i++) {
      let s = '';
      for (let n = 1 + rng.int(12); n > 0; n--) s += rng.pick(alphabet);
      const n = s.trim().toLowerCase();
      const expected = !n.includes('/') ? null : ORIGINAL.test(n) ? n : null;
      expect(normalizeComposerName(s), JSON.stringify(s)).toBe(expected);
    }
  });

  it('rejects a long almost-valid name in linear time (the original backtracked exponentially)', () => {
    const t0 = performance.now();
    expect(normalizeComposerName(`${'a'.repeat(50_000)}/${'b-'.repeat(50_000)}!`)).toBeNull();
    expect(performance.now() - t0).toBeLessThan(500);
  });
});
