/** The insights key is compared with crypto.timingSafeEqual, against every configured hash. */
import { describe, expect, it, vi } from 'vitest';

const spy = vi.hoisted(() => ({ calls: 0 }));
vi.mock('node:crypto', async (importOriginal) => {
  const real = await importOriginal<typeof import('node:crypto')>();
  return {
    ...real,
    timingSafeEqual: (a: NodeJS.ArrayBufferView, b: NodeJS.ArrayBufferView) => {
      spy.calls++;
      return real.timingSafeEqual(a, b);
    },
  };
});

const { insightsKeyHash, insightsKeyMatches } = await import('../src/auth/insights-key.js');

describe('insights key compare', () => {
  it('uses timingSafeEqual for every hash, also after a match (no early exit)', () => {
    const key = `vcik_${'a'.repeat(43)}`;
    const hashes = [insightsKeyHash(key), insightsKeyHash(`vcik_${'b'.repeat(43)}`)];
    spy.calls = 0;
    expect(insightsKeyMatches(key, hashes)).toBe(true);
    expect(spy.calls).toBe(2);
    spy.calls = 0;
    expect(insightsKeyMatches(`vcik_${'c'.repeat(43)}`, hashes)).toBe(false);
    expect(spy.calls).toBe(2);
  });
});
