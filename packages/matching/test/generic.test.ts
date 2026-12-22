import { describe, expect, it } from 'vitest';
import { GenericVersionScheme } from '../src/index.js';

const s = new GenericVersionScheme();

describe('generic: validity', () => {
  it.each(['1', '1.0', '2.4.49', 'v2.0', '1.1.1k', '8.5p1', '8.5_p1', '1.0-rc1', '10.0.17763.1', '5.7.30-log', '1.0.0+build.1', '2021.1', '7u45'])(
    'valid %j', (v) => expect(s.isValid(v)).toBe(true),
  );
  it.each(['', '*', '-', 'abc', 'v', '1..2', '1.2-', '.1', '1.2 3', '1.2--rc', 'x'.repeat(10), `1.${'1'.repeat(200)}`])(
    'invalid %j', (v) => expect(s.isValid(v)).toBe(false),
  );
  it('does not backtrack catastrophically on long garbage', () => {
    const t = Date.now();
    expect(s.isValid(`1${'a'.repeat(120)}!`)).toBe(false);
    expect(Date.now() - t).toBeLessThan(200);
  });
});

describe('generic: ordering', () => {
  const ordered = [
    '1.0-dev', '1.0-snapshot', '1.0-alpha', '1.0-alpha1', '1.0-alpha2', '1.0-beta', '1.0-beta2', '1.0-rc1', '1.0-rc2', '1.0', '1.0a', '1.0b',
    '1.0-1', '1.0.1', '1.0.1a', '1.0.1k', '1.0.1l', '1.0.2', '1.0.10', '1.1', '1.1.1', '1.1.1a', '1.1.1w', '2.4.49', '2.4.50', '10.0',
  ];
  it('every pair is strictly ordered', () => {
    for (let i = 0; i < ordered.length; i++) {
      for (let j = i + 1; j < ordered.length; j++) {
        const a = ordered[i]!, b = ordered[j]!;
        expect([a, b, Math.sign(s.compare(a, b))]).toEqual([a, b, -1]);
        expect([b, a, Math.sign(s.compare(b, a))]).toEqual([b, a, 1]);
      }
    }
  });
  it.each([['1.0', '1.0.0'], ['v2.0', '2.0'], ['1.0-RC1', '1.0.rc.1'], ['01.2', '1.2'], ['1.1.1K', '1.1.1k']])(
    '%s == %s', (a, b) => expect(s.compare(a, b)).toBe(0),
  );
});

describe('generic: isAffected / satisfies / bumpType', () => {
  it('evaluates ranges', () => {
    const r = { ranges: [{ type: 'ECOSYSTEM' as const, events: [{ introduced: '1.1.1' }, { fixed: '1.1.1l' }] }] };
    expect(s.isAffected('1.1.1k', r)).toBe(true);
    expect(s.isAffected('1.1.1', r)).toBe(true);
    expect(s.isAffected('1.1.1l', r)).toBe(false);
    expect(s.isAffected('1.1.0', r)).toBe(false);
  });
  it.each([
    ['2.4.49', '>=2.4.0, <2.4.50', true], ['2.4.50', '>=2.4.0 <2.4.50', false], ['2.4.50', '<2.4.50 || =2.4.50', true], ['1.0', '*', true],
    ['1.0', '1.0.0', true], ['1.0', '!=1.0', false], ['1.0', '>=bogus', false],
  ] as const)('%s satisfies %j = %s', (v, c, want) => expect(s.satisfies(v, c)).toBe(want));
  it.each([['2.4.49', '2.4.50', 'patch'], ['2.4.49', '2.5', 'minor'], ['2.4.49', '3.0', 'major'], ['1.1.1k', '1.1.1l', 'patch']] as const)(
    '%s -> %s is %s', (a, b, want) => expect(s.bumpType(a, b)).toBe(want),
  );
});
