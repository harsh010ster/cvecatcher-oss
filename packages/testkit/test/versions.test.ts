import { describe, expect, it } from 'vitest';
import { LenientVersionScheme } from '../src/index.js';

const s = new LenientVersionScheme('maven');

describe('LenientVersionScheme', () => {
  it.each([
    ['2.0-beta9', '2.0', -1], ['2.0-beta9', '2.0-rc1', -1], ['2.4', '2.4.0', 0], ['2.14.1', '2.15.0', -1],
    ['v0.3.7', '0.3.8', -1], ['1.0.0.rc.1', '1.0.0', -1], ['2.10', '2.9', 1], ['1.2.1.2-jre17', '1.2.1.2', -1], ['5.0.Final', '5.0', 0],
  ])('compare(%s, %s) = %i', (a, b, want) => {
    expect(s.compare(a, b)).toBe(want);
    expect(s.compare(b, a)).toBe(-want || 0);
  });

  it('evaluates OSV ranges including qualifiers, last_affected and open ranges', () => {
    const log4j = { ranges: [{ type: 'ECOSYSTEM' as const, events: [{ introduced: '2.13.0' }, { fixed: '2.15.0' }] }, { type: 'ECOSYSTEM' as const, events: [{ introduced: '2.0-beta9' }, { fixed: '2.3.1' }] }] };
    expect(s.isAffected('2.14.1', log4j)).toBe(true);
    expect(s.isAffected('2.0-rc1', log4j)).toBe(true);
    expect(s.isAffected('2.15.0', log4j)).toBe(false);
    expect(s.isAffected('2.12.1', log4j)).toBe(false);
    expect(s.isAffected('4.5.0', { ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }, { last_affected: '4.5.0' }] }] })).toBe(true);
    expect(s.isAffected('9.9.9', { ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }] }] })).toBe(true);
    expect(s.isAffected('1.0.0', { ranges: [], versions: ['1.0.0'] })).toBe(true);
  });

  it('checks manifest constraints', () => {
    expect(s.satisfies('4.17.21', '^4.17.20')).toBe(true);
    expect(s.satisfies('5.0.0', '^4.17.20')).toBe(false);
    expect(s.satisfies('0.3.9', '^0.3.7')).toBe(true);
    expect(s.satisfies('0.4.0', '^0.3.7')).toBe(false);
    expect(s.satisfies('1.2.9', '~1.2.3')).toBe(true);
    expect(s.satisfies('2.31.0', '==2.25.0')).toBe(false);
    expect(s.satisfies('2.26.0', '>=2.25,<3')).toBe(true);
    expect(s.satisfies('2.26.0', '>=2.25 <2.26')).toBe(false);
    expect(s.satisfies('1.0.0', '*')).toBe(true);
    expect(s.bumpType('2.25.0', '2.31.0')).toBe('minor');
    expect(s.bumpType('4.17.20', '4.17.21')).toBe('patch');
    expect(s.isValid('not a version')).toBe(false);
    expect(() => s.compare('x', '1')).toThrow(/invalid version/);
  });
});
