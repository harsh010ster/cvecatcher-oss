import { describe, expect, it } from 'vitest';
import type { AffectedRange, RangeEvent } from '@cvecatcher/contracts';
import { InvalidVersionError, NpmVersionScheme, PypiVersionScheme } from '../src/index.js';

const npm = new NpmVersionScheme();
const eco = (...events: RangeEvent[]): AffectedRange => ({ ranges: [{ type: 'ECOSYSTEM', events }] });

describe('OSV range evaluation', () => {
  const cases: [string, AffectedRange, string, boolean][] = [
    ['introduced only = open-ended', eco({ introduced: '1.0.0' }), '9.9.9', true],
    ['introduced only, below', eco({ introduced: '1.0.0' }), '0.9.9', false],
    ['introduced is inclusive', eco({ introduced: '1.0.0' }, { fixed: '2.0.0' }), '1.0.0', true],
    ['fixed is exclusive', eco({ introduced: '1.0.0' }, { fixed: '2.0.0' }), '2.0.0', false],
    ['last_affected is inclusive', eco({ introduced: '1.0.0' }, { last_affected: '1.5.0' }), '1.5.0', true],
    ['after last_affected', eco({ introduced: '1.0.0' }, { last_affected: '1.5.0' }), '1.5.1', false],
    ['two windows: first', eco({ introduced: '1.0.0' }, { fixed: '1.2.0' }, { introduced: '2.0.0' }, { fixed: '2.3.0' }), '1.1.0', true],
    ['two windows: gap', eco({ introduced: '1.0.0' }, { fixed: '1.2.0' }, { introduced: '2.0.0' }, { fixed: '2.3.0' }), '1.5.0', false],
    ['two windows: second', eco({ introduced: '1.0.0' }, { fixed: '1.2.0' }, { introduced: '2.0.0' }, { fixed: '2.3.0' }), '2.2.9', true],
    ['two windows: after', eco({ introduced: '1.0.0' }, { fixed: '1.2.0' }, { introduced: '2.0.0' }, { fixed: '2.3.0' }), '2.3.0', false],
    ['unsorted events are sorted first', eco({ fixed: '2.3.0' }, { introduced: '2.0.0' }, { fixed: '1.2.0' }, { introduced: '1.0.0' }), '1.5.0', false],
    ['unsorted events, inside', eco({ fixed: '2.3.0' }, { introduced: '2.0.0' }, { fixed: '1.2.0' }, { introduced: '1.0.0' }), '2.1.0', true],
    ['introduced 0', eco({ introduced: '0' }, { fixed: '1.0.0' }), '0.0.1', true],
    ['limit caps an open range', eco({ introduced: '1.0.0' }, { limit: '1.5.0' }), '1.6.0', false],
    ['limit caps, inside', eco({ introduced: '1.0.0' }, { limit: '1.5.0' }), '1.4.0', true],
    ['limit "*"', eco({ introduced: '1.0.0' }, { limit: '*' }), '9.0.0', true],
    ['empty events', eco(), '1.0.0', false],
    ['GIT ranges are ignored', { ranges: [{ type: 'GIT', events: [{ introduced: '0' }, { fixed: 'abc123' }] }] }, '1.0.0', false],
    ['versions list', { ranges: [], versions: ['1.0.0', '1.0.1'] }, '1.0.1', true],
    ['versions list, miss', { ranges: [], versions: ['1.0.0', '1.0.1'] }, '1.0.2', false],
    ['versions list compares by scheme', { ranges: [], versions: ['1.0.0'] }, 'v1.0.0', true],
    ['any range matching suffices', { ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '3.0.0' }] }, { type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '1.0.0' }] }] }, '0.5.0', true],
  ];
  it.each(cases)('%s', (_name, r, v, want) => expect(npm.isAffected(v, r)).toBe(want));

  it('throws InvalidVersionError for an invalid version', () => {
    expect(() => npm.isAffected('not-a-version', eco({ introduced: '0' }))).toThrow(InvalidVersionError);
  });
  it('throws InvalidVersionError for an invalid event', () => {
    expect(() => npm.isAffected('1.0.0', eco({ introduced: '0' }, { fixed: 'deadbeef' }))).toThrow(InvalidVersionError);
  });
  it('ignores unparseable entries in the versions list', () => {
    expect(npm.isAffected('1.0.0', { ranges: [], versions: ['garbage', '1.0.0'] })).toBe(true);
  });
  it('pypi equality in versions list uses PEP 440 equality', () => {
    expect(new PypiVersionScheme().isAffected('1.0.0', { ranges: [], versions: ['1.0'] })).toBe(true);
  });
});
