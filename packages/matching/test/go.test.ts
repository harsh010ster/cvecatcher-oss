import { describe, expect, it } from 'vitest';
import { GoVersionScheme, isGoPseudoVersion } from '../src/index.js';

const s = new GoVersionScheme();

describe('go: validity', () => {
  it.each(['v1.2.3', '1.2.3', 'v0.0.0-20191109021931-daa7c04131f5', 'v2.0.0+incompatible', 'v1', 'v1.2', 'v1.2.3-pre.1+meta', '0'])(
    'valid %j', (v) => expect(s.isValid(v)).toBe(true),
  );
  it.each(['', 'v', 'v1.2.3.4', 'v01.2.3', 'latest', 'master', 'daa7c04131f5', 'v1.2-pre', 'vv1.2.3', 'v1.2.3-'])(
    'invalid %j', (v) => expect(s.isValid(v)).toBe(false),
  );
});

describe('go: ordering', () => {
  it.each([
    ['v1.0.0-alpha', 'v1.0.0-alpha.1'], ['v1.0.0-rc.1', 'v1.0.0'], ['v1.2.3', 'v1.10.0'],
    ['v0.0.0-20190101000000-abcdefabcdef', 'v0.0.0-20200101000000-abcdefabcdef'], ['v0.0.0-20200101000000-abcdefabcdef', 'v0.1.0'],
    ['v1.2.3', 'v1.2.4-0.20191109021931-daa7c04131f5'], ['v1.2.4-0.20191109021931-daa7c04131f5', 'v1.2.4'],
    ['v1.2.4-pre', 'v1.2.4-pre.0.20191109021931-daa7c04131f5'], ['v1.9.9', 'v2.0.0+incompatible'], ['v2.0.0+incompatible', 'v2.0.1'],
    ['1.2.3', 'v1.2.4'], ['v1', 'v1.0.1'], ['v1.2', 'v1.2.1'],
  ])('%s < %s', (a, b) => {
    expect(Math.sign(s.compare(a, b))).toBe(-1);
    expect(Math.sign(s.compare(b, a))).toBe(1);
  });
  it.each([['v2.0.0+incompatible', 'v2.0.0'], ['1.2.3', 'v1.2.3'], ['v1', 'v1.0.0'], ['v1.2', 'v1.2.0'], ['v1.0.0+a', 'v1.0.0+b']])(
    '%s == %s', (a, b) => expect(s.compare(a, b)).toBe(0),
  );
});

describe('go: pseudo-versions', () => {
  it.each([
    ['v0.0.0-20191109021931-daa7c04131f5', true], ['v1.2.4-0.20191109021931-daa7c04131f5', true],
    ['v1.2.4-pre.0.20191109021931-daa7c04131f5', true], ['v2.0.1-0.20191109021931-daa7c04131f5+incompatible', true],
    ['v1.2.3', false], ['v1.2.3-pre', false], ['v0.0.0-2019110902193-daa7c04131f5', false],
  ] as const)('%s pseudo=%s', (v, want) => expect(isGoPseudoVersion(v)).toBe(want));
});

describe('go: isAffected (OSV ranges omit the v prefix)', () => {
  const r = { ranges: [{ type: 'SEMVER' as const, events: [{ introduced: '0' }, { fixed: '0.17.0' }] }] };
  it.each([
    ['v0.16.0', true], ['v0.17.0', false], ['0.16.0', true], ['v0.0.0-20220101000000-abcdefabcdef', true], ['v0.17.1-0.20230101000000-abcdefabcdef', false],
    ['v0.17.0-rc.1', true], ['v1.0.0', false],
  ] as const)('%s affected=%s', (v, want) => expect(s.isAffected(v, r)).toBe(want));
});

describe('go: satisfies (go.mod minimum-version semantics)', () => {
  it.each([
    ['v1.5.0', 'v1.2.3', true], ['v1.2.3', 'v1.2.3', true], ['v1.2.2', 'v1.2.3', false], ['v2.0.0', 'v1.2.3', false], ['v2.1.0', 'v2.0.0', true],
    ['v3.0.0', 'v2.0.0', false], ['v2.1.0+incompatible', 'v1.2.0', true], ['v1.2.0', 'v0.9.0', true], ['v0.0.0-20220101000000-abcdefabcdef', 'v0.0.0-20210101000000-abcdefabcdef', true],
    ['v1.3.0', '>=v1.2.0, <v1.5.0', true], ['v1.5.0', '>=v1.2.0, <v1.5.0', false], ['v1.5.0', '>= 1.2.0 < 1.5.0 || 1.5.0', true],
    ['v1.0.0', '*', true], ['v1.0.0', '', true], ['v1.0.0', 'latest', false], ['bogus', 'v1.0.0', false],
  ] as const)('%s satisfies %j = %s', (v, c, want) => expect(s.satisfies(v, c)).toBe(want));
});

describe('go: bumpType', () => {
  it.each([
    ['v1.2.3', 'v1.2.4', 'patch'], ['v1.2.3', 'v1.3.0', 'minor'], ['v1.2.3', 'v2.0.0', 'major'], ['v0.3.0', 'v0.4.0', 'major'],
    ['v1.2.3', 'v1.2.4-0.20191109021931-daa7c04131f5', 'patch'],
  ] as const)('%s -> %s is %s', (a, b, want) => expect(s.bumpType(a, b)).toBe(want));
});
