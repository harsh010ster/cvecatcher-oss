import { describe, expect, it } from 'vitest';
import type { AffectedRange } from '@cvecatcher/contracts';
import { versionSchemeConformance } from '@cvecatcher/contracts/conformance';
import { HexVersionScheme, hexSatisfies, parseHexRequirement } from '../../src/schemes/hex.js';

const s = new HexVersionScheme();
const sign = (n: number) => Math.sign(n);
const semver = (...pairs: [string, string][]): AffectedRange => ({
  ranges: [{ type: 'SEMVER', events: pairs.map(([k, v]) => ({ [k]: v }) as AffectedRange['ranges'][number]['events'][number]) }],
});
const branches = (...ranges: [string, string][]): AffectedRange => ({
  ranges: ranges.map(([introduced, fixed]) => ({ type: 'SEMVER' as const, events: [{ introduced }, { fixed }] })),
});

versionSchemeConformance('hex', () => new HexVersionScheme(), {
  lower: '1.20.3', higher: '1.20.4', patchOf: '1.20.9', minorOf: '1.21.0', majorOf: '2.0.0',
});
versionSchemeConformance('hex (pre-release)', () => new HexVersionScheme(), {
  lower: '1.8.0-rc.0', higher: '1.8.0', patchOf: '1.8.17', minorOf: '1.9.0', majorOf: '2.0.0-rc.0',
});

describe('hex: validity (Elixir Version.parse)', () => {
  it.each(['0.0.0', '1.20.3', '1.0.0-rc.1', '0.1.0-pre', '2.0.0-pre.1', '1.0.0-alpha.0', '1.0.0+build.5', '1.0.0-beta+exp.sha.5114f85', ' 1.2.3 ', '10.20.30'])(
    'valid %j', (v) => expect(s.isValid(v)).toBe(true),
  );
  // "1.0" is invalid in Elixir (only allowed inside a ~> requirement); git deps have no version at all.
  it.each(['', '1', '1.0', '1.2.3.4', 'v1.2.3', '01.2.3', '1.02.3', '1.2.03', '1.2.3-01', '1.2.3-', '1.2.3+', 'a.b.c', '~> 1.0', 'c6a773d1b7a4e5c9ec802ace64b5bb526504c25a'])(
    'invalid %j', (v) => expect(s.isValid(v)).toBe(false),
  );
  it('compare throws on invalid input', () => expect(() => s.compare('1.0', '1.0.0')).toThrow(/invalid hex version/));
});

describe('hex: ordering', () => {
  const gt: [string, string][] = [
    ['0.1.0', '0.1.0-pre'], // cloak's `introduced: 0.1.0-pre`
    ['1.0.0', '1.0.0-rc.1'], ['1.0.0-rc.2', '1.0.0-rc.1'], ['1.0.0-rc.10', '1.0.0-rc.2'],
    ['1.0.0-rc.0', '1.0.0-beta.13'], ['1.0.0-alpha.1', '1.0.0-alpha'], ['1.0.0-alpha.beta', '1.0.0-alpha.1'],
    ['1.0.0-alpha.0', '0.9.9'], ['1.10.0', '1.9.0'], ['1.20.4', '1.20.3'], ['2.0.0-pre.1', '1.99.99'],
  ];
  it.each(gt)('%s > %s', (a, b) => {
    expect(sign(s.compare(a, b))).toBe(1);
    expect(sign(s.compare(b, a))).toBe(-1);
  });
  it('ignores build metadata', () => {
    expect(s.compare('1.0.0+build', '1.0.0')).toBe(0);
    expect(s.compare('1.0.0+a', '1.0.0+b')).toBe(0);
  });
});

describe('hex: OSV ranges from the plausible dogfood (OSV Hex dump, EEF + GHSA records)', () => {
  // EEF-CVE-2026-128361: phoenix with one fixed version per release branch.
  const phoenix = branches(['1.2.0', '1.5.16'], ['1.6.0-rc.0', '1.6.18'], ['1.7.0-rc.0', '1.7.25'], ['1.8.0-rc.0', '1.8.17']);
  it.each([
    ['1.8.9', true], ['1.8.16', true], ['1.8.17', false], ['1.8.0-rc.0', true], ['1.7.25', false], ['1.7.24', true],
    ['1.6.18', false], ['1.5.16', false], ['1.5.15', true], ['1.1.9', false], ['1.9.0', false],
  ])('phoenix multi-branch: %s affected=%s', (v, want) => expect(s.isAffected(v as string, phoenix)).toBe(want));

  it('phoenix 1.8.9 is not affected by an advisory fixed in 1.8.9 (GHSA-63mc-hw7g-86rr)', () => {
    expect(s.isAffected('1.8.9', branches(['1.2.0-rc.0', '1.5.15'], ['1.6.0-rc.0', '1.6.17'], ['1.7.0-rc.0', '1.7.24'], ['1.8.0-rc.0', '1.8.9']))).toBe(false);
  });

  it('cloak: introduced 0.1.0-pre with no fix affects every later release (EEF-CVE-2026-95105)', () => {
    const r = semver(['introduced', '0.1.0-pre']);
    expect(s.isAffected('1.1.4', r)).toBe(true);
    expect(s.isAffected('0.1.0-pre', r)).toBe(true);
    expect(s.isAffected('0.1.0-alpha', r)).toBe(false); // "alpha" < "pre"
  });

  it('cloak: fixed at a pre-release (1.0.0-alpha.0) excludes 1.x (EEF-CVE-2026-94206)', () => {
    const r = semver(['introduced', '0.7.0'], ['fixed', '1.0.0-alpha.0']);
    expect(s.isAffected('1.1.4', r)).toBe(false);
    expect(s.isAffected('0.9.2', r)).toBe(true);
  });

  it('cowlib: introduced at a pre-release and last_affected', () => {
    expect(s.isAffected('2.0.0-pre.1', semver(['introduced', '2.0.0-pre.1'], ['fixed', '2.19.0']))).toBe(true);
    expect(s.isAffected('2.21.0', semver(['introduced', '2.0.0-pre.1'], ['fixed', '2.19.0']))).toBe(false);
    expect(s.isAffected('2.16.1', semver(['introduced', '2.9.0'], ['last_affected', '2.16.1']))).toBe(true);
    expect(s.isAffected('2.21.0', semver(['introduced', '2.9.0'], ['last_affected', '2.16.1']))).toBe(false);
  });

  it('plug: introduced at 1.4.0-rc.0 and a 1.20.x branch', () => {
    const r = branches(['1.4.0-rc.0', '1.16.6'], ['1.17.0', '1.17.4'], ['1.18.0', '1.18.5'], ['1.19.0', '1.19.5'], ['1.20.0', '1.20.3']);
    expect(s.isAffected('1.20.3', r)).toBe(false);
    expect(s.isAffected('1.20.2', r)).toBe(true);
    expect(s.isAffected('1.3.9', r)).toBe(false);
  });

  it('ignores GIT ranges (EEF records carry one per advisory)', () => {
    expect(s.isAffected('1.0.0', { ranges: [{ type: 'GIT', events: [{ introduced: '0' }, { fixed: 'deadbeef' }] }] })).toBe(false);
  });

  it('throws on an invalid range bound instead of guessing', () => {
    expect(() => s.isAffected('1.0.0', semver(['introduced', '0'], ['fixed', '1.0']))).toThrow(/invalid hex version/);
  });
});

describe('hex: requirements (Elixir Version.match?, allow_pre: false)', () => {
  it.each([
    ['2.1.2', '~> 2.1.2', true], ['2.1.9', '~> 2.1.2', true], ['2.2.0', '~> 2.1.2', false], ['2.1.1', '~> 2.1.2', false],
    ['2.9.0', '~> 2.1', true], ['3.0.0', '~> 2.1', false], ['2.0.9', '~> 2.1', false],
    ['3.0.0-rc.0', '~> 2.1', false], ['2.2.0-rc.0', '~> 2.1.2', false],
    ['0.2.9', '~> 0.2.0', true], ['0.3.0', '~> 0.2.0', false], ['0.9.0', '~> 0.2', true],
    ['1.15.2', '>= 1.15.2', true], ['1.15.1', '>= 1.15.2', false],
    ['1.4.0', '~> 1.4 or ~> 2.0', true], ['2.0.1', '~> 1.4 or ~> 2.0', true], ['3.0.0', '~> 1.4 or ~> 2.0', false],
    ['1.5.0', '>= 1.0.0 and < 2.0.0', true], ['2.0.0', '>= 1.0.0 and < 2.0.0', false],
    ['1.2.3', '1.2.3', true], ['1.2.3', '== 1.2.3', true], ['1.2.4', '== 1.2.3', false], ['1.2.4', '!= 1.2.3', true],
    ['1.0.0+build', '== 1.0.0', true],
    ['1.0.0-rc.1', '>= 1.0.0-rc.0', true], ['2.1.4-dev', '~> 2.1.3-dev', true], ['1.0.0-rc.1', '>= 0.9.0', false],
  ])('%s satisfies %j = %s', (v, req, want) => expect(s.satisfies(v as string, req as string)).toBe(want));

  it.each(['', 'git: "https://x"', '~> 1', '>= 1.0', '1.0', 'latest', '~> 1.0 and'])('unparseable requirement %j matches nothing', (req) => {
    expect(hexSatisfies('1.0.0', req)).toBe(false);
  });
  it('rejects invalid versions', () => expect(hexSatisfies('1.0', '~> 1.0')).toBe(false));
  it('parses into OR-ed AND groups', () => expect(parseHexRequirement('~> 1.4 or ~> 2.0')).toHaveLength(2));
});

describe('hex: bump type', () => {
  it.each([
    ['1.8.9', '1.8.17', 'patch'], ['2.5.1', '2.8.0', 'minor'], ['1.20.3', '2.0.0', 'major'],
    ['0.2.4', '0.2.5', 'patch'], ['0.2.4', '0.3.0', 'major'], ['0.0.3', '0.0.4', 'major'],
  ])('%s -> %s is %s', (a, b, want) => expect(s.bumpType(a, b)).toBe(want));
});
