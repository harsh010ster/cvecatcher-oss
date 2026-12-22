import { describe, expect, it } from 'vitest';
import { formatPep440, parsePep440, PypiVersionScheme } from '../src/index.js';

const s = new PypiVersionScheme();

describe('pypi: validity and normalization (PEP 440)', () => {
  it.each([
    ['1.0', '1.0'], ['v1.0', '1.0'], ['1!2.0', '1!2.0'], ['0!1.0', '1.0'], ['1.0a1', '1.0a1'], ['1.0alpha1', '1.0a1'], ['1.0-alpha-1', '1.0a1'],
    ['1.0.alpha.1', '1.0a1'], ['1.0a', '1.0a0'], ['1.0b2', '1.0b2'], ['1.0beta2', '1.0b2'], ['1.0c1', '1.0rc1'], ['1.0pre1', '1.0rc1'],
    ['1.0preview1', '1.0rc1'], ['1.0RC1', '1.0rc1'], ['1.0-1', '1.0.post1'], ['1.0post1', '1.0.post1'], ['1.0-r1', '1.0.post1'],
    ['1.0.rev1', '1.0.post1'], ['1.0.post', '1.0.post0'], ['1.0.dev', '1.0.dev0'], ['1.0-dev-3', '1.0.dev3'], ['1.0a1.post2.dev3', '1.0a1.post2.dev3'],
    ['1.0+ubuntu-1', '1.0+ubuntu.1'], ['1.0+UBUNTU_1', '1.0+ubuntu.1'], [' 1.0 ', '1.0'], ['2012.10', '2012.10'], ['00.01', '0.1'],
  ])('%j normalizes to %j', (input, norm) => {
    const p = parsePep440(input);
    expect(p).not.toBeNull();
    expect(formatPep440(p!)).toBe(norm);
  });
  it.each(['', 'french toast', '1.0.0-', '1.0+', '1.0+_foo', '1.0+a+b', '1.0.dev.post1', '1.0a1a1', 'a1.0', '1..0', '1.0-dev-1-', '*', '1.*'])(
    'invalid %j', (v) => expect(s.isValid(v)).toBe(false),
  );
});

describe('pypi: ordering (packaging test vectors)', () => {
  const ordered = [
    '1.0.dev456', '1.0a1', '1.0a2.dev456', '1.0a12.dev456', '1.0a12', '1.0b1.dev456', '1.0b2', '1.0b2.post345.dev456', '1.0b2.post345',
    '1.0b2-346', '1.0c1.dev456', '1.0c1', '1.0rc2', '1.0c3', '1.0', '1.0.post456.dev34', '1.0.post456', '1.1.dev1', '1.2+123abc',
    '1.2+123abc456', '1.2+abc', '1.2+abc123', '1.2+abc123def', '1.2+1234.abc', '1.2+123456', '1.2.r32+123456', '1.2.rev33+123456',
    '1!1.0.dev456', '1!1.0a1', '1!1.0a2.dev456', '1!1.0a12.dev456', '1!1.0a12', '1!1.0b1.dev456', '1!1.0b2', '1!1.0b2.post345.dev456',
    '1!1.0b2.post345', '1!1.0b2-346', '1!1.0c1.dev456', '1!1.0c1', '1!1.0rc2', '1!1.0c3', '1!1.0', '1!1.0.post456.dev34', '1!1.0.post456',
    '1!1.1.dev1', '1!1.2+123abc', '1!1.2+123abc456', '1!1.2+abc', '1!1.2+abc123', '1!1.2+abc123def', '1!1.2+1234.abc', '1!1.2+123456',
    '1!1.2.r32+123456', '1!1.2.rev33+123456',
  ];
  it('every adjacent pair is strictly increasing', () => {
    for (let i = 0; i + 1 < ordered.length; i++) {
      const a = ordered[i]!, b = ordered[i + 1]!;
      expect([a, b, Math.sign(s.compare(a, b))]).toEqual([a, b, -1]);
      expect([b, a, Math.sign(s.compare(b, a))]).toEqual([b, a, 1]);
    }
  });
  it('sorting a reversed list restores the order', () => {
    expect([...ordered].reverse().sort((a, b) => s.compare(a, b))).toEqual(ordered);
  });
  it.each([
    ['1.0', '1.0.0'], ['1.0', '1.0.0.0'], ['1.0rc1', '1.0c1'], ['1.0RC1', '1.0-rc-1'], ['1.0-1', '1.0.post1'], ['1.0.dev', '1.0.dev0'],
    ['v1.0', '1.0'], ['0!1.0', '1.0'], ['1.0+ubuntu-1', '1.0+ubuntu.1'], ['1.0+local.007', '1.0+local.7'],
  ])('%s == %s', (a, b) => expect(s.compare(a, b)).toBe(0));
  it.each([['1.0', '1.0+local'], ['1!0.1', '1!0.1.post1'], ['0.9', '1!0.1'], ['1.9', '1.10'], ['2.0.0.0.1', '2.0.1']])(
    '%s < %s', (a, b) => expect(Math.sign(s.compare(a, b))).toBe(-1),
  );
});

describe('pypi: satisfies (PEP 440 specifiers)', () => {
  const contained: [string, string][] = [
    ['2.0', '==2'], ['2.0', '==2.0'], ['2.0', '==2.0.0'], ['2.0+deadbeef', '==2'], ['2.0+deadbeef', '==2.0'], ['2.0+deadbeef', '==2.0+deadbeef'],
    ['2.0+deadbeef.0', '==2.0.0+deadbeef.00'], ['2.1', '==2.*'], ['2.1', '==2.1.*'], ['2.0', '==2.0.*'], ['2.0.0', '==2.0.*'], ['2.1.0+local', '==2.*'],
    ['2.1', '!=2'], ['2.1', '!=2.0'], ['2.0.1', '!=2'], ['2.0.1', '!=2.0'], ['2.0.1', '!=2.0.0'], ['2.0', '!=2.0+deadbeef'], ['2.0', '!=3.*'],
    ['2.1', '!=2.0.*'], ['2.0', '<=2'], ['2.0', '<=2.0'], ['2.0', '<=2.0.0'], ['2.0+local', '<=2.0'], ['2.0', '>=2'], ['2.1', '>=2'],
    ['2.0+local', '>=2.0'], ['1.0', '<2'], ['1.9.9', '<2'], ['3', '>2'], ['2.1', '>2.0'], ['2.0.1', '>2'], ['2.1.post1', '>2'], ['2.1+local.version', '>2'],
    ['2.0.post2', '>2.0.post1'], ['2.2', '~=2.2'], ['2.3', '~=2.2'], ['2.9.9', '~=2.2'], ['2.2.1', '~=2.2.0'], ['2.2.9', '~=2.2.0'],
    ['2.2.post3', '~=2.2'], ['1!2.3', '~=1!2.2'], ['1.0', '===1.0'], ['1.0.0', '===1.0.0'],
    // explicitly requested pre-releases
    ['2.0.dev1', '>=2.0.dev0'], ['1.0a1', '>=1.0a1'], ['1.0rc1', '>=1.0rc1,<2'], ['2.0a1', '==2.0a1'], ['1.0a1', '<2.0a2'], ['2.0b1', '~=2.0b1'],
    // compound sets, PEP 508 decorations
    ['2.31.0', '>=2.25,<3'], ['2.31.0', '>=2.25, <3, !=2.30.*'], ['2.31.0', 'requests>=2.25,<3'], ['2.31.0', 'requests[socks] >=2.25,<3; python_version >= "3.8"'],
    ['2.31.0', '(>=2.25,<3)'], ['1.0', ''], ['1.0', '*'],
    // Poetry extensions
    ['1.5.0', '^1.2'], ['0.2.5', '^0.2.3'], ['0.0.3', '^0.0.3'], ['1.2.9', '~1.2.3'], ['1.2.3', '1.2.3'], ['2.5', '>=2.0 <3.0'], ['3.1', '^2.0 || ^3.0'],
    ['3.1', '^2.0 | ^3.0'], ['1.2.7', '1.2.*'],
  ];
  it.each(contained)('%s in %j', (v, spec) => expect(s.satisfies(v, spec)).toBe(true));

  const notContained: [string, string][] = [
    ['2.1', '==2'], ['2.1', '==2.0'], ['2.1', '==2.0.0'], ['2.0', '==2.0+deadbeef'], ['2.0', '==3.*'], ['2.1', '==2.0.*'], ['1!2.0', '==2'],
    ['2.0', '!=2'], ['2.0', '!=2.0'], ['2.0', '!=2.0.0'], ['2.0+deadbeef', '!=2'], ['2.0+deadbeef', '!=2.0'], ['2.0+deadbeef', '!=2.0+deadbeef'],
    ['2.0', '!=2.*'], ['2.0', '!=2.0.*'], ['2.0.1', '<=2'], ['2.0.1', '<=2.0'], ['1.0', '>=2'], ['2.0', '<2'], ['2.0', '>2'], ['2.0.post1', '>2'],
    ['2.0+local', '>2'], ['1.0', '~=2.0'], ['3.0', '~=2.0'], ['2.3.0', '~=2.2.0'], ['2.1', '~=2.2'], ['1.0.0', '===1.0'], ['foobar', '===foobar'],
    // pre-releases are excluded unless a specifier names one
    ['2.0.dev1', '>=2'], ['2.0a1', '>=1.0'], ['2.0a1', '<3'], ['2.0a1', ''], ['2.0a1', '*'], ['1.0a1', '>=1.0'], ['1.0.dev0', '<1.0'],
    ['2.0a1', '<2.0'], ['2.0.dev1', '<2'],
    ['3.0', '>=2.25,<3'], ['2.30.1', '>=2.25,!=2.30.*'],
    // Poetry
    ['2.0.0', '^1.2'], ['2.0.0a1', '^1.2'], ['0.3.0', '^0.2.3'], ['0.0.4', '^0.0.3'], ['1.3.0', '~1.2.3'], ['1.2.4', '1.2.3'],
    // garbage
    ['1.0', '>=not.a.version'], ['not a version', '>=1.0'], ['1.0', '~=1'],
  ];
  it.each(notContained)('%s not in %j', (v, spec) => expect(s.satisfies(v, spec)).toBe(false));
});

describe('pypi: isAffected', () => {
  const r = { ranges: [{ type: 'ECOSYSTEM' as const, events: [{ introduced: '2.3.0' }, { fixed: '2.31.0' }] }] };
  it.each([
    ['2.30.0', true], ['2.3', true], ['2.3.0', true], ['2.2.9', false], ['2.31.0', false], ['2.31', false], ['2.31.0rc1', true],
    ['2.31.0.dev0', true], ['2.30.0.post1', true], ['2.30.0+ubuntu1', true], ['1!1.0', false],
  ] as const)('%s affected=%s', (v, want) => expect(s.isAffected(v, r)).toBe(want));
});

describe('pypi: bumpType', () => {
  it.each([
    ['1.2.3', '1.2.4', 'patch'], ['1.2', '1.2.1', 'patch'], ['1.2.3', '1.3', 'minor'], ['1.2.3', '2.0', 'major'], ['1.0', '1!1.0', 'major'],
    ['1.2.3', '1.2.3.post1', 'patch'], ['1.2.3rc1', '1.2.3', 'patch'],
  ] as const)('%s -> %s is %s', (a, b, want) => expect(s.bumpType(a, b)).toBe(want));
});
