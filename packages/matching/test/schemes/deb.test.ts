import { describe, expect, it } from 'vitest';
import type { AffectedRange } from '@cvecatcher/contracts';
import { versionSchemeConformance } from '@cvecatcher/contracts/conformance';
import { DebVersionScheme, compareDebPart, debSatisfies, parseDebVersion } from '../../src/schemes/deb.js';

const s = new DebVersionScheme();
const sign = (n: number) => Math.sign(n);
const fixedIn = (fixed: string): AffectedRange => ({ ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }, { fixed }] }] });

versionSchemeConformance('deb', () => new DebVersionScheme(), {
  lower: '2.36-9+deb12u1', higher: '2.36-9+deb12u3', patchOf: '2.36-9+deb12u7', minorOf: '2.37-1', majorOf: '3.0-1',
});
versionSchemeConformance('deb (epoch)', () => new DebVersionScheme(), {
  lower: '1:2.39.2-1.1', higher: '1:2.39.5-0+deb12u3', patchOf: '1:2.39.5-1', minorOf: '1:2.40.0-1', majorOf: '2:2.39.2-1',
});
versionSchemeConformance('deb (ubuntu)', () => new DebVersionScheme(), {
  lower: '2.35-0ubuntu3.1', higher: '2.35-0ubuntu3.4', patchOf: '2.35-0ubuntu3.8', minorOf: '2.39-0ubuntu8', majorOf: '3.0-0ubuntu1',
});

describe('deb: parsing (deb-version(7))', () => {
  it('splits epoch, upstream and revision at the first colon and the last hyphen', () => {
    expect(parseDebVersion('1:2.39.2-1.1')).toEqual({ epoch: 1n, upstream: '2.39.2', revision: '1.1' });
    expect(parseDebVersion('2.36-9+deb12u1')).toEqual({ epoch: 0n, upstream: '2.36', revision: '9+deb12u1' });
    expect(parseDebVersion('1.2-3-4')).toEqual({ epoch: 0n, upstream: '1.2-3', revision: '4' });
    expect(parseDebVersion('2:1.2:3-1')).toEqual({ epoch: 2n, upstream: '1.2:3', revision: '1' });
    expect(parseDebVersion('7.88.1')).toEqual({ epoch: 0n, upstream: '7.88.1', revision: '' });
  });
  it.each(['0', '1.0', '1.0-1', '1:1.0', '1.0~rc1-1', '2.12.1+dfsg-5+deb12u4', '3.0.11-1~deb12u2', '1.0.9-2+b6', '1.2.3-0ubuntu0.22.04.1', ' 1.0 '])(
    'valid %j', (v) => expect(s.isValid(v)).toBe(true),
  );
  it.each(['', 'a1.0', '1.0-', '-1', '1:', ':1.0', 'x:1.0', '1.0 2', '1_0', '1.0-a_b', '1:a', '1.2:3', '1.0-1:2'])(
    'invalid %j', (v) => expect(s.isValid(v)).toBe(false),
  );
  it('compare throws on invalid input', () => expect(() => s.compare('a', '1')).toThrow(/invalid deb version/));
});

describe('deb: ordering (dpkg verrevcmp)', () => {
  const lt: [string, string][] = [
    // deb-version(7): "~~" < "~~a" < "~" < "" < "a"
    ['1.0~~', '1.0~~a'], ['1.0~~a', '1.0~'], ['1.0~', '1.0'], ['1.0', '1.0a'],
    ['1.0~rc1', '1.0'], ['1.0~rc1', '1.0~rc2'], ['1.0~beta', '1.0~rc'],
    ['9', '10'], ['1.9', '1.10'], ['1.0', '1.0.0'], ['1.0', '1.0+dfsg'], ['1.0+dfsg', '1.0.1'], ['1.0', '1.0-1'],
    ['2.0', '1:1.0'], ['1:9.9', '2:0.1'],
    // real Debian/Ubuntu fixes (dogfood container-images)
    ['2.36-9+deb12u1', '2.36-9+deb12u3'], // glibc CVE-2023-4911
    ['1:2.39.2-1.1', '1:2.39.5-0+deb12u3'], // git CVE-2025-48384
    ['1.0.9-2+b6', '1.0.9-2+deb12u1'], // brotli binNMU vs security update
    ['2.12.1+dfsg-5', '2.12.1+dfsg-5+deb12u4'], // freetype CVE-2025-27363
    ['3.0.11-1~deb12u2', '3.0.11-1'], ['3.0.11-1~deb12u2', '3.0.15-1~deb12u1'], // openssl backports
    ['1.52.0-1', '1.52.0-1+deb12u1'], // nghttp2 CVE-2023-44487
    ['2.35-0ubuntu3.1', '2.35-0ubuntu3.4'], ['1.2.3-0ubuntu0.22.04.1', '1.2.3-0ubuntu0.22.04.2'], ['1.2.3-0ubuntu0.20.04.1', '1.2.3-0ubuntu0.22.04.1'],
  ];
  it.each(lt)('%s < %s', (a, b) => {
    expect(sign(s.compare(a, b))).toBe(-1);
    expect(sign(s.compare(b, a))).toBe(1);
  });
  it.each([['1.0', '1.0-0'], ['1.001', '1.1'], ['0:1.0', '1.0'], ['1.0-01', '1.0-1']])('%s == %s', (a, b) => expect(s.compare(a, b)).toBe(0));
  it('verrevcmp: letters sort before other characters, digits numerically', () => {
    expect(sign(compareDebPart('1a', '1+'))).toBe(-1);
    expect(sign(compareDebPart('1.a', '1.+'))).toBe(-1);
    expect(sign(compareDebPart('a', 'B'))).toBe(1);
    expect(sign(compareDebPart('100', '99'))).toBe(1);
  });
});

describe('deb: OSV Debian/Ubuntu ranges', () => {
  it('glibc CVE-2023-4911 (Debian:12, fixed 2.36-9+deb12u3)', () => {
    const r = fixedIn('2.36-9+deb12u3');
    expect(s.isAffected('2.36-9+deb12u1', r)).toBe(true);
    expect(s.isAffected('2.36-9+deb12u3', r)).toBe(false);
    expect(s.isAffected('2.36-9+deb12u4', r)).toBe(false);
  });
  it('unfixed (introduced 0, no fix) affects every version', () => {
    expect(s.isAffected('1:9.9-1', { ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }] }] })).toBe(true);
  });
  it('explicit versions list (Ubuntu records enumerate affected versions)', () => {
    const r: AffectedRange = { ranges: [], versions: ['2.35-0ubuntu3', '2.35-0ubuntu3.1'] };
    expect(s.isAffected('2.35-0ubuntu3.1', r)).toBe(true);
    expect(s.isAffected('2.35-0ubuntu3.4', r)).toBe(false);
  });
  it('epoch makes a numerically smaller upstream newer', () => {
    expect(s.isAffected('1:1.0-1', fixedIn('2.0-1'))).toBe(false);
    expect(s.isAffected('1.0-1', fixedIn('1:0.5-1'))).toBe(true);
  });
});

describe('deb: relations (Depends syntax)', () => {
  it.each([
    ['1.2-1', '>= 1.0', true], ['1.2-1', '(>= 1.0)', true], ['1.2-1', '<< 1.2', false], ['1.2-1', '<< 1.2-2', true],
    ['1.2-1', '>> 1.2', true], ['1.2-1', '= 1.2-1', true], ['1.2-1', '1.2-1', true], ['1.2-1', '>= 1.0, << 2.0', true],
    ['2.1', '>= 1.0, << 2.0', false], ['3.1', '<< 2.0 | >= 3.0', true], ['1.0~rc1', '>= 1.0', false], ['1:0.1', '>= 2.0', true],
    ['1.2', '< 1.2', true], ['1.2', '> 1.2', true], ['x', '>= 1', false], ['1.0', '', false], ['1.0', '>= x', false],
  ])('%s satisfies %j = %s', (v, c, want) => {
    expect(debSatisfies(v as string, c as string)).toBe(want);
    expect(s.satisfies(v as string, c as string)).toBe(want);
  });
});

describe('deb: bump types', () => {
  it.each([
    ['2.36-9+deb12u1', '2.36-9+deb12u3', 'patch'], ['1.0.9-2+b6', '1.0.9-2+deb12u1', 'patch'], ['7.88.1-10', '7.88.2-1', 'patch'],
    ['2.36-9', '2.37-1', 'minor'], ['2.36-9', '3.0-1', 'major'], ['1:2.0-1', '2:2.0-1', 'major'],
  ])('%s -> %s is %s', (a, b, want) => expect(s.bumpType(a as string, b as string)).toBe(want));
});
