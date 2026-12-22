import { describe, expect, it } from 'vitest';
import type { AffectedRange } from '@cvecatcher/contracts';
import { versionSchemeConformance } from '@cvecatcher/contracts/conformance';
import { ApkVersionScheme, apkSatisfies, compareApkVersions, isValidApkVersion } from '../../src/schemes/apk.js';

const s = new ApkVersionScheme();
const sign = (n: number) => Math.sign(n);
const fixedIn = (fixed: string): AffectedRange => ({ ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }, { fixed }] }] });

versionSchemeConformance('apk', () => new ApkVersionScheme(), {
  lower: '3.1.2-r0', higher: '3.1.6-r0', patchOf: '3.1.8-r1', minorOf: '3.2.0-r0', majorOf: '4.0.1-r0',
});
versionSchemeConformance('apk (suffixes)', () => new ApkVersionScheme(), {
  lower: '1.2.4_rc1-r0', higher: '1.2.4-r0', patchOf: '1.2.4_p2-r0', minorOf: '1.3.0-r0', majorOf: '2.0_alpha1-r0',
});

describe('apk: validity (apk-tools version.c)', () => {
  it.each(['0', '1', '1.0', '1.2.3-r0', '1.2.3-r10', '1.0a', '1.0b-r1', '1.0_rc1', '1.0_rc1_p2-r3', '1.0_alpha', '1.0_git20230901-r0', '6.4_p20231016-r0', '2.2a1', '1.0-r'])(
    'valid %j', (v) => expect(isValidApkVersion(v)).toBe(true),
  );
  it.each(['', 'a', 'r0', '1.0-1', '1.0-x', '1.0_foo', '1.0A', '1.0aa', '1.0 1', '-1.0', 'v1.0'])(
    'invalid %j', (v) => expect(isValidApkVersion(v)).toBe(false),
  );
  it('compare throws on invalid input', () => expect(() => s.compare('1.0_foo', '1.0')).toThrow(/invalid apk version/));
});

describe('apk: ordering', () => {
  // Pairs from apk-tools test/version.data and Alpine secdb fixes.
  const lt: [string, string][] = [
    ['0.1.0_alpha', '0.1.3_alpha'], ['0.1.0_alpha', '0.1.0_alpha2'], ['0.1.0_alpha', '2.34'],
    ['1.0_alpha', '1.0_alpha1'], ['1.0_alpha1', '1.0_beta'], ['1.0_beta', '1.0_pre'], ['1.0_pre', '1.0_rc'], ['1.0_rc1', '1.0'],
    ['1.0', '1.0_cvs'], ['1.0_cvs', '1.0_svn'], ['1.0_svn', '1.0_git'], ['1.0_git', '1.0_hg'], ['1.0_hg', '1.0_p'], ['1.0_p1', '1.0_p2'],
    ['1.0', '1.0-r0'], ['1.0-r0', '1.0-r1'], ['1.0-r9', '1.0-r10'], ['1.0', '1.0a'], ['1.0a', '1.0b'], ['1.0z', '1.0.1'],
    ['1.01', '1.1'], ['1.001', '1.01'], ['1.00', '1.0'], ['1.0', '1.0.0'], ['1.0', '1.0.1'], ['1.9', '1.10'], ['1.2.3_rc1-r0', '1.2.3-r0'], ['1.2.3-r5', '1.2.3_p1-r0'],
    ['3.1.2-r0', '3.1.6-r0'], // openssl CVE-2024-5535 (Alpine v3.18)
    ['1.2.4-r1', '1.2.4-r2'], ['1.36.1-r2', '1.36.1-r7'], ['6.4_p20230506-r0', '6.4_p20231016-r0'],
  ];
  it.each(lt)('%s < %s', (a, b) => {
    expect(sign(compareApkVersions(a, b))).toBe(-1);
    expect(sign(compareApkVersions(b, a))).toBe(1);
  });
  it.each([['1.0', '1.0'], ['1.0-r0', '1.0-r0'], ['1.0_p1', '1.0_p1']])('%s == %s', (a, b) => expect(s.compare(a, b)).toBe(0));
});

describe('apk: OSV Alpine ranges', () => {
  it('openssl 3.1.2-r0 is affected by a fix in 3.1.6-r0, 3.1.6-r0 is not', () => {
    expect(s.isAffected('3.1.2-r0', fixedIn('3.1.6-r0'))).toBe(true);
    expect(s.isAffected('3.1.6-r0', fixedIn('3.1.6-r0'))).toBe(false);
  });
  it('secdb "fixed in 0" (not affected in this release) never matches', () => {
    expect(s.isAffected('1.2.13-r1', fixedIn('0'))).toBe(false);
  });
});

describe('apk: constraints', () => {
  it.each([
    ['1.2.3-r0', '>=1.2.0', true], ['1.2.3-r0', '<1.2.3', false], ['1.2.3-r0', '=1.2.3-r0', true], ['1.2.3-r0', '1.2.3-r0', true],
    ['1.2.3-r0', '>1.0 <2.0', true], ['2.0-r0', '>1.0 <2.0', false], ['1.2.3-r0', '~1.2', true], ['1.3.0', '~1.2', false],
    ['1.2.3', '<=1.2.3', true], ['bad', '>=1', false], ['1.0', '', false],
  ])('%s satisfies %j = %s', (v, c, want) => expect(apkSatisfies(v as string, c as string)).toBe(want));
});

describe('apk: bump types', () => {
  it.each([['3.1.2-r0', '3.1.2-r1', 'patch'], ['3.1.2-r0', '3.1.6-r0', 'patch'], ['3.0.9-r0', '3.1.6-r0', 'minor'], ['1.36.1-r2', '2.0-r0', 'major']])(
    '%s -> %s is %s', (a, b, want) => expect(s.bumpType(a as string, b as string)).toBe(want),
  );
});
