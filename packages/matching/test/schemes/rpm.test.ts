import { describe, expect, it } from 'vitest';
import type { AffectedRange } from '@cvecatcher/contracts';
import { versionSchemeConformance } from '@cvecatcher/contracts/conformance';
import { RpmVersionScheme, parseRpmVersion, rpmSatisfies, rpmvercmp } from '../../src/schemes/rpm.js';

const s = new RpmVersionScheme();
const sign = (n: number) => Math.sign(n);
const fixedIn = (fixed: string): AffectedRange => ({ ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }, { fixed }] }] });

versionSchemeConformance('rpm', () => new RpmVersionScheme(), {
  lower: '3.0.7-27.el9', higher: '3.0.7-27.el9_4', patchOf: '3.0.8-1.el9', minorOf: '3.1.4-2.el9', majorOf: '1:3.0.7-27.el9',
});
versionSchemeConformance('rpm (epoch)', () => new RpmVersionScheme(), {
  lower: '1:3.0.7-27.el9', higher: '1:3.0.7-28.el9', patchOf: '1:3.0.9-1.el9', minorOf: '1:3.2.0-1.el9', majorOf: '1:4.0.0-1.el9',
});

describe('rpmvercmp (rpm tests/rpmvercmp.at)', () => {
  const cases: [string, string, number][] = [
    ['1.0', '1.0', 0], ['1.0', '2.0', -1], ['2.0.1', '2.0', 1], ['2.0.1a', '2.0.1', 1], ['5.5p1', '5.5p2', -1], ['5.5p10', '5.5p1', 1],
    ['10xyz', '10.1xyz', -1], ['xyz10', 'xyz10.1', -1], ['xyz.4', '8', -1], ['xyz.4', '2', -1], ['5.5p2', '5.6p1', -1], ['5.6p1', '6.5p1', -1],
    ['6.0.rc1', '6.0', 1], ['10b2', '10a1', 1], ['10a2', '10b2', -1], ['1.0aa', '1.0a', 1], ['10.0001', '10.1', 0], ['10.0001', '10.0039', -1],
    ['4.999.9', '5.0', -1], ['20101121', '20101122', -1], ['2_0', '2_0', 0], ['2.0', '2_0', 0], ['a', 'a', 0], ['a+', 'a+', 0], ['a+', 'a_', 0], ['+a', '_a', 0],
    ['1.0~rc1', '1.0', -1], ['1.0~rc1', '1.0~rc2', -1], ['1.0~rc1~git123', '1.0~rc1', -1], ['1.0~rc1', '1.0arc1', -1],
    ['1.0^', '1.0', 1], ['1.0^git1', '1.0', 1], ['1.0^git1', '1.01', -1], ['1.0^git1', '1.0.1', -1], ['1.0^20160101', '1.0.1', -1],
    ['1.0^20160101^git1', '1.0^20160101', 1], ['1.0~rc1^git1', '1.0~rc1', 1], ['1.0~rc1^git1', '1.0', -1], ['1.0^git1~pre', '1.0^git1', -1],
  ];
  it.each(cases)('rpmvercmp(%j, %j) = %d', (a, b, want) => {
    expect(sign(rpmvercmp(a, b))).toBe(want);
    expect(sign(rpmvercmp(b, a))).toBe(-want || 0);
  });
});

describe('rpm: EVR parsing and ordering', () => {
  it('parses epoch, version and release', () => {
    expect(parseRpmVersion('1:3.0.7-27.el9')).toEqual({ epoch: 1n, version: '3.0.7', release: '27.el9' });
    expect(parseRpmVersion('2.34')).toEqual({ epoch: 0n, version: '2.34', release: null });
  });
  it.each(['1.0', '1.0-1', '1:1.0-1.el9', '2:4.9.4-10.el9_4', '1.0~rc1-0.1.fc39', '1.0^git1-1'])('valid %j', (v) => expect(s.isValid(v)).toBe(true));
  it.each(['', 'x:1.0', '1.0-', '-1', '1.0 1', ':1.0', '1.0-1/2', '...'])('invalid %j', (v) => expect(s.isValid(v)).toBe(false));
  it.each([
    ['2.0-1', '1:1.0-1'], ['3.0.7-27.el9', '3.0.7-27.el9_4'], ['3.0.7-27.el9_4', '3.0.7-27.el9_4.2'], ['1:3.0.7-27.el9', '1:3.0.7-28.el9'],
    ['2.34-83.el9_3.7', '2.34-100.el9'], ['1.0', '1.0-1'], ['7.76.1-26.el9_3.2', '7.76.1-26.el9_3.3'],
  ])('%s < %s', (a, b) => {
    expect(sign(s.compare(a, b))).toBe(-1);
    expect(sign(s.compare(b, a))).toBe(1);
  });
  it('an absent epoch is epoch 0', () => expect(s.compare('0:1.0-1', '1.0-1')).toBe(0));
});

describe('rpm: OSV Red Hat / Rocky / Alma ranges', () => {
  it('openssl 1:3.0.7-27.el9 is affected by RLSA fixed in 1:3.0.7-27.el9_4.2', () => {
    expect(s.isAffected('1:3.0.7-27.el9', fixedIn('1:3.0.7-27.el9_4.2'))).toBe(true);
    expect(s.isAffected('1:3.0.7-27.el9_4.2', fixedIn('1:3.0.7-27.el9_4.2'))).toBe(false);
    expect(s.isAffected('1:3.0.7-28.el9', fixedIn('1:3.0.7-27.el9_4.2'))).toBe(false);
  });
  it('epoch dominates: 2:4.9.4 is newer than 4.9.9', () => expect(s.isAffected('2:4.9.4-10.el9_4', fixedIn('4.9.9-1.el9'))).toBe(false));
});

describe('rpm: constraints', () => {
  it.each([
    ['3.0.7-27.el9', '>= 3.0.7', true], ['3.0.7-27.el9', '>= 3.0.7-28', false], ['3.0.7-27.el9', '< 3.0.8', true], ['3.0.7-27.el9', '= 3.0.7', true],
    ['3.0.7-27.el9', '>=3.0 <4.0', true], ['1:3.0.7-27.el9', '< 4.0', false], ['3.0.7-27.el9', '3.0.7-27.el9', true], ['bad version', '>= 1', false],
    ['1.0', '>=', false], ['1.0', '', false],
  ])('%s satisfies %j = %s', (v, c, want) => expect(rpmSatisfies(v as string, c as string)).toBe(want));
});

describe('rpm: bump types', () => {
  it.each([['3.0.7-27.el9', '3.0.7-27.el9_4', 'patch'], ['3.0.7-27.el9', '3.2.0-1.el9', 'minor'], ['3.0.7-27.el9', '1:3.0.7-27.el9', 'major']])(
    '%s -> %s is %s', (a, b, want) => expect(s.bumpType(a as string, b as string)).toBe(want),
  );
});
