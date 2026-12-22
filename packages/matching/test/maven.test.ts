import { describe, expect, it } from 'vitest';
import { MavenVersionScheme } from '../src/index.js';

const s = new MavenVersionScheme();

function expectStrictlyIncreasing(list: string[]) {
  for (let i = 0; i < list.length; i++) {
    for (let j = i + 1; j < list.length; j++) {
      const a = list[i]!, b = list[j]!;
      expect([a, b, Math.sign(s.compare(a, b))]).toEqual([a, b, -1]);
      expect([b, a, Math.sign(s.compare(b, a))]).toEqual([b, a, 1]);
    }
  }
}

describe('maven: ComparableVersion ordering (Maven ComparableVersionTest vectors)', () => {
  it('qualifier ordering', () => expectStrictlyIncreasing([
    '1-alpha2snapshot', '1-alpha2', '1-alpha-123', '1-beta-2', '1-beta123', '1-m2', '1-m11', '1-rc', '1-cr2', '1-rc123', '1-SNAPSHOT', '1',
    '1-sp', '1-sp2', '1-sp123', '1-abc', '1-def', '1-pom-1', '1-1-snapshot', '1-1', '1-2', '1-123',
  ]));
  it('number ordering', () => expectStrictlyIncreasing([
    '2.0', '2.0.a', '2-1', '2.0.2', '2.0.123', '2.1.0', '2.1-a', '2.1b', '2.1-c', '2.1-1', '2.1.0.1', '2.2', '2.123', '11.a2', '11.a11',
    '11.b2', '11.b11', '11.m2', '11.m11', '11', '11.a', '11b', '11c', '11m',
  ]));
  it.each([
    ['1', '2'], ['1.5', '2'], ['1', '2.5'], ['1.0', '1.1'], ['1.1', '1.2'], ['1.0.0', '1.1'], ['1.0.1', '1.1'], ['1.1', '1.2.0'],
    ['1.0-alpha-1', '1.0'], ['1.0-alpha-1', '1.0-alpha-2'], ['1.0-alpha-1', '1.0-beta-1'], ['1.0-beta-1', '1.0-SNAPSHOT'], ['1.0-SNAPSHOT', '1.0'],
    ['1.0-alpha-1-SNAPSHOT', '1.0-alpha-1'], ['1.0', '1.0-1'], ['1.0-1', '1.0-2'], ['1.0.0', '1.0-1'], ['2.0-1', '2.0.1'],
    ['2.0.1-klm', '2.0.1-lmn'], ['2.0.1', '2.0.1-xyz'], ['2.0.1', '2.0.1-123'], ['2.0.1-xyz', '2.0.1-123'],
    // MNG-5568 / MNG-6572 / real-world
    ['6.1.0rc3', '6.1.0'], ['6.1.0rc3', '6.1H.5-beta'], ['6.1.0', '6.1H.5-beta'], ['2.14.1', '2.15.0-rc1'], ['2.15.0-rc1', '2.15.0'],
    ['2.0.1', '2.15.0'], ['5.3.0-M1', '5.3.0-RC1'], ['5.3.0-RC1', '5.3.0'], ['5.3.0', '5.3.0-SP1'], ['1.0.0-SNAPSHOT', '1.0.0'],
    ['31.1-android', '31.1-jre'], ['30.1-jre', '31.0-android'], ['9007199254740993', '9007199254740994'],
  ])('%s < %s', (a, b) => {
    expect(Math.sign(s.compare(a, b))).toBe(-1);
    expect(Math.sign(s.compare(b, a))).toBe(1);
  });
  it.each([
    ['1', '1'], ['1', '1.0'], ['1', '1.0.0'], ['1.0', '1.0.0'], ['1', '1-0'], ['1', '1.0-0'], ['1.0', '1.0-0'], ['1a', '1-a'], ['1a', '1.0-a'],
    ['1a', '1.0.0-a'], ['1.0a', '1-a'], ['1.0.0a', '1-a'], ['1x', '1-x'], ['1x', '1.0-x'], ['1x', '1.0.0-x'], ['1.0x', '1-x'], ['1.0.0x', '1-x'],
    ['1cr', '1rc'], ['1a1', '1-alpha-1'], ['1b2', '1-beta-2'], ['1m3', '1-milestone-3'], ['1X', '1x'], ['1A', '1a'], ['1B', '1b'], ['1M', '1m'],
    ['1Ga', '1'], ['1GA', '1'], ['1RELEASE', '1'], ['1release', '1'], ['1RELeaSE', '1'], ['1Final', '1'], ['1FinaL', '1'], ['1FINAL', '1'],
    ['1Cr', '1Rc'], ['1cR', '1rC'], ['1m3', '1Milestone3'], ['1m3', '1MileStone3'], ['1m3', '1MILESTONE3'], ['5.3.0.RELEASE', '5.3.0'],
    ['2.0.0.Final', '2.0.0'], ['1.0-ga', '1.0'], ['01.2', '1.2'],
  ])('%s == %s', (a, b) => expect(s.compare(a, b)).toBe(0));
  it.each(['', '${project.version}', '[1.0,2.0)', 'abc', '-1', '1.0 beta', 'latest'])('invalid %j', (v) => expect(s.isValid(v)).toBe(false));
});

describe('maven: satisfies (version ranges)', () => {
  it.each([
    ['1.5', '[1.0,2.0)', true], ['2.0', '[1.0,2.0)', false], ['1.0', '[1.0,2.0)', true], ['1.0', '(1.0,2.0)', false], ['2.0', '[1.0,2.0]', true],
    ['0.9', '(,1.0]', true], ['1.0', '(,1.0]', true], ['1.0.1', '(,1.0]', false], ['1.0', '(,1.0)', false], ['1.5', '[1.5]', true], ['1.5.1', '[1.5]', false],
    ['3.0', '[1.2,)', true], ['1.1', '(,1.0],[1.2,)', false], ['1.3', '(,1.0],[1.2,)', true], ['0.5', '(,1.0],[1.2,)', true],
    ['2.0-SNAPSHOT', '[1.0,2.0)', true], ['1.5', '[ 1.0 , 2.0 )', true],
    ['1.5', '1.5', true], ['1.5.0', '1.5', true], ['1.6', '1.5', false], ['1.0', '', true],
    ['1.0', '${log4j.version}', false], ['1.0', '[2.0,1.0]', false], ['1.0', '[1.0', false], ['1.0', '[1.0,2.0,3.0]', false], ['1.0', '(1.0)', false],
  ] as const)('%s in %j = %s', (v, c, want) => expect(s.satisfies(v, c)).toBe(want));
});

describe('maven: isAffected', () => {
  const log4j = { ranges: [{ type: 'ECOSYSTEM' as const, events: [{ introduced: '2.0-beta9' }, { fixed: '2.15.0' }] }] };
  it.each([
    ['2.14.1', true], ['2.0', true], ['2.0-beta9', true], ['2.0-beta8', false], ['2.0-alpha1', false], ['2.15.0', false], ['2.15.0-rc1', true],
    ['2.3.1', true], ['2.12.2', true], ['1.2.17', false], ['2.17.1', false],
  ] as const)('log4j %s affected=%s', (v, want) => expect(s.isAffected(v, log4j)).toBe(want));
});

describe('maven: bumpType', () => {
  it.each([
    ['2.14.1', '2.14.2', 'patch'], ['2.14.1', '2.15.0', 'minor'], ['2.14.1', '3.0', 'major'], ['2.14', '2.14.1', 'patch'],
    ['5.3.0-SNAPSHOT', '5.3.0', 'patch'], ['31.1-jre', '32.0.0-jre', 'major'], ['1.0', '1.0-sp1', 'patch'],
  ] as const)('%s -> %s is %s', (a, b, want) => expect(s.bumpType(a, b)).toBe(want));
});
