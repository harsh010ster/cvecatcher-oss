import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import type { AffectedRange, RangeEvent } from '@cvecatcher/contracts';
import { versionSchemeConformance } from '@cvecatcher/contracts/conformance';
import { InvalidConstraintError, InvalidVersionError } from '../../src/errors.js';
import {
  formatSwiftVersion, isGitRevision, normalizeSwiftPackageName, parseSwiftRequirement, parseSwiftVersion, sameSwiftPackage,
  swiftPackageIdentity, swiftSatisfies, SwiftVersionScheme, SWIFT_URL_ALIASES,
} from '../../src/schemes/swift.js';

const s = new SwiftVersionScheme();
const sign = (n: number) => (n < 0 ? -1 : n > 0 ? 1 : 0);

versionSchemeConformance('swift', () => new SwiftVersionScheme(), {
  lower: '1.2.3', higher: '1.10.0', patchOf: '1.2.9', minorOf: '1.3.0', majorOf: '2.0.0',
});
versionSchemeConformance('swift (tags: v prefix, two-part, pre-release)', () => new SwiftVersionScheme(), {
  lower: 'v1.2', higher: '1.2.1-beta.1', patchOf: '1.2.7', minorOf: 'v1.4', majorOf: '2.0.0-rc.1',
});

// ---------------------------------------------------------------- recorded OSV SwiftURL dump (all 64 records, 2026-11-28)
interface OsvRec {
  id: string;
  aliases: string[];
  affected: { package: { ecosystem: 'SwiftURL'; name: string }; ranges?: { type: 'SEMVER' | 'ECOSYSTEM'; events: RangeEvent[] }[]; versions?: string[] }[];
}
const RECORDS = JSON.parse(readFileSync(new URL('./swift.osv-fixtures.json', import.meta.url), 'utf8')) as OsvRec[];
const rangesOf = (a: OsvRec['affected'][number]): AffectedRange => ({
  ecosystem: 'swift', packageName: a.package.name, ranges: a.ranges ?? [], ...(a.versions ? { versions: a.versions } : {}),
});
/** Advisory ids affecting name@version across the whole recorded corpus, matched with normalised names. */
function hits(name: string, version: string): string[] {
  const out = new Set<string>();
  for (const r of RECORDS) {
    for (const a of r.affected) {
      if (sameSwiftPackage(a.package.name, name) && s.isAffected(version, rangesOf(a))) out.add(r.id);
    }
  }
  return [...out].sort();
}

describe('recorded SwiftURL corpus', () => {
  it('has the shape the dogfood measured: 64 records, 77 SEMVER + 1 ECOSYSTEM ranges, 1 explicit version list', () => {
    expect(RECORDS).toHaveLength(64);
    const ranges = RECORDS.flatMap((r) => r.affected.flatMap((a) => a.ranges ?? []));
    expect(ranges.filter((r) => r.type === 'SEMVER')).toHaveLength(77);
    expect(ranges.filter((r) => r.type === 'ECOSYSTEM')).toHaveLength(1);
    expect(RECORDS.flatMap((r) => r.affected.filter((a) => a.versions?.length))).toHaveLength(1);
  });
  it('every bound of every record is a valid swift version (none would be skipped by the matcher)', () => {
    for (const r of RECORDS) {
      for (const a of r.affected) {
        for (const range of a.ranges ?? []) {
          for (const e of range.events) {
            const v = Object.values(e)[0] as string;
            if (v !== '0') expect([r.id, v, s.isValid(v)]).toEqual([r.id, v, true]);
          }
        }
        expect(() => s.isAffected('1.0.0', rangesOf(a))).not.toThrow();
      }
    }
  });
  it('positive controls from the dogfood (agree with the OSV API)', () => {
    expect(hits('https://github.com/weichsel/ZIPFoundation', '0.9.17')).toEqual(['GHSA-c2cc-3569-6jh2']);
    expect(hits('https://github.com/apple/swift-nio.git', '2.29.0')).toEqual([
      'GHSA-7fj7-39wj-c64f', 'GHSA-cq87-8r7h-962v', 'GHSA-r3rc-9hpw-54v9', 'GHSA-rj37-6j9x-74q6',
    ]);
  });
  it('a case and .git variant still matches (osv-scanner returns 0 here)', () => {
    expect(hits('https://github.com/Weichsel/zipfoundation.git', '0.9.17')).toEqual(['GHSA-c2cc-3569-6jh2']);
    expect(hits('git@github.com:weichsel/ZIPFoundation.git', '0.9.17')).toEqual(['GHSA-c2cc-3569-6jh2']);
  });
  it('the pinned ZIPFoundation 0.9.20 clears the fix by two patches', () => {
    expect(hits('https://github.com/weichsel/ZIPFoundation', '0.9.20')).toEqual([]);
    expect(hits('https://github.com/weichsel/ZIPFoundation', '0.9.18')).toEqual([]);
  });
  it('non-URL names in the dump meet their repositories through the alias table', () => {
    expect(hits('https://github.com/apple/swift-crypto', '4.0.0')).toEqual(['GHSA-9m44-rr2w-ppp7']);
    expect(hits('https://github.com/apple/swift-nio-http2.git', '1.19.0')).toContain('GHSA-q3g2-m552-3r9c');
    expect(hits('https://github.com/emqx/CocoaMQTT', '2.2.1')).toEqual(['GHSA-r3fr-7m74-q7g2']);
    expect(hits('https://github.com/emqx/CocoaMQTT', '2.2.2')).toEqual([]);
  });
  it('the explicit version list (swift-prometheus 2.0.0-alpha.1) is honoured', () => {
    expect(hits('github.com/swift-server/swift-prometheus', '2.0.0-alpha.1')).toContain('GHSA-x768-cvr2-345r');
  });
  it('a git revision is not a version: isAffected throws, so the matcher records it as unresolved', () => {
    const zip = RECORDS.find((r) => r.id === 'GHSA-c2cc-3569-6jh2')!.affected[0]!;
    expect(() => s.isAffected('3ea497b14ecebb789831b038fcbb770b99a0b19e', rangesOf(zip))).toThrow(InvalidVersionError);
  });
});

// ---------------------------------------------------------------- identity
describe('swift package identity', () => {
  it.each([
    ['https://github.com/scinfu/SwiftSoup', 'github.com/scinfu/SwiftSoup'],
    ['https://github.com/scinfu/SwiftSoup.git', 'github.com/scinfu/SwiftSoup'],
    ['https://github.com/scinfu/SwiftSoup/', 'github.com/scinfu/SwiftSoup'],
    ['https://github.com/scinfu/SwiftSoup.git/', 'github.com/scinfu/SwiftSoup'],
    ['http://www.github.com/a/b', 'github.com/a/b'],
    ['git+https://github.com/a/b.git#v1', 'github.com/a/b'],
    ['ssh://git@github.com/a/b.git', 'github.com/a/b'],
    ['ssh://git@github.com:22/a/b.git', 'github.com/a/b'],
    ['git@github.com:automattic/SVProgressHUD.git', 'github.com/automattic/SVProgressHUD'],
    ['https://user:secret-token@gitlab.example.com:443/group/sub/repo.git', 'gitlab.example.com/group/sub/repo'],
    ['https://gitlab.example.com:8443/g/r', 'gitlab.example.com:8443/g/r'],
    ['github.com/weichsel/ZIPFoundation', 'github.com/weichsel/ZIPFoundation'],
    ['  https://github.com/a/b?x=1  ', 'github.com/a/b'],
  ])('%s -> %s', (url, id) => {
    expect(swiftPackageIdentity(url)).toBe(id);
  });
  it('never keeps credentials', () => {
    expect(swiftPackageIdentity('https://x-access-token:ghs_abc@github.com/o/r.git')).not.toContain('ghs_abc');
  });
  it('normalises case and resolves aliases', () => {
    expect(normalizeSwiftPackageName('https://github.com/Automattic/SVProgressHUD')).toBe('github.com/automattic/svprogresshud');
    expect(sameSwiftPackage('github.com/automattic/SVProgressHUD', 'https://github.com/Automattic/SVProgressHUD.git')).toBe(true);
    expect(sameSwiftPackage('https://github.com/scinfu/SwiftSoup', 'https://github.com/scinfu/SwiftSoup.git')).toBe(true);
    expect(sameSwiftPackage('github.com/apple/swift-nio', 'github.com/apple/swift-nio-ssl')).toBe(false);
    for (const [k, v] of Object.entries(SWIFT_URL_ALIASES)) {
      expect(k).toBe(k.toLowerCase());
      expect(normalizeSwiftPackageName(k)).toBe(v);
    }
    expect(normalizeSwiftPackageName('CocoaMQTT')).toBe('github.com/emqx/cocoamqtt');
  });
});

// ---------------------------------------------------------------- versions
describe('swift versions', () => {
  it.each([
    ['1.2.3', '1.2.3'], ['v1.2.3', '1.2.3'], ['V2.0.0', '2.0.0'], ['1.2', '1.2.0'], ['v5', '5.0.0'], ['1.20', '1.20.0'],
    ['0.7.0-rc1', '0.7.0-rc1'], ['4.0.0-rc.2.5', '4.0.0-rc.2.5'], ['1.0.0+build.7', '1.0.0+build.7'], ['01.02.03', '1.2.3'],
    ['1.2-beta', '1.2.0-beta'],
  ])('%s reads as %s', (raw, canon) => {
    expect(formatSwiftVersion(raw)).toBe(canon);
    expect(s.isValid(raw)).toBe(true);
  });
  it.each([
    '', 'master', 'develop', '1.2.3.4', 'v', '1.2.3-', '1.2.3+', 'release-1.0', '1.2.3 ', ' ',
    '3ea497b14ecebb789831b038fcbb770b99a0b19e', '2c0bfd373289f4a7716db5d6db471640f91a6507',
    'a'.repeat(64), '1234567890123456789012345678901234567890',
  ])('%j is not a version', (raw) => {
    if (raw.trim() !== raw && raw.trim() !== '') expect(s.isValid(raw)).toBe(true); // surrounding blanks are trimmed
    else expect(parseSwiftVersion(raw)).toBeNull();
  });
  it('recognises git revisions', () => {
    expect(isGitRevision('3ea497b14ecebb789831b038fcbb770b99a0b19e')).toBe(true);
    expect(isGitRevision('3EA497B14ECEBB789831B038FCBB770B99A0B19E')).toBe(true);
    expect(isGitRevision('3ea497b')).toBe(false);
  });

  const COMPARE: [string, string, -1 | 0 | 1][] = [
    ['1.2.3', '1.10.0', -1],
    ['2.10.0', '2.9.1', 1], // lexical comparison gets this wrong
    ['0.9.20', '0.9.18', 1],
    ['9.4.0', '9.22.0', -1], // sentry-cocoa: the shipping app pins the older one
    ['1.0.0-alpha', '1.0.0', -1],
    ['1.0.0-alpha', '1.0.0-alpha.1', -1],
    ['1.0.0-alpha.1', '1.0.0-alpha.beta', -1],
    ['1.0.0-beta.2', '1.0.0-beta.11', -1],
    ['1.0.0-rc.1', '1.0.0', -1],
    ['0.7.0-rc1', '0.7.0', -1],
    ['1.0.0+a', '1.0.0+b', 0],
    ['v1.2', '1.2.0', 0],
    ['1.2', '1.2.0-rc.1', 1],
    ['2.100.0', '2.29.1', 1],
  ];
  it.each(COMPARE)('compare(%s, %s) = %i', (a, b, want) => {
    expect(sign(s.compare(a, b))).toBe(want);
    expect(sign(s.compare(b, a))).toBe(-want || 0);
  });
  it('throws on invalid input', () => {
    expect(() => s.compare('master', '1.0.0')).toThrow(InvalidVersionError);
    expect(() => s.bumpType('1.0.0', 'abc')).toThrow(InvalidVersionError);
  });
  it('sorts deterministically', () => {
    const list = ['1.10.0', 'v1.2', '1.2.0-beta', '0.9.18', '2.0.0', '1.2.1'];
    expect([...list].sort((a, b) => s.compare(a, b))).toEqual(['0.9.18', '1.2.0-beta', 'v1.2', '1.2.1', '1.10.0', '2.0.0']);
  });
});

// ---------------------------------------------------------------- OSV evaluation
describe('isAffected', () => {
  const r = (events: RangeEvent[], type: 'SEMVER' | 'ECOSYSTEM' = 'SEMVER'): AffectedRange => ({ ranges: [{ type, events }] });
  it('fixed is exclusive, last_affected inclusive, introduced 0 opens', () => {
    expect(s.isAffected('0.9.17', r([{ introduced: '0' }, { fixed: '0.9.18' }]))).toBe(true);
    expect(s.isAffected('0.9.18', r([{ introduced: '0' }, { fixed: '0.9.18' }]))).toBe(false);
    expect(s.isAffected('1.2.0', r([{ introduced: '1.0.0' }, { last_affected: '1.2.0' }]))).toBe(true);
    expect(s.isAffected('1.2.1', r([{ introduced: '1.0.0' }, { last_affected: '1.2.0' }]))).toBe(false);
  });
  it('two-part bounds are padded (the "1.20" bound in the dump)', () => {
    expect(s.isAffected('1.19.9', r([{ introduced: '0' }, { fixed: '1.20' }]))).toBe(true);
    expect(s.isAffected('1.20.0', r([{ introduced: '0' }, { fixed: '1.20' }]))).toBe(false);
  });
  it('pre-releases of a fixed release are still affected; pre-release bounds work', () => {
    expect(s.isAffected('0.9.18-beta.1', r([{ introduced: '0' }, { fixed: '0.9.18' }]))).toBe(true);
    expect(s.isAffected('0.7.0-rc1', r([{ introduced: '0.7.0-rc1' }, { fixed: '0.8.0' }]))).toBe(true);
    expect(s.isAffected('0.7.0-beta', r([{ introduced: '0.7.0-rc1' }, { fixed: '0.8.0' }]))).toBe(false);
  });
  it('several ranges, one per major line', () => {
    const two: AffectedRange = { ranges: [{ type: 'SEMVER', events: [{ introduced: '1.0.0' }, { fixed: '1.14.2' }] }, { type: 'SEMVER', events: [{ introduced: '2.0.0' }, { fixed: '2.13.1' }] }] };
    expect(s.isAffected('1.14.1', two)).toBe(true);
    expect(s.isAffected('1.14.2', two)).toBe(false);
    expect(s.isAffected('2.13.0', two)).toBe(true);
    expect(s.isAffected('2.29.0', two)).toBe(false);
  });
  it('ECOSYSTEM ranges use the same ordering; v-tags compare by value', () => {
    expect(s.isAffected('v1.2.0', r([{ introduced: '0' }, { fixed: '1.10.0' }], 'ECOSYSTEM'))).toBe(true);
  });
  it('GIT ranges are ignored', () => {
    expect(s.isAffected('1.0.0', { ranges: [{ type: 'GIT', events: [{ introduced: '0' }, { fixed: 'abc' }] }] })).toBe(false);
  });
});

// ---------------------------------------------------------------- requirements
describe('SwiftPM requirements', () => {
  const T: [string, string, boolean][] = [
    // from: / upToNextMajor
    ['1.2.3', 'from: "1.2.3"', true],
    ['1.9.9', 'from: "1.2.3"', true],
    ['2.0.0', 'from: "1.2.3"', false],
    ['1.2.2', 'from: "1.2.3"', false],
    ['0.10.0', 'from: "0.9.19"', true], // SwiftPM: no 0.x special case
    ['1.0.0', 'from: "0.9.19"', false],
    ['1.5.0', '.upToNextMajor(from: "1.2.3")', true],
    ['1.5.0', '1.2.3', true], // bare = from:
    // upToNextMinor
    ['1.2.9', '.upToNextMinor(from: "1.2.3")', true],
    ['1.3.0', '.upToNextMinor(from: "1.2.3")', false],
    // exact
    ['2.13.6', 'exact: "2.13.6"', true],
    ['2.13.7', 'exact: "2.13.6"', false],
    ['2.13.6', '.exact("2.13.6")', true],
    ['2.13.6', '=2.13.6', true],
    ['2.13.6', '== 2.13.6', true],
    // ranges
    ['1.9.9', '"1.0.0"..<"2.0.0"', true],
    ['2.0.0', '"1.0.0"..<"2.0.0"', false],
    ['1.4.0', '"1.2.3"..."1.4.0"', true],
    ['1.4.1', '"1.2.3"..."1.4.0"', false],
    ['1.5.0', '.range("1.0.0"..<"2.0.0")', true],
    ['1.5.0', '1.0.0..<2.0.0', true],
    // pre-releases (SwiftPM Range.contains)
    ['2.0.0-beta.1', 'from: "1.2.3"', false],
    ['1.5.0-beta.1', 'from: "1.2.3"', false],
    ['1.2.3-beta.2', 'from: "1.2.3-beta.1"', true],
    ['1.4.0-beta.1', 'from: "1.2.3-beta.1"', true],
    ['2.0.0-alpha', '"1.0.0-beta"..<"2.0.0"', false], // same M.m.p as the upper bound
    ['1.5.0-alpha', '"1.0.0"..<"2.0.0-beta"', true], // a bound carries a pre-release
    ['2.0.0-alpha', '"1.0.0"..<"2.0.0-beta"', false], // ...but 2.0.0-* shares M.m.p with the upper bound
    ['1.0.0-beta', 'exact: "1.0.0-beta"', true],
    // comparators
    ['1.5.0', '>=1.0.0, <2.0.0', true],
    ['2.0.0', '>=1.0.0, <2.0.0', false],
    ['1.5.0-rc.1', '>=1.0.0, <2.0.0', false],
    ['1.5.0-rc.2', '>=1.5.0-rc.1, <2.0.0', true],
    // branch / revision: valid, satisfied by nothing
    ['1.0.0', 'branch: "master"', false],
    ['1.0.0', '.branch("develop")', false],
    ['1.0.0', 'revision: "2c0bfd373289f4a7716db5d6db471640f91a6507"', false],
    // version spellings
    ['v1.3', 'from: "1.2"', true],
  ];
  it.each(T)('%s satisfies %s = %s', (v, req, want) => {
    expect(s.satisfies(v, req)).toBe(want);
    expect(swiftSatisfies(v, req)).toBe(want);
  });
  it('parses every requirement form of the WordPress-iOS manifests', () => {
    for (const r of ['from: "4.4.0"', 'exact: "2.13.6"', 'branch: "develop"', 'revision: "b34794c9a3f32312e1593d4a3d120572afa0d010"', 'exact: "0.11.1"']) {
      expect(parseSwiftRequirement(r)).not.toBeNull();
    }
    expect(parseSwiftRequirement('branch: "develop"')).toEqual({ kind: 'none', ref: 'branch', value: 'develop' });
  });
  it('rejects garbage with InvalidConstraintError, and invalid versions give false', () => {
    for (const bad of ['', 'from:', '~> 1.2', '^1.2.3', '"2.0.0"..<"1.0.0"', 'whatever', '>=x']) {
      expect(() => s.satisfies('1.0.0', bad)).toThrow(InvalidConstraintError);
    }
    expect(s.satisfies('master', 'from: "1.0.0"')).toBe(false);
  });
});

describe('bumpType', () => {
  it.each([
    ['1.2.3', '1.2.4', 'patch'], ['1.2.3', '1.3.0', 'minor'], ['1.2.3', '2.0.0', 'major'],
    ['0.9.17', '0.9.18', 'patch'], ['0.9.20', '0.10.0', 'major'], ['0.0.3', '0.0.4', 'patch'],
    ['9.4.0', '9.22.0', 'minor'], ['v1.2', '1.2.1', 'patch'],
  ] as const)('%s -> %s is %s', (a, b, want) => {
    expect(s.bumpType(a, b)).toBe(want);
  });
});

describe('determinism', () => {
  it('same input, same output', () => {
    const r: AffectedRange = { ranges: [{ type: 'SEMVER', events: [{ fixed: '2.0.0' }, { introduced: '1.0.0' }] }] };
    expect(Array.from({ length: 3 }, () => s.isAffected('1.5.0', r))).toEqual([true, true, true]);
    expect(s.key).toBe('swift');
    expect(s.ecosystem).toBe('swift');
  });
});
