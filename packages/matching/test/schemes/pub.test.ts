import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import type { AffectedRange, RangeEvent } from '@cvecatcher/contracts';
import { versionSchemeConformance } from '@cvecatcher/contracts/conformance';
import {
  comparePubVersions, parsePubConstraint, parsePubVersion, pubSatisfies, PubVersionScheme,
} from '../../src/schemes/pub.js';
import { InvalidConstraintError, InvalidVersionError } from '../../src/errors.js';

const s = new PubVersionScheme();

versionSchemeConformance('pub', () => new PubVersionScheme(), {
  lower: '1.2.3', higher: '1.10.0', patchOf: '1.2.9', minorOf: '1.3.0', majorOf: '2.0.0',
});
versionSchemeConformance('pub (pre-release and build metadata)', () => new PubVersionScheme(), {
  lower: '1.0.0', higher: '1.0.0+1', patchOf: '1.0.1-dev', minorOf: '1.1.0+3', majorOf: '2.0.0-wip',
});

// ---------------------------------------------------------------- the full OSV Pub dump (all.zip, 2026-11-28: 14 records)
interface OsvRec {
  id: string;
  aliases: string[];
  affected: { package: { ecosystem: string; name: string }; ranges: { type: 'SEMVER' | 'ECOSYSTEM' | 'GIT'; events: RangeEvent[] }[]; versions?: string[] }[];
}
const RECORDS = JSON.parse(readFileSync(new URL('./pub.osv-fixtures.json', import.meta.url), 'utf8')) as OsvRec[];
/** The Pub parts of a record as mapOsvRecord would give them (advisory-plane owns the real mapper). */
const pubRanges = (r: OsvRec, name: string): AffectedRange[] => r.affected
  .filter((a) => a.package.ecosystem === 'Pub' && a.package.name === name)
  .map((a) => ({ ecosystem: 'pub', packageName: name, ranges: a.ranges, ...(a.versions ? { versions: a.versions } : {}) }));
/** IDs of the records that affect name@version, sorted. */
const hits = (name: string, version: string) =>
  RECORDS.filter((r) => pubRanges(r, name).some((x) => s.isAffected(version, x))).map((r) => r.id).sort();

describe('PubVersionScheme: validity (pub_semver Version.parse)', () => {
  it.each([
    ['1.2.3', true], ['0.0.0', true], ['3.4.0-rc.0+3040000', true], ['3.0.0-wip', true], ['0.1.1-wip', true],
    ['2.4.25', true], ['96.0.0', true], ['0.11.3+17', true], ['1.0.0-nullsafety.0', true], ['1.0.0+0.3.7', true],
    ['01.2.3', true], ['1.2.3-01', true], ['2.0.0--1', true], ['1.0.0-0xA', true], ['1.0.0-x-y.0', true],
    ['v1.2.3', false], ['1.2', false], ['1', false], ['1.2.3.4', false], ['', false], [' 1.2.3', false],
    ['1.0.0-', false], ['1.0.0+', false], ['1.0.0-a..b', false], ['any', false], ['^1.0.0', false], ['1.0.0foo', false],
  ])('%s -> %s', (v, ok) => {
    expect(s.isValid(v)).toBe(ok);
  });
  it('compare throws InvalidVersionError on invalid input', () => {
    expect(() => s.compare('v1.0.0', '1.0.0')).toThrow(InvalidVersionError);
    expect(() => s.bumpType('1.0', '1.0.1')).toThrow(InvalidVersionError);
  });
});

describe('PubVersionScheme: precedence (pub_semver Version.compareTo)', () => {
  // pub_semver test/version_test.dart "comparison" list, verbatim.
  const PUB_SEMVER_VECTORS = [
    '1.0.0-alpha', '1.0.0-alpha.1', '1.0.0-beta.2', '1.0.0-beta.11', '1.0.0-rc.1', '1.0.0-rc.1+build.1', '1.0.0',
    '1.0.0+0.3.7', '1.3.7+build', '1.3.7+build.2.b8f12d7', '1.3.7+build.11.e0f985a', '2.0.0', '2.1.0', '2.2.0',
    '2.11.0', '2.11.1',
  ];
  it('orders pub_semver\'s own test vectors exactly (every pair)', () => {
    for (let i = 0; i < PUB_SEMVER_VECTORS.length; i++) {
      for (let j = 0; j < PUB_SEMVER_VECTORS.length; j++) {
        expect(Math.sign(s.compare(PUB_SEMVER_VECTORS[i]!, PUB_SEMVER_VECTORS[j]!)), `${PUB_SEMVER_VECTORS[i]} vs ${PUB_SEMVER_VECTORS[j]}`).toBe(Math.sign(i - j));
      }
    }
  });
  it('build metadata takes part in ordering (unlike SemVer 2.0 and the cargo/npm schemes)', () => {
    expect(s.compare('1.0.0', '1.0.0+1')).toBeLessThan(0);
    expect(s.compare('1.0.0+1', '1.0.0+2')).toBeLessThan(0);
    expect(s.compare('1.0.0+2', '1.0.0+10')).toBeLessThan(0);
    expect(s.compare('1.0.0+10', '1.0.0+a')).toBeLessThan(0); // numbers before strings
    expect(s.compare('0.11.3+9', '0.11.3+17')).toBeLessThan(0);
    expect(s.compare('0.11.3+17', '0.11.4')).toBeLessThan(0);
    expect(s.compare('1.0.0-rc.1+build.1', '1.0.0')).toBeLessThan(0);
  });
  it('dogfood versions (immich pubspec.lock): Flutter SDK pins, -wip git packages, rc+build SDK versions', () => {
    const ascending = ['0.0.0', '0.1.1-wip', '2.4.25', '3.0.0-wip', '3.0.0', '3.4.0-rc.0', '3.4.0-rc.0+3040000', '3.4.0-rc.1', '3.4.0', '96.0.0'];
    for (let i = 1; i < ascending.length; i++) expect(s.compare(ascending[i - 1]!, ascending[i]!), `${ascending[i - 1]} < ${ascending[i]}`).toBeLessThan(0);
    expect([...ascending].reverse().sort((a, b) => s.compare(a, b))).toEqual(ascending);
  });
  it('leading zeros are ignored; all-digit identifiers compare numerically, before alphanumeric ones', () => {
    expect(s.compare('01.2.3', '1.2.3')).toBe(0);
    expect(s.compare('1.02.3', '1.2.3')).toBe(0);
    expect(s.compare('1.2.3-01', '1.2.3-1')).toBe(0);
    expect(s.compare('1.2.3+01', '1.2.3+1')).toBe(0);
    expect(s.compare('1.0.0-10', '1.0.0-0xA')).toBeLessThan(0);
    expect(s.compare('2.0.0-0', '2.0.0--1')).toBeLessThan(0);
    expect(s.compare('1.0.0-beta.9', '1.0.0-beta.10')).toBeLessThan(0);
    expect(s.compare('9223372036854775808.0.0', '9223372036854775807.0.0')).toBeGreaterThan(0);
  });
  it('is a total order consistent with equality', () => {
    const vs = ['1.0.0+b', '1.0.0+a', '1.0.0-a', '1.0.0', '01.0.0+a'];
    for (const a of vs) for (const b of vs) expect(Math.sign(s.compare(a, b))).toBe(0 - Math.sign(s.compare(b, a)) || 0);
    expect(comparePubVersions(parsePubVersion('1.0.0+a')!, parsePubVersion('01.0.0+a')!)).toBe(0);
  });
});

describe('PubVersionScheme: OSV ranges (every Pub record)', () => {
  it('the dogfood acceptance set: http 0.13.2, archive 3.3.7, shared_preferences_android 2.3.3', () => {
    expect(hits('http', '0.13.2')).toEqual(['GHSA-4rgh-jx4f-qfcq']);
    expect(hits('archive', '3.3.7')).toEqual(['GHSA-9v85-q87q-g4vg', 'GHSA-r285-q736-9v95']);
    expect(hits('shared_preferences_android', '2.3.3')).toEqual(['GHSA-3hpf-ff72-j67p']);
  });
  it('immich\'s versions are clean (osv-scanner: 0 Pub findings)', () => {
    expect(hits('http', '1.6.0')).toEqual([]);
    expect(hits('archive', '4.0.9')).toEqual([]);
    expect(hits('shared_preferences_android', '2.4.25')).toEqual([]);
    // immich's git fork of http is 3.0.0-wip: above every range too.
    expect(hits('http', '3.0.0-wip')).toEqual([]);
  });
  it('boundaries: fixed is exclusive, build metadata counts (jose fixed "0.3.5+1")', () => {
    expect(hits('http', '0.13.3')).toEqual([]);
    expect(hits('http', '0.13.0-nullsafety.0')).toEqual(['GHSA-4rgh-jx4f-qfcq']);
    expect(hits('http', '0.11.3+17')).toEqual(['GHSA-4rgh-jx4f-qfcq']);
    expect(hits('archive', '3.3.8')).toEqual([]);
    expect(hits('shared_preferences_android', '2.3.4')).toEqual([]);
    expect(hits('shared_preferences_android', '2.3.2')).toEqual([]);
    expect(hits('jose', '0.3.5')).toEqual(['GHSA-vm9r-h74p-hg97']);
    expect(hits('jose', '0.3.5+1')).toEqual([]);
    expect(hits('agent_dart', '1.0.0-dev.28')).toEqual(['GHSA-fmj7-7gfw-64pg']);
    expect(hits('agent_dart', '1.0.0-dev.29')).toEqual([]);
    expect(hits('dio_http2_adapter', '0.9.0')).toEqual([]);
    expect(hits('dio_http2_adapter', '2.7.9')).toEqual(['GHSA-cr65-55v9-xhvv']);
  });
  it('only the Pub entries of a multi-ecosystem record apply (GHSA-5844-q3fc-56rh: pubnub)', () => {
    // Pub fixed in 4.3.0; npm's 7.4.0 and PyPI's 7.3.0 must not leak into the Pub evaluation.
    expect(hits('pubnub', '4.2.9')).toEqual(['GHSA-5844-q3fc-56rh']);
    expect(hits('pubnub', '4.3.0')).toEqual([]);
    expect(hits('pubnub', '7.2.0')).toEqual([]);
  });
  it('every bound in the dump is a valid pub version (no record is silently skipped)', () => {
    for (const r of RECORDS) {
      for (const a of r.affected.filter((x) => x.package.ecosystem === 'Pub')) {
        for (const rg of a.ranges) for (const e of rg.events) for (const v of Object.values(e)) if (v !== '0') expect(s.isValid(v), `${r.id} ${v}`).toBe(true);
        for (const v of a.versions ?? []) expect(s.isValid(v), `${r.id} ${v}`).toBe(true);
      }
    }
  });
  it('pads short bounds leniently, but keeps package versions strict', () => {
    const r: AffectedRange = { ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }, { fixed: '1.2' }] }] };
    expect(s.isAffected('1.1.9', r)).toBe(true);
    expect(s.isAffected('1.2.0', r)).toBe(false);
    expect(() => s.isAffected('1.1', r)).toThrow(InvalidVersionError);
    expect(() => s.isAffected('1.0.0', { ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: 'abc' }] }] })).toThrow(InvalidVersionError);
  });
});

describe('PubVersionScheme: pubspec constraints (pub_semver VersionConstraint.parse)', () => {
  const allows = (c: string, ...vs: string[]) => { for (const v of vs) expect(s.satisfies(v, c), `${c} allows ${v}`).toBe(true); };
  const rejects = (c: string, ...vs: string[]) => { for (const v of vs) expect(s.satisfies(v, c), `${c} rejects ${v}`).toBe(false); };
  it('any, and exact versions (build metadata included)', () => {
    allows('any', '0.0.0-blah', '1.2.3', '12345.678.90');
    allows('1.2.3-alpha', '1.2.3-alpha');
    rejects('1.2.3', '1.2.3+1', '1.2.3-dev', '1.2.4');
    allows('1.2.3+1', '1.2.3+1');
    allows('01.2.3', '1.2.3');
  });
  it('>, >=, <, <= (pub_semver test vectors)', () => {
    allows('>1.2.3', '1.2.3+foo', '1.2.4');
    rejects('>1.2.3', '1.2.1', '1.2.3-build', '1.2.3');
    allows('>=1.2.3', '1.2.3', '1.2.3+foo', '1.2.4');
    rejects('>=1.2.3', '1.2.1', '1.2.3-build');
    allows('<1.2.3', '1.2.1', '1.2.2+foo');
    rejects('<1.2.3', '1.2.3', '1.2.3+foo', '1.2.4', '1.2.3-dev');
    allows('<=1.2.3', '1.2.1', '1.2.3-build', '1.2.3');
    rejects('<=1.2.3', '1.2.3+foo', '1.2.4');
  });
  it('space-separated and adjacent comparators intersect', () => {
    allows('>1.0.0 >=1.2.3 <1.3.0', '1.2.3', '1.2.5');
    rejects('>1.0.0 >=1.2.3 <1.3.0', '1.2.3-pre', '1.3.0', '3.4.5');
    allows(' >1.0.0>=1.2.3 < 1.3.0', '1.2.3', '1.2.5');
    rejects(' >1.0.0>=1.2.3 < 1.3.0', '1.2.3-pre', '1.3.0');
    allows('>=1.0.0 <2.0.0', '1.0.0', '1.5.0-dev', '1.9.9+3');
    rejects('>=1.0.0 <2.0.0', '0.9.9', '2.0.0-dev', '2.0.0-0', '2.0.0');
  });
  it('a pre-release-only range keeps the max pre-releases ( >=1.0.0-dev.2 <1.0.0 )', () => {
    allows('>=1.0.0-dev.2 <1.0.0', '1.0.0-dev.2', '1.0.0-dev.3');
    rejects('>=1.0.0-dev.2 <1.0.0', '1.0.0-dev.1', '1.0.0');
  });
  it('caret: next breaking is MAJOR, or MINOR on 0.x (also for 0.0.x, unlike Cargo/npm)', () => {
    allows('^1.2.3', '1.2.3', '1.9.0', '1.99.99+1', '1.5.0-dev');
    rejects('^1.2.3', '1.2.2', '1.2.3-dev', '2.0.0', '2.0.0-0', '2.0.0--1', '2.0.0-0xA');
    allows('^0.7.2', '0.7.2', '0.7.9');
    rejects('^0.7.2', '0.8.0', '0.8.0-dev', '0.7.1');
    allows('^0.0.3', '0.0.3', '0.0.4', '0.0.99');
    rejects('^0.0.3', '0.1.0', '0.0.2');
    allows('^0.7.2-pre+1', '0.7.2-pre+1', '0.7.2', '0.7.5');
    rejects('^0.7.2-pre+1', '0.7.2-pre');
    allows(' ^ 1.2.3 ', '1.2.3');
  });
  it('an empty intersection allows nothing; a collapsed range is the exact version', () => {
    expect(parsePubConstraint('>2.0.0 <1.0.0')).toEqual({ empty: true });
    rejects('>2.0.0 <1.0.0', '1.5.0', '2.0.0');
    rejects('>1.0.0 <1.0.0', '1.0.0');
    allows('>=1.0.0 <=1.0.0', '1.0.0');
  });
  it('rejects what pub rejects (InvalidConstraintError), and invalid versions never satisfy', () => {
    for (const bad of ['', '   ', 'foo', '>foo', '^foo', '1.0.0 foo', '1.0.0foo', 'anything', '<>1.0.0', '1.0.0<', 'any 1.0.0', '>=1.2.3 ^1.0.0', '^1.0.0 <1.2.3', '~1.2.3', '1.2', '>=1.2']) {
      expect(parsePubConstraint(bad), bad).toBeNull();
      expect(() => s.satisfies('1.0.0', bad), bad).toThrow(InvalidConstraintError);
    }
    expect(s.satisfies('1.0', 'any')).toBe(false);
    expect(pubSatisfies('1.0', '^1.0.0')).toBe(false);
    expect(pubSatisfies('1.0.1', '^1.0.0')).toBe(true);
    expect(pubSatisfies('1.0.1', 'garbage')).toBe(false);
  });
});

describe('PubVersionScheme: bump classification (caret compatibility)', () => {
  it.each([
    ['1.2.3', '1.2.4', 'patch'], ['1.2.3', '1.2.3+1', 'patch'], ['1.2.3-dev', '1.2.3', 'patch'], ['1.2.3', '1.3.0', 'minor'],
    ['1.2.3', '2.0.0', 'major'], ['0.13.2', '0.13.3', 'patch'], ['0.13.2', '1.0.0', 'major'], ['3.3.7', '3.3.8', 'patch'],
    ['0.2.3', '0.3.0', 'major'], ['0.0.3', '0.0.4', 'patch'], ['2.3.3', '2.3.4', 'patch'], ['0.3.5', '0.3.5+1', 'patch'],
  ] as const)('%s -> %s is %s', (from, to, want) => {
    expect(s.bumpType(from, to)).toBe(want);
  });
});
