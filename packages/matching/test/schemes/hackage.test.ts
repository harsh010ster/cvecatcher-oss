import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import type { AffectedRange, RangeEvent } from '@cvecatcher/contracts';
import { versionSchemeConformance } from '@cvecatcher/contracts/conformance';
import {
  compareHackageVersions, hackageSatisfies, HackageVersionScheme, parseHackageRange, parseHackageVersion,
} from '../../src/schemes/hackage.js';
import { GenericVersionScheme } from '../../src/schemes/generic.js';
import { InvalidConstraintError, InvalidVersionError } from '../../src/errors.js';

const s = new HackageVersionScheme();

versionSchemeConformance('hackage', () => new HackageVersionScheme(), {
  lower: '3.3.9', higher: '3.3.10', patchOf: '3.3.9.1', minorOf: '3.3.10', majorOf: '3.4',
});
versionSchemeConformance('hackage (4 components, trailing zeros)', () => new HackageVersionScheme(), {
  lower: '0.3.9', higher: '0.3.9.0', patchOf: '0.3.9.0', minorOf: '0.3.10.0', majorOf: '1.0',
});

// ---------------------------------------------------------------- recorded OSV records (Hackage dump, 2026-11-28, 41 records)
interface OsvRec {
  id: string;
  affected: { package: { name: string }; ranges: { type: 'SEMVER' | 'ECOSYSTEM' | 'GIT'; events: RangeEvent[] }[]; versions: string[] }[];
}
const RECORDS = JSON.parse(readFileSync(new URL('./hackage.osv-fixtures.json', import.meta.url), 'utf8')) as OsvRec[];
/** The parts of mapOsvRecord the scheme sees (advisory-plane owns the real mapper). */
const rangesOf = (r: OsvRec, withVersions = true): AffectedRange[] => r.affected.map((a) => ({
  ecosystem: 'hackage', packageName: a.package.name, ranges: a.ranges,
  ...(withVersions && a.versions.length ? { versions: a.versions } : {}),
}));
const rec = (id: string) => RECORDS.find((r) => r.id === id)!;
const affects = (id: string, pkg: string, v: string, withVersions = true) =>
  rangesOf(rec(id), withVersions).filter((r) => r.packageName === pkg).some((r) => s.isAffected(v, r));

describe('HackageVersionScheme: validity (Data.Version as Cabal parses it)', () => {
  it.each([
    ['0', true], ['1', true], ['3.3.10', true], ['0.3.9.0', true], ['6.20180626', true], ['1.2.3.4.5.6', true],
    ['9007199254740993.0', true],
    ['', false], ['v1.0', false], ['1.0-rc1', false], ['1.0-tag', false], ['1.01', false], ['01', false], ['1.', false],
    ['.1', false], ['1..2', false], ['1.0.*', false], [' 1.0', false], ['1.0 ', false], ['-1', false], ['1.0+b', false],
  ])('%s -> %s', (v, ok) => {
    expect(s.isValid(v)).toBe(ok);
  });
  it('compare throws InvalidVersionError on invalid input', () => {
    expect(() => s.compare('1.0-rc1', '1.0')).toThrow(InvalidVersionError);
  });
});

describe('HackageVersionScheme: ordering (lexicographic over component lists)', () => {
  const ascending = [
    '0', '0.0', '0.0.0.1', '0.1', '0.3.9', '0.3.9.0', '0.3.10.0', '0.10', '0.10.0.0', '0.11.1', '0.11.1.0', '1',
    '1.0', '1.0.0', '1.0.0.0', '1.0.1', '1.1', '3.3', '3.3.0', '3.3.9', '3.3.10', '3.20110702', '4.20.2.0', '6.20170818',
  ];
  it('orders the table strictly ascending', () => {
    for (let i = 1; i < ascending.length; i++) {
      expect(s.compare(ascending[i - 1]!, ascending[i]!), `${ascending[i - 1]} < ${ascending[i]}`).toBeLessThan(0);
      expect(s.compare(ascending[i]!, ascending[i - 1]!)).toBeGreaterThan(0);
    }
  });
  it('sorts deterministically regardless of input order', () => {
    const shuffled = [...ascending].reverse();
    shuffled.splice(4, 0, shuffled.splice(12, 1)[0]!);
    expect([...shuffled].sort((a, b) => s.compare(a, b))).toEqual(ascending);
  });
  it('trailing zeros are significant: 1.0 < 1.0.0 (the generic scheme calls them equal)', () => {
    expect(s.compare('1.0', '1.0.0')).toBeLessThan(0);
    expect(s.compare('0.10', '0.10.0.0')).toBeLessThan(0);
    expect(new GenericVersionScheme().compare('0.10', '0.10.0.0')).toBe(0);
  });
  it('compares numerically, also beyond 2^53', () => {
    expect(s.compare('0.9', '0.10')).toBeLessThan(0);
    expect(s.compare('9007199254740993.0', '9007199254740992.0')).toBeGreaterThan(0);
  });
  it('compareHackageVersions on parsed lists', () => {
    expect(compareHackageVersions(parseHackageVersion('2.2.5.1')!, parseHackageVersion('2.2.5')!)).toBe(1);
    expect(compareHackageVersions([1n, 2n], [1n, 2n])).toBe(0);
  });
});

describe('HackageVersionScheme: bumpType (PVP: A.B major, C minor, D+ patch)', () => {
  it.each([
    ['2.2.5.1', '2.3.0.0', 'major'], // aeson: a SemVer "minor" that is breaking under the PVP
    ['1.6.14', '1.9.1', 'major'], // crypton-x509-validation
    ['3.4', '4.0', 'major'],
    ['1', '1.1', 'major'],
    ['3.3.9', '3.3.10', 'minor'], // JuicyPixels: C is the PVP minor component
    ['3.4.9', '3.4.17', 'minor'], // warp
    ['0.3.7.0', '0.3.9.0', 'minor'], // scientific
    ['1.6.19.0', '1.6.23.0', 'minor'], // process
    ['2.0.1.0', '2.0.1.1', 'patch'],
    ['3.3.3', '3.3.3.1', 'patch'],
    ['3.3', '3.3.0', 'patch'],
    ['1.0', '1.0.0.0.1', 'patch'],
    ['3.3.10', '3.3.9', 'minor'], // downgrades classify the same way
  ] as const)('%s -> %s = %s', (from, to, bump) => {
    expect(s.bumpType(from, to)).toBe(bump);
  });
});

describe('HackageVersionScheme: Cabal version ranges', () => {
  const table: [string, string, boolean][] = [
    // plain operators
    ['1.2.3', '==1.2.3', true], ['1.2.3.0', '==1.2.3', false], ['1.2', '== 1.2', true],
    ['2.0', '>1.9', true], ['1.9', '>1.9', false], ['1.9.0', '>1.9', true],
    ['1.9', '>=1.9', true], ['1.8.99', '>=1.9', false],
    ['1.3', '<1.3', false], ['1.2.99', '<1.3', true], ['1.3.0', '<1.3', false],
    ['1.3', '<=1.3', true], ['1.3.0', '<=1.3', false],
    // && / || / parentheses (&& binds tighter)
    ['4.20.2.0', '>= 4.18 && < 5', true], ['5', '>= 4.18 && < 5', false], ['4.17', '>= 4.18 && < 5', false],
    ['1.5', '>=1 && <1.2 || >=1.4', true], ['1.3', '>=1 && <1.2 || >=1.4', false], ['1.1', '>=1 && <1.2 || >=1.4', true],
    ['1.3', '>=1 && (<1.2 || >=1.4)', false], ['0.5', '(>=1 || <0.6) && <2', true],
    // ^>= (PVP major bound)
    ['1.2.3', '^>=1.2.3', true], ['1.2.9', '^>=1.2.3', true], ['1.2.2', '^>=1.2.3', false], ['1.3', '^>=1.2.3', false],
    ['1.2.99.1', '^>=1.2', true], ['1.0.5', '^>=1', true], ['1.1', '^>=1', false],
    ['0.3.10.0', '^>=0.3.9.0', true], ['0.4', '^>=0.3.9.0', false],
    // wildcards
    ['1.2', '==1.2.*', true], ['1.2.5.1', '==1.2.*', true], ['1.3', '==1.2.*', false], ['1.1.9', '==1.2.*', false],
    ['1.99', '==1.*', true], ['2', '==1.*', false],
    // set notation
    ['1.3.1', '== { 1.2, 1.3.1 }', true], ['1.3', '== { 1.2, 1.3.1 }', false],
    ['2.0.4', '^>= { 1.2, 2.0 }', true], ['1.2.7', '^>={1.2,2.0}', true], ['1.4', '^>= { 1.2, 2.0 }', false],
    // any / none / empty
    ['0.1', '-any', true], ['7', '', true], ['7', '-none', false], ['1', '>=1 && -none', false], ['1', '-none || ==1', true],
    // lenient bounds (Cabal reads leading zeros in bounds)
    ['1.2', '>=1.02', true],
    // invalid versions never satisfy
    ['1.0-rc1', '-any', false],
  ];
  it.each(table)('%s satisfies %s -> %s', (v, r, ok) => {
    expect(s.satisfies(v, r)).toBe(ok);
    expect(hackageSatisfies(v, r)).toBe(ok);
  });
  it.each(['>=', '1.2', '>= 1.2 &&', '>=1.*', '^>=1.*', '< { 1, 2 }', '== { }', '(>=1', '>=1)', '>=1 & <2', '~1.2', '>=a', '== { 1.* }'])(
    'rejects %j', (r) => {
      expect(parseHackageRange(r)).toBeNull();
      expect(() => s.satisfies('1.0', r)).toThrow(InvalidConstraintError);
      expect(hackageSatisfies('1.0', r)).toBe(false);
    },
  );
});

describe('HackageVersionScheme: OSV records (dogfood pandoc ground truth)', () => {
  it('HSEC-2026-0017 JuicyPixels: 3.3.9 (stack HEAD), 3.3.7, 3.3.5 affected; 3.3.10 (cabal release) fixed', () => {
    for (const v of ['3.3.9', '3.3.7', '3.3.5', '3.1.3']) expect(affects('HSEC-2026-0017', 'JuicyPixels', v, false)).toBe(true);
    for (const v of ['3.3.10', '3.1.2', '3.1']) expect(affects('HSEC-2026-0017', 'JuicyPixels', v, false)).toBe(false);
  });
  it('HSEC-2026-0012 scientific (introduced 0.3.9.0): 0.3.9.0 affected, 0.3.9 (would-be shorter release) is not', () => {
    expect(affects('HSEC-2026-0012', 'scientific', '0.3.9.0', false)).toBe(true);
    expect(affects('HSEC-2026-0012', 'scientific', '0.3.9', false)).toBe(false);
    expect(affects('HSEC-2026-0012', 'scientific', '0.3.10.0', false)).toBe(false);
    // ...and HSEC-2026-0011 (fixed 0.3.9.0) covers the 0.3.9 that 0012 does not: the two ranges meet without overlap.
    expect(affects('HSEC-2026-0011', 'scientific', '0.3.9', false)).toBe(true);
    expect(affects('HSEC-2026-0011', 'scientific', '0.3.9.0', false)).toBe(false);
    expect(affects('HSEC-2026-0011', 'scientific', '0.3.7.0')).toBe(true);
  });
  it('HSEC-2026-0006 Cabal (introduced "2.2"): 2.2.0.0 and 3.12.1.0 affected, 3.18.1.0 fixed', () => {
    expect(affects('HSEC-2026-0006', 'Cabal', '2.2.0.0', false)).toBe(true);
    expect(affects('HSEC-2026-0006', 'Cabal', '3.12.1.0')).toBe(true);
    expect(affects('HSEC-2026-0006', 'Cabal', '3.18.1.0')).toBe(false);
    expect(affects('HSEC-2026-0006', 'Cabal', '2.0.1.1')).toBe(false);
  });
  it('HSEC-2023-0007 base (introduced, never fixed): every release since 3.0.3.1, incl. 4.20.2.0', () => {
    expect(affects('HSEC-2023-0007', 'base', '4.20.2.0', false)).toBe(true);
    expect(affects('HSEC-2023-0007', 'base', '4.22.0.0', false)).toBe(true);
    expect(affects('HSEC-2023-0007', 'base', '3.0.3', false)).toBe(false);
    // the same record also covers toml-reader, with its own range
    expect(affects('HSEC-2023-0007', 'toml-reader', '0.1.0.0')).toBe(true);
    expect(affects('HSEC-2023-0007', 'toml-reader', '0.2.0.0')).toBe(false);
  });
  it('HSEC-2026-0008 / -0016: crypton-x509-validation 1.6.14 affected by both; 1.9.1 only by -0016; 1.11.0 by none', () => {
    expect(affects('HSEC-2026-0008', 'crypton-x509-validation', '1.6.14')).toBe(true);
    expect(affects('HSEC-2026-0016', 'crypton-x509-validation', '1.6.14')).toBe(true);
    expect(affects('HSEC-2026-0008', 'crypton-x509-validation', '1.9.1')).toBe(false);
    expect(affects('HSEC-2026-0016', 'crypton-x509-validation', '1.9.1')).toBe(true);
    expect(affects('HSEC-2026-0016', 'crypton-x509-validation', '1.11.0')).toBe(false);
    expect(affects('HSEC-2026-0008', 'crypton-x509', '1.7.7')).toBe(true);
    expect(affects('HSEC-2026-0008', 'x509', '1.7.5')).toBe(true); // the unforked package is never fixed
  });
  it('warp 3.4.9 / http2 5.3.10 (stack HEAD) affected; warp 3.4.22 / http2 5.4.14 (cabal HEAD) not', () => {
    expect(affects('HSEC-2026-0013', 'warp', '3.4.9')).toBe(true);
    expect(affects('HSEC-2026-0013', 'warp', '3.4.22')).toBe(false);
    expect(affects('HSEC-2026-0015', 'http2', '5.3.10')).toBe(true);
    expect(affects('HSEC-2026-0015', 'http2', '5.4.14')).toBe(false);
  });
  it('aeson 1.5.6.0 (tag 2.14) is affected twice; 2.1.2.1 (tag 3.6) only by HSEC-2026-0007', () => {
    expect(affects('HSEC-2023-0001', 'aeson', '1.5.6.0')).toBe(true);
    expect(affects('HSEC-2026-0007', 'aeson', '1.5.6.0')).toBe(true);
    expect(affects('HSEC-2023-0001', 'aeson', '2.1.2.1')).toBe(false);
    expect(affects('HSEC-2026-0007', 'aeson', '2.1.2.1')).toBe(true);
    expect(affects('HSEC-2026-0007', 'aeson', '2.2.5.1')).toBe(false);
  });
  it('negative checks from the report: xml-conduit 1.10.1.0, text-iso8601 0.1.1.2, crypton-x509-store 1.6.14 are not affected', () => {
    expect(affects('HSEC-2023-0004', 'xml-conduit', '1.10.1.0')).toBe(false);
    expect(affects('HSEC-2026-0007', 'text-iso8601', '0.1.1.2')).toBe(false);
    expect(affects('HSEC-2025-0006', 'crypton-x509-store', '1.6.14')).toBe(false);
  });
  it('pandoc HSEC-2023-0014 (fixed 3.1.4): tag 3.1.3 affected for downstream users', () => {
    expect(affects('HSEC-2023-0014', 'pandoc', '3.1.3')).toBe(true);
    expect(affects('HSEC-2023-0014', 'pandoc', '3.1.4')).toBe(false);
  });
  it('git-annex date versions and "introduced: 0" ranges', () => {
    expect(affects('HSEC-2023-0009', 'git-annex', '6.20170817', false)).toBe(true);
    expect(affects('HSEC-2023-0009', 'git-annex', '6.20170818', false)).toBe(false);
  });
  it('explicit versions lists agree with the ranges for every record (PVP ordering)', () => {
    for (const r of RECORDS) {
      for (const a of r.affected) {
        const range: AffectedRange = { ecosystem: 'hackage', packageName: a.package.name, ranges: a.ranges };
        for (const v of a.versions) {
          if (!s.isValid(v)) continue;
          expect(s.isAffected(v, range), `${r.id} ${a.package.name} ${v}`).toBe(true);
        }
      }
    }
  });
  it('every range bound in the dump is a valid Hackage version', () => {
    for (const r of RECORDS) for (const a of r.affected) for (const g of a.ranges) for (const e of g.events) {
      const v = Object.values(e)[0] as string;
      expect(v === '0' || s.isValid(v), `${r.id} ${v}`).toBe(true);
    }
  });
  it('a versions-list entry matches by exact list equality: 3.3 is not 3.3.0', () => {
    expect(s.isAffected('3.3', { ranges: [], versions: ['3.3.0'] })).toBe(false);
    expect(s.isAffected('3.3.0', { ranges: [], versions: ['3.3.0'] })).toBe(true);
  });
  it('is deterministic: identical inputs give identical outputs', () => {
    const run = () => RECORDS.flatMap((r) => rangesOf(r).map((rg) => ['0.3.9.0', '3.3.9', '4.20.2.0'].map((v) => s.isAffected(v, rg))));
    expect(JSON.stringify(run())).toBe(JSON.stringify(run()));
  });
  it('throws InvalidVersionError for an invalid version under test', () => {
    expect(() => s.isAffected('3.3.9-r1', rangesOf(rec('HSEC-2026-0017'))[0]!)).toThrow(InvalidVersionError);
  });
});
