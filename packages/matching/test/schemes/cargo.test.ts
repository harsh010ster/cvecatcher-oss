import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import type { Advisory, AffectedRange, RangeEvent } from '@cvecatcher/contracts';
import { versionSchemeConformance } from '@cvecatcher/contracts/conformance';
import {
  advisoryInformational, cargoSatisfies, CargoVersionScheme, parseCargoRequirement, rustsecInformational,
} from '../../src/schemes/cargo.js';
import { GenericVersionScheme } from '../../src/schemes/generic.js';
import { InvalidConstraintError, InvalidVersionError } from '../../src/errors.js';

const s = new CargoVersionScheme();

versionSchemeConformance('cargo', () => new CargoVersionScheme(), {
  lower: '1.2.3', higher: '1.10.0', patchOf: '1.2.9', minorOf: '1.3.0', majorOf: '2.0.0',
});
versionSchemeConformance('cargo (pre-release and build metadata)', () => new CargoVersionScheme(), {
  lower: '1.0.0-0', higher: '1.0.0+deprecated', patchOf: '1.0.1', minorOf: '1.1.0-alpha.1', majorOf: '2.0.0-rc.1',
});

// ---------------------------------------------------------------- recorded RustSec OSV records (crates.io dump, 2026-11-28)
interface OsvRec {
  id: string;
  aliases?: string[] | null;
  summary: string;
  affected: { package: { name: string }; ranges?: { type: 'SEMVER' | 'ECOSYSTEM'; events: RangeEvent[] }[]; versions?: string[] }[];
}
const RECORDS = JSON.parse(readFileSync(new URL('./cargo.rustsec-fixtures.json', import.meta.url), 'utf8')) as OsvRec[];
const rec = (id: string) => RECORDS.find((r) => r.id === id)!;
/** The parts of mapOsvRecord the scheme sees (advisory-plane owns the real mapper). */
const ranges = (id: string): AffectedRange[] => rec(id).affected.map((a) => ({
  ecosystem: 'cargo', packageName: a.package.name, ranges: a.ranges ?? [], ...(a.versions ? { versions: a.versions } : {}),
}));
const affected = (id: string, v: string, scheme: { isAffected(v: string, r: AffectedRange): boolean } = s) => ranges(id).some((r) => scheme.isAffected(v, r));

describe('CargoVersionScheme: validity (crates.io accepts strict SemVer only)', () => {
  it.each([
    ['1.2.3', true], ['0.0.0', true], ['0.9.34+deprecated', true], ['1.0.0-alpha.1', true], ['0.8.7-0', true],
    ['0.2.0+zstd.1.5.6', true], ['1.0.0-x-y.0', true], ['1.0.0+001', true],
    ['v1.2.3', false], ['1.2', false], ['1', false], ['01.2.3', false], ['1.02.3', false], ['1.0.0-01', false],
    ['1.2.3.4', false], ['', false], [' 1.2.3', false], ['1.0.0-', false], ['1.0.0+', false], ['*', false],
  ])('%s -> %s', (v, ok) => {
    expect(s.isValid(v)).toBe(ok);
  });
  it('compare throws InvalidVersionError on invalid input', () => {
    expect(() => s.compare('v1.0.0', '1.0.0')).toThrow(InvalidVersionError);
  });
});

describe('CargoVersionScheme: precedence (SemVer 2.0 section 11)', () => {
  const ascending = [
    '0.0.0-0', '0.0.0', '0.0.1', '0.1.0', '0.9.34', '1.0.0-0', '1.0.0-alpha', '1.0.0-alpha.1', '1.0.0-alpha.beta',
    '1.0.0-beta', '1.0.0-beta.2', '1.0.0-beta.11', '1.0.0-rc.1', '1.0.0', '1.0.1', '1.2.0', '1.10.0', '2.0.0-0', '2.0.0',
  ];
  it('orders the table strictly ascending', () => {
    for (let i = 1; i < ascending.length; i++) {
      expect(s.compare(ascending[i - 1]!, ascending[i]!), `${ascending[i - 1]} < ${ascending[i]}`).toBeLessThan(0);
      expect(s.compare(ascending[i]!, ascending[i - 1]!)).toBeGreaterThan(0);
    }
  });
  it('sorts deterministically regardless of input order', () => {
    const shuffled = [...ascending].reverse();
    shuffled.splice(3, 0, shuffled.splice(10, 1)[0]!);
    expect([...shuffled].sort((a, b) => s.compare(a, b))).toEqual(ascending);
  });
  it('ignores build metadata for precedence (dogfood: serde_yaml 0.9.34+deprecated)', () => {
    expect(s.compare('1.0.0+a', '1.0.0+b')).toBe(0);
    expect(s.compare('0.9.34+deprecated', '0.9.34')).toBe(0);
    expect(s.compare('0.9.34+deprecated', '0.9.35')).toBeLessThan(0);
    expect(s.compare('1.0.0-rc.1+build.5', '1.0.0-rc.1')).toBe(0);
  });
  it('compares numeric identifiers numerically, also beyond 2^53', () => {
    expect(s.compare('1.0.0-beta.9', '1.0.0-beta.10')).toBeLessThan(0);
    expect(s.compare('9007199254740993.0.0', '9007199254740992.0.0')).toBeGreaterThan(0);
  });
});

describe('CargoVersionScheme: OSV ranges (RustSec "-0" introduced events)', () => {
  it('RUSTSEC-2026-0266 (introduced 0.8.7-0): 0.8.7 is affected, 0.8.6 is not', () => {
    expect(affected('RUSTSEC-2026-0266', '0.8.7')).toBe(true);
    expect(affected('RUSTSEC-2026-0266', '0.8.7-rc.1')).toBe(true);
    expect(affected('RUSTSEC-2026-0266', '0.8.6')).toBe(false);
    expect(affected('RUSTSEC-2026-0266', '0.9.0')).toBe(true);
  });
  it('RUSTSEC-2026-0403 (two ranges, introduced 8.0.0-0): boundaries', () => {
    const table: [string, boolean][] = [
      ['3.1.0', false], ['4.0.0', true], ['7.3.9', true], ['7.4.0', false], ['7.4.1', false],
      ['8.0.0-rc.1', true], ['8.0.0', true], ['8.1.5', true], ['8.2.0', false], ['8.2.0-rc.1', true],
    ];
    for (const [v, want] of table) expect(affected('RUSTSEC-2026-0403', v), v).toBe(want);
  });
  it('the generic fallback agrees on the "-0" boundary cases since WP-33 (tolerant range evaluation)', () => {
    // Before WP-33 the generic scheme got both wrong (false negatives); the dedicated cargo scheme is still the one wired.
    const g = new GenericVersionScheme('cargo');
    expect(affected('RUSTSEC-2026-0266', '0.8.7', g)).toBe(affected('RUSTSEC-2026-0266', '0.8.7'));
    expect(affected('RUSTSEC-2026-0403', '8.0.0', g)).toBe(affected('RUSTSEC-2026-0403', '8.0.0'));
  });
  it('alacritty findings (dogfood ground truth, osv-scanner 2.7.1)', () => {
    expect(affected('RUSTSEC-2026-0194', '0.37.5')).toBe(true);
    expect(affected('RUSTSEC-2026-0194', '0.41.0')).toBe(false);
    expect(affected('RUSTSEC-2026-0007', '1.10.1')).toBe(true);
    expect(affected('RUSTSEC-2026-0007', '1.11.1')).toBe(false);
    expect(affected('RUSTSEC-2026-0007', '1.2.0')).toBe(false);
    expect(affected('RUSTSEC-2026-0486', '1.1.2')).toBe(true);
    expect(affected('RUSTSEC-2026-0486', '0.38.44')).toBe(false); // the second rustix in alacritty's Cargo.lock
    expect(affected('RUSTSEC-2026-0186', '0.9.8')).toBe(true);
    expect(affected('RUSTSEC-2024-0449', '0.2.11')).toBe(true); // introduced 0.0.0-0, no fix
  });
  it('pads short GHSA bounds like osv-scanner ("0.65" == "0.65.0"), but keeps package versions strict', () => {
    // GHSA-vp5q-ff62-jwqv (russh): ECOSYSTEM range { introduced: "0", fixed: "0.65" } in the crates.io dump.
    const r: AffectedRange = { ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }, { fixed: '0.65' }] }] };
    expect(s.isAffected('0.64.9', r)).toBe(true);
    expect(s.isAffected('0.65.0', r)).toBe(false);
    expect(s.isAffected('0.65.0-beta.1', r)).toBe(true);
    expect(s.isAffected('1.0.0', { ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '1' }] }] })).toBe(true);
    expect(() => s.isAffected('0.64', r)).toThrow(InvalidVersionError);
    expect(s.isValid('0.65')).toBe(false);
    expect(() => s.isAffected('1.0.0', { ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '2.0.0b2' }] }] })).toThrow(InvalidVersionError);
  });
  it('a build-metadata version is matched by its precedence', () => {
    const r: AffectedRange = { ranges: [{ type: 'SEMVER', events: [{ introduced: '0.9.0' }, { fixed: '0.9.35' }] }] };
    expect(s.isAffected('0.9.34+deprecated', r)).toBe(true);
    expect(s.isAffected('0.9.35+deprecated', r)).toBe(false);
    expect(s.isAffected('0.9.34+deprecated', { ranges: [], versions: ['0.9.34'] })).toBe(true);
  });
});

describe('CargoVersionScheme.satisfies (Cargo requirement syntax)', () => {
  const table: [string, string, boolean][] = [
    // bare version == caret
    ['1.2.3', '1.2.3', true], ['1.9.0', '1.2.3', true], ['2.0.0', '1.2.3', false], ['1.2.2', '1.2.3', false],
    ['0.2.3', '0.2.3', true], ['0.2.9', '0.2.3', true], ['0.3.0', '0.2.3', false],
    ['0.0.3', '0.0.3', true], ['0.0.4', '0.0.3', false],
    ['1.5.0', '1.2', true], ['2.0.0', '1.2', false], ['1.1.0', '1.2', false],
    ['0.2.7', '0.2', true], ['0.3.0', '0.2', false], ['0.0.9', '0.0', true], ['0.1.0', '0.0', false],
    ['0.9.9', '0', true], ['1.0.0', '0', false], ['1.9.9', '1', true],
    ['1.2.3', '^1.2.3', true], ['0.0.3', '^0.0.3', true], ['0.0.4', '^0.0.3', false],
    // tilde
    ['1.2.9', '~1.2.3', true], ['1.3.0', '~1.2.3', false], ['1.2.0', '~1.2', true], ['1.3.0', '~1.2', false],
    ['1.9.0', '~1', true], ['2.0.0', '~1', false],
    // exact and comparison operators with partial versions
    ['1.2.3', '=1.2.3', true], ['1.2.4', '=1.2.3', false], ['1.2.9', '=1.2', true], ['1.3.0', '=1.2', false],
    ['1.3.0', '>1.2', true], ['1.2.9', '>1.2', false], ['2.0.0', '>1', true], ['1.9.9', '>1', false],
    ['1.2.0', '>=1.2', true], ['1.1.9', '>=1.2', false],
    ['1.1.9', '<1.2', true], ['1.2.0', '<1.2', false], ['1.2.9', '<=1.2', true], ['1.3.0', '<=1.2', false],
    ['1.9.9', '<=1', true], ['2.0.0', '<=1', false],
    // wildcards
    ['3.4.5', '*', true], ['0.0.1', '*', true], ['1.7.0', '1.*', true], ['2.0.0', '1.*', false],
    ['1.2.7', '1.2.*', true], ['1.3.0', '1.2.*', false], ['1.2.7', '1.2.x', true], ['0.4.0', '0.*', true], ['1.0.0', '0.*', false],
    ['1.2.0', '=1.*', true],
    // comma = AND, with whitespace
    ['1.4.9', '>=1.2, <1.5', true], ['1.5.0', '>=1.2, <1.5', false], ['1.1.0', '>= 1.2 ,< 1.5', false],
    ['1.4.0', '>= 1.2, < 1.5', true],
    // pre-releases only match a comparator naming a pre-release of the same MAJOR.MINOR.PATCH
    ['1.0.0-alpha.2', '^1.0.0-alpha.1', true], ['1.0.0', '^1.0.0-alpha.1', true], ['1.0.1-alpha.1', '^1.0.0-alpha.1', false],
    ['1.0.0-alpha.0', '^1.0.0-alpha.1', false], ['2.0.0-rc.1', '1', false], ['2.0.0-rc.1', '*', false],
    ['2.0.0-rc.1', '>=1.0.0', false], ['2.0.0-rc.1', '>=2.0.0-alpha, <3', true], ['1.3.0-beta', '>=1.2.3-alpha, <1.3.0', false],
    ['1.2.3-beta', '=1.2.3-beta', true], ['1.2.3-beta', '~1.2.3-alpha', true],
    // build metadata is ignored on both sides
    ['0.9.34+deprecated', '0.9', true], ['0.9.34+deprecated', '=0.9.34', true], ['0.9.34', '=0.9.34+anything', true],
  ];
  it.each(table)('%s satisfies "%s" -> %s', (v, req, want) => {
    expect(s.satisfies(v, req)).toBe(want);
    expect(cargoSatisfies(v, req)).toBe(want);
  });
  it.each(['', '1.2.3.4', '>1.*', '~*', '1.*.3', 'v1.2', '^1.2.x-pre', '>=1.2 <1.5', '1.2 || 1.3', 'latest', ','])('rejects invalid requirement "%s"', (req) => {
    expect(parseCargoRequirement(req)).toBeNull();
    expect(cargoSatisfies('1.2.3', req)).toBe(false);
    expect(() => s.satisfies('1.2.3', req)).toThrow(InvalidConstraintError);
  });
  it('an invalid version never satisfies', () => {
    expect(s.satisfies('v1.2.3', '1')).toBe(false);
  });
});

describe('CargoVersionScheme.bumpType (Cargo compatibility: left-most non-zero component)', () => {
  it.each([
    ['1.2.3', '1.2.4', 'patch'], ['1.2.3', '1.3.0', 'minor'], ['1.10.1', '1.11.1', 'minor'], ['1.2.3', '2.0.0', 'major'],
    ['0.37.5', '0.41.0', 'major'], ['0.9.8', '0.9.11', 'patch'], ['0.2.11', '0.3.0', 'major'],
    ['0.0.3', '0.0.4', 'major'], ['0.9.34+deprecated', '0.9.35', 'patch'], ['1.0.0-rc.1', '1.0.0', 'patch'],
  ] as const)('%s -> %s is %s', (from, to, want) => {
    expect(s.bumpType(from, to)).toBe(want);
  });
});

describe('RustSec informational advisories', () => {
  it('reads affected[].database_specific.informational from raw OSV records', () => {
    expect(rustsecInformational(rec('RUSTSEC-2024-0449'))).toBe('unmaintained');
    expect(rustsecInformational(rec('RUSTSEC-2026-0486'))).toBe('unsound');
    expect(rustsecInformational(rec('RUSTSEC-2026-0186'))).toBe('unsound');
    expect(rustsecInformational(rec('RUSTSEC-2020-0011'))).toBe('notice');
    expect(rustsecInformational(rec('RUSTSEC-2026-0007'))).toBeUndefined();
    expect(rustsecInformational(rec('RUSTSEC-2026-0266'))).toBeUndefined();
  });
  it('is deterministic across several affected entries and ignores junk', () => {
    const multi = { affected: [{ database_specific: { informational: 'unsound' } }, { database_specific: { informational: 'notice' } }, {}] };
    expect(rustsecInformational(multi)).toBe('notice');
    expect(rustsecInformational({ affected: [{ database_specific: { informational: 'something-new' } }] })).toBeUndefined();
    expect(rustsecInformational(null)).toBeUndefined();
    expect(rustsecInformational({ affected: 'x' })).toBeUndefined();
  });
  it('reads the proposed Advisory.informational field structurally', () => {
    const base: Advisory = { id: 'RUSTSEC-2024-0449', aliases: [], sources: ['osv'], summary: '', published: '', modified: '', cvss: [], affected: [], references: [] };
    expect(advisoryInformational(base)).toBeUndefined();
    expect(advisoryInformational({ ...base, informational: 'unmaintained' } as Advisory)).toBe('unmaintained');
    expect(advisoryInformational({ ...base, informational: 42 } as unknown as Advisory)).toBeUndefined();
  });
});
