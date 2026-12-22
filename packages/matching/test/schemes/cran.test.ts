import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import type { AffectedRange, RangeEvent } from '@cvecatcher/contracts';
import { versionSchemeConformance } from '@cvecatcher/contracts/conformance';
import {
  compareCranVersions, cranSatisfies, CranVersionScheme, parseCranRequirement, parseCranVersion,
} from '../../src/schemes/cran.js';
import { GenericVersionScheme } from '../../src/schemes/generic.js';
import { InvalidConstraintError, InvalidVersionError } from '../../src/errors.js';

const s = new CranVersionScheme();

versionSchemeConformance('cran', () => new CranVersionScheme(), {
  lower: '1.2.3', higher: '1.10.0', patchOf: '1.2-4', minorOf: '1.3', majorOf: '2.0',
});
versionSchemeConformance('cran (dash separators)', () => new CranVersionScheme(), {
  lower: '0.1-3', higher: '0.1-10', patchOf: '0.1-9', minorOf: '0.2-0', majorOf: '1.0-0',
});

// ---------------------------------------------------------------- recorded RSEC records (OSV CRAN dump, 2026-11-28, all 14)
interface OsvRec {
  id: string;
  aliases: string[];
  affected: { package: { name: string }; ranges: { type: 'ECOSYSTEM' | 'SEMVER'; events: RangeEvent[] }[]; versions?: string[] }[];
}
const RECORDS = JSON.parse(readFileSync(new URL('./cran.rsec-fixtures.json', import.meta.url), 'utf8')) as OsvRec[];
const rec = (id: string) => RECORDS.find((r) => r.id === id)!;
/** The parts of mapOsvRecord the scheme sees (advisory-plane owns the real mapper). */
const ranges = (r: OsvRec): AffectedRange[] => r.affected.map((a) => ({
  ecosystem: 'cran', packageName: a.package.name, ranges: a.ranges, ...(a.versions ? { versions: a.versions } : {}),
}));
const affected = (id: string, v: string) => ranges(rec(id)).some((r) => s.isAffected(v, r));

describe('CranVersionScheme: validity (R valid_package_version_regexp)', () => {
  it.each([
    ['1.2', true], ['1.2.3', true], ['0.1-3', true], ['7.3-54', true], ['1.2.2-2', true], ['0.0.0.9009', true],
    ['3.1-152', true], ['1.01', true], ['2.0.0', true], ['1.0-10', true],
    ['1', false], ['', false], ['v1.2', false], ['1.2a', false], ['1.2-', false], ['1..2', false], ['1.2.', false],
    ['1.2-rc1', false], [' 1.2', false], ['1.2 ', false], ['1_2', false], ['*', false], ['1.2+3', false],
  ])('%s -> %s', (v, ok) => {
    expect(s.isValid(v)).toBe(ok);
    expect(parseCranVersion(v) !== null).toBe(ok);
  });
  it('compare and bumpType throw InvalidVersionError on invalid input', () => {
    expect(() => s.compare('1', '1.0')).toThrow(InvalidVersionError);
    expect(() => s.bumpType('1.0', 'x')).toThrow(InvalidVersionError);
    expect(() => compareCranVersions('1.0', 'v1.1')).toThrow(InvalidVersionError);
  });
});

describe('CranVersionScheme: precedence (utils::compareVersion)', () => {
  // Dogfood r-renv bug 3: the cases where the generic scheme disagrees with R, plus the ones where it agrees.
  const table: [string, string, number, number][] = [
    // a, b, R (expected), generic (as shipped)
    ['1.2-3', '1.2.3', 0, -1],
    ['0.1-10', '0.1.9', 1, -1],
    ['1.0-10', '1.0.9', 1, -1],
    ['1.2.2-2', '1.2.2.1', 1, -1],
    ['2.0', '2.0.0', -1, 0],
    ['0.1-3', '0.1-9', -1, -1],
  ];
  it.each(table)('%s vs %s -> %i (R)', (a, b, want) => {
    expect(Math.sign(s.compare(a, b))).toBe(want);
    expect(Math.sign(s.compare(b, a))).toBe(-want || 0);
  });
  it('documents where the generic scheme gets it wrong (why CRAN never uses genericFallback)', () => {
    const g = new GenericVersionScheme('cran');
    for (const [a, b, , generic] of table) expect(Math.sign(g.compare(a, b)), `${a} vs ${b}`).toBe(generic);
    expect(table.filter(([a, b, r]) => Math.sign(g.compare(a, b)) !== r)).toHaveLength(5);
  });
  it('orders a real mixed-separator history strictly ascending (igraph, png, commonmark from crandb)', () => {
    const ascending = [
      '0.5.2', '0.5.2-2', '0.5.3', '0.5.5', '0.5.5-1', '0.5.5-4', '0.6', '0.6-1', '0.6-3', '0.6.4', '0.6.5-2', '0.6.6',
      '1.2.2', '1.2.2-2', '1.2.3', '1.2.4', '1.2.4.1', '1.2.4.2', '1.2.5', '1.2.10', '1.5.0', '1.5.0.1', '2.0.1.1', '2.3.4',
    ];
    for (let i = 1; i < ascending.length; i++) {
      expect(s.compare(ascending[i - 1]!, ascending[i]!), `${ascending[i - 1]} < ${ascending[i]}`).toBeLessThan(0);
    }
    const shuffled = [...ascending].reverse();
    shuffled.splice(4, 0, shuffled.splice(11, 1)[0]!);
    expect([...shuffled].sort((a, b) => s.compare(a, b))).toEqual(ascending);
  });
  it('is integer-wise: leading zeros are ignored and big components compare exactly', () => {
    expect(s.compare('1.01', '1.1')).toBe(0);
    expect(s.compare('1.9', '1.10')).toBeLessThan(0);
    expect(s.compare('0.9.22', '1.0')).toBeLessThan(0);
    expect(s.compare('1.0.9007199254740993', '1.0.9007199254740992')).toBeGreaterThan(0);
    expect(s.compare('1.8', '1.8.0')).toBeLessThan(0); // commonmark: OSV lists "1.8", CRAN published "1.8.0"
  });
});

describe('CranVersionScheme: OSV ranges (RSEC records)', () => {
  it('every versions[] entry of all 14 records is affected by its own record (149 checks)', () => {
    let checks = 0;
    for (const r of RECORDS) {
      for (const a of r.affected) {
        for (const v of a.versions ?? []) {
          checks++;
          // Range evaluation alone (versions[] removed), so the ranges are really evaluated with R ordering.
          expect(s.isAffected(v, { ranges: a.ranges }), `${r.id} ${a.package.name}@${v}`).toBe(true);
        }
      }
    }
    expect(RECORDS).toHaveLength(14);
    expect(checks).toBe(149);
  });
  it('boundaries: fixed is exclusive, introduced inclusive, mixed separators respected', () => {
    const table: [string, string, boolean][] = [
      ['RSEC-2023-8', '1.9.1', true], ['RSEC-2023-8', '1.9.2', false], ['RSEC-2023-8', '0.2', true], ['RSEC-2023-8', '0.1-9', false],
      ['RSEC-2023-6', '1.7', true], ['RSEC-2023-6', '1.8', false], ['RSEC-2023-6', '1.8.0', false], ['RSEC-2023-6', '1.9.1', false],
      ['RSEC-2023-4', '1.2.2', true], ['RSEC-2023-4', '1.2.2-1', true], ['RSEC-2023-4', '1.2.2.1', true], ['RSEC-2023-4', '1.2.2-2', false],
      ['RSEC-2023-4', '1.2.2.2', false], ['RSEC-2023-4', '1.2.3', false], ['RSEC-2023-4', '0.7.0', false],
      ['RSEC-2026-1', '0.1-8', true], ['RSEC-2026-1', '0.1.8', true], ['RSEC-2026-1', '0.1-9', false], ['RSEC-2026-1', '0.1-10', false],
      ['RSEC-2026-1', '0.1-2', false],
      ['RSEC-2026-0', '0.3.1', true], ['RSEC-2026-0', '9.9', true], // widgetframe: no fix
    ];
    for (const [id, v, want] of table) expect(affected(id, v), `${id} ${v}`).toBe(want);
  });
  it('dogfood ground truth: cran-cookbook 4 and datamations 5 findings (osv-scanner 2.7.1 --no-ignore)', () => {
    const locks: Record<string, Record<string, string>> = {
      'cran-cookbook/renv.lock': { gh: '1.4.1', commonmark: '1.9.1', jsonlite: '1.8.9' },
      'cran-cookbook/website/renv.lock': { gh: '1.4.1', commonmark: '1.9.1', jsonlite: '1.8.8' },
      'datamations/renv.lock': { gh: '1.3.0', commonmark: '1.7', jsonlite: '1.7.2' },
    };
    const found: string[] = [];
    for (const [lock, pkgs] of Object.entries(locks)) {
      for (const [name, version] of Object.entries(pkgs)) {
        for (const r of RECORDS) {
          if (ranges(r).some((a) => a.packageName === name && s.isAffected(version, a))) found.push(`${lock} ${name}@${version} ${r.id}`);
        }
      }
    }
    expect(found.sort()).toEqual([
      'cran-cookbook/renv.lock commonmark@1.9.1 RSEC-2023-8',
      'cran-cookbook/renv.lock gh@1.4.1 RSEC-2025-0',
      'cran-cookbook/website/renv.lock commonmark@1.9.1 RSEC-2023-8',
      'cran-cookbook/website/renv.lock gh@1.4.1 RSEC-2025-0',
      'datamations/renv.lock commonmark@1.7 RSEC-2023-6',
      'datamations/renv.lock commonmark@1.7 RSEC-2023-7',
      'datamations/renv.lock commonmark@1.7 RSEC-2023-8',
      'datamations/renv.lock gh@1.3.0 RSEC-2025-0',
      'datamations/renv.lock jsonlite@1.7.2 RSEC-2023-3',
    ]);
  });
  it('a bound written with the other separator matches the same versions', () => {
    const dot: AffectedRange = { ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }, { fixed: '1.0.10' }] }] };
    const dash: AffectedRange = { ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }, { fixed: '1.0-10' }] }] };
    for (const v of ['1.0-9', '1.0.9', '1.0-10', '1.0.10', '1.0-11', '0.9']) expect(s.isAffected(v, dot)).toBe(s.isAffected(v, dash));
    expect(s.isAffected('1.0-9', dash)).toBe(true);
    expect(s.isAffected('1.0.10', dash)).toBe(false);
  });
  it('explicit versions[] match by R equality ("1.2-3" listed, "1.2.3" installed)', () => {
    expect(s.isAffected('1.2.3', { ranges: [], versions: ['1.2-3'] })).toBe(true);
    expect(s.isAffected('1.2.3.0', { ranges: [], versions: ['1.2-3'] })).toBe(false);
  });
  it('throws on an invalid version or bound instead of mis-matching', () => {
    expect(() => s.isAffected('1', { ranges: [] })).toThrow(InvalidVersionError);
    expect(() => s.isAffected('1.0', { ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '1.0b1' }] }] })).toThrow(InvalidVersionError);
    // A one-component bound is read as R would ("1" < "1.0").
    expect(s.isAffected('1.0', { ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '1' }] }] })).toBe(true);
    expect(s.isAffected('0.9', { ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }, { fixed: '1' }] }] })).toBe(true);
  });
});

describe('CranVersionScheme.satisfies (DESCRIPTION requirements)', () => {
  const table: [string, string, boolean][] = [
    ['1.2.0', '(>= 1.2.0)', true], ['1.2', '(>= 1.2.0)', false], ['1.2-1', '>= 1.2', true], ['1.1.9', '>= 1.2', false],
    ['0.3.4.9000', '(>= 0.3.4.9000)', true], ['0.3.4', '(>= 0.3.4.9000)', false],
    ['2.1.0', '(> 2.1.0)', false], ['2.1.0-1', '(> 2.1.0)', true],
    ['1.0-3', '(== 1.0.3)', true], ['1.0-3', '== 1.0-4', false], ['1.0-3', '!= 1.0-4', true], ['1.0-4', '!= 1.0.4', false],
    ['1.9', '(< 2)', true], ['2.0', '(< 2)', false], ['2.0', '(<= 2.0)', true], ['2.0.0', '(<= 2.0)', false],
    ['1.5', '>= 1.0, < 2.0', true], ['2.0', '>= 1.0, < 2.0', false],
    ['4.4.0', '>= 4.1', true], ['4.0.5', '>= 4.1', false], ['4.1.0', '(>=4.1)', true],
    ['9.9', '', true], ['9.9', '*', true],
  ];
  it.each(table)('%s satisfies %s -> %s', (v, req, want) => {
    expect(s.satisfies(v, req)).toBe(want);
    expect(cranSatisfies(v, req)).toBe(want);
  });
  it('invalid requirements throw InvalidConstraintError; invalid versions do not match', () => {
    for (const bad of ['^1.2', '~1.2', '>= x', '>=', '1.2', '>= 1.2 || < 1', '(>= 1.2']) {
      expect(() => s.satisfies('1.2', bad), bad).toThrow(InvalidConstraintError);
      expect(parseCranRequirement(bad), bad).toBeNull();
    }
    expect(s.satisfies('1', '>= 0.1')).toBe(false);
    expect(cranSatisfies('1.2', '^1')).toBe(false);
  });
});

describe('CranVersionScheme.bumpType', () => {
  it.each([
    ['1.7', '1.9.2', 'minor'], ['1.4.1', '1.5.0', 'minor'], ['1.7.2', '1.8.8', 'minor'], ['1.9.1', '1.9.2', 'patch'],
    ['0.1-3', '0.1-9', 'patch'], ['0.1-8', '0.2', 'minor'], ['3.0.1', '4.0', 'major'], ['1.2', '1.2.1', 'patch'],
    ['1.2.4', '1.2.4.1', 'patch'], ['1.2-3', '1.2.3', 'patch'], ['0.9.22', '1.0', 'major'], ['1.01', '1.1.0', 'patch'],
  ] as const)('%s -> %s is %s', (from, to, want) => {
    expect(s.bumpType(from, to)).toBe(want);
  });
});

describe('determinism', () => {
  it('compare is antisymmetric and consistent with equality over the RSEC version corpus', () => {
    const all = [...new Set(RECORDS.flatMap((r) => r.affected.flatMap((a) => a.versions ?? [])))].sort();
    for (const a of all) {
      for (const b of all) {
        expect(Math.sign(s.compare(a, b))).toBe(-Math.sign(s.compare(b, a)) || 0);
      }
    }
    const sorted1 = [...all].sort((a, b) => s.compare(a, b) || (a < b ? -1 : 1));
    const sorted2 = [...all].reverse().sort((a, b) => s.compare(a, b) || (a < b ? -1 : 1));
    expect(sorted1).toEqual(sorted2);
  });
});
