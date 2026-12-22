import { describe, expect, it } from 'vitest';
import type { AffectedRange } from '@cvecatcher/contracts';
import { versionSchemeConformance } from '@cvecatcher/contracts/conformance';
import { GenericVersionScheme, InvalidVersionError } from '../../src/index.js';
import {
  NuGetVersionScheme, normalizeNuGetId, normalizeNuGetVersion, nugetSatisfies, parseNuGetRange, parseNuGetVersion,
} from '../../src/schemes/nuget.js';

const s = new NuGetVersionScheme();

versionSchemeConformance('nuget', () => new NuGetVersionScheme(), {
  lower: '13.0.1', higher: '13.0.10', patchOf: '13.0.4', minorOf: '13.1.0', majorOf: '14.0.0',
});
versionSchemeConformance('nuget (pre-release + 4-part legacy)', () => new NuGetVersionScheme(), {
  lower: '2.0.0-preview.11', higher: '2.0.0', patchOf: '2.0.0.1', minorOf: '2.7.5', majorOf: '3.0.0-preview1',
});

describe('nuget: validity', () => {
  it.each([
    '1', '1.0', '1.0.0', '1.0.0.0', '01.2', '1.0.0-beta', '1.0.0-beta.1', '1.0.0-beta2', '1.0.0-rc-1', '1.0.0+sha.abc',
    '1.0.0-beta+meta-data.1', '2147483647.0', ' 1.2.3 ', '1.0.0-0', '1.2.3.4-Preview.5',
  ])('valid %j', (v) => expect(s.isValid(v)).toBe(true));
  it.each([
    '', 'v1.0.0', '1.0.0.0.0', '1.', '.1', '1..0', '1.0.0-', '1.0.0-beta..1', '1.0.0+', '1.0.0-be_ta', 'latest', '2147483648.0',
    '-1.0', '1.0.0-beta+', '1.*', '[1.0]',
  ])('invalid %j', (v) => expect(s.isValid(v)).toBe(false));
  it('compare throws InvalidVersionError on invalid input', () => {
    expect(() => s.compare('v1', '1')).toThrow(InvalidVersionError);
  });
});

describe('nuget: ordering (NuGet.Versioning VersionComparer.Default)', () => {
  it.each([
    // numeric parts, 4-part legacy versions
    ['1.0.0', '1.0.0.1'], ['1.0.0.1', '1.0.1'], ['1.2.9', '1.10.0'], ['13.0.1', '13.0.4'], ['9.0.2', '10.0.14'],
    // any label is a pre-release (dogfood 5.5: the generic scheme got these backwards)
    ['1.0.0-nightly.5', '1.0.0'], ['1.0.0-ci', '1.0.0'], ['1.0.0-final', '1.0.0'], ['1.0.0-zzz', '1.0.0'],
    // label identifiers: numeric by value, numeric < alphanumeric, fewer identifiers first
    ['1.0.0-alpha', '1.0.0-alpha.1'], ['1.0.0-alpha.1', '1.0.0-alpha.beta'], ['1.0.0-beta.2', '1.0.0-beta.11'],
    ['1.0.0-1', '1.0.0-alpha'], ['1.0.0-rc.1', '1.0.0'], ['2.0.0-preview.11', '2.0.0-preview.12'],
    // SemVer 1 legacy labels compare as strings (NuGet orders beta10 below beta2)
    ['1.0.0-beta10', '1.0.0-beta2'], ['4.20.0-rc', '4.20.0'], ['4.18.4', '4.20.0-rc'],
    ['8.0.0-preview.1.23110.8', '8.0.0-rc.1.23419.4'], ['3.0.0-preview1', '3.0.0'],
  ])('%s < %s', (a, b) => {
    expect(Math.sign(s.compare(a, b))).toBe(-1);
    expect(Math.sign(s.compare(b, a))).toBe(1);
  });
  it.each([
    ['1.0', '1.0.0.0'], ['1', '1.0.0'], ['01.02.03', '1.2.3'], ['1.0.0+sha.abc', '1.0.0'], ['1.0.0-BETA', '1.0.0-beta'],
    ['1.0.0-Beta.1+x', '1.0.0-beta.1+y'], ['1.0.0-alpha.01', '1.0.0-alpha.1'],
  ])('%s == %s', (a, b) => expect(s.compare(a, b)).toBe(0));

  it('dogfood 5.5: NuGet orders the cases the generic fallback got wrong (generic partly fixed since WP-33)', () => {
    for (const [a, b, nuget] of [
      ['1.0.0-nightly.5', '1.0.0', -1], ['1.0.0-ci', '1.0.0', -1], ['1.0.0-final', '1.0.0', -1], ['1.0.0+sha.abc', '1.0.0', 0],
    ] as const) {
      expect(Math.sign(s.compare(a, b))).toBe(nuget);
    }
  });

  it('sorting is deterministic and total', () => {
    const vs = ['1.0.0', '1.0.0-beta2', '1.0', '1.0.0-beta10', '1.0.0.1', '0.9', '1.0.0-alpha', '1.0.0-alpha.1'];
    const sorted = [...vs].sort((a, b) => s.compare(a, b) || (a < b ? -1 : 1));
    expect(sorted).toEqual(['0.9', '1.0.0-alpha', '1.0.0-alpha.1', '1.0.0-beta10', '1.0.0-beta2', '1.0', '1.0.0', '1.0.0.1']);
  });
});

describe('nuget: normalization helpers', () => {
  it.each([
    ['1.0', '1.0.0'], ['1.0.0.0', '1.0.0'], ['1.0.0.4', '1.0.0.4'], ['01.002.3', '1.2.3'], ['1.2.3-Beta.1+sha', '1.2.3-Beta.1'], ['2', '2.0.0'],
  ])('normalizeNuGetVersion(%s) = %s', (v, want) => expect(normalizeNuGetVersion(v)).toBe(want));
  it('ids are case-insensitive (dogfood 5.2: OSV spells Moq "moq")', () => {
    expect(normalizeNuGetId('Moq')).toBe(normalizeNuGetId('moq'));
    expect(normalizeNuGetId(' Newtonsoft.Json ')).toBe('newtonsoft.json');
    expect(normalizeNuGetId('Magick.NET-Q16-x64')).toBe(normalizeNuGetId('magick.net-q16-x64'));
  });
  it('parses parts and labels', () => {
    expect(parseNuGetVersion('1.2.3.4-rc.1+build.5')).toEqual({ parts: [1n, 2n, 3n, 4n], partCount: 4, release: ['rc', '1'], metadata: 'build.5' });
  });
});

describe('nuget: isAffected with real OSV NuGet ranges', () => {
  const range = (...events: AffectedRange['ranges'][number]['events']): AffectedRange => ({ ecosystem: 'nuget', ranges: [{ type: 'ECOSYSTEM', events }] });
  // GHSA-v5pm-xwqc-g5wc (Microsoft.OpenApi): [2.0.0-preview.11, 2.7.5), [3.0.0, 3.5.4); introduced is a pre-release.
  const openApi: AffectedRange = {
    ecosystem: 'nuget', packageName: 'Microsoft.OpenApi',
    ranges: [
      { type: 'ECOSYSTEM', events: [{ introduced: '2.0.0-preview.11' }, { fixed: '2.7.5' }] },
      { type: 'ECOSYSTEM', events: [{ introduced: '3.0.0' }, { fixed: '3.5.4' }] },
    ],
  };
  it.each([
    ['2.7.5', false], ['2.7.4', true], ['2.0.0-preview.11', true], ['2.0.0-preview.10', false], ['2.0.0-preview.9', false],
    ['1.6.22', false], ['3.0.0-preview1', false], ['3.0.0', true], ['3.5.3', true], ['3.5.4', false], ['2.7.5.0', false], ['2.7.4.9', true],
  ] as const)('Microsoft.OpenApi %s affected=%s', (v, want) => expect(s.isAffected(v, openApi)).toBe(want));

  // GHSA-2m69-gcr7-jv3q (SQLitePCLRaw.lib.e_sqlite3): last_affected 2.1.11 (inclusive).
  const sqlite = range({ introduced: '0' }, { last_affected: '2.1.11' });
  it.each([['2.1.11', true], ['2.1.10', true], ['2.1.12-pre20250101', false], ['2.1.13', false], ['2.1.11.1', false]] as const)(
    'SQLitePCLRaw %s affected=%s', (v, want) => expect(s.isAffected(v, sqlite)).toBe(want),
  );

  // GHSA-6r78-m64m-qwcf (moq): [4.20.0-rc, 4.20.2)
  const moq = range({ introduced: '4.20.0-rc' }, { fixed: '4.20.2' });
  it.each([['4.18.4', false], ['4.20.0-rc', true], ['4.20.0', true], ['4.20.1', true], ['4.20.2', false], ['4.20.72', false]] as const)(
    'Moq %s affected=%s', (v, want) => expect(s.isAffected(v, moq)).toBe(want),
  );

  // GHSA-5crp-9r3c-p9vr (Newtonsoft.Json): < 13.0.1
  const nj = range({ introduced: '0' }, { fixed: '13.0.1' });
  it.each([['12.0.1', true], ['13.0.1', false], ['13.0.1-beta1', true], ['13.0.4', false], ['13.0', true]] as const)(
    'Newtonsoft.Json %s affected=%s', (v, want) => expect(s.isAffected(v, nj)).toBe(want),
  );

  it('a fixed version written with fewer parts matches the normalized form', () => {
    expect(s.isAffected('5.0.3', range({ introduced: '5.0' }, { fixed: '5.0.3' }))).toBe(false);
    expect(s.isAffected('5.0.0', range({ introduced: '5.0' }, { fixed: '5.0.3' }))).toBe(true);
  });
  it('explicit versions list compares semantically (1.0 == 1.0.0)', () => {
    expect(s.isAffected('1.0.0', { ranges: [], versions: ['1.0'] })).toBe(true);
    expect(s.isAffected('1.0.0-BETA', { ranges: [], versions: ['1.0.0-beta'] })).toBe(true);
  });
  it('1,093 range events in the NuGet dump carry a pre-release: 1.0.0-nightly is below fixed 1.0.0', () => {
    expect(s.isAffected('1.0.0-nightly', range({ introduced: '0' }, { fixed: '1.0.0' }))).toBe(true);
  });
  it('throws on invalid range events instead of mis-matching', () => {
    expect(() => s.isAffected('1.0.0', range({ introduced: '0' }, { fixed: 'v1.0.1' }))).toThrow(InvalidVersionError);
  });
});

describe('nuget: version ranges (VersionRange.Parse)', () => {
  it.each([
    // bare version = minimum, inclusive
    ['1.0.0', '1.0', true], ['2.0.0', '1.0', true], ['0.9.0', '1.0', false], ['1.0.0-beta', '1.0', false],
    // exact
    ['1.0.0', '[1.0]', true], ['1.0.1', '[1.0]', false], ['1.0.0.0', '[1.0.0]', true],
    // intervals
    ['1.5.0', '[1.0,2.0)', true], ['2.0.0', '[1.0,2.0)', false], ['2.0.0', '[1.0,2.0]', true], ['1.0.0', '(1.0,2.0)', false],
    ['1.0.1', '(1.0,)', true], ['0.5.0', '(,1.0]', true], ['1.0.0', '(,1.0]', true], ['1.0.0', '(,1.0)', false],
    ['3.0.0', '[1.0,]', true], ['1.5.0', '[ 1.0 , 2.0 )', true], ['2.0.0-beta', '[1.0,2.0)', true],
    // floating
    ['1.9.0', '1.*', true], ['2.0.0', '1.*', false], ['1.9.0-beta', '1.*', false], ['1.2.9', '1.2.*', true], ['1.3.0', '1.2.*', false],
    ['1.2.3.9', '1.2.3.*', true], ['1.2.4', '1.2.3.*', false],
    ['1.0.0-beta.5', '1.0.0-*', true], ['1.0.0', '1.0.0-*', true], ['1.0.1-beta', '1.0.0-*', false],
    ['1.0.0-beta.5', '1.0.0-beta.*', true], ['1.0.0-rc.1', '1.0.0-beta.*', false], ['1.0.0-beta2', '1.0.0-beta*', true],
    ['1.0.0-BETA2', '1.0.0-beta*', true],
    ['7.0.0', '*', true], ['7.0.0-rc', '*', false], ['7.0.0-rc', '*-*', true], ['1.5.0-rc', '1.*-*', true], ['2.0.0-rc', '1.*-*', false],
    ['1.5.0', '[1.*, 2.0)', true], ['2.0.0', '[1.*, 2.0)', false],
    // empty constraint (version-less PackageReference under CPM)
    ['1.0.0', '', true],
    // invalid input
    ['1.0.0', '(1.0)', false], ['1.0.0', '[1.0)', false], ['1.0.0', '(,)', false], ['1.0.0', '[2.0,1.0]', false], ['1.0.0', '^1.0', false],
    ['bogus', '1.0', false], ['1.0.0', '1.*.0', false],
  ] as const)('%s satisfies %j = %s', (v, c, want) => expect(nugetSatisfies(v, c)).toBe(want));
  it('parses interval endpoints', () => {
    const r = parseNuGetRange('(1.0,2.0]')!;
    expect(r.minInclusive).toBe(false);
    expect(r.maxInclusive).toBe(true);
    expect(normalizeNuGetVersion(r.min!)).toBe('1.0.0');
    expect(normalizeNuGetVersion(r.max!)).toBe('2.0.0');
    expect(parseNuGetRange('1.*')?.float?.kind).toBe('minor');
    expect(parseNuGetRange('1.0.0-beta*')?.float?.releasePrefix).toBe('beta');
  });
});

describe('nuget: bumpType', () => {
  it.each([
    ['1.2.3', '1.2.4', 'patch'], ['1.2.3', '1.2.3.1', 'patch'], ['1.2.3-rc', '1.2.3', 'patch'], ['1.2.3', '1.3.0', 'minor'],
    ['1.2.3', '2.0.0', 'major'], ['12.0.1', '13.0.1', 'major'], ['4.20.0', '4.20.2', 'patch'], ['1.0', '1.0.0.1', 'patch'],
  ] as const)('%s -> %s is %s', (a, b, want) => expect(s.bumpType(a, b)).toBe(want));
});
