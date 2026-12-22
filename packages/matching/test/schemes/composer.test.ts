import { describe, expect, it } from 'vitest';
import type { AffectedRange } from '@cvecatcher/contracts';
import { versionSchemeConformance } from '@cvecatcher/contracts/conformance';
import {
  ComposerVersionScheme, composerSatisfies, composerStability, isComposerBranch, normalizeComposerVersion, phpVersionCompare,
} from '../../src/schemes/composer.js';
import { InvalidVersionError } from '../../src/errors.js';

versionSchemeConformance('composer', () => new ComposerVersionScheme(), {
  lower: '9.52.16', higher: '9.52.17', patchOf: '9.52.20', minorOf: '9.53.0', majorOf: '10.0.0',
});
versionSchemeConformance('composer (v prefix + stabilities)', () => new ComposerVersionScheme(), {
  lower: 'v6.4.0-RC1', higher: '6.4.0', patchOf: 'v6.4.7', minorOf: 'v6.5.0-beta1', majorOf: 'v7.0.0',
});

const s = new ComposerVersionScheme();
const eco = (events: AffectedRange['ranges'][number]['events']): AffectedRange =>
  ({ ecosystem: 'composer', packageName: 'laravel/framework', ranges: [{ type: 'ECOSYSTEM', events }] });

describe('normalizeComposerVersion (composer VersionParser::normalize)', () => {
  it.each([
    ['1', '1.0.0.0'],
    ['1.2', '1.2.0.0'],
    ['v9.52.16', '9.52.16.0'],
    ['V2.0.0', '2.0.0.0'],
    ['1.2.3.4', '1.2.3.4'],
    ['v1.2-beta2', '1.2.0.0-beta2'],
    ['1.0.0-b2', '1.0.0.0-beta2'],
    ['1.0.0-a1', '1.0.0.0-alpha1'],
    ['1.0.0-rc.1', '1.0.0.0-RC1'],
    ['1.0.0RC1', '1.0.0.0-RC1'],
    ['1.0.0-p1', '1.0.0.0-patch1'],
    ['1.0.0-pl2', '1.0.0.0-patch2'],
    ['1.0.0-stable', '1.0.0.0'],
    ['1.0.0-dev', '1.0.0.0-dev'],
    ['1.0.0-beta1-dev', '1.0.0.0-beta1-dev'],
    ['1.0.0+build.5', '1.0.0.0'],
    ['1.0.0@beta', '1.0.0.0'],
    ['1.0.x-dev as 1.0.5', '1.0.9999999.9999999-dev'],
    ['20240101', '20240101'],
    ['2024.01.01', '2024.01.01.0'], // 4 digits fit the classical pattern first, exactly as Composer does
    ['2024-01-01', '2024.01.01'], // date-based: separators become dots
    ['202401011200', '202401011200'],
    ['  1.0  ', '1.0.0.0'],
  ])('%s -> %s', (input, out) => expect(normalizeComposerVersion(input)).toBe(out));

  it.each([
    ['dev-master', 'dev-master'],
    ['master', 'dev-master'],
    ['dev-feature/foo', 'dev-feature/foo'],
    ['2.x-dev', '2.9999999.9999999.9999999-dev'],
    ['1.0.x-dev', '1.0.9999999.9999999-dev'],
  ])('branch %s -> %s', (input, out) => {
    expect(normalizeComposerVersion(input)).toBe(out);
    expect(isComposerBranch(out)).toBe(true);
  });

  it.each(['', 'foo', '1.0.0-foo', 'dev-', '1.2.3.4.5', 'x'.repeat(200)])('rejects %j', (v) => expect(normalizeComposerVersion(v)).toBeNull());
});

describe('ordering (PHP version_compare on normalized versions)', () => {
  it('sorts stabilities dev < alpha < beta < RC < stable < patch', () => {
    const shuffled = ['1.0.0-p1', '1.0.0', '1.0.0-RC2', '1.0.0-beta2', '1.0.0-RC1', '1.0.0-alpha1', '1.0.0-dev', '1.0.0-beta10', '0.9.9', '1.0.1'];
    expect([...shuffled].sort((a, b) => s.compare(a, b))).toEqual([
      '0.9.9', '1.0.0-dev', '1.0.0-alpha1', '1.0.0-beta2', '1.0.0-beta10', '1.0.0-RC1', '1.0.0-RC2', '1.0.0', '1.0.0-p1', '1.0.1',
    ]);
  });
  it.each([
    ['v9.52.16', '9.52.16', 0],
    ['1.0', '1.0.0.0', 0],
    ['1.10.0', '1.9.0', 1],
    ['1.0.0-beta2', '1.0.0-RC1', -1],
    ['1.0.0-p1', '1.0.0', 1],
    ['1.0.0-beta1-dev', '1.0.0-beta1', -1],
    ['1.0.0-b1', '1.0.0-beta1', 0],
    ['1.0.0-pl1', '1.0.0-patch1', 0],
    ['20240101', '2.0.0', 1],
  ])('compare(%s, %s) = %i', (a, b, r) => expect(Math.sign(s.compare(a, b))).toBe(r));

  it('is antisymmetric and consistent over the dogfood versions', () => {
    const vs = ['v9.52.16', '9.52.17', 'v6.4.7', '6.4.29', '3.4.3', '3.4.10', '2.7.0', '2.9.1', '1.0.0-RC1', 'v1.0.0', '1.0.0-p1', '10.50.4'];
    for (const a of vs) for (const b of vs) expect(Math.sign(s.compare(a, b))).toBe(-Math.sign(s.compare(b, a)) || 0);
  });

  it('phpVersionCompare matches documented PHP results', () => {
    expect(phpVersionCompare('5.2', '5.2.0')).toBe(-1); // raw PHP; Composer pads first, the scheme compares padded strings
    expect(phpVersionCompare('1.0rc1', '1.0')).toBe(-1);
    expect(phpVersionCompare('1.0pl1', '1.0')).toBe(1);
    expect(phpVersionCompare('1.0-dev', '1.0-alpha')).toBe(-1);
  });

  it('throws InvalidVersionError for branches and garbage', () => {
    expect(() => s.compare('dev-master', '1.0.0')).toThrow(InvalidVersionError);
    expect(() => s.compare('1.0.0', 'nope')).toThrow(InvalidVersionError);
  });
});

describe('isValid: dev branches are never matched', () => {
  it.each(['dev-master', 'dev-main', '2.x-dev', '1.0.x-dev', 'master', 'garbage'])('%s is invalid', (v) => expect(s.isValid(v)).toBe(false));
  it.each(['1.0.0', 'v1.0.0', '1.0.0-dev', '1.0.0-RC1', '20240101'])('%s is valid', (v) => expect(s.isValid(v)).toBe(true));
  it('isAffected throws for a branch version (matcher logs "invalid asset version" and skips)', () => {
    expect(() => s.isAffected('dev-master', eco([{ introduced: '0' }]))).toThrow(InvalidVersionError);
  });
  it('composerStability', () => {
    expect(composerStability('1.0.0.0')).toBe('stable');
    expect(composerStability('1.0.0.0-patch1')).toBe('stable');
    expect(composerStability('1.0.0.0-RC1')).toBe('RC');
    expect(composerStability('1.0.0.0-beta1-dev')).toBe('dev');
    expect(composerStability('dev-master')).toBe('dev');
  });
});

describe('isAffected (OSV Packagist ranges have no "v"; 116 of 264 monica lock versions do)', () => {
  it('laravel/framework v9.52.16 is affected by GHSA-gv7v-rgg6-548h (fixed 9.52.17)', () => {
    const r = eco([{ introduced: '0' }, { fixed: '6.20.45' }, { introduced: '7.0.0' }, { fixed: '7.30.7' }, { introduced: '8.0.0' }, { fixed: '8.83.28' }, { introduced: '9.0.0' }, { fixed: '9.52.17' }, { introduced: '10.0.0' }, { fixed: '10.48.23' }]);
    expect(s.isAffected('v9.52.16', r)).toBe(true);
    expect(s.isAffected('v9.52.17', r)).toBe(false);
    expect(s.isAffected('v10.48.22', r)).toBe(true);
    expect(s.isAffected('v11.0.0', r)).toBe(false);
  });
  it('and not by a range that starts at 11', () => {
    expect(s.isAffected('v9.52.16', eco([{ introduced: '11.0.0' }, { fixed: '11.31.0' }]))).toBe(false);
  });
  it('pre-releases of the fixed version are still affected', () => {
    const r = eco([{ introduced: '0' }, { fixed: '2.0.0' }]);
    expect(s.isAffected('2.0.0-RC1', r)).toBe(true);
    expect(s.isAffected('2.0.0-p1', r)).toBe(false);
  });
  it('ranges written with pre-release bounds and a v prefix', () => {
    const r = eco([{ introduced: 'v3.0.0-beta1' }, { last_affected: '3.4.3' }]);
    expect(s.isAffected('3.0.0-alpha1', r)).toBe(false);
    expect(s.isAffected('v3.4.3', r)).toBe(true);
    expect(s.isAffected('3.4.4', r)).toBe(false);
  });
  it('explicit versions list compares normalized', () => {
    expect(s.isAffected('v1.0', { ranges: [], versions: ['1.0.0'] })).toBe(true);
  });
});

describe('satisfies (composer VersionParser::parseConstraints)', () => {
  it.each([
    // caret
    ['0.3.9', '^0.3', true], ['0.4.0', '^0.3', false],
    ['0.0.3', '^0.0.3', true], ['0.0.4', '^0.0.3', false],
    ['1.9.0', '^1.2.3', true], ['2.0.0', '^1.2.3', false], ['1.2.2', '^1.2.3', false],
    ['2.0.0-beta1', '^1.0', false], ['1.2.3-RC1', '^1.2.3', true], // lower bound is ">=1.2.3.0-dev"
    // tilde
    ['1.9.0', '~1.2', true], ['2.0.0', '~1.2', false],
    ['1.2.9', '~1.2.3', true], ['1.3.0', '~1.2.3', false],
    ['1.5.0', '~1', true], ['2.0.0', '~1', false],
    // wildcard
    ['1.2.5', '1.2.*', true], ['1.3.0', '1.2.*', false], ['1.2.0', '1.2.x', true], ['0.5.0', '0.*', true],
    ['5.0', '*', true], ['5.0', '', true],
    // hyphen ranges
    ['2.0.5', '1.0 - 2.0', true], ['2.1.0', '1.0 - 2.0', false],
    ['2.0.0', '1.0 - 2.0.0', true], ['2.0.1', '1.0 - 2.0.0', false], ['0.9', '1.0 - 2.0.0', false],
    // comparators, AND / OR
    ['1.5', '>=1.0 <2.0', true], ['1.5', '>=1.0,<2.0', true], ['2.0', '>=1.0, <2.0', false],
    ['2.0.0-beta1', '<2.0', false], ['2.0.0-beta1', '<2.0-dev', false], ['2.0.0-beta1', '<2.0-beta2', true],
    ['1.0.1', '!=1.0.0', true], ['1.0.0', '<>1.0', false],
    ['1.0.0', '> 0.9', true], ['1.0.0', '<= 1.0.0', true],
    ['6.4.7', '^5.4 || ^6.0', true], ['6.4.7', '^5.4 | ^6.0', true], ['7.0.0', '^5.4||^6.0', false],
    // exact / aliases / flags
    ['1.0.0', '1.0.0', true], ['v1.0.0', '1.0', true], ['1.0.1', '1.0', false], ['1.0.0', '=1.0.0', true], ['1.0.0', '==1.0.0', true],
    ['1.5.0', '^1.0@dev', true], ['1.5.0', '1.5.0@stable', true], ['1.0.5', '1.0.x-dev as 1.0.5', false],
    // branches never match
    ['1.0.0', 'dev-master', false], ['1.0.0', 'dev-master#abc123', false],
    // garbage
    ['1.0.0', 'nonsense', false], ['1.0.0', '^foo', false],
  ] as const)('%s satisfies %j: %s', (v, c, ok) => expect(composerSatisfies(v, c)).toBe(ok));

  it('a branch version satisfies nothing', () => {
    expect(s.satisfies('dev-master', '*')).toBe(false);
    expect(s.satisfies('2.x-dev', '^2.0')).toBe(false);
  });
});

describe('bumpType', () => {
  it.each([
    ['v9.52.16', '9.52.17', 'patch'],
    ['v9.52.16', 'v10.50.4', 'major'],
    ['6.4.7', '6.4.29', 'patch'],
    ['2.7.0', '2.9.1', 'minor'],
    ['1.0.0-RC1', '1.0.0', 'patch'],
    ['0.3.0', '0.4.0', 'minor'],
  ] as const)('%s -> %s = %s', (a, b, t) => expect(s.bumpType(a, b)).toBe(t));
});

describe('determinism', () => {
  it('sorting is byte-identical regardless of input order', () => {
    const vs = ['v1.0.0', '1.0.0-RC1', '1.0', '1.0.0-p1', '0.9', '2.0.0-beta1', '1.0.0-dev'];
    const sortStable = (xs: string[]) => [...xs].sort((a, b) => s.compare(a, b) || (a < b ? -1 : a > b ? 1 : 0));
    expect(sortStable(vs)).toEqual(sortStable([...vs].reverse()));
  });
});
