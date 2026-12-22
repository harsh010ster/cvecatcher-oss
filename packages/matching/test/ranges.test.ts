/** Tolerant range evaluation. Every case here is a regression test for a real advisory-data shape. */
import { describe, expect, it } from 'vitest';
import { canonicalJson } from '@cvecatcher/contracts';
import type { AffectedRange, RangeEvent } from '@cvecatcher/contracts';
import { GenericVersionScheme, GoVersionScheme, isAffectedOsv, MavenVersionScheme, NpmVersionScheme, PypiVersionScheme } from '../src/index.js';
import { coerceBoundFor, evaluateAffected, isAffectedTolerant, rangeIssuesOf } from '../src/ranges.js';

const npm = new NpmVersionScheme();
const pypi = new PypiVersionScheme();
const go = new GoVersionScheme();
const maven = new MavenVersionScheme();
const r = (type: 'SEMVER' | 'ECOSYSTEM', ...events: RangeEvent[]): AffectedRange => ({ ranges: [{ type, events }] });
const verdict = (s: Parameters<typeof evaluateAffected>[0], v: string, a: AffectedRange) => evaluateAffected(s, v, a).verdict;

describe('non-canonical bounds are coerced, not dropped (dogfood excalidraw)', () => {
  // GHSA-3h52-269p-cp9r / CVE-2025-48068: ECOSYSTEM range with introduced "13.0"
  const next = r('ECOSYSTEM', { introduced: '13.0' }, { fixed: '14.2.30' });

  it('npm next@14.1.4 and 14.0.4 vs {introduced "13.0", fixed "14.2.30"} are affected', () => {
    expect(() => isAffectedOsv(npm, '14.1.4', next)).toThrow(); // the old behaviour: the whole range was skipped
    expect(verdict(npm, '14.1.4', next)).toBe('affected');
    expect(verdict(npm, '14.0.4', next)).toBe('affected');
    expect(verdict(npm, '12.3.4', next)).toBe('not-affected');
    expect(verdict(npm, '14.2.30', next)).toBe('not-affected');
    expect(evaluateAffected(npm, '14.1.4', next).issues).toEqual([
      { rangeIndex: 0, kind: 'coerced', event: 'introduced', value: '13.0', normalized: '13.0.0' },
    ]);
  });

  it('leading zeros and partial versions (npm fixed "2026.05.1", last_affected "1.3")', () => {
    const a = r('SEMVER', { introduced: '0' }, { fixed: '2026.05.1' });
    expect(verdict(npm, '2026.5.0', a)).toBe('affected');
    expect(verdict(npm, '2026.5.1', a)).toBe('not-affected');
    const b = r('SEMVER', { introduced: '1.0.0' }, { last_affected: '1.3' });
    expect(verdict(npm, '1.3.0', b)).toBe('affected');
    expect(verdict(npm, '1.3.1', b)).toBe('not-affected');
  });

  it('Go: Docker-style "19.03.0", "2.10-rc2" and "9.6.0b1" read losslessly', () => {
    expect(coerceBoundFor(go, '19.03.0')).toEqual({ value: '19.3.0', lossy: false });
    expect(coerceBoundFor(go, '2.10-rc2')).toEqual({ value: '2.10.0-rc2', lossy: false });
    expect(coerceBoundFor(go, '9.6.0b1')).toEqual({ value: '9.6.0-b1', lossy: false });
    const a = r('ECOSYSTEM', { introduced: '19.03.0' }, { fixed: '19.03.9' });
    expect(verdict(go, 'v19.3.5', a)).toBe('affected');
    expect(verdict(go, 'v19.3.9', a)).toBe('not-affected');
  });

  it('a LOSSY fixed bound becomes an inclusive last_affected (Go "1.0.25.1": 1.0.25 is still affected)', () => {
    const a = r('ECOSYSTEM', { introduced: '0' }, { fixed: '1.0.25.1' });
    expect(coerceBoundFor(go, '1.0.25.1')).toEqual({ value: '1.0.25', lossy: true });
    expect(verdict(go, 'v1.0.25', a)).toBe('affected');
    expect(verdict(go, 'v1.0.26', a)).toBe('not-affected');
    expect(evaluateAffected(go, 'v1.0.25', a).issues[0]).toMatchObject({ kind: 'coerced-lossy', event: 'fixed', normalized: '1.0.25' });
  });

  it('a lossy introduced keeps the lower value (wider, never narrower)', () => {
    const a = r('ECOSYSTEM', { introduced: '0.4.4.3' }, { fixed: '0.5.0' });
    expect(verdict(go, 'v0.4.4', a)).toBe('affected');
    expect(verdict(go, 'v0.4.3', a)).toBe('not-affected');
  });

  it('PyPI distro / build strings and dates ("2.6.0-NA", "0.8.3ubuntu7.5", "7.2.0-12.1", "2019-09-12")', () => {
    expect(coerceBoundFor(pypi, '2.6.0-NA')).toEqual({ value: '2.6.0', lossy: true });
    expect(coerceBoundFor(pypi, '0.8.3ubuntu7.5')).toEqual({ value: '0.8.3', lossy: true });
    expect(coerceBoundFor(pypi, '7.2.0-12.1')).toEqual({ value: '7.2.0-12', lossy: true });
    expect(coerceBoundFor(pypi, '4.6.0.stable11')).toEqual({ value: '4.6.0', lossy: true });
    expect(coerceBoundFor(pypi, '2019-09-12')).toEqual({ value: '2019.9.12', lossy: false });
    expect(verdict(pypi, '2.6.0', r('ECOSYSTEM', { introduced: '0' }, { last_affected: '2.6.0-NA' }))).toBe('affected');
    expect(verdict(pypi, '2.6.1', r('ECOSYSTEM', { introduced: '0' }, { last_affected: '2.6.0-NA' }))).toBe('not-affected');
    const ub = r('ECOSYSTEM', { introduced: '0' }, { fixed: '0.8.3ubuntu7.5' });
    expect(verdict(pypi, '0.8.3', ub)).toBe('affected');
    expect(verdict(pypi, '0.8.4', ub)).toBe('not-affected');
  });

  it('Maven: a "v" prefix is dropped instead of being read as a qualifier', () => {
    expect(coerceBoundFor(maven, 'v2.0')).toEqual({ value: '2.0', lossy: false });
    expect(verdict(maven, '1.9', r('ECOSYSTEM', { introduced: '0' }, { fixed: 'v2.0' }))).toBe('affected');
    expect(verdict(maven, '2.0', r('ECOSYSTEM', { introduced: '0' }, { fixed: 'v2.0' }))).toBe('not-affected');
  });

  it('versions lists use lossless coercion only', () => {
    expect(verdict(npm, '13.0.0', { ranges: [], versions: ['13.0'] })).toBe('affected');
    expect(verdict(go, 'v1.0.25', { ranges: [], versions: ['1.0.25.1'] })).toBe('not-affected');
  });
});

describe('malformed event sequences are read as intended (OSV dump sweep: 28 PyPI ranges)', () => {
  it('overlapping pairs: PYSEC-2024-258 {0, fixed 2.0.0, 2.0.0, fixed 2.11.2}', () => {
    const a = r('ECOSYSTEM', { introduced: '0' }, { fixed: '2.0.0' }, { introduced: '2.0.0' }, { fixed: '2.11.2' });
    expect(isAffectedOsv(pypi, '2.5', a)).toBe(false); // strict replay: closed at the first fixed
    expect(verdict(pypi, '2.5', a)).toBe('affected');
    expect(verdict(pypi, '1.0', a)).toBe('affected');
    expect(verdict(pypi, '2.11.2', a)).toBe('not-affected');
    expect(rangeIssuesOf(pypi, a)).toEqual([{ rangeIndex: 0, kind: 'orphan-closer', event: 'fixed', value: '2.11.2' }]);
  });

  it('PYSEC-2021-114 {2.11, fixed 2.11.7, 0, fixed 2.11.6, 2.12, fixed 2.12.4}: 2.11.6 is affected', () => {
    const a = r('ECOSYSTEM', { introduced: '2.11' }, { fixed: '2.11.7' }, { introduced: '0' }, { fixed: '2.11.6' }, { introduced: '2.12' }, { fixed: '2.12.4' });
    expect(verdict(pypi, '2.11.6', a)).toBe('affected');
    expect(verdict(pypi, '2.11.7', a)).toBe('not-affected');
    expect(verdict(pypi, '2.12.3', a)).toBe('affected');
  });

  it('PYSEC-2009-15: every affected release as last_affected after one introduced 0', () => {
    const a = r('ECOSYSTEM', { introduced: '0' }, { last_affected: '0.10.9' }, { last_affected: '0.10.10' }, { last_affected: '0.10.11' }, { last_affected: '0.8.5' });
    expect(isAffectedOsv(pypi, '0.10.10', a)).toBe(false);
    expect(verdict(pypi, '0.10.10', a)).toBe('affected');
    expect(verdict(pypi, '0.10.11', a)).toBe('affected');
    expect(verdict(pypi, '0.10.12', a)).toBe('not-affected');
  });

  it('PYSEC-2022-43170: branch fixes listed after the pairs extend their own branch', () => {
    const a = r('ECOSYSTEM', { introduced: '5.0.0' }, { fixed: '5.0.12' }, { introduced: '6.0.0' }, { fixed: '6.0.5' }, { introduced: '6.2.0' },
      { fixed: '6.2.2' }, { fixed: '6.2.6' }, { fixed: '6.0.16' }, { fixed: '5.0.46' });
    expect(verdict(pypi, '5.0.20', a)).toBe('affected');
    expect(verdict(pypi, '6.0.10', a)).toBe('affected');
    expect(verdict(pypi, '6.2.4', a)).toBe('affected');
    expect(verdict(pypi, '5.0.46', a)).toBe('not-affected');
    expect(verdict(pypi, '6.1.0', a)).toBe('not-affected');
    expect(verdict(pypi, '6.2.6', a)).toBe('not-affected');
  });

  it('a leading closer with nothing before it stays a no-op (same as the OSV replay)', () => {
    const a = r('SEMVER', { introduced: '0.0.14' }, { fixed: '0.0.13' });
    expect(verdict(npm, '0.0.13', a)).toBe(isAffectedOsv(npm, '0.0.13', a) ? 'affected' : 'not-affected');
    expect(verdict(npm, '0.0.15', a)).toBe(isAffectedOsv(npm, '0.0.15', a) ? 'affected' : 'not-affected');
  });
});

describe('last_affected, limit and pre-release ordering', () => {
  it('last_affected is inclusive; pre-releases of the next version are above it', () => {
    const a = r('SEMVER', { introduced: '1.0.0-0' }, { last_affected: '1.0.0' });
    expect(verdict(npm, '1.0.0-0', a)).toBe('affected');
    expect(verdict(npm, '1.0.0-alpha', a)).toBe('affected');
    expect(verdict(npm, '1.0.0', a)).toBe('affected');
    expect(verdict(npm, '1.0.1-0', a)).toBe('not-affected');
  });
  it('introduced and fixed at the same version is empty; introduced and last_affected at it is that version', () => {
    expect(verdict(npm, '1.0.0', r('SEMVER', { introduced: '1.0.0' }, { fixed: '1.0.0' }))).toBe('not-affected');
    expect(verdict(npm, '1.0.0', r('SEMVER', { introduced: '1.0.0' }, { last_affected: '1.0.0' }))).toBe('affected');
  });
  it('limit caps open and closed ranges; several limits = below any; "*" = unbounded', () => {
    const a = r('SEMVER', { introduced: '1.0.0' }, { limit: '2.0.0' }, { limit: '3.0.0' });
    expect(verdict(npm, '2.5.0', a)).toBe('affected');
    expect(verdict(npm, '3.0.0', a)).toBe('not-affected');
    expect(verdict(npm, '9.0.0', r('SEMVER', { introduced: '1.0.0' }, { limit: '*' }))).toBe('affected');
    expect(verdict(npm, '1.5.0', r('SEMVER', { introduced: '1.0.0' }, { last_affected: '1.4.0' }, { limit: '2.0.0' }))).toBe('not-affected');
  });
  it('a partial limit is coerced; an unreadable limit makes the range undecided above the bounds, not "not affected"', () => {
    expect(verdict(npm, '1.9.0', r('SEMVER', { introduced: '1.0.0' }, { limit: '2.0' }))).toBe('affected');
    expect(verdict(npm, '2.0.0', r('SEMVER', { introduced: '1.0.0' }, { limit: '2.0' }))).toBe('not-affected');
    expect(verdict(npm, '5.0.0', r('SEMVER', { introduced: '1.0.0' }, { limit: 'deadbeef' }))).toBe('unknown');
    expect(verdict(npm, '0.5.0', r('SEMVER', { introduced: '1.0.0' }, { limit: 'deadbeef' }))).toBe('not-affected');
  });
  it('a lossy introduced_exclusive becomes an inclusive introduced at the lower value', () => {
    const a = r('ECOSYSTEM', { introduced_exclusive: '1.2.3.4' }, { fixed: '2.0.0' });
    expect(verdict(go, 'v1.2.3', a)).toBe('affected');
    expect(verdict(go, 'v1.2.2', a)).toBe('not-affected');
    expect(verdict(go, 'v1.2.3', r('ECOSYSTEM', { introduced_exclusive: '1.2.3' }, { fixed: '2.0.0' }))).toBe('not-affected');
  });
});

describe('unparseable bounds are three-valued, never silently "not affected"', () => {
  const sha = r('SEMVER', { introduced: '1.0.0' }, { fixed: 'a1b2c3d4e5' });
  it('a version inside the readable bounds is undecided', () => {
    expect(verdict(npm, '1.5.0', sha)).toBe('unknown');
    expect(isAffectedTolerant(npm, '1.5.0', sha)).toBe(true);
  });
  it('a version outside every reading is decided', () => {
    expect(verdict(npm, '0.9.0', sha)).toBe('not-affected');
    const b = r('SEMVER', { introduced: 'garbage' }, { fixed: '2.0.0' });
    expect(verdict(npm, '2.0.0', b)).toBe('not-affected');
    expect(verdict(npm, '1.0.0', b)).toBe('unknown');
  });
  it('a readable pair next to an unreadable one still decides "affected"', () => {
    const a = r('SEMVER', { introduced: '1.0.0' }, { fixed: '1.2.0' }, { introduced: '2.0.0' }, { fixed: 'zzz' });
    expect(verdict(npm, '1.1.0', a)).toBe('affected');
    expect(verdict(npm, '1.5.0', a)).toBe('not-affected');
    expect(verdict(npm, '2.5.0', a)).toBe('unknown');
  });
  it('the scheme isAffected of go / pypi / maven / generic is conservative and never throws on a bad bound', () => {
    for (const [s, v] of [[go, 'v1.5.0'], [pypi, '1.5.0'], [maven, '1.5.0'], [new GenericVersionScheme(), '1.5.0']] as const) {
      expect(s.isAffected(v, r('ECOSYSTEM', { introduced: '1.0.0' }, { fixed: '!!' }))).toBe(true);
      expect(s.isAffected(v, r('ECOSYSTEM', { introduced: '2.0.0' }, { fixed: '!!' }))).toBe(false);
    }
  });
  it('an invalid asset version still throws (inventory problem, reported by the matcher)', () => {
    expect(() => evaluateAffected(npm, 'latest', sha)).toThrow(/invalid npm version/);
  });
});

describe('determinism', () => {
  it('identical input gives byte-identical output, independent of event order for well-formed ranges', () => {
    const a = r('ECOSYSTEM', { introduced: '13.0' }, { fixed: 'xyz' }, { introduced: '0' }, { last_affected: '1.0' }, { last_affected: '0.5' });
    const x = canonicalJson(evaluateAffected(npm, '1.0.0', a));
    expect(canonicalJson(evaluateAffected(npm, '1.0.0', a))).toBe(x);
    const fwd = r('SEMVER', { introduced: '1.0.0' }, { fixed: '1.2.0' }, { introduced: '2.0.0' }, { fixed: '2.3.0' });
    const rev = r('SEMVER', { fixed: '2.3.0' }, { introduced: '2.0.0' }, { fixed: '1.2.0' }, { introduced: '1.0.0' });
    for (const v of ['0.9.0', '1.0.0', '1.1.9', '1.2.0', '1.5.0', '2.0.0', '2.2.9', '2.3.0']) {
      expect(canonicalJson(evaluateAffected(npm, v, fwd))).toBe(canonicalJson(evaluateAffected(npm, v, rev)));
    }
  });
});
