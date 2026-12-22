/** Lossless normalisation of SemVer-family OSV bounds at ingest. */
import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { canonicalJson } from '@cvecatcher/contracts';
import { isSemverRange, mapOsvRecord, normalizeSemverBound, type OsvRecord } from '../../../src/feeds/osv/index.js';

const fixture = (name: string) => JSON.parse(readFileSync(new URL(`./fixtures/wp33/${name}`, import.meta.url), 'utf8')) as OsvRecord;

describe('normalizeSemverBound', () => {
  it.each([
    ['13.0', '13.0.0'], ['4', '4.0.0'], ['2026.05.1', '2026.5.1'], ['19.03.0', '19.3.0'], ['1.90', '1.90.0'],
    ['2.10-rc2', '2.10.0-rc2'], ['1.0.0-rc.01', '1.0.0-rc.1'], ['v1.2', 'v1.2.0'], ['2018-05-19', '2018.5.19'], ['1.2+build.5', '1.2.0+build.5'],
  ])('%s -> %s', (input, want) => expect(normalizeSemverBound(input)).toBe(want));
  it.each(['0', '*', '1.2.3', '1.2.3-alpha.1', 'v1.2.3', '1.0.25.1', '0.4.4.3', 'deadbeef', '9.6.0b1', '', '2.6.0-NA.01x'])(
    '%j is left unchanged (already valid, or no lossless rewrite)', (input) => expect(normalizeSemverBound(input)).toBe(input),
  );
  it('applies to SEMVER ranges anywhere and to ECOSYSTEM ranges of SemVer-ordered ecosystems only', () => {
    expect(isSemverRange('pypi', 'SEMVER')).toBe(true);
    expect(isSemverRange('npm', 'ECOSYSTEM')).toBe(true);
    expect(isSemverRange('go', 'ECOSYSTEM')).toBe(true);
    expect(isSemverRange('pypi', 'ECOSYSTEM')).toBe(false);
    expect(isSemverRange('maven', 'ECOSYSTEM')).toBe(false);
    expect(isSemverRange('npm', 'GIT')).toBe(false);
  });
});

describe('mapOsvRecord normalises non-semver bounds (dogfood excalidraw)', () => {
  it('GHSA-3h52-269p-cp9r: npm ECOSYSTEM introduced "13.0" is stored as "13.0.0"', () => {
    const adv = mapOsvRecord(fixture('GHSA-3h52-269p-cp9r.json'))!;
    expect(adv.affected.map((a) => a.ranges)).toEqual([
      [{ type: 'SEMVER', events: [{ introduced: '15.0.0' }, { fixed: '15.2.2' }] }],
      [{ type: 'ECOSYSTEM', events: [{ introduced: '13.0.0' }, { fixed: '14.2.30' }] }],
    ]);
  });
  it('GHSA-v23v-6jw2-98fq: Go Docker-style "19.03.x" bounds lose their leading zeros', () => {
    const adv = mapOsvRecord(fixture('GHSA-v23v-6jw2-98fq.json'))!;
    const values = adv.affected.flatMap((a) => a.ranges.flatMap((r) => r.events.map((e) => Object.values(e)[0] as string)));
    expect(values.filter((v) => /(^|\.)0\d/.test(v))).toEqual([]);
    expect(values).toContain('19.3.0');
  });
  it('PyPI / Maven ECOSYSTEM bounds and GIT ranges are untouched', () => {
    const rec: OsvRecord = { id: 'PYSEC-X', modified: '2026-01-01T00:00:00Z', affected: [
      { package: { ecosystem: 'PyPI', name: 'p' }, ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }, { fixed: '2019-09-12' }] }] },
      { package: { ecosystem: 'npm', name: 'n' }, ranges: [{ type: 'GIT', repo: 'https://example.invalid/r', events: [{ introduced: '0' }, { fixed: '13.0' }] }] },
    ] };
    const adv = mapOsvRecord(rec)!;
    expect(adv.affected[0]!.ranges[0]!.events[1]).toEqual({ fixed: '2019-09-12' });
    expect(adv.affected[1]!.ranges[0]!.events[1]).toEqual({ fixed: '13.0' });
  });
  it('is deterministic', () => {
    const rec = fixture('GHSA-3h52-269p-cp9r.json');
    expect(canonicalJson(mapOsvRecord(rec))).toBe(canonicalJson(mapOsvRecord(structuredClone(rec))));
  });
});
