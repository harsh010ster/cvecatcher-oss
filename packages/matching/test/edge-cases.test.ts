/** WP-33 regression tests at the scheme and matcher level (dogfood excalidraw + alacritty, OSV dump sweep). */
import { describe, expect, it } from 'vitest';
import { canonicalJson } from '@cvecatcher/contracts';
import type { Advisory } from '@cvecatcher/contracts';
import { RecordingLogger, sampleAsset, sampleSbom } from '@cvecatcher/contracts/fakes';
import { createSchemeRegistry, DefaultMatcher, GenericVersionScheme, parseGenericVersion } from '../src/index.js';
import { coerceSemVer } from '../src/schemes/semver.js';
import { coerceGoVersion } from '../src/schemes/go.js';
import { coercePep440 } from '../src/schemes/pypi.js';
import { coerceGenericVersion } from '../src/schemes/generic.js';
import { coerceMavenVersion } from '../src/schemes/maven.js';

function adv(id: string, affected: Advisory['affected']): Advisory {
  return { id, aliases: [], sources: ['osv'], summary: id, published: '2026-01-01T00:00:00Z', modified: '2026-01-01T00:00:00Z', cvss: [], affected, references: [] };
}

describe('coerceSemVer', () => {
  it.each([
    ['13.0', '13.0.0', false], ['4', '4.0.0', false], ['v1.2', '1.2.0', false], ['2026.05.1', '2026.5.1', false],
    ['1.90', '1.90.0', false], ['4.072', '4.72.0', false], ['2.10-rc2', '2.10.0-rc2', false], ['17.06.0-ce', '17.6.0-ce', false],
    ['2.1-beta.5', '2.1.0-beta.5', false], ['9.6.0b1', '9.6.0-b1', false], ['1.0.0-rc.01', '1.0.0-rc.1', false],
    ['2018-05-19', '2018.5.19', false], ['1.2.3+build.7', '1.2.3+build.7', false], [' 1.2.3 ', '1.2.3', false],
    ['1.0.25.1', '1.0.25', true], ['0.4.4.3', '0.4.4', true], ['3.6.40.0.0-20260407035653-2f416e5253f1', '3.6.40', true],
    ['1.2.3foo', '1.2.3', true],
  ])('%s -> %s (lossy %s)', (input, value, lossy) => expect(coerceSemVer(input)).toEqual({ value, lossy }));
  it.each(['', 'latest', 'deadbeefcafe', 'x.y.z', '*'])('%j is not salvageable', (input) => expect(coerceSemVer(input)).toBeNull());
  it('Go keeps valid shorthands as written', () => expect(coerceGoVersion('v1.2')).toEqual({ value: 'v1.2', lossy: false }));
  it('valid input is returned unchanged', () => expect(coerceSemVer('1.2.3-alpha.1')).toEqual({ value: '1.2.3-alpha.1', lossy: false }));
});

describe('other schemes\' coercion', () => {
  it('pypi', () => {
    expect(coercePep440('1.0.post1')).toEqual({ value: '1.0.post1', lossy: false });
    expect(coercePep440('0.2.0-alpha\\.33')).toEqual({ value: '0.2.0-alpha', lossy: true });
    expect(coercePep440('2018-04-22b')).toEqual({ value: '2018.4.22', lossy: true });
    expect(coercePep440('abc')).toBeNull();
  });
  it('generic: longest valid prefix', () => {
    expect(coerceGenericVersion('1.2.3 (beta)')).toEqual({ value: '1.2.3', lossy: true });
    expect(coerceGenericVersion('n/a')).toBeNull();
  });
  it('maven', () => {
    expect(coerceMavenVersion('V3.1')).toEqual({ value: '3.1', lossy: false });
    expect(coerceMavenVersion('${project.version}')).toBeNull();
  });
});

describe('generic scheme: SemVer pre-release ordering (dogfood alacritty)', () => {
  const g = new GenericVersionScheme();
  const cargo = new GenericVersionScheme('cargo');
  it('precedence table: 1.0.0-0 < 1.0.0-1 < 1.0.0-alpha < 1.0.0-rc.1 < 1.0.0 < 1.0.0-log (post, generic mode)', () => {
    const ordered = ['1.0.0-0', '1.0.0-1', '1.0.0-alpha', '1.0.0-rc.1', '1.0.0', '1.0.0-log'];
    for (let i = 0; i + 1 < ordered.length; i++) expect([ordered[i], g.compare(ordered[i]!, ordered[i + 1]!)]).toEqual([ordered[i], -1]);
  });
  it('build metadata is ignored for precedence: 1.0.0+a == 1.0.0+b == 1.0.0', () => {
    expect(g.compare('1.0.0+a', '1.0.0+b')).toBe(0);
    expect(g.compare('1.0.0+a', '1.0.0')).toBe(0);
    expect(parseGenericVersion('1.0.0+a')).toEqual(parseGenericVersion('1.0.0'));
  });
  it('cargo / nuget fallback: every "-" suffix on X.Y.Z is a pre-release', () => {
    expect(cargo.compare('1.0.0-foo', '1.0.0')).toBe(-1);
    expect(g.compare('1.0.0-foo', '1.0.0')).toBe(1); // CPE / vendor "5.7.30-log" stays a post-release
    expect(new GenericVersionScheme('nuget').compare('6.0.0-preview.1', '6.0.0')).toBe(-1);
  });
  it('non-SemVer shapes keep their old reading (Debian-style "1.0-1" is a post-release)', () => {
    expect(g.compare('1.0-1', '1.0')).toBe(1);
    expect(g.compare('1.1.1k', '1.1.1')).toBe(1);
  });

  // RustSec fixtures as recorded in OSV (crates.io ecosystem)
  const RUSTSEC_2026_0266 = adv('RUSTSEC-2026-0266', [{ ecosystem: 'cargo', packageName: 'internment', ranges: [{ type: 'SEMVER', events: [{ introduced: '0.8.7-0' }, { fixed: '0.8.8' }] }] }]);
  const RUSTSEC_2026_0403 = adv('RUSTSEC-2026-0403', [{ ecosystem: 'cargo', packageName: 'zstd-safe', ranges: [{ type: 'SEMVER', events: [{ introduced: '8.0.0-0' }, { fixed: '8.0.1' }] }] }]);
  it('RUSTSEC-2026-0266 / -0403: X.Y.Z is affected by introduced "X.Y.Z-0" (boundary versions)', () => {
    const m = new DefaultMatcher({ schemes: createSchemeRegistry({ genericFallback: true }) });
    const assets = [
      sampleAsset('internment', '0.8.6', 'cargo', { id: 'i-0.8.6' }), sampleAsset('internment', '0.8.7', 'cargo', { id: 'i-0.8.7' }),
      sampleAsset('internment', '0.8.8', 'cargo', { id: 'i-0.8.8' }), sampleAsset('zstd-safe', '7.2.4', 'cargo', { id: 'z-7.2.4' }),
      sampleAsset('zstd-safe', '8.0.0', 'cargo', { id: 'z-8.0.0' }), sampleAsset('zstd-safe', '8.0.1', 'cargo', { id: 'z-8.0.1' }),
    ];
    const out = m.match(sampleSbom(assets), [RUSTSEC_2026_0266, RUSTSEC_2026_0403]);
    expect(out.map((c) => [c.asset.id, c.advisoryId])).toEqual([['i-0.8.7', 'RUSTSEC-2026-0266'], ['z-8.0.0', 'RUSTSEC-2026-0403']]);
  });
});

describe('DefaultMatcher with unusual advisory data', () => {
  // GHSA-3h52-269p-cp9r as published: ECOSYSTEM range, introduced "13.0" (dogfood excalidraw bug 2)
  const GHSA_3H52 = adv('CVE-2025-48068', [{ ecosystem: 'npm', packageName: 'next', ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '13.0' }, { fixed: '14.2.30' }] }] }]);

  it('npm next@14.1.4 and 14.0.4 match the "13.0" range; the coercion is reported, not warned', () => {
    const logger = new RecordingLogger();
    const sbom = sampleSbom([sampleAsset('next', '14.1.4', 'npm', { id: 'a' }), sampleAsset('next', '14.0.4', 'npm', { id: 'b' }), sampleAsset('next', '15.0.0', 'npm', { id: 'c' })]);
    const res = new DefaultMatcher({ logger }).matchWithReport(sbom, [GHSA_3H52]);
    expect(res.candidates.map((c) => c.asset.id)).toEqual(['a', 'b']);
    expect(res.report.rangeIssues).toEqual([{ advisoryId: 'CVE-2025-48068', affectedIndex: 0, rangeIndex: 0, kind: 'coerced', event: 'introduced', value: '13.0', normalized: '13.0.0' }]);
    expect(res.report.counts).toEqual({ coerced: 1, coercedLossy: 0, unparseable: 0, orphanCloser: 0, undecided: 0 });
    expect(logger.lines.filter((l) => l.level === 'warn')).toEqual([]);
    expect(logger.lines.map((l) => l.msg)).toContain('matching: advisory range coverage');
  });

  it('PyPI overlapping pairs (PYSEC-2024-258 shape) match and are reported as orphan-closer', () => {
    const a = adv('PYSEC-2024-258', [{ ecosystem: 'pypi', packageName: 'jinja2', ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }, { fixed: '2.0.0' }, { introduced: '2.0.0' }, { fixed: '2.11.2' }] }] }]);
    const res = new DefaultMatcher().matchWithReport(sampleSbom([sampleAsset('jinja2', '2.10.1', 'pypi')]), [a]);
    expect(res.candidates).toHaveLength(1);
    expect(res.report.counts.orphanCloser).toBe(1);
  });

  it('the report is byte-deterministic regardless of input order', () => {
    const bad = adv('X-1', [{ ecosystem: 'npm', packageName: 'next', ranges: [{ type: 'SEMVER', events: [{ introduced: '1.0' }, { fixed: 'deadbeef' }] }] }]);
    const assets = [sampleAsset('next', '14.1.4', 'npm', { id: 'a' }), sampleAsset('next', '1.5.0', 'npm', { id: 'b' }), sampleAsset('next', 'latest', 'npm', { id: 'c' })];
    const m = new DefaultMatcher();
    const one = canonicalJson(m.matchWithReport(sampleSbom(assets), [GHSA_3H52, bad]));
    const two = canonicalJson(m.matchWithReport(sampleSbom([...assets].reverse()), [bad, GHSA_3H52]));
    expect(two).toBe(one);
    const rep = m.matchWithReport(sampleSbom(assets), [GHSA_3H52, bad]).report;
    expect(rep.undecided.map((u) => [u.assetId, u.advisoryId, u.values])).toEqual([['a', 'X-1', ['deadbeef']], ['b', 'X-1', ['deadbeef']]]);
    expect(rep.invalidAssetVersions).toEqual([{ assetId: 'c', version: 'latest', scheme: 'npm' }]);
  });
});
