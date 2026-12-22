import { describe, expect, it } from 'vitest';
import { FactoryRegistry, type Advisory, type Ecosystem } from '@cvecatcher/contracts';
import { sampleAsset, sampleSbom } from '@cvecatcher/contracts/fakes';
import { DefaultMatcher, type KeyedVersionScheme } from '../../src/index.js';
import { NuGetVersionScheme } from '../../src/schemes/nuget.js';

/**
 * The NuGet scheme inside the real matcher, with OSV-shaped NuGet records (as mapOsvRecord produces them).
 * The registry is built here because registering NuGet in createSchemeRegistry is integrator wiring (WP-37 PR).
 * Package names are spelled as the advisories spell them: case-insensitive identity is a separate matcher change
 * (normalizePackageName 'nuget'), listed in the PR.
 */
function registry() {
  const reg = new FactoryRegistry<Ecosystem, KeyedVersionScheme>('VersionScheme');
  reg.register(new NuGetVersionScheme());
  return reg;
}
const osv = (id: string, pkg: string, ...ranges: Advisory['affected'][number]['ranges'][number]['events'][]): Advisory => ({
  id, aliases: [], sources: ['osv'], summary: id, published: '2026-01-01T00:00:00Z', modified: '2026-01-01T00:00:00Z', cvss: [], references: [],
  affected: [{ ecosystem: 'nuget', packageName: pkg, ranges: ranges.map((events) => ({ type: 'ECOSYSTEM' as const, events })) }],
});

describe('nuget: DefaultMatcher with the NuGet scheme (dogfood 4b synthetic set boundaries)', () => {
  const advisories = [
    osv('GHSA-v5pm-xwqc-g5wc', 'Microsoft.OpenApi', [{ introduced: '2.0.0-preview.11' }, { fixed: '2.7.5' }], [{ introduced: '3.0.0' }, { fixed: '3.5.4' }]),
    osv('GHSA-2m69-gcr7-jv3q', 'SQLitePCLRaw.lib.e_sqlite3', [{ introduced: '0' }, { last_affected: '2.1.11' }]),
    osv('GHSA-6r78-m64m-qwcf', 'moq', [{ introduced: '4.20.0-rc' }, { fixed: '4.20.2' }]),
    osv('GHSA-5crp-9r3c-p9vr', 'Newtonsoft.Json', [{ introduced: '0' }, { fixed: '13.0.1' }]),
    osv('GHSA-j7hp-h8jx-5ppr', 'SkiaSharp', [{ introduced: '0' }, { fixed: '2.88.6' }]),
  ];
  const assets = [
    ['Microsoft.OpenApi', '2.0.0-preview.11', true], ['Microsoft.OpenApi', '2.7.5', false], ['Microsoft.OpenApi', '3.0.0-preview1', false],
    ['SQLitePCLRaw.lib.e_sqlite3', '2.1.11', true], ['SQLitePCLRaw.lib.e_sqlite3', '2.1.13', false],
    ['moq', '4.20.0', true], ['moq', '4.18.4', false],
    ['Newtonsoft.Json', '12.0.1', true], ['Newtonsoft.Json', '13.0.4', false], ['Newtonsoft.Json', '13.0.1-beta1', true],
    ['SkiaSharp', '2.88.2', true], ['SkiaSharp', '2.88.6', false], ['SkiaSharp', '3.119.4', false],
  ] as const;
  const sbom = sampleSbom(assets.map(([n, v], i) => sampleAsset(n, v, 'nuget', { id: `a${i}`, purl: `pkg:nuget/${n}@${v}` })));

  it('matches exactly the affected versions, like osv-scanner', () => {
    const got = new DefaultMatcher({ schemes: registry() }).match(sbom, advisories).map((c) => `${c.asset.name}@${c.asset.version}`).sort();
    const want = assets.filter(([, , hit]) => hit).map(([n, v]) => `${n}@${v}`).sort();
    expect(got).toEqual(want);
  });

  it('without a NuGet scheme nothing matches (the dogfood 0/12 baseline)', () => {
    expect(new DefaultMatcher({ schemes: new FactoryRegistry<Ecosystem, KeyedVersionScheme>('VersionScheme') }).match(sbom, advisories)).toEqual([]);
  });
});
