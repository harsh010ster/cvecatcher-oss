import { describe, expect, it } from 'vitest';
import type { Advisory, Asset } from '@cvecatcher/contracts';
import { toFinding, unknownPurlType, unsupportedCoverage, type ScanResult } from '../src/scan.js';
import { renderMarkdown } from '../src/report.js';

describe('unsupportedCoverage (dogfood: NuGet/Hex/Packagist silently "clean")', () => {
  it('names every ecosystem whose components were not checked', () => {
    expect(unsupportedCoverage({ npm: 10, oci: 80, unknown: 20, maven: 3, nuget: 4 })).toEqual([
      '80 oci components were not checked: oci advisories are not supported yet',
      '20 components of an unrecognised type were not checked',
    ]);
    expect(unsupportedCoverage({ npm: 1, pypi: 2, go: 3, maven: 4 })).toEqual([]);
  });

  it('reports components without an ecosystem per purl type, not as "GitHub Actions, git dependencies"', () => {
    expect(unsupportedCoverage({ npm: 5, unknown: 221 }, { clojars: 176, github: 45 })).toEqual([
      '176 pkg:clojars components (Clojure, Clojars) were not checked: no advisory source for this package type yet',
      '45 pkg:github components (GitHub Actions) were not checked: no advisory source for this package type yet',
    ]);
    // pandoc (cabal.project.freeze) and wordpress-ios (Package.resolved); an unlabelled type keeps its name.
    expect(unsupportedCoverage({ unknown: 270 }, { hackage: 265, swift: 2, weird: 1, cpe: 2 })).toEqual([
      '2 components identified by CPE only were not checked: no advisory source for this package type yet',
      '265 pkg:hackage components (Haskell, Hackage) were not checked: no advisory source for this package type yet',
      '2 pkg:swift components (SwiftPM) were not checked: no advisory source for this package type yet',
      '1 pkg:weird components were not checked: no advisory source for this package type yet',
    ]);
  });

  it('derives the purl type of a component without an ecosystem', () => {
    expect(unknownPurlType({ purl: 'pkg:clojars/medley/medley@1.4.0' })).toBe('clojars');
    expect(unknownPurlType({ purl: 'pkg:github/actions/checkout@v4' })).toBe('github');
    expect(unknownPurlType({ purl: 'pkg:hackage/aeson@2.2.3.0' })).toBe('hackage');
    expect(unknownPurlType({ cpe: 'cpe:2.3:a:zlib:zlib:1.3:*:*:*:*:*:*:*' })).toBe('cpe');
    expect(unknownPurlType({})).toBe('unknown');
  });
});

describe('uncertain matches (contracts v0.4 MatchCandidate.uncertain) are reported, not dropped', () => {
  const adv: Advisory = {
    id: 'GHSA-xxxx-yyyy-zzzz', aliases: ['CVE-2026-1'], sources: ['osv'], summary: 'bad thing', published: '2026-01-01T00:00:00Z',
    modified: '2026-01-01T00:00:00Z', cvss: [{ version: '3.1', score: 7.5, vector: 'CVSS:3.1/AV:N' }], affected: [], references: [],
  };
  const asset: Asset = {
    id: 'a1', tenantId: 'local', kind: 'package', ecosystem: 'maven', name: 'g:a', version: '1.0-weird', purl: 'pkg:maven/g/a@1.0-weird',
    location: { targetId: 't', manifestPath: 'pom.xml', direct: true },
  };
  const priority = { score: 60, tier: 'high' as const, factors: { cvss: 7.5, kev: false, internetFacing: true, devOnly: false, reachable: 'unknown' as const, environment: 'prod' as const } };
  const owner = { teamId: 'security-triage', resolvedBy: 'default' as const, confidence: 0 };

  it('carries the reason into the finding and the report', () => {
    const f = toFinding(adv, asset, owner as never, priority as never, null, 'version 1.0-weird is outside the maven scheme');
    expect(f.uncertain).toBe('version 1.0-weird is outside the maven scheme');
    expect(toFinding(adv, asset, owner as never, priority as never, null)).not.toHaveProperty('uncertain');
    const result: ScanResult = {
      target: 'acme/demo', sourceRevision: '0123456789abcdef', generatedAt: '2026-11-28T00:00:00.000Z', components: 1, componentsByEcosystem: { maven: 1 },
      unknownByPurlType: {}, coverageGaps: ['build.sbt: sbt builds are not inventoried yet'], findings: [f], timingsMs: {}, advisoryData: [],
      coverage: { checked: 1, total: 2, byEcosystem: [{ key: 'maven', checked: 1, total: 2 }] }, gaps: [],
    };
    const md = renderMarkdown(result);
    expect(md).toContain('**Coverage**: checked 1 of 2 components (50.0%). maven 1/2.');
    expect(md).toContain('1 uncertain (version not comparable exactly');
    expect(md).toContain('**uncertain**: version 1.0-weird is outside the maven scheme');
    expect(md).toContain('- build.sbt: sbt builds are not inventoried yet');
  });
});
