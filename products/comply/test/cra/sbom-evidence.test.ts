import { describe, expect, it } from 'vitest';
import { ADV_LODASH, ADV_LOG4J, sampleAsset, sampleFinding, sampleFix, sampleSbom, sampleTarget } from '@cvecatcher/contracts/fakes';
import { buildCraSbomEvidence, CRA_SBOM_LEGAL_BASIS, type CraSbomEvidenceInput } from '../../src/cra/sbom-evidence.js';
import { exportCycloneDx16, serializeSbomDocument } from '../../src/sbom/index.js';
import { sha256Hex } from '@cvecatcher/contracts';

const lodash = sampleAsset('lodash', '4.17.20');
const log4j = sampleAsset('org.apache.logging.log4j:log4j-core', '2.14.1', 'maven', { location: { targetId: 'tgt-payments', manifestPath: 'pom.xml', direct: true } });
const left = sampleAsset('left-pad', '1.3.0', 'npm', { location: { targetId: 'tgt-payments', manifestPath: 'package-lock.json', direct: false } });
const ranged = sampleAsset('django', '4.2', 'pypi', { versionStatus: 'range', location: { targetId: 'tgt-payments', manifestPath: 'requirements.txt', direct: true } });
const other = sampleAsset('lodash', '4.17.20', 'npm', { location: { targetId: 'tgt-other', manifestPath: 'package.json', direct: true } });
const target = sampleTarget();
const sbom = sampleSbom([lodash, log4j, left, ranged], {
  sourceRevision: '0123456789abcdef0123456789abcdef01234567',
  gaps: [{ kind: 'unread-manifest', path: 'legacy/build.gradle', count: 1, detail: 'Gradle build without lockfile was not read' }],
});

const affected = sampleFinding(log4j, ADV_LOG4J, { state: 'FIX_AVAILABLE', fix: sampleFix({ currentVersion: '2.14.1', targetVersion: '2.17.1' }) });
const notAffected = sampleFinding(lodash, ADV_LODASH, {
  state: 'NOT_AFFECTED',
  verdict: { verdict: 'not_affected', justification: 'vulnerable_code_not_in_execute_path', confidence: 0.9, evidence: [], source: 'ai', analyzer: 'ai-reachability', inputHash: 'h' },
});
const otherTarget = sampleFinding(other, ADV_LODASH, { state: 'AFFECTED' });

function input(over: Partial<CraSbomEvidenceInput> = {}): CraSbomEvidenceInput {
  return {
    target,
    sbom,
    findings: [affected, notAffected, otherTarget],
    manufacturer: { name: 'Acme GmbH', mainEstablishment: 'DE', contactPoint: 'psirt@acme.example' },
    product: { name: 'Acme Payments', version: '3.2.0' },
    asOf: '2026-12-02T08:00:00.000Z',
    ...over,
  };
}

describe('CRA SBOM evidence', () => {
  it('references the SBOM documents by id and sha256 of exactly what the API serves', () => {
    const e = buildCraSbomEvidence(input());
    expect(e.legalBasis).toBe(CRA_SBOM_LEGAL_BASIS);
    const cdx = exportCycloneDx16(sbom, target);
    expect(e.sbom[0]).toMatchObject({ format: 'CycloneDX 1.6', id: cdx.serialNumber, sha256: sha256Hex(serializeSbomDocument(cdx)), sbomId: sbom.id });
    expect(e.sbom[1]!.format).toBe('SPDX 2.3');
  });

  it('gives each component a vulnerability status with VEX, ignoring other targets', () => {
    const e = buildCraSbomEvidence(input());
    const byName = Object.fromEntries(e.components.map((c) => [c.name, c]));
    expect(e.components.find((c) => c.ref === log4j.purl)!.status).toBe('affected');
    const lod = byName['lodash']!;
    expect(lod.status).toBe('not_affected');
    expect(lod.vulnerabilities[0]).toMatchObject({ vex: 'not_affected', justification: 'vulnerable_code_not_in_execute_path', aiDerived: true });
    expect(byName['left-pad']!.status).toBe('no_known_vulnerability');
    expect(byName['django']!.status).toBe('version_unknown');
    expect(e.statusCounts).toEqual({ affected: 1, under_investigation: 0, version_unknown: 1, fixed: 0, not_affected: 1, no_known_vulnerability: 1 });
    expect(e.aiDerived).toBe(true);
  });

  it('names what is unknown: gaps, uncertain versions and packages only an existing SBOM lists', () => {
    const e = buildCraSbomEvidence(
      input({ external: { sources: [{ origin: 'github-dependency-graph', locator: 'dependency-graph', components: 5 }], onlyInExternal: [{ name: 'requests', version: '2.31.0', ecosystem: 'pypi', purl: 'pkg:pypi/requests@2.31.0', origins: ['github-dependency-graph'] }] } }),
    );
    expect(e.unknowns.map((u) => u.kind)).toEqual(['inventory-gap', 'version-unknown', 'only-in-external-sbom']);
    expect(e.coverage.noKnownUnknowns).toBe(false);
    expect(e.markdown).toContain('pkg:pypi/requests@2.31.0 listed by github-dependency-graph but not found by our inventory');
    expect(e.markdown).toContain('AI-assisted analysis');
    expect(e.markdown).toContain('Known unknowns: 3');
  });

  it('never claims completeness, even with no unknowns', () => {
    const clean = sampleSbom([left], { sourceRevision: 'abc' });
    const e = buildCraSbomEvidence(input({ sbom: clean, findings: [] }));
    expect(e.coverage.noKnownUnknowns).toBe(true);
    expect(e.markdown).toContain('This is not a claim of completeness.');
  });

  it('is deterministic', () => {
    expect(buildCraSbomEvidence(input()).markdown).toBe(buildCraSbomEvidence(input({ findings: [otherTarget, notAffected, affected] })).markdown);
  });
});
