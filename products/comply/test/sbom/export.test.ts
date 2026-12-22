import { describe, expect, it } from 'vitest';
import type { Asset, Sbom, Target } from '@cvecatcher/contracts';
import { parseUploadedSbom, uploadedSbomToSbom } from '../../../../packages/inventory/src/upload/sbom.js';
import {
  buildExportModel,
  componentProvenance,
  exportCycloneDx16,
  exportSpdx23,
  serializeSbomDocument,
  SbomExportError,
} from '../../src/sbom/index.js';
import { componentSet, cycloneDxValidator, errorsOf, GENERATED_AT, goldenCases, goldenSbom, REVISION, spdxValidator, TENANT, targetFor } from './helpers.js';

const CASES = goldenCases();

function asset(over: Partial<Asset> & { purl: string; name: string; version: string }, loc: Partial<Asset['location']> = {}): Asset {
  return {
    id: `a-${over.purl}-${loc.manifestPath ?? ''}`,
    tenantId: TENANT,
    kind: 'package',
    location: { targetId: 'tgt-unit', direct: true, ...loc },
    ...over,
  };
}

function unitSbom(components: Asset[], over: Partial<Sbom> = {}): { sbom: Sbom; target: Target } {
  const target = targetFor('unit');
  target.id = 'tgt-unit';
  return {
    target,
    sbom: {
      id: 'sbom-unit',
      tenantId: TENANT,
      targetId: 'tgt-unit',
      format: 'cyclonedx-1.6',
      generatedAt: GENERATED_AT,
      generator: { name: 'cvecatcher-inventory', version: '1.0.0' },
      sourceRevision: REVISION,
      components,
      ...over,
    },
  };
}

const UNIT = unitSbom(
  [
    asset({ purl: 'pkg:npm/express@4.17.1', name: 'express', version: '4.17.1', ecosystem: 'npm', vendor: 'OpenJS Foundation' }, { manifestPath: 'package-lock.json', line: 3 }),
    asset({ purl: 'pkg:npm/body-parser@1.19.0', name: 'body-parser', version: '1.19.0', ecosystem: 'npm' }, { manifestPath: 'package-lock.json', direct: false, introducedBy: [['express@4.17.1']] }),
    asset({ purl: 'pkg:npm/bytes@3.1.0', name: 'bytes', version: '3.1.0', ecosystem: 'npm' }, { manifestPath: 'package-lock.json', direct: false, introducedBy: [['express@4.17.1', 'body-parser@1.19.0']] }),
    asset({ purl: 'pkg:npm/jest@29.0.0', name: 'jest', version: '29.0.0', ecosystem: 'npm' }, { manifestPath: 'package-lock.json', scope: 'development' }),
    asset({ purl: 'pkg:pypi/django@4.2', name: 'django', version: '4.2', ecosystem: 'pypi', versionStatus: 'range' }, { manifestPath: 'requirements.txt' }),
    asset({ purl: 'pkg:maven/org.yaml/snakeyaml@2.2', name: 'org.yaml:snakeyaml', version: '2.2', ecosystem: 'maven' }, { manifestPath: 'pom.xml', direct: false }),
    asset({ purl: 'pkg:maven/com.google.guava/guava@33.0.0-jre', name: 'com.google.guava:guava', version: '33.0.0-jre', ecosystem: 'maven' }, { manifestPath: 'pom.xml' }),
    asset({ purl: 'pkg:npm/jquery@3.6.0', name: 'jquery', version: '3.6.0', ecosystem: 'npm' }, { manifestPath: 'static/js/jquery-3.6.0.min.js' }),
    asset({ purl: 'pkg:deb/debian/openssl@3.0.11-1?distro=debian-12', name: 'openssl', version: '3.0.11-1', ecosystem: 'deb', distro: { name: 'debian', version: '12' } }),
    { id: 'a-cpe', tenantId: TENANT, kind: 'package', cpe: 'cpe:2.3:a:zlib:zlib:1.3.1:*:*:*:*:*:*:*', name: 'zlib', version: '1.3.1', location: { targetId: 'tgt-unit', direct: true, manifestPath: 'third_party/zlib/zlib.h' } },
  ],
  {
    gaps: [{ kind: 'resolution-failed', path: 'build.gradle', count: 1, detail: 'Gradle build without lockfile; transitive dependencies not resolved' }],
    coverageGaps: ['Gradle build without lockfile; transitive dependencies not resolved', 'Maven pom.xml: dependencies declared in <profiles> are not evaluated'],
  },
);
const FACTS = new Map([['pkg:npm/express@4.17.1', { licenses: ['MIT'], hashes: [{ alg: 'SHA-512' as const, content: 'AB'.repeat(64) }] }]]);

describe('provenance labels', () => {
  it('labels every way a component is found', () => {
    const byName = Object.fromEntries(UNIT.sbom.components.map((a) => [a.name, componentProvenance(a)]));
    expect(byName).toEqual({
      express: 'lockfile',
      'body-parser': 'lockfile',
      bytes: 'lockfile',
      jest: 'lockfile',
      django: 'estimated',
      'org.yaml:snakeyaml': 'resolved',
      'com.google.guava:guava': 'manifest',
      jquery: 'fingerprint',
      openssl: 'package-db',
      zlib: 'fingerprint',
    });
  });

  it('counts dependency files our readers understand as declared, not as fingerprints (superset requirements/*.txt)', () => {
    const a = (manifestPath: string, direct: boolean) => asset({ purl: 'pkg:pypi/flask@3.0.0', name: 'flask', version: '3.0.0' }, { manifestPath, direct });
    expect(componentProvenance(a('requirements/base.txt', true))).toBe('manifest');
    expect(componentProvenance(a('requirements/development.txt', false))).toBe('resolved');
    expect(componentProvenance(a('CMakePresets.json', true))).toBe('manifest');
    expect(componentProvenance(a('libs/foo-1.2.jar', true))).toBe('fingerprint');
    expect(componentProvenance(a('deps/openssl/openssl/include/opensslv.h', true))).toBe('fingerprint');
    expect(componentProvenance(a('vendor/github.com/x/y/go.mod', true))).toBe('lockfile');
  });
});

describe('export model', () => {
  it('builds the dependency graph from direct flags and introducedBy chains', () => {
    const m = buildExportModel(UNIT.sbom, UNIT.target);
    const deps = Object.fromEntries(m.dependencies.map((d) => [d.ref, d.dependsOn]));
    expect(deps['cvecatcher:target:tgt-unit']).toContain('pkg:npm/express@4.17.1');
    expect(deps['cvecatcher:target:tgt-unit']).not.toContain('pkg:npm/bytes@3.1.0');
    expect(deps['pkg:npm/express@4.17.1']).toEqual(['pkg:npm/body-parser@1.19.0']);
    expect(deps['pkg:npm/body-parser@1.19.0']).toEqual(['pkg:npm/bytes@3.1.0']);
    // snakeyaml is transitive without a known chain: no invented parent.
    expect(Object.values(deps).flat()).not.toContain('pkg:maven/org.yaml/snakeyaml@2.2');
    expect(m.gaps.map((g) => g.kind)).toEqual(['resolution-failed', 'untyped']);
  });

  it('never exports a non-exact version as a version', () => {
    const cdx = exportCycloneDx16(UNIT.sbom, UNIT.target);
    const django = cdx.components.find((c) => c.name === 'django')!;
    expect(django.version).toBeUndefined();
    expect(django.purl).toBe('pkg:pypi/django');
    expect(django.properties).toContainEqual({ name: 'cvecatcher:versionBound', value: '4.2' });
    const spdx = exportSpdx23(UNIT.sbom, UNIT.target);
    const pkg = spdx.packages.find((p) => p.name === 'django')!;
    expect(pkg.versionInfo).toBeUndefined();
    expect(pkg.comment).toContain('cvecatcher:versionStatus=range');
  });

  it('a non-exact version appears in no bom-ref or CPE either (integrator, wave 23 review)', () => {
    const ranged = unitSbom([
      asset({ purl: 'pkg:npm/%40scope/x@%5E1.0', cpe: 'cpe:2.3:a:x:x:1.0:*:*:*:*:*:*:*', name: '@scope/x', version: '^1.0', ecosystem: 'npm', versionStatus: 'range' }, { manifestPath: 'package.json' }),
    ]);
    const c = exportCycloneDx16(ranged.sbom, ranged.target).components[0]!;
    expect(c['bom-ref']).not.toContain('1.0');
    expect(c.purl).toBe('pkg:npm/%40scope/x');
    expect(c.cpe).toBe('cpe:2.3:a:x:x:*:*:*:*:*:*:*:*');
  });

  it('refuses an SBOM of another target or tenant', () => {
    expect(() => buildExportModel(UNIT.sbom, { ...UNIT.target, id: 'other' })).toThrow(SbomExportError);
    expect(() => buildExportModel(UNIT.sbom, { ...UNIT.target, tenantId: 'other' })).toThrow(SbomExportError);
  });

  it('is deterministic (byte-identical for shuffled input)', () => {
    const shuffled = { ...UNIT.sbom, components: [...UNIT.sbom.components].reverse() };
    expect(serializeSbomDocument(exportCycloneDx16(shuffled, UNIT.target, FACTS))).toBe(serializeSbomDocument(exportCycloneDx16(UNIT.sbom, UNIT.target, FACTS)));
    expect(serializeSbomDocument(exportSpdx23(shuffled, UNIT.target, FACTS))).toBe(serializeSbomDocument(exportSpdx23(UNIT.sbom, UNIT.target, FACTS)));
  });
});

describe('CycloneDX 1.6 export', () => {
  it('carries tool info, serial number, timestamps, supplier, licences, hashes, labels and gaps; schema-valid', () => {
    const doc = exportCycloneDx16(UNIT.sbom, UNIT.target, FACTS);
    const v = cycloneDxValidator();
    expect(v(doc), errorsOf(v)).toBe(true);
    expect(doc.serialNumber).toMatch(/^urn:uuid:[0-9a-f-]{36}$/);
    expect(doc.metadata.timestamp).toBe(GENERATED_AT);
    expect(doc.metadata.tools.components.map((t) => t.name)).toEqual(['cvecatcher-comply', 'cvecatcher-inventory']);
    const express = doc.components.find((c) => c.name === 'express')!;
    expect(express.supplier).toEqual({ name: 'OpenJS Foundation' });
    expect(express.licenses).toEqual([{ expression: 'MIT' }]);
    expect(express.hashes).toEqual([{ alg: 'SHA-512', content: 'ab'.repeat(64) }]);
    expect(express.properties).toContainEqual({ name: 'cvecatcher:provenance', value: 'lockfile' });
    expect(doc.compositions[0]!.aggregate).toBe('incomplete');
    expect(doc.metadata.properties.filter((p) => p.name === 'cvecatcher:gap')).toHaveLength(2);
    expect(doc.components.find((c) => c.name === 'jest')!.scope).toBe('excluded');
  });
});

describe('SPDX 2.3 export', () => {
  it('is schema-valid with checksums, licences, purl/CPE refs, DEV_DEPENDENCY_OF and the gaps in the comment', () => {
    const doc = exportSpdx23(UNIT.sbom, UNIT.target, FACTS);
    const v = spdxValidator();
    expect(v(doc), errorsOf(v)).toBe(true);
    const express = doc.packages.find((p) => p.name === 'express')!;
    expect(express.checksums).toEqual([{ algorithm: 'SHA512', checksumValue: 'ab'.repeat(64) }]);
    expect(express.licenseDeclared).toBe('MIT');
    expect(express.supplier).toBe('Organization: OpenJS Foundation');
    expect(doc.packages.find((p) => p.name === 'zlib')!.externalRefs).toEqual([{ referenceCategory: 'SECURITY', referenceType: 'cpe23Type', referenceLocator: 'cpe:2.3:a:zlib:zlib:1.3.1:*:*:*:*:*:*:*' }]);
    expect(doc.relationships.filter((r) => r.relationshipType === 'DEV_DEPENDENCY_OF')).toHaveLength(1);
    expect(doc.comment).toContain('cvecatcher:gap resolution-failed build.gradle');
    expect(doc.creationInfo.creators).toContain('Tool: cvecatcher-comply-0.1.0');
  });
});

describe.each(CASES)('golden corpus %s', (name) => {
  const { sbom, target } = goldenSbom(name);

  it('exports schema-valid CycloneDX 1.6 and SPDX 2.3', () => {
    const cdx = exportCycloneDx16(sbom, target);
    const vc = cycloneDxValidator();
    expect(vc(cdx), errorsOf(vc)).toBe(true);
    const spdx = exportSpdx23(sbom, target);
    const vs = spdxValidator();
    expect(vs(spdx), errorsOf(vs)).toBe(true);
    expect(cdx.components.length).toBe(spdx.packages.length - 1);
  });

  it('round-trips through upload ingest to the same component set and direct flags', () => {
    const want = componentSet(sbom.components);
    for (const doc of [exportCycloneDx16(sbom, target), exportSpdx23(sbom, target)]) {
      const parsed = parseUploadedSbom(serializeSbomDocument(doc));
      const back = uploadedSbomToSbom(parsed, { tenantId: TENANT, targetId: target.id, generatedAt: GENERATED_AT, sourceRevision: REVISION });
      expect(componentSet(back.components)).toEqual(want);
      const direct = (s: readonly Asset[]) => componentSet(s.filter((a) => a.location.direct)).map((r) => r.split('|')[0]).filter((r, i, all) => all.indexOf(r) === i);
      expect(direct(back.components)).toEqual(direct(sbom.components));
    }
  });

  it('puts no source code, secrets or local paths in the export', () => {
    const text = serializeSbomDocument(exportCycloneDx16(sbom, target)) + serializeSbomDocument(exportSpdx23(sbom, target));
    expect(text).not.toContain('/tmp/golden');
    expect(text).not.toMatch(/gh[pousr]_[A-Za-z0-9]{20,}|-----BEGIN [A-Z ]*PRIVATE KEY-----|AKIA[0-9A-Z]{16}|xox[baprs]-/);
    // Only known keys: no free-form file content can sneak in.
    const cdx = exportCycloneDx16(sbom, target);
    for (const c of cdx.components) for (const k of Object.keys(c)) expect(['type', 'bom-ref', 'name', 'group', 'version', 'supplier', 'scope', 'hashes', 'licenses', 'purl', 'cpe', 'properties']).toContain(k);
  });
});

it('covers the whole golden corpus', () => {
  expect(CASES.length).toBeGreaterThanOrEqual(17);
});
