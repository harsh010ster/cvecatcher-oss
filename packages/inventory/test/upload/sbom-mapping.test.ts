/** Uploaded CycloneDX 1.4-1.6 / SPDX 2.3 JSON -> Sbom (fixtures), format detection and limits. */
import { describe, expect, it } from 'vitest';
import { T } from '@cvecatcher/contracts/fakes';
import { UploadRejectedError } from '../../src/upload/limits.js';
import { parseUploadedSbom, relativeManifestPath, uploadedSbomToSbom } from '../../src/upload/sbom.js';
import { spdxToCycloneDx, spdxTools } from '../../src/upload/spdx.js';
import { SHA, uploadFixture } from './helpers.js';

const opts = { tenantId: T, targetId: 'tgt-payments', generatedAt: '2026-11-29T10:00:00.000Z', sourceRevision: SHA };
const map = (name: string) => uploadedSbomToSbom(parseUploadedSbom(uploadFixture(name)), opts);
const rows = (s: ReturnType<typeof map>) => s.components.map((c) => ({ purl: c.purl ?? c.cpe, direct: c.location.direct, path: c.location.manifestPath ?? null, scope: c.location.scope ?? null }));

function rejected(fn: () => unknown): UploadRejectedError {
  try {
    fn();
  } catch (e) {
    if (e instanceof UploadRejectedError) return e;
    throw e;
  }
  throw new Error('expected UploadRejectedError');
}

describe('SPDX 2.3 JSON', () => {
  it('maps packages with purl / cpe to assets; the described root is the project, never an asset', () => {
    const sbom = map('spdx-2.3-syft.json');
    expect(sbom.generator).toEqual({ name: 'upload/syft', version: '1.18.1' });
    expect(sbom.sourceRevision).toBe(SHA);
    expect(rows(sbom)).toEqual([
      // DEPENDS_ON from the root -> direct; relative to the GitHub Actions workspace
      { purl: 'pkg:npm/express@4.18.2', direct: true, path: 'package-lock.json', scope: null },
      // DEV_DEPENDENCY_OF the root: a direct dependency, development only; no sourceInfo -> no manifest path
      { purl: 'pkg:npm/jest@29.7.0', direct: true, path: null, scope: 'development' },
      // DEPENDENCY_OF express (CONTAINS from the root is not a dependency edge) -> transitive
      { purl: 'pkg:npm/lodash@4.17.20', direct: false, path: 'package-lock.json', scope: null },
      // a path outside any known workspace with ".." is dropped, never kept as an asset location
      { purl: 'pkg:pypi/requests@2.25.0', direct: true, path: null, scope: null },
    ]);
    expect(sbom.components.find((c) => c.name === 'lodash')!.cpe).toBe('cpe:2.3:a:lodash:lodash:4.17.20:*:*:*:*:*:*:*');
  });

  it('is deterministic (byte-identical for identical input)', () => {
    expect(JSON.stringify(map('spdx-2.3-syft.json'))).toBe(JSON.stringify(map('spdx-2.3-syft.json')));
    const doc = JSON.parse(uploadFixture('spdx-2.3-syft.json')) as { packages: unknown[] };
    doc.packages.reverse();
    const reordered = uploadedSbomToSbom(parseUploadedSbom(JSON.stringify(doc)), opts);
    expect(reordered.components).toEqual(map('spdx-2.3-syft.json').components);
  });

  it('reads only Tool creators (never Organization / Person)', () => {
    expect(spdxTools(['Person: Jane Doe (jane@example.com)', 'Organization: Acme', 'Tool: trivy-0.57.1', 'Tool: custom'])).toEqual([
      { name: 'trivy', version: '0.57.1' },
      { name: 'custom' },
    ]);
  });

  it('without dependency relationships every package is direct', () => {
    const bom = spdxToCycloneDx({ spdxVersion: 'SPDX-2.3', packages: [{ SPDXID: 'SPDXRef-a', name: 'a', versionInfo: '1.0.0', externalRefs: [{ referenceType: 'purl', referenceLocator: 'pkg:npm/a@1.0.0' }] }] });
    const sbom = uploadedSbomToSbom({ format: 'spdx-2.3', bom, tool: null }, opts);
    expect(sbom.generator).toEqual({ name: 'upload/unknown', version: 'spdx-2.3' });
    expect(rows(sbom)).toEqual([{ purl: 'pkg:npm/a@1.0.0', direct: true, path: null, scope: null }]);
  });

  it('rejects other SPDX versions and malformed lists', () => {
    expect(rejected(() => parseUploadedSbom(JSON.stringify({ spdxVersion: 'SPDX-2.2', packages: [] }))).code).toBe('unsupported-sbom-format');
    expect(rejected(() => parseUploadedSbom(JSON.stringify({ spdxVersion: 'SPDX-2.3', packages: {} }))).code).toBe('invalid-sbom');
    expect(rejected(() => parseUploadedSbom('SPDXVersion: SPDX-2.3\nDataLicense: CC0-1.0\n')).code).toBe('unsupported-sbom-format');
  });
});

describe('CycloneDX JSON', () => {
  it('1.4 (tools array): direct from the graph, generator from metadata.tools', () => {
    const sbom = map('cyclonedx-1.4.json');
    expect(parseUploadedSbom(uploadFixture('cyclonedx-1.4.json')).format).toBe('cyclonedx-1.4');
    expect(sbom.generator).toEqual({ name: 'upload/cyclonedx-maven-plugin', version: '2.7.9' });
    expect(rows(sbom)).toEqual([
      { purl: 'pkg:maven/org.apache.logging.log4j/log4j-api@2.14.1', direct: false, path: null, scope: null },
      { purl: 'pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1', direct: true, path: null, scope: null },
    ]);
  });

  it('1.6 from cdxgen in GitLab CI: workspace prefix stripped, foreign absolute paths dropped', () => {
    const sbom = map('cyclonedx-1.6-cdxgen.json');
    expect(sbom.generator).toEqual({ name: 'upload/cdxgen', version: '11.0.0' });
    expect(rows(sbom)).toEqual([
      { purl: 'pkg:npm/lodash@4.17.20', direct: true, path: 'services/api/package-lock.json', scope: null },
      { purl: 'pkg:npm/minimist@1.2.5', direct: true, path: null, scope: 'development' },
    ]);
  });

  it('accepts 1.4-1.6 only, and rejects non-JSON, XML and foreign JSON', () => {
    const doc = (specVersion: string) => JSON.stringify({ bomFormat: 'CycloneDX', specVersion, components: [] });
    for (const v of ['1.4', '1.5', '1.6']) expect(parseUploadedSbom(doc(v)).format).toBe(`cyclonedx-${v}`);
    expect(rejected(() => parseUploadedSbom(doc('1.3'))).code).toBe('unsupported-sbom-format');
    expect(rejected(() => parseUploadedSbom('{not json')).code).toBe('invalid-sbom');
    expect(rejected(() => parseUploadedSbom('<?xml version="1.0"?><bom/>')).code).toBe('unsupported-sbom-format');
    expect(rejected(() => parseUploadedSbom('{"hello":"world"}')).code).toBe('unsupported-sbom-format');
    expect(rejected(() => parseUploadedSbom(JSON.stringify({ bomFormat: 'CycloneDX', specVersion: '1.6', components: {} }))).code).toBe('invalid-sbom');
  });

  it('caps size and component count (413), without echoing content', () => {
    const big = JSON.stringify({ bomFormat: 'CycloneDX', specVersion: '1.6', components: [{ name: 'secret-internal-name' }, { name: 'b' }, { name: 'c' }] });
    const tooBig = rejected(() => parseUploadedSbom(big, { maxSbomBytes: 10, maxComponents: 100 }));
    expect([tooBig.code, tooBig.status]).toEqual(['sbom-too-large', 413]);
    const tooMany = rejected(() => parseUploadedSbom(big, { maxSbomBytes: 1e6, maxComponents: 2 }));
    expect(tooMany.code).toBe('sbom-too-large');
    expect(tooMany.message).not.toContain('secret-internal-name');
  });
});

describe('relativeManifestPath', () => {
  it.each([
    ['/home/runner/work/payments/payments/a/package-lock.json', undefined, 'a/package-lock.json'],
    ['/__w/payments/payments/go.sum', undefined, 'go.sum'],
    ['D:\\a\\payments\\payments\\src\\App\\packages.lock.json', undefined, 'src/App/packages.lock.json'],
    ['/builds/group/project/Cargo.lock', undefined, 'Cargo.lock'],
    ['/builds/group/sub/project/Cargo.lock', '/builds/group/sub/project', 'Cargo.lock'],
    ['/home/vsts/work/1/s/pom.xml', undefined, 'pom.xml'],
    ['/ci/checkout/poetry.lock', '/ci/checkout', 'poetry.lock'],
    ['./yarn.lock', undefined, 'yarn.lock'],
    ['/etc/passwd', undefined, null],
    ['../outside/package.json', undefined, null],
  ])('%s -> %s', (raw, base, want) => {
    expect(relativeManifestPath(raw, base)).toBe(want);
  });
});
