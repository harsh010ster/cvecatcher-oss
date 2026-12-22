import { describe, expect, it } from 'vitest';
import { assetId } from '@cvecatcher/contracts';
import type { OpenVexDocument } from '@cvecatcher/contracts';
import { T, sampleAsset, sampleSbom, sampleTarget } from '@cvecatcher/contracts/fakes';
import {
  InvalidCycloneDxError, bomToolVersion, componentSetHash, cycloneDxToSbom, openVexToCycloneDxVex, parseCycloneDxJson, sbomToCycloneDx,
} from '../src/cyclonedx.js';
import { CHECKOUT, COMMIT, DIGEST, fixture, fixtureText } from './helpers.js';

const AT = '2026-11-20T10:00:00.000Z';

describe('cycloneDxToSbom: cdxgen repo output', () => {
  const bom = fixture('cdxgen-node-monorepo.json');
  const sbom = cycloneDxToSbom(bom, { tenantId: T, targetId: 'tgt-payments', generatedAt: AT, generator: { name: 'cdxgen', version: '12.9.2' }, sourceRevision: COMMIT, basePath: CHECKOUT });

  it('maps every package component (skips non-package components and project nodes)', () => {
    expect(sbom.components.map((c) => [c.name, c.version, c.ecosystem, c.location.manifestPath, c.location.direct])).toEqual([
      ['@babel/core', '7.24.0', 'npm', 'package-lock.json', true],
      ['body-parser', '1.20.1', 'npm', 'package-lock.json', false],
      ['express', '4.18.2', 'npm', 'package-lock.json', true],
      ['lodash', '4.17.20', 'npm', 'services/api/package-lock.json', true],
      ['requests', '2.31.0', 'pypi', 'tools/requirements.txt', true],
      ['urllib3', '2.0.7', 'pypi', 'tools/requirements.txt', false],
    ]);
  });

  it('builds asset ids with contracts assetId()', () => {
    const lodash = sbom.components.find((c) => c.name === 'lodash')!;
    expect(lodash.id).toBe(assetId(T, 'tgt-payments', 'services/api/package-lock.json', 'pkg:npm/lodash@4.17.20'));
    expect(lodash).toMatchObject({ tenantId: T, kind: 'package', purl: 'pkg:npm/lodash@4.17.20', location: { targetId: 'tgt-payments' } });
  });

  it('agrees with the shared sampleAsset fixture for the same package', () => {
    const lodash = sbom.components.find((c) => c.name === 'lodash')!;
    const sample = sampleAsset('lodash', '4.17.20', 'npm', { location: { targetId: 'tgt-payments', manifestPath: 'services/api/package-lock.json', direct: true } });
    expect(lodash.id).toBe(assetId(T, 'tgt-payments', 'services/api/package-lock.json', sample.purl!));
  });

  it('carries sbom metadata', () => {
    expect(sbom).toMatchObject({ tenantId: T, targetId: 'tgt-payments', format: 'cyclonedx-1.6', generatedAt: AT, sourceRevision: COMMIT, generator: { name: 'cdxgen', version: '12.9.2' } });
    expect(sbom.id).toMatch(/^sbom_[0-9a-f]{32}$/);
    expect(bomToolVersion(bom, 'cdxgen')).toBe('12.9.2');
  });

  it('is deterministic: identical input gives byte-identical output, regardless of component order', () => {
    const shuffled = structuredClone(bom);
    shuffled.components!.reverse();
    shuffled.dependencies!.reverse();
    const again = cycloneDxToSbom(shuffled, { tenantId: T, targetId: 'tgt-payments', generatedAt: AT, generator: { name: 'cdxgen', version: '12.9.2' }, sourceRevision: COMMIT, basePath: CHECKOUT });
    expect(JSON.stringify(again)).toBe(JSON.stringify(sbom));
  });
});

describe('cycloneDxToSbom: syft image output', () => {
  const bom = fixture('syft-alpine-node-image.json');
  const sbom = cycloneDxToSbom(bom, { tenantId: T, targetId: 'tgt-img', generatedAt: AT, generator: { name: 'syft', version: '1.57.1' } });

  it('maps OS and language packages with locations and cpes', () => {
    expect(sbom.sourceRevision).toBe(DIGEST);
    expect(sbom.components.map((c) => [c.name, c.version, c.ecosystem ?? null, c.location.manifestPath, c.location.direct, !!c.cpe])).toEqual([
      ['busybox', '1.36.1-r29', 'apk', 'lib/apk/db/installed', true, true],
      ['musl', '1.2.5-r0', 'apk', 'lib/apk/db/installed', false, true],
      ['org.apache.logging.log4j:log4j-core', '2.14.1', 'maven', 'app/lib/log4j-core-2.14.1.jar', true, true],
      ['lodash', '4.17.21', 'npm', 'app/node_modules/lodash/package.json', true, true],
    ]);
  });
});

describe('cycloneDxToSbom: edge cases', () => {
  const base = { tenantId: T, targetId: 't1', generatedAt: AT, generator: { name: 'x', version: '1' } };

  it('treats everything as direct when there is no dependency graph, and merges duplicates', () => {
    const sbom = cycloneDxToSbom({
      bomFormat: 'CycloneDX',
      components: [
        { 'bom-ref': 'a', purl: 'pkg:npm/a@1.0.0', name: 'a', version: '1.0.0' },
        { 'bom-ref': 'a2', purl: 'pkg:npm/a@1.0.0', name: 'a', version: '1.0.0' },
        { 'bom-ref': 'c', cpe: 'cpe:2.3:a:vendor:product:2.0:*:*:*:*:*:*:*', name: 'product', version: '2.0' },
        { 'bom-ref': 'bad', purl: 'not-a-purl', name: 'junk' },
        { name: 'nested-parent', components: [{ purl: 'pkg:cargo/serde@1.0.0', name: 'serde' }] },
      ],
    }, base);
    expect(sbom.components.map((c) => [c.purl ?? c.cpe, c.ecosystem ?? null, c.location.direct])).toEqual([
      ['cpe:2.3:a:vendor:product:2.0:*:*:*:*:*:*:*', null, true],
      ['pkg:cargo/serde@1.0.0', 'cargo', true],
      ['pkg:npm/a@1.0.0', 'npm', true],
    ]);
    expect(sbom.sourceRevision).toBe('unknown');
  });

  it('rejects documents that are not CycloneDX JSON, without echoing content', () => {
    expect(() => parseCycloneDxJson('secret-token-123 {')).toThrow(InvalidCycloneDxError);
    expect(() => parseCycloneDxJson('secret-token-123 {')).not.toThrow(/secret/);
    expect(() => parseCycloneDxJson('{"bomFormat":"SPDX"}')).toThrow(/bomFormat/);
    expect(() => parseCycloneDxJson('[]')).toThrow(InvalidCycloneDxError);
    expect(parseCycloneDxJson(fixtureText('syft-alpine-node-image.json')).specVersion).toBe('1.6');
  });
});

describe('componentSetHash', () => {
  const a = sampleAsset('lodash', '4.17.20');
  const b = sampleAsset('express', '4.18.2');
  it('ignores order and changes with version or direct flag', () => {
    expect(componentSetHash([a, b])).toBe(componentSetHash([b, a]));
    expect(componentSetHash([a, b])).not.toBe(componentSetHash([a, sampleAsset('express', '4.18.3')]));
    expect(componentSetHash([a])).not.toBe(componentSetHash([{ ...a, location: { ...a.location, direct: false } }]));
  });
});

describe('sbomToCycloneDx', () => {
  it('emits a deterministic CycloneDX 1.6 document with purl bom-refs, deduped across manifests', () => {
    const l1 = sampleAsset('lodash', '4.17.20', 'npm', { location: { targetId: 'tgt-payments', manifestPath: 'b/package.json', direct: false } });
    const l2 = sampleAsset('lodash', '4.17.20', 'npm', { location: { targetId: 'tgt-payments', manifestPath: 'a/package.json', direct: true } });
    const ex = sampleAsset('express', '4.18.2', 'npm', { location: { targetId: 'tgt-payments', manifestPath: 'a/package.json', direct: false } });
    const sbom = sampleSbom([l1, ex, l2]);
    const doc = sbomToCycloneDx(sbom, sampleTarget());
    expect(doc.metadata.component).toEqual({ 'bom-ref': 'cvecatcher:root', type: 'application', name: 'acme/payments', version: 'abc123' });
    expect(doc.components).toEqual([
      { 'bom-ref': 'pkg:npm/express@4.18.2', type: 'library', name: 'express', version: '4.18.2', purl: 'pkg:npm/express@4.18.2', properties: [{ name: 'cvecatcher:manifestPath', value: 'a/package.json' }] },
      {
        'bom-ref': 'pkg:npm/lodash@4.17.20', type: 'library', name: 'lodash', version: '4.17.20', purl: 'pkg:npm/lodash@4.17.20',
        properties: [{ name: 'cvecatcher:manifestPath', value: 'a/package.json' }, { name: 'cvecatcher:manifestPath', value: 'b/package.json' }],
      },
    ]);
    expect(doc.dependencies).toEqual([{ ref: 'cvecatcher:root', dependsOn: ['pkg:npm/lodash@4.17.20'] }]);
    expect(doc.serialNumber).toMatch(/^urn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-5[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/);
    expect(JSON.stringify(sbomToCycloneDx(sampleSbom([l2, ex, l1]), sampleTarget()))).toBe(JSON.stringify(doc));
  });

  it('marks image targets as containers and maps maven groups', () => {
    const log4j = sampleAsset('org.apache.logging.log4j:log4j-core', '2.14.1', 'maven');
    const doc = sbomToCycloneDx(sampleSbom([log4j]), sampleTarget({ kind: 'image', ref: 'ghcr.io/acme/payments:1.4.2' }));
    expect(doc.metadata.component.type).toBe('container');
    expect(doc.components[0]).toMatchObject({ group: 'org.apache.logging.log4j', name: 'log4j-core', version: '2.14.1' });
  });
});

describe('openVexToCycloneDxVex', () => {
  it('translates statuses and justifications deterministically', () => {
    const doc: OpenVexDocument = {
      '@context': 'https://openvex.dev/ns/v0.2.0', '@id': 'https://example.com/vex/1', author: 'cvecatcher', timestamp: AT, version: 1,
      statements: [
        { vulnerability: { name: 'GHSA-xxxx-yyyy-zzzz' }, products: [{ '@id': 'pkg:npm/a@1.0.0' }], status: 'fixed', timestamp: AT },
        { vulnerability: { name: 'CVE-2021-23337' }, products: [{ '@id': 'pkg:npm/lodash@4.17.20' }, { '@id': 'pkg:npm/lodash@4.17.20' }], status: 'not_affected', justification: 'vulnerable_code_not_in_execute_path', impact_statement: 'template() is never called', timestamp: AT },
        { vulnerability: { name: 'CVE-2021-44228' }, products: [{ '@id': 'pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1' }], status: 'affected', action_statement: 'upgrade to 2.17.1', timestamp: AT },
      ],
    };
    const vex = openVexToCycloneDxVex(doc);
    expect(vex.vulnerabilities).toEqual([
      { 'bom-ref': 'vex-1', id: 'CVE-2021-23337', source: { name: 'NVD' }, analysis: { state: 'not_affected', justification: 'code_not_reachable', detail: 'template() is never called' }, affects: [{ ref: 'pkg:npm/lodash@4.17.20' }] },
      { 'bom-ref': 'vex-2', id: 'CVE-2021-44228', source: { name: 'NVD' }, analysis: { state: 'exploitable', detail: 'upgrade to 2.17.1' }, affects: [{ ref: 'pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1' }] },
      { 'bom-ref': 'vex-3', id: 'GHSA-xxxx-yyyy-zzzz', source: { name: 'GITHUB' }, analysis: { state: 'resolved', response: ['update'] }, affects: [{ ref: 'pkg:npm/a@1.0.0' }] },
    ]);
    expect(JSON.stringify(openVexToCycloneDxVex({ ...doc, statements: [...doc.statements].reverse() }))).toBe(JSON.stringify(vex));
  });
});

describe('manifest paths under the OS temp dir (dogfood: 9 of 12 OSS repos)', () => {
  it('strips the temp-dir-relative checkout prefix cdxgen produces', async () => {
    const { cycloneDxToAssets } = await import('../src/cyclonedx.js');
    const bom = { components: [{ purl: 'pkg:npm/lodash@4.17.20', properties: [{ name: 'SrcFile', value: 'vc-checkout-abc/sub/package-lock.json' }] }] };
    const [a] = cycloneDxToAssets(bom, { tenantId: 't', targetId: 'x', basePath: '/tmp/vc-checkout-abc', tempRoot: '/tmp' });
    expect(a?.location.manifestPath).toBe('sub/package-lock.json');
    const [b] = cycloneDxToAssets(bom, { tenantId: 't', targetId: 'x', basePath: '/work/repo', tempRoot: '/tmp' });
    expect(b?.location.manifestPath).toBe('vc-checkout-abc/sub/package-lock.json'); // only stripped when the checkout is under the temp root
  });
});
