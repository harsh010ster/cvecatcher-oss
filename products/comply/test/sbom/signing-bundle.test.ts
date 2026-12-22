import { generateKeyPairSync } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import {
  buildSbomBundle,
  buildZip,
  bundleDirOf,
  crc32,
  CYCLONEDX_PREDICATE_TYPE,
  Ed25519Signer,
  exportCycloneDx16,
  exportSpdx23,
  readStoredZip,
  serializeSbomDocument,
  signSbomExport,
  SPDX_PREDICATE_TYPE,
  verifyDsse,
  ZipError,
  type BundleIndex,
} from '../../src/index.js';
import { goldenSbom, targetFor } from './helpers.js';

const pem = generateKeyPairSync('ed25519').privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
const signer = new Ed25519Signer('test-key-1', pem);
const { sbom, target } = goldenSbom('alacritty');

describe('signed export (DSSE + in-toto, the existing attestation)', () => {
  it('signs CycloneDX and SPDX exports; the signature verifies and covers the document', async () => {
    for (const [format, doc, predicateType] of [
      ['cyclonedx', exportCycloneDx16(sbom, target), CYCLONEDX_PREDICATE_TYPE],
      ['spdx', exportSpdx23(sbom, target), SPDX_PREDICATE_TYPE],
    ] as const) {
      const env = await signSbomExport(doc, format, sbom, target, signer);
      const st = verifyDsse(env, signer.publicKeyPem(), 'test-key-1');
      expect(st).not.toBeNull();
      expect(st!.predicateType).toBe(predicateType);
      expect(st!.subject).toEqual([{ name: target.ref, digest: { gitCommit: sbom.sourceRevision } }]);
      expect(serializeSbomDocument(st!.predicate)).toBe(serializeSbomDocument(doc));
      // Tampering with the payload breaks the signature.
      const tampered = { ...env, payload: Buffer.from(Buffer.from(env.payload, 'base64').toString().replace('alacritty', 'alacritt0')).toString('base64') };
      expect(verifyDsse(tampered, signer.publicKeyPem())).toBeNull();
      expect(verifyDsse(env, signer.publicKeyPem(), 'other-key')).toBeNull();
    }
  });

  it('attests the document itself when the revision is not a commit or digest (uploads)', async () => {
    const doc = exportCycloneDx16({ ...sbom, sourceRevision: 'upload-0123456789abcdef' }, target);
    const env = await signSbomExport(doc, 'cyclonedx', { sourceRevision: 'upload-0123456789abcdef' }, target, signer);
    const st = verifyDsse(env, signer.publicKeyPem())!;
    expect(st.subject[0]!.name).toBe(`${target.ref}#sbom.cyclonedx.json`);
    expect(Object.keys(st.subject[0]!.digest)).toEqual(['sha256']);
  });
});

describe('zip writer', () => {
  it('writes a valid stored zip that reads back byte for byte', () => {
    expect(crc32(new TextEncoder().encode('123456789'))).toBe(0xcbf43926);
    const zip = buildZip([{ path: 'a.txt', content: 'hello' }, { path: 'dir/b.bin', content: new Uint8Array([0, 255, 7]) }], '2026-12-01T10:00:00Z');
    const back = readStoredZip(zip);
    expect(new TextDecoder().decode(back.get('a.txt'))).toBe('hello');
    expect([...back.get('dir/b.bin')!]).toEqual([0, 255, 7]);
    expect(buildZip([{ path: 'a.txt', content: 'hello' }], '2026-12-01T10:00:00Z')).toEqual(buildZip([{ path: 'a.txt', content: 'hello' }], '2026-12-01T10:00:00Z'));
  });

  it('rejects unsafe or duplicate paths', () => {
    for (const path of ['../x', '/abs', 'a/../b', 'a\\b', 'a/./b']) expect(() => buildZip([{ path, content: '' }], '2026-12-01T10:00:00Z')).toThrow(ZipError);
    expect(() => buildZip([{ path: 'a', content: '' }, { path: 'a', content: '' }], '2026-12-01T10:00:00Z')).toThrow(ZipError);
  });
});

describe('workspace bundle', () => {
  it('holds every repo latest SBOM in both formats with attestations, an index, and lists unscanned repos', async () => {
    const other = goldenSbom('hono');
    const unscanned = targetFor('never-scanned');
    const { zip, index } = await buildSbomBundle(
      [{ target, sbom }, { target: other.target, sbom: other.sbom }, { target: unscanned, sbom: null }],
      { formats: ['spdx', 'cyclonedx'], generatedAt: '2026-12-02T08:00:00.000Z', signer },
    );
    const files = readStoredZip(zip);
    const parsed = JSON.parse(new TextDecoder().decode(files.get('index.json'))) as BundleIndex;
    expect(parsed).toEqual(index);
    expect(index.repos.map((r) => [r.repo, r.status])).toEqual([
      ['golden/alacritty', 'ok'],
      ['golden/hono', 'ok'],
      ['golden/never-scanned', 'no-sbom'],
    ]);
    const row = index.repos[0]!;
    expect(row.files.map((f) => f.path)).toEqual([
      `${bundleDirOf(target)}/sbom.cdx.json`,
      `${bundleDirOf(target)}/sbom.cdx.json.dsse.json`,
      `${bundleDirOf(target)}/sbom.spdx.json`,
      `${bundleDirOf(target)}/sbom.spdx.json.dsse.json`,
    ]);
    expect(row.components).toBe(exportCycloneDx16(sbom, target).components.length);
    expect(row.provenance!.lockfile).toBeGreaterThan(0);
    for (const f of row.files) expect(files.has(f.path)).toBe(true);
    expect(new TextDecoder().decode(files.get('INDEX.md'))).toContain('golden/never-scanned | (not scanned yet)');
  });

  it('is byte-identical for identical input', async () => {
    const a = await buildSbomBundle([{ target, sbom }], { formats: ['cyclonedx'], generatedAt: '2026-12-02T08:00:00.000Z' });
    const b = await buildSbomBundle([{ target, sbom }], { formats: ['cyclonedx'], generatedAt: '2026-12-02T08:00:00.000Z' });
    expect(a.zip).toEqual(b.zip);
  });
});
