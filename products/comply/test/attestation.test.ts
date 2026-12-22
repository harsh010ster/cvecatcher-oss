import { describe, expect, it } from 'vitest';
import { sampleAsset, sampleSbom, sampleTarget } from '@cvecatcher/contracts/fakes';
import { AttestationError, buildSbomAttestation, sbomToCycloneDx, serializeAttestation, subjectDigest } from '../src/index.js';

const lodash = sampleAsset('lodash', '4.17.20');
const express = sampleAsset('express', '4.18.0', 'npm', { location: { targetId: 'tgt-payments', manifestPath: 'package.json', direct: false } });

describe('SBOM attestation (in-toto Statement v1, CycloneDX predicate)', () => {
  it('wraps the CycloneDX BOM with a git commit subject for repos', () => {
    const st = buildSbomAttestation(sampleSbom([lodash, express], { sourceRevision: 'a'.repeat(40) }), sampleTarget());
    expect(st._type).toBe('https://in-toto.io/Statement/v1');
    expect(st.predicateType).toBe('https://cyclonedx.org/bom');
    expect(st.subject).toEqual([{ name: 'acme/payments', digest: { gitCommit: 'a'.repeat(40) } }]);
    expect(st.predicate.metadata.component).toMatchObject({ type: 'application', name: 'acme/payments' });
    expect(st.predicate.components!.map((c) => c.name)).toEqual(['express', 'lodash']);
    expect(st.predicate.components![0]!.properties).toContainEqual({ name: 'cvecatcher:direct', value: 'false' });
  });

  it('uses the image digest for images', () => {
    const d = 'b'.repeat(64);
    const st = buildSbomAttestation(sampleSbom([lodash], { sourceRevision: `sha256:${d}`, targetId: 'img' }), sampleTarget({ id: 'img', kind: 'image', ref: 'ghcr.io/acme/pay:1' }));
    expect(st.subject[0]!.digest).toEqual({ sha256: d });
    expect(st.predicate.metadata.component!.type).toBe('container');
  });

  it('rejects revisions it cannot turn into a digest', () => {
    expect(() => subjectDigest('main')).toThrow(AttestationError);
    expect(() => subjectDigest('abc123')).toThrow(AttestationError);
    expect(() => subjectDigest('sha256:abc')).toThrow(AttestationError);
    expect(() => buildSbomAttestation(sampleSbom([lodash], { targetId: 'other' }), sampleTarget())).toThrow(AttestationError);
  });

  it('is deterministic regardless of component order and dedupes components', () => {
    const t = sampleTarget();
    const rev = { sourceRevision: 'c'.repeat(40) };
    const a = serializeAttestation(buildSbomAttestation(sampleSbom([lodash, express, lodash], rev), t));
    const b = serializeAttestation(buildSbomAttestation(sampleSbom([express, lodash], rev), t));
    expect(a).toBe(b);
    expect(a).toMatchSnapshot();
    expect(sbomToCycloneDx(sampleSbom([lodash]), t).serialNumber).toBe(sbomToCycloneDx(sampleSbom([lodash]), t).serialNumber);
  });
});
