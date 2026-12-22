import type { Sbom, Target } from '@cvecatcher/contracts';
import { canonicalJson } from '@cvecatcher/contracts';
import { assetToComponent, TOOL, type CdxBom, type CdxComponent } from '../vex/cyclonedx.js';
import { cmp, deterministicUuid } from '../util.js';

export const IN_TOTO_STATEMENT_TYPE = 'https://in-toto.io/Statement/v1';
/** Predicate type registered for CycloneDX in the in-toto attestation framework. */
export const CYCLONEDX_PREDICATE_TYPE = 'https://cyclonedx.org/bom';

export interface InTotoSubject {
  name: string;
  digest: Record<string, string>;
}

export interface InTotoStatement<P> {
  _type: typeof IN_TOTO_STATEMENT_TYPE;
  subject: InTotoSubject[];
  predicateType: string;
  predicate: P;
}

export class AttestationError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'AttestationError';
  }
}

/**
 * The subject digest comes from Sbom.sourceRevision: an image digest ("sha256:<64 hex>") or a git commit SHA.
 * We never invent a digest: unrecognized revisions are rejected.
 */
export function subjectDigest(sourceRevision: string): Record<string, string> {
  const rev = sourceRevision.trim().toLowerCase();
  const m = /^(sha256|sha512):([0-9a-f]+)$/.exec(rev);
  if (m) {
    const want = m[1] === 'sha256' ? 64 : 128;
    if (m[2]!.length !== want) throw new AttestationError(`malformed ${m[1]} digest in sourceRevision`);
    return { [m[1]!]: m[2]! };
  }
  // Full SHA-1 (40) or SHA-256 (64) object names only: abbreviated SHAs are not unambiguous digests.
  if (/^(?:[0-9a-f]{40}|[0-9a-f]{64})$/.test(rev)) return { gitCommit: rev };
  throw new AttestationError('sourceRevision is neither an image digest nor a git commit SHA');
}

function targetComponent(sbom: Sbom, target: Target): CdxComponent {
  return {
    type: target.kind === 'image' ? 'container' : 'application',
    'bom-ref': `target:${target.id}`,
    name: target.ref,
    version: sbom.sourceRevision,
    properties: [
      { name: 'cvecatcher:environment', value: target.environment },
      { name: 'cvecatcher:internetFacing', value: String(target.internetFacing) },
      { name: 'cvecatcher:targetKind', value: target.kind },
    ],
  };
}

/** Converts the internal Sbom model to a CycloneDX 1.6 JSON BOM. Pure; components sorted by bom-ref. */
export function sbomToCycloneDx(sbom: Sbom, target: Target): CdxBom {
  if (sbom.targetId !== target.id) throw new AttestationError('SBOM does not belong to the given target');
  const byRef = new Map<string, CdxComponent>();
  for (const a of sbom.components) {
    const c = assetToComponent(a);
    if (!byRef.has(c['bom-ref'])) byRef.set(c['bom-ref'], c);
  }
  const generator = { type: 'application' as const, name: sbom.generator.name, version: sbom.generator.version };
  const tools = [generator, TOOL].sort((a, b) => cmp(a.name, b.name));
  return {
    bomFormat: 'CycloneDX',
    specVersion: '1.6',
    serialNumber: `urn:uuid:${deterministicUuid(`sbom|${sbom.tenantId}|${sbom.id}`)}`,
    version: 1,
    metadata: { timestamp: sbom.generatedAt, tools: { components: tools }, component: targetComponent(sbom, target) },
    components: [...byRef.values()].sort((a, b) => cmp(a['bom-ref'], b['bom-ref'])),
  };
}

/**
 * in-toto Statement v1 whose predicate is the target's CycloneDX SBOM.
 * Unsigned: wrapping in a DSSE envelope and signing (e.g. cosign/Sigstore) is out of scope for WP-19.
 */
export function buildSbomAttestation(sbom: Sbom, target: Target): InTotoStatement<CdxBom> {
  return {
    _type: IN_TOTO_STATEMENT_TYPE,
    subject: [{ name: target.ref, digest: subjectDigest(sbom.sourceRevision) }],
    predicateType: CYCLONEDX_PREDICATE_TYPE,
    predicate: sbomToCycloneDx(sbom, target),
  };
}

export function serializeAttestation(st: InTotoStatement<unknown>): string {
  return canonicalJson(st);
}
