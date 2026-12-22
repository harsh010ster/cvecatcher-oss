/**
 * SBOM exports signed with the existing attestation (attestation.ts): an in-toto Statement v1 whose predicate
 * is the exported document, wrapped in a DSSE envelope and signed by an injected Signer (KMS / Sigstore in production,
 * an Ed25519 key in tests). The envelope format is DSSE v1 (https://github.com/secure-systems-lab/dsse): the signature
 * covers PAE(payloadType, payload), so neither can be swapped.
 *
 * Subject: the repository at the commit (gitCommit) or the image digest, as in buildSbomAttestation. A revision that is
 * neither (an upload without a commit) attests the document itself (sha256 of its canonical JSON).
 */
import { createPrivateKey, createPublicKey, sign as cryptoSign, verify as cryptoVerify, type KeyObject } from 'node:crypto';
import type { Sbom, Target } from '@cvecatcher/contracts';
import { sha256Hex } from '@cvecatcher/contracts';
import { AttestationError, CYCLONEDX_PREDICATE_TYPE, IN_TOTO_STATEMENT_TYPE, subjectDigest, type InTotoStatement } from './attestation.js';
import { serializeSbomDocument } from './cyclonedx-export.js';

export type SbomExportFormat = 'cyclonedx' | 'spdx';

/** in-toto predicate type for SPDX 2.3 documents. */
export const SPDX_PREDICATE_TYPE = 'https://spdx.dev/Document/v2.3';
export const DSSE_PAYLOAD_TYPE = 'application/vnd.in-toto+json';

export interface Signer {
  /** Key id published with the public key (e.g. KMS key version name). */
  readonly keyId: string;
  sign(data: Uint8Array): Promise<Uint8Array>;
}

export interface DsseEnvelope {
  payloadType: string;
  /** base64 of the serialized Statement. */
  payload: string;
  signatures: { keyid: string; sig: string }[];
}

export function buildSbomExportStatement(doc: unknown, format: SbomExportFormat, sbom: Pick<Sbom, 'sourceRevision'>, target: Pick<Target, 'ref'>): InTotoStatement<unknown> {
  let subject: InTotoStatement<unknown>['subject'];
  try {
    subject = [{ name: target.ref, digest: subjectDigest(sbom.sourceRevision) }];
  } catch (e) {
    if (!(e instanceof AttestationError)) throw e;
    subject = [{ name: `${target.ref}#sbom.${format}.json`, digest: { sha256: sha256Hex(serializeSbomDocument(doc)) } }];
  }
  return {
    _type: IN_TOTO_STATEMENT_TYPE,
    subject,
    predicateType: format === 'cyclonedx' ? CYCLONEDX_PREDICATE_TYPE : SPDX_PREDICATE_TYPE,
    predicate: doc,
  };
}

/** DSSE pre-authentication encoding. */
export function pae(payloadType: string, payload: Uint8Array): Uint8Array {
  const type = Buffer.from(payloadType, 'utf8');
  const head = Buffer.from(`DSSEv1 ${type.length} ${type.toString('utf8')} ${payload.length} `, 'utf8');
  return Buffer.concat([head, Buffer.from(payload)]);
}

export async function signStatement(statement: InTotoStatement<unknown>, signer: Signer): Promise<DsseEnvelope> {
  const payload = Buffer.from(serializeSbomDocument(statement), 'utf8');
  const sig = await signer.sign(pae(DSSE_PAYLOAD_TYPE, payload));
  return { payloadType: DSSE_PAYLOAD_TYPE, payload: payload.toString('base64'), signatures: [{ keyid: signer.keyId, sig: Buffer.from(sig).toString('base64') }] };
}

/** Builds and signs the attestation of an exported SBOM document. */
export async function signSbomExport(doc: unknown, format: SbomExportFormat, sbom: Pick<Sbom, 'sourceRevision'>, target: Pick<Target, 'ref'>, signer: Signer): Promise<DsseEnvelope> {
  return signStatement(buildSbomExportStatement(doc, format, sbom, target), signer);
}

/** Ed25519 signer from a PEM private key (tests, self-hosted). Production injects a KMS-backed Signer. */
export class Ed25519Signer implements Signer {
  private readonly key: KeyObject;
  constructor(readonly keyId: string, privateKeyPem: string) {
    this.key = createPrivateKey(privateKeyPem);
    if (this.key.asymmetricKeyType !== 'ed25519') throw new AttestationError('Ed25519Signer needs an Ed25519 private key');
  }
  async sign(data: Uint8Array): Promise<Uint8Array> {
    return cryptoSign(null, data, this.key);
  }
  publicKeyPem(): string {
    return createPublicKey(this.key).export({ type: 'spki', format: 'pem' }).toString();
  }
}

/**
 * Verifies a DSSE envelope with a public key (PEM); returns the Statement, or null when no signature of `keyId`
 * verifies. Ed25519 keys sign without a digest; RSA/ECDSA keys use SHA-256.
 */
export function verifyDsse(env: DsseEnvelope, publicKeyPem: string, keyId?: string): InTotoStatement<unknown> | null {
  const key = createPublicKey(publicKeyPem);
  const payload = Buffer.from(env.payload, 'base64');
  const data = pae(env.payloadType, payload);
  const alg = key.asymmetricKeyType === 'ed25519' || key.asymmetricKeyType === 'ed448' ? null : 'sha256';
  const ok = env.signatures.some((s) => (keyId === undefined || s.keyid === keyId) && cryptoVerify(alg, data, key, Buffer.from(s.sig, 'base64')));
  return ok ? (JSON.parse(payload.toString('utf8')) as InTotoStatement<unknown>) : null;
}
