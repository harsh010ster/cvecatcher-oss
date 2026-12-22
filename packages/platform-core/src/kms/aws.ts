import { DecryptCommand, GenerateDataKeyCommand, KMSClient } from '@aws-sdk/client-kms';
import type { Region, TenantId } from '@cvecatcher/contracts';
import type { Db } from '../runtime/index.js';
import { DATA_KEY_BYTES, EnvelopeKms, type DataKeyProvider, type EnvelopeKmsOptions } from './envelope.js';
import { KmsKeyError } from './errors.js';

/** The two AWS KMS calls we use. Narrow on purpose so tests can supply a mock without the SDK. */
export interface AwsKmsApi {
  generateDataKey(input: {
    KeyId: string;
    KeySpec: 'AES_256';
    EncryptionContext: Record<string, string>;
  }): Promise<{ Plaintext?: Uint8Array | undefined; CiphertextBlob?: Uint8Array | undefined }>;
  decrypt(input: {
    KeyId: string;
    CiphertextBlob: Uint8Array;
    EncryptionContext: Record<string, string>;
  }): Promise<{ Plaintext?: Uint8Array | undefined }>;
}

/** Adapts an SDK v3 KMSClient to AwsKmsApi. */
export function awsKmsApi(client: Pick<KMSClient, 'send'>): AwsKmsApi {
  return {
    generateDataKey: (input) => client.send(new GenerateDataKeyCommand(input)),
    decrypt: (input) => client.send(new DecryptCommand(input)),
  };
}

/** "arn:aws:kms:eu-central-1:123456789012:key/..." -> "eu-central-1". */
export function awsRegionFromKeyArn(arn: string): string {
  const m = /^arn:aws[a-z-]*:kms:([a-z0-9-]+):\d{12}:(key|alias)\/.+$/.exec(arn);
  if (!m) throw new KmsKeyError('not an AWS KMS key ARN');
  return m[1]!;
}

/**
 * Data keys come from AWS KMS GenerateDataKey (AES_256) under the region's key ARN.
 * The encryption context binds each wrapped key to (tenant, version); KMS refuses to decrypt it under any other context,
 * and CloudTrail records the tenant on every unwrap.
 */
export class AwsKmsDataKeyProvider implements DataKeyProvider {
  readonly provider = 'aws-kms' as const;

  constructor(
    readonly keyRef: string,
    private readonly api: AwsKmsApi,
  ) {
    awsRegionFromKeyArn(keyRef);
  }

  async generate(tenantId: TenantId, keyVersion: number) {
    const out = await this.api.generateDataKey({ KeyId: this.keyRef, KeySpec: 'AES_256', EncryptionContext: context(tenantId, keyVersion) });
    if (!out.Plaintext || out.Plaintext.length !== DATA_KEY_BYTES || !out.CiphertextBlob) {
      throw new KmsKeyError('AWS KMS GenerateDataKey returned no usable key');
    }
    return { plaintext: new Uint8Array(out.Plaintext), wrapped: new Uint8Array(out.CiphertextBlob) };
  }

  async unwrap(tenantId: TenantId, keyVersion: number, wrapped: Uint8Array, keyRef: string) {
    let out: { Plaintext?: Uint8Array | undefined };
    try {
      // Decrypt under the key recorded with the row: rows survive a change of the configured ARN.
      out = await this.api.decrypt({ KeyId: keyRef, CiphertextBlob: wrapped, EncryptionContext: context(tenantId, keyVersion) });
    } catch (e) {
      const name = e instanceof Error ? e.name : 'unknown';
      if (name === 'InvalidCiphertextException' || name === 'IncorrectKeyException' || name === 'AccessDeniedException') {
        throw new KmsKeyError(`AWS KMS refused to unwrap the data key (${name})`);
      }
      throw e; // throttling / network: let Temporal retry
    }
    if (!out.Plaintext) throw new KmsKeyError('AWS KMS Decrypt returned no plaintext');
    return new Uint8Array(out.Plaintext);
  }
}

function context(tenantId: TenantId, keyVersion: number): Record<string, string> {
  return { vc_tenant: tenantId, vc_key_version: String(keyVersion) };
}

export interface AwsKmsOptions extends EnvelopeKmsOptions {
  /** The data-plane region this process serves (tenants are region-pinned). */
  region: Region;
  /** KMS key ARN per cvecatcher region; the ARN's AWS region is used for the client. */
  keyArns: Partial<Record<Region, string>>;
  /** Injected KMS API (tests, custom credentials). Defaults to a KMSClient in the key ARN's AWS region. */
  api?: AwsKmsApi;
}

/** Envelope Kms whose data keys are wrapped by AWS KMS (hosted shape). */
export class AwsKms extends EnvelopeKms {
  constructor(db: Db, opts: AwsKmsOptions) {
    const arn = opts.keyArns[opts.region];
    if (!arn) throw new KmsKeyError(`no KMS key ARN configured for region "${opts.region}"`);
    const api = opts.api ?? awsKmsApi(new KMSClient({ region: awsRegionFromKeyArn(arn) }));
    super(db, new AwsKmsDataKeyProvider(arn, api), opts);
  }
}
