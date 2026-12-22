import { createCipheriv, createDecipheriv, randomBytes } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { createPgliteDb, migrate, type Db } from '../../src/runtime/index.js';
import type { AwsKmsApi } from '../../src/kms/index.js';

export const MIGRATIONS = fileURLToPath(new URL('../../migrations', import.meta.url));

export async function keysDb(): Promise<Db> {
  const db = await createPgliteDb();
  await migrate(db, [MIGRATIONS]);
  return db;
}

export const masterKey = (fill = 7) => new Uint8Array(32).fill(fill);

export const KEY_ARNS = {
  eu: 'arn:aws:kms:eu-central-1:111122223333:key/11111111-2222-3333-4444-555555555555',
  us: 'arn:aws:kms:us-east-1:111122223333:key/66666666-7777-8888-9999-000000000000',
} as const;

/**
 * In-memory stand-in for AWS KMS: wraps with a per-ARN key and enforces the encryption context exactly like KMS.
 * CiphertextBlob = arnIndex(1) | iv(12) | tag(16) | body.
 */
export class MockAwsKms implements AwsKmsApi {
  readonly calls: { op: 'generateDataKey' | 'decrypt'; keyId: string; context: Record<string, string> }[] = [];
  private readonly roots = new Map<string, Buffer>();

  private root(arn: string): Buffer {
    let r = this.roots.get(arn);
    if (!r) { r = randomBytes(32); this.roots.set(arn, r); }
    return r;
  }

  async generateDataKey(input: Parameters<AwsKmsApi['generateDataKey']>[0]) {
    this.calls.push({ op: 'generateDataKey', keyId: input.KeyId, context: input.EncryptionContext });
    const plaintext = randomBytes(32);
    const iv = randomBytes(12);
    const c = createCipheriv('aes-256-gcm', this.root(input.KeyId), iv);
    c.setAAD(Buffer.from(JSON.stringify(Object.entries(input.EncryptionContext).sort())));
    const body = Buffer.concat([c.update(plaintext), c.final()]);
    return { Plaintext: new Uint8Array(plaintext), CiphertextBlob: new Uint8Array(Buffer.concat([iv, c.getAuthTag(), body])) };
  }

  async decrypt(input: Parameters<AwsKmsApi['decrypt']>[0]) {
    this.calls.push({ op: 'decrypt', keyId: input.KeyId, context: input.EncryptionContext });
    const blob = Buffer.from(input.CiphertextBlob);
    try {
      const d = createDecipheriv('aes-256-gcm', this.root(input.KeyId), blob.subarray(0, 12));
      d.setAAD(Buffer.from(JSON.stringify(Object.entries(input.EncryptionContext).sort())));
      d.setAuthTag(blob.subarray(12, 28));
      return { Plaintext: new Uint8Array(Buffer.concat([d.update(blob.subarray(28)), d.final()])) };
    } catch {
      const e = new Error('The ciphertext refers to a customer master key that does not exist or the context is wrong');
      e.name = 'InvalidCiphertextException';
      throw e;
    }
  }
}
