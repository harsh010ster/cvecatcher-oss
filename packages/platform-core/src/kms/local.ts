import { createCipheriv, createDecipheriv, createHash, randomBytes } from 'node:crypto';
import type { TenantId } from '@cvecatcher/contracts';
import type { Db } from '../runtime/index.js';
import { DATA_KEY_BYTES, EnvelopeKms, type DataKeyProvider, type EnvelopeKmsOptions } from './envelope.js';
import { KmsKeyError } from './errors.js';

export const MASTER_KEY_ENV = 'VC_MASTER_KEY';

/** Parses a base64 32-byte master key. The error never echoes the value. */
export function parseMasterKey(base64: string | undefined): Uint8Array {
  if (!base64) throw new KmsKeyError(`${MASTER_KEY_ENV} is not set`);
  const trimmed = base64.trim();
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(trimmed)) throw new KmsKeyError(`${MASTER_KEY_ENV} is not valid base64`);
  const key = Buffer.from(trimmed, 'base64');
  if (key.length !== 32) throw new KmsKeyError(`${MASTER_KEY_ENV} must decode to 32 bytes`);
  return new Uint8Array(key);
}

/**
 * Wraps tenant data keys with a local AES-256 master key (AES-256-GCM).
 * Wrapped layout: iv (12) | tag (16) | wrapped key (32). AAD binds the wrap to (tenant, version).
 * keyRef is "local:<first 16 hex of sha256(master)>" so a wrong master key fails with a clear error.
 */
export class LocalDataKeyProvider implements DataKeyProvider {
  readonly provider = 'local' as const;
  readonly keyRef: string;
  private readonly master: Uint8Array;

  constructor(masterKey: Uint8Array) {
    if (masterKey.length !== 32) throw new KmsKeyError('master key must be 32 bytes');
    this.master = new Uint8Array(masterKey);
    this.keyRef = `local:${createHash('sha256').update(this.master).digest('hex').slice(0, 16)}`;
  }

  async generate(tenantId: TenantId, keyVersion: number) {
    const plaintext = new Uint8Array(randomBytes(DATA_KEY_BYTES));
    const iv = randomBytes(12);
    const c = createCipheriv('aes-256-gcm', this.master, iv, { authTagLength: 16 });
    c.setAAD(wrapAad(tenantId, keyVersion));
    const body = Buffer.concat([c.update(plaintext), c.final()]);
    return { plaintext, wrapped: new Uint8Array(Buffer.concat([iv, c.getAuthTag(), body])) };
  }

  async unwrap(tenantId: TenantId, keyVersion: number, wrapped: Uint8Array, keyRef: string) {
    if (keyRef !== this.keyRef) throw new KmsKeyError('data key was wrapped by a different master key');
    if (wrapped.length !== 12 + 16 + DATA_KEY_BYTES) throw new KmsKeyError('wrapped data key is malformed');
    try {
      const d = createDecipheriv('aes-256-gcm', this.master, wrapped.subarray(0, 12), { authTagLength: 16 });
      d.setAAD(wrapAad(tenantId, keyVersion));
      d.setAuthTag(wrapped.subarray(12, 28));
      return new Uint8Array(Buffer.concat([d.update(wrapped.subarray(28)), d.final()]));
    } catch {
      throw new KmsKeyError('data key could not be unwrapped');
    }
  }
}

function wrapAad(tenantId: TenantId, keyVersion: number): Buffer {
  return Buffer.from(`vc-tenant-key|${tenantId}|${keyVersion}`, 'utf8');
}

/** Envelope Kms with the master key from VC_MASTER_KEY. For dev, self-hosted and air-gapped shapes. */
export class LocalKms extends EnvelopeKms {
  constructor(db: Db, masterKey: Uint8Array, opts: EnvelopeKmsOptions = {}) {
    super(db, new LocalDataKeyProvider(masterKey), opts);
  }

  static fromEnv(db: Db, opts: EnvelopeKmsOptions & { env?: Record<string, string | undefined> } = {}): LocalKms {
    const env = opts.env ?? process.env;
    return new LocalKms(db, parseMasterKey(env[MASTER_KEY_ENV]), opts);
  }
}
