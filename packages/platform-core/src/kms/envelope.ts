/**
 * Envelope encryption shared by LocalKms and AwsKms.
 *
 *   master key (env / AWS KMS)  --wraps-->  per-tenant data key (tenant_keys.wrapped_key)
 *   per-tenant data key         --AES-256-GCM-->  ciphertext
 *
 * Ciphertext layout (all integers big-endian):
 *   magic "vck" (3) | format 0x01 (1) | key_version u32 (4) | iv (12) | tag (16) | body (n)
 * GCM AAD = utf8(tenantId + "|" + aad), so a ciphertext only decrypts for the tenant and context it was made for.
 */
import { createCipheriv, createDecipheriv, randomBytes } from 'node:crypto';
import type { Kms, Logger, TenantId } from '@cvecatcher/contracts';
import type { Db } from '../runtime/index.js';
import { KmsDecryptError, KmsKeyError } from './errors.js';

export type KmsProviderKey = 'local' | 'aws-kms';

/** Generates and unwraps per-tenant data keys. Implemented by the local master key and by AWS KMS. */
export interface DataKeyProvider {
  readonly provider: KmsProviderKey;
  /** Identifies the wrapping key (not secret), stored in tenant_keys.key_ref. */
  readonly keyRef: string;
  /** Returns a fresh 32-byte data key and its wrapped form, bound to (tenantId, keyVersion). */
  generate(tenantId: TenantId, keyVersion: number): Promise<{ plaintext: Uint8Array; wrapped: Uint8Array }>;
  /** Inverse of generate(). `keyRef` is the value stored with the row. Throws if the key cannot be unwrapped. */
  unwrap(tenantId: TenantId, keyVersion: number, wrapped: Uint8Array, keyRef: string): Promise<Uint8Array>;
}

export interface EnvelopeKmsOptions {
  logger?: Logger;
}

const MAGIC = [0x76, 0x63, 0x6b, 0x01] as const; // "vck" + format 1
const HEADER = 4 + 4;
const IV = 12;
const TAG = 16;
export const DATA_KEY_BYTES = 32;

interface KeyRow {
  key_version: number;
  provider: string;
  key_ref: string;
  wrapped_key: Uint8Array;
}

/**
 * The first EnvelopeKms built on a Db is that Db's key source for field encryption (kms/field-cipher.ts), so
 * stores built on the same Db encrypt customer-confidential columns without new wiring in the apps.
 */
const kmsByDb = new WeakMap<Db, EnvelopeKms>();

/** The EnvelopeKms registered for `db` (the first one constructed on it), if any. */
export function envelopeKmsFor(db: Db): EnvelopeKms | undefined {
  return kmsByDb.get(db);
}

/**
 * Package-internal access to unwrapped data keys, for FieldCipher only (not exported from the kms barrel). Keys never
 * leave process memory; callers must not log them.
 */
export interface DataKeyAccess {
  readonly db: Db;
  /** The tenant's current key version; creates version 1 when `create` and the tenant has no key yet. */
  currentVersion(tenantId: TenantId, create: boolean): Promise<number | null>;
  /** Every key version the tenant has (ascending). */
  versions(tenantId: TenantId): Promise<number[]>;
  dataKey(tenantId: TenantId, version: number): Promise<Uint8Array>;
  /** Called after rotate() and clearCache(). */
  onKeysChanged(fn: (tenantId: TenantId | null) => void): void;
}
const access = new WeakMap<EnvelopeKms, DataKeyAccess>();

/** See DataKeyAccess. */
export function dataKeyAccess(kms: EnvelopeKms): DataKeyAccess {
  const a = access.get(kms);
  if (!a) throw new KmsKeyError('not an EnvelopeKms');
  return a;
}

export class EnvelopeKms implements Kms {
  private readonly keys = new Map<string, Promise<Uint8Array>>();
  private readonly current = new Map<TenantId, Promise<number>>();
  private readonly logger: Logger | undefined;
  private readonly listeners: ((tenantId: TenantId | null) => void)[] = [];

  constructor(
    private readonly db: Db,
    private readonly provider: DataKeyProvider,
    opts: EnvelopeKmsOptions = {},
  ) {
    this.logger = opts.logger?.child({ component: 'kms', kms_provider: provider.provider });
    if (!kmsByDb.has(db)) kmsByDb.set(db, this);
    access.set(this, {
      db,
      currentVersion: async (tenantId, create) => {
        assertTenant(tenantId);
        if (create) return this.currentVersion(tenantId);
        const cached = this.current.get(tenantId);
        if (cached) return cached;
        const v = (await this.versionsOf(tenantId)).at(-1);
        return v ?? null;
      },
      versions: (tenantId) => this.versionsOf(tenantId),
      dataKey: (tenantId, version) => this.dataKey(tenantId, version),
      onKeysChanged: (fn) => { this.listeners.push(fn); },
    });
  }

  private async versionsOf(tenantId: TenantId): Promise<number[]> {
    assertTenant(tenantId);
    const res = await this.db.withTenant(tenantId, (sql) =>
      sql.query<{ key_version: number }>(`SELECT key_version FROM tenant_keys WHERE tenant_id = $1 ORDER BY key_version`, [tenantId]),
    );
    return res.rows.map((r) => Number(r.key_version));
  }

  async encrypt(tenantId: TenantId, plaintext: Uint8Array, aad: string): Promise<Uint8Array> {
    assertTenant(tenantId);
    const version = await this.currentVersion(tenantId);
    const key = await this.dataKey(tenantId, version);
    const iv = randomBytes(IV);
    const cipher = createCipheriv('aes-256-gcm', key, iv, { authTagLength: TAG });
    cipher.setAAD(aadBytes(tenantId, aad));
    const body = Buffer.concat([cipher.update(plaintext), cipher.final()]);
    const out = new Uint8Array(HEADER + IV + TAG + body.length);
    out.set(MAGIC, 0);
    new DataView(out.buffer).setUint32(4, version);
    out.set(iv, HEADER);
    out.set(cipher.getAuthTag(), HEADER + IV);
    out.set(body, HEADER + IV + TAG);
    return out;
  }

  async decrypt(tenantId: TenantId, ciphertext: Uint8Array, aad: string): Promise<Uint8Array> {
    assertTenant(tenantId);
    if (ciphertext.length < HEADER + IV + TAG || MAGIC.some((b, i) => ciphertext[i] !== b)) {
      throw new KmsDecryptError('not a cvecatcher envelope ciphertext');
    }
    const version = new DataView(ciphertext.buffer, ciphertext.byteOffset, ciphertext.byteLength).getUint32(4);
    let key: Uint8Array;
    try {
      key = await this.dataKey(tenantId, version);
    } catch (e) {
      if (e instanceof KmsKeyError) throw new KmsDecryptError('no usable data key for this tenant');
      throw e;
    }
    try {
      const decipher = createDecipheriv('aes-256-gcm', key, ciphertext.subarray(HEADER, HEADER + IV), { authTagLength: TAG });
      decipher.setAAD(aadBytes(tenantId, aad));
      decipher.setAuthTag(ciphertext.subarray(HEADER + IV, HEADER + IV + TAG));
      return new Uint8Array(Buffer.concat([decipher.update(ciphertext.subarray(HEADER + IV + TAG)), decipher.final()]));
    } catch {
      // Wrong tenant, wrong aad or tampered bytes all look the same to the caller (no oracle).
      throw new KmsDecryptError('authentication failed');
    }
  }

  /** Adds a new data-key version; later encrypts use it, older ciphertexts stay decryptable. Returns the new version. */
  async rotate(tenantId: TenantId): Promise<number> {
    assertTenant(tenantId);
    const latest = await this.db.withTenant(tenantId, (sql) =>
      sql.query<{ v: number | null }>(`SELECT max(key_version) AS v FROM tenant_keys WHERE tenant_id = $1`, [tenantId]),
    );
    const next = (latest.rows[0]?.v ?? 0) + 1;
    const { plaintext, wrapped } = await this.provider.generate(tenantId, next);
    await this.db.withTenant(tenantId, (sql) =>
      sql.query(`INSERT INTO tenant_keys (tenant_id, key_version, provider, key_ref, wrapped_key) VALUES ($1, $2, $3, $4, $5)`, [
        tenantId, next, this.provider.provider, this.provider.keyRef, wrapped,
      ]),
    );
    this.keys.set(cacheKey(tenantId, next), Promise.resolve(plaintext));
    this.current.set(tenantId, Promise.resolve(next));
    this.logger?.info('tenant data key rotated', { tenant_id: tenantId, key_version: next });
    for (const fn of this.listeners) fn(tenantId);
    return next;
  }

  /** Drops cached plaintext data keys (e.g. after rotation by another process). */
  clearCache(): void {
    this.keys.clear();
    this.current.clear();
    for (const fn of this.listeners) fn(null);
  }

  private currentVersion(tenantId: TenantId): Promise<number> {
    let p = this.current.get(tenantId);
    if (!p) {
      p = this.loadOrCreateCurrent(tenantId);
      this.current.set(tenantId, p);
      p.catch(() => this.current.delete(tenantId));
    }
    return p;
  }

  private async loadOrCreateCurrent(tenantId: TenantId): Promise<number> {
    const existing = await this.db.withTenant(tenantId, (sql) =>
      sql.query<KeyRow>(
        `SELECT key_version, provider, key_ref, wrapped_key FROM tenant_keys WHERE tenant_id = $1 ORDER BY key_version DESC LIMIT 1`,
        [tenantId],
      ),
    );
    const row = existing.rows[0];
    if (row) return row.key_version;

    // First use: generate outside the transaction (AWS KMS is a network call), then insert-if-absent.
    const { plaintext, wrapped } = await this.provider.generate(tenantId, 1);
    const inserted = await this.db.withTenant(tenantId, (sql) =>
      sql.query<{ key_version: number }>(
        `INSERT INTO tenant_keys (tenant_id, key_version, provider, key_ref, wrapped_key) VALUES ($1, 1, $2, $3, $4)
         ON CONFLICT (tenant_id, key_version) DO NOTHING RETURNING key_version`,
        [tenantId, this.provider.provider, this.provider.keyRef, wrapped],
      ),
    );
    if (inserted.rows.length > 0) {
      this.keys.set(cacheKey(tenantId, 1), Promise.resolve(plaintext));
      this.logger?.info('tenant data key created', { tenant_id: tenantId, key_version: 1 });
    }
    // Lost a race with another process: its row wins and is unwrapped on demand.
    return 1;
  }

  private dataKey(tenantId: TenantId, version: number): Promise<Uint8Array> {
    const k = cacheKey(tenantId, version);
    let p = this.keys.get(k);
    if (!p) {
      p = this.loadKey(tenantId, version);
      this.keys.set(k, p);
      p.catch(() => this.keys.delete(k));
    }
    return p;
  }

  private async loadKey(tenantId: TenantId, version: number): Promise<Uint8Array> {
    const res = await this.db.withTenant(tenantId, (sql) =>
      sql.query<KeyRow>(
        `SELECT key_version, provider, key_ref, wrapped_key FROM tenant_keys WHERE tenant_id = $1 AND key_version = $2`,
        [tenantId, version],
      ),
    );
    const row = res.rows[0];
    if (!row) throw new KmsKeyError(`no data key version ${version} for tenant`);
    if (row.provider !== this.provider.provider) {
      throw new KmsKeyError(`data key was wrapped by provider "${row.provider}", this Kms uses "${this.provider.provider}"`);
    }
    const key = await this.provider.unwrap(tenantId, version, new Uint8Array(row.wrapped_key), row.key_ref);
    if (key.length !== DATA_KEY_BYTES) throw new KmsKeyError('unwrapped data key has the wrong length');
    return key;
  }
}

function assertTenant(tenantId: TenantId): void {
  if (typeof tenantId !== 'string' || tenantId === '') throw new KmsKeyError('tenantId required');
}

function aadBytes(tenantId: TenantId, aad: string): Buffer {
  return Buffer.from(`${tenantId}|${aad}`, 'utf8');
}

function cacheKey(tenantId: TenantId, version: number): string {
  return `${tenantId}\u0000${version}`;
}
