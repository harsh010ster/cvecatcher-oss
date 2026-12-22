/**
 * Field encryption for customer-confidential columns, with each workspace's own data key.
 *
 *   tenant data key (EnvelopeKms, version v)  --HKDF "vc-field|v1"-->  field key v   --AES-256-GCM-->  column ciphertext
 *   tenant data key version 1                 --HKDF "vc-index|v1"-->  index key     --HMAC-SHA256-->  blind index
 *
 * Ciphertext layout (big-endian): magic "vcf" (3) | format (1) | key_version u32 (4) | iv (12) | tag (16) | body.
 * Format 0x01: body is the plaintext; 0x02: body is the plaintext deflated (raw DEFLATE, level 1) before encryption.
 * Values of COMPRESS_MIN_BYTES or more are compressed: an SBOM's component list is 1-2 MB of repetitive JSON that
 * Postgres used to TOAST-compress as JSONB, while ciphertext cannot be compressed after the fact (WP-119 perf budget).
 * GCM AAD = JSON [tenantId, table, column, rowId, format], so a value only decrypts in the row, column and workspace it
 * was written for: copying ciphertext to another row or another workspace (or flipping the format byte) fails.
 *
 * The hot path is AES-GCM only. A TenantFieldCipher holds every unwrapped key version of the workspace (unwrapped once
 * per process by EnvelopeKms, which caches them), so sealing and opening are synchronous and never call the KMS or the
 * database. Stores resolve the cipher BEFORE opening their transaction (PGlite transactions are exclusive, and loading a
 * key runs its own one).
 */
import { createCipheriv, createDecipheriv, createHmac, hkdfSync, randomBytes } from 'node:crypto';
import { deflateRawSync, inflateRawSync } from 'node:zlib';
import type { TenantId } from '@cvecatcher/contracts';
import type { Db } from '../runtime/index.js';
import { dataKeyAccess, envelopeKmsFor, type DataKeyAccess, type EnvelopeKms } from './envelope.js';
import { KmsDecryptError, KmsKeyError } from './errors.js';

/** Where a value lives; bound into the ciphertext as authenticated data. */
export interface FieldRef {
  table: string;
  column: string;
  rowId: string;
}

/** A ciphertext names a key version this process has not loaded (e.g. rotated by another process). Retry after refresh. */
export class FieldKeyVersionError extends Error {
  constructor(readonly keyVersion: number) {
    super(`field key version ${keyVersion} is not loaded`);
    this.name = 'FieldKeyVersionError';
  }
}

const MAGIC = [0x76, 0x63, 0x66] as const; // "vcf"
const FORMAT_RAW = 0x01;
const FORMAT_DEFLATE = 0x02;
/** Plaintexts at least this long are deflated before encryption. */
export const COMPRESS_MIN_BYTES = 4096;
/** Refuse to inflate beyond this (a corrupted or hostile row cannot exhaust memory). */
const MAX_INFLATED_BYTES = 256 * 1024 * 1024;
const HEADER = 8;
const IV = 12;
const TAG = 16;
const FIELD_INFO = Buffer.from('vc-field|v1', 'utf8');
const INDEX_INFO = Buffer.from('vc-index|v1', 'utf8');
const NO_SALT = Buffer.alloc(0);

/** True when `v` has the field-ciphertext header (says nothing about whether it decrypts). */
export function isFieldCiphertext(v: unknown): v is Uint8Array {
  return v instanceof Uint8Array && v.length >= HEADER + IV + TAG && MAGIC.every((b, i) => v[i] === b) && (v[3] === FORMAT_RAW || v[3] === FORMAT_DEFLATE);
}

/** Key version a field ciphertext was sealed with. */
export function fieldKeyVersion(ct: Uint8Array): number {
  if (!isFieldCiphertext(ct)) throw new KmsDecryptError('not a cvecatcher field ciphertext');
  return new DataView(ct.buffer, ct.byteOffset, ct.byteLength).getUint32(4);
}

function aad(tenantId: TenantId, ref: FieldRef, format: number): Buffer {
  return Buffer.from(JSON.stringify([tenantId, ref.table, ref.column, ref.rowId, format]), 'utf8');
}

/** Blind-index values remembered per workspace (rescans look the same package names up again). */
const INDEX_CACHE_MAX = 50_000;

/** The keys of one workspace. Every method is synchronous: AES-GCM and HMAC only. */
export class TenantFieldCipher {
  private readonly indexCache = new Map<string, Buffer>();

  /** @param keys field keys by version (derived, never the raw data key); @param indexKey blind-index key. */
  constructor(
    readonly tenantId: TenantId,
    readonly keyVersion: number,
    private readonly keys: ReadonlyMap<number, Buffer>,
    private readonly indexKey: Buffer,
  ) {}

  seal(ref: FieldRef, plaintext: Uint8Array | string): Uint8Array {
    const key = this.keys.get(this.keyVersion);
    if (!key) throw new KmsKeyError('current field key missing');
    const raw = typeof plaintext === 'string' ? Buffer.from(plaintext, 'utf8') : plaintext;
    const format = raw.length >= COMPRESS_MIN_BYTES ? FORMAT_DEFLATE : FORMAT_RAW;
    const input = format === FORMAT_DEFLATE ? deflateRawSync(raw, { level: 1 }) : raw;
    const iv = randomBytes(IV);
    const c = createCipheriv('aes-256-gcm', key, iv, { authTagLength: TAG });
    c.setAAD(aad(this.tenantId, ref, format));
    const body = Buffer.concat([c.update(input), c.final()]);
    const out = Buffer.allocUnsafe(HEADER + IV + TAG + body.length);
    out.set(MAGIC, 0);
    out[3] = format;
    out.writeUInt32BE(this.keyVersion, 4);
    iv.copy(out, HEADER);
    c.getAuthTag().copy(out, HEADER + IV);
    body.copy(out, HEADER + IV + TAG);
    return out;
  }

  sealJson(ref: FieldRef, value: unknown): Uint8Array {
    return this.seal(ref, JSON.stringify(value));
  }

  /** Throws KmsDecryptError (wrong row, column, workspace, or tampered) or FieldKeyVersionError (unknown version). */
  open(ref: FieldRef, ct: Uint8Array): Buffer {
    const version = fieldKeyVersion(ct);
    const key = this.keys.get(version);
    if (!key) throw new FieldKeyVersionError(version);
    let body: Buffer;
    try {
      const d = createDecipheriv('aes-256-gcm', key, ct.subarray(HEADER, HEADER + IV), { authTagLength: TAG });
      d.setAAD(aad(this.tenantId, ref, ct[3]!));
      d.setAuthTag(ct.subarray(HEADER + IV, HEADER + IV + TAG));
      body = Buffer.concat([d.update(ct.subarray(HEADER + IV + TAG)), d.final()]);
    } catch {
      throw new KmsDecryptError('authentication failed'); // same message for every cause (no oracle)
    }
    if (ct[3] !== FORMAT_DEFLATE) return body;
    try {
      return inflateRawSync(body, { maxOutputLength: MAX_INFLATED_BYTES });
    } catch {
      throw new KmsDecryptError('authentication failed');
    }
  }

  openText(ref: FieldRef, ct: Uint8Array): string {
    return new TextDecoder('utf-8', { fatal: true }).decode(this.open(ref, ct));
  }

  openJson<T>(ref: FieldRef, ct: Uint8Array): T {
    return JSON.parse(this.open(ref, ct).toString('utf8')) as T;
  }

  /** Batch helper for list reads: one key lookup per row, no awaits. */
  openJsonMany<T>(table: string, column: string, rows: readonly { rowId: string; ct: Uint8Array }[]): T[] {
    return rows.map((r) => this.openJson<T>({ table, column, rowId: r.rowId }, r.ct));
  }

  /**
   * Blind index for equality lookups: HMAC-SHA256 under a per-workspace key derived from the workspace's FIRST data
   * key version (stable across rotation, so existing index values stay valid). `purpose` separates index domains.
   */
  blindIndex(purpose: string, value: string): Buffer {
    const k = `${purpose}\u0000${value}`;
    const hit = this.indexCache.get(k);
    if (hit) return hit;
    const h = createHmac('sha256', this.indexKey).update(k, 'utf8').digest();
    if (this.indexCache.size >= INDEX_CACHE_MAX) this.indexCache.clear(); // bounded; a rescan refills it
    this.indexCache.set(k, h);
    return h;
  }
}

/**
 * Field encryption for one EnvelopeKms (LocalKms or AwsKms). Caches one TenantFieldCipher per workspace; rotation
 * (kms.rotate) and kms.clearCache() (e.g. by the erasure engine after crypto-shredding) drop the cache.
 */
export class FieldCipher {
  private static readonly byKms = new WeakMap<EnvelopeKms, FieldCipher>();
  private readonly keys: DataKeyAccess;
  private readonly cache = new Map<TenantId, Promise<TenantFieldCipher>>();

  constructor(kms: EnvelopeKms) {
    this.keys = dataKeyAccess(kms);
    this.keys.onKeysChanged((t) => (t === null ? this.cache.clear() : this.cache.delete(t)));
  }

  /** One FieldCipher per EnvelopeKms. */
  static of(kms: EnvelopeKms): FieldCipher {
    let c = FieldCipher.byKms.get(kms);
    if (!c) {
      c = new FieldCipher(kms);
      FieldCipher.byKms.set(kms, c);
    }
    return c;
  }

  /** The cipher of the EnvelopeKms registered for `db` (the first one constructed on it), or null: no field encryption. */
  static for(db: Db): FieldCipher | null {
    const kms = envelopeKmsFor(db);
    return kms ? FieldCipher.of(kms) : null;
  }

  /**
   * The workspace's cipher. `create`: make the workspace's first data key when it has none (writes). Without it a
   * workspace with no key yields null (it cannot have ciphertext), and nothing is cached.
   */
  async forTenant(tenantId: TenantId, opts: { create: boolean }): Promise<TenantFieldCipher | null> {
    const hit = this.cache.get(tenantId);
    if (hit) return hit;
    const current = await this.keys.currentVersion(tenantId, opts.create);
    if (current === null) return null;
    const again = this.cache.get(tenantId);
    if (again) return again;
    const p = this.load(tenantId, current);
    this.cache.set(tenantId, p);
    p.catch(() => this.cache.delete(tenantId));
    return p;
  }

  /** Reloads the workspace's key versions (after a FieldKeyVersionError). */
  async refresh(tenantId: TenantId): Promise<void> {
    this.cache.delete(tenantId);
  }

  /**
   * Resolves the workspace cipher, runs `fn` (which may open a transaction), and on a FieldKeyVersionError (a key
   * version created by another process) reloads the keys and runs `fn` once more. `fn` must be safe to re-run
   * (its transaction rolled back).
   */
  async run<T>(tenantId: TenantId, create: boolean, fn: (c: TenantFieldCipher | null) => Promise<T>): Promise<T> {
    const c = await this.forTenant(tenantId, { create });
    try {
      return await fn(c);
    } catch (e) {
      if (!(e instanceof FieldKeyVersionError)) throw e;
      await this.refresh(tenantId);
      const fresh = await this.forTenant(tenantId, { create });
      try {
        return await fn(fresh);
      } catch (e2) {
        if (e2 instanceof FieldKeyVersionError) throw new KmsDecryptError('no usable data key for this tenant');
        throw e2;
      }
    }
  }

  /** KeyCache (erasure engine): forget every unwrapped key. */
  clearCache(): void {
    this.cache.clear();
  }

  private async load(tenantId: TenantId, current: number): Promise<TenantFieldCipher> {
    const versions = await this.keys.versions(tenantId);
    if (!versions.includes(current)) versions.push(current);
    const keys = new Map<number, Buffer>();
    let indexKey: Buffer | null = null;
    for (const v of versions.sort((a, b) => a - b)) {
      const dk = await this.keys.dataKey(tenantId, v);
      keys.set(v, Buffer.from(hkdfSync('sha256', dk, NO_SALT, FIELD_INFO, 32)));
      if (indexKey === null) indexKey = Buffer.from(hkdfSync('sha256', dk, NO_SALT, INDEX_INFO, 32));
    }
    if (indexKey === null) throw new KmsKeyError('tenant has no data key');
    return new TenantFieldCipher(tenantId, Math.max(...versions), keys, indexKey);
  }
}

/**
 * A store's `fieldCipher` option: a FieldCipher, `null` (plaintext; tests and tools without a KMS), or undefined
 * (default: the cipher of the EnvelopeKms constructed on the same Db, looked up at call time).
 */
export type FieldCipherOption = FieldCipher | null | undefined;

export function resolveFieldCipher(db: Db, opt: FieldCipherOption): FieldCipher | null {
  if (opt === null) return null;
  return opt ?? FieldCipher.for(db);
}
