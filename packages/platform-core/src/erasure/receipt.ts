/**
 * Deletion receipts: a JSON document listing what was deleted (table, row count), when, and what is retained and why,
 * signed with Ed25519 so anyone holding our published public key can verify it was issued by us and not altered.
 *
 * The body carries no names, emails, repo or package names: the subject is HMAC(pepper, id), plus the id itself as
 * the requester knows it (`subjectId`) so they can match the receipt to their workspace. The receipt is stored with
 * an unguessable download token (sha256 only) and emailed to the requester.
 */
import { createHash, createPrivateKey, createPublicKey, generateKeyPairSync, randomBytes, sign, verify, type KeyObject } from 'node:crypto';
import { canonicalJson } from '@cvecatcher/contracts';
import type { Db } from '../runtime/index.js';
import { iso, type SubjectKind } from './ledger.js';

export const RECEIPT_VERSION = 'cvecatcher.deletion-receipt/v1';

export interface ReceiptTableLine {
  table: string;
  rows: number;
  /**
   * 'absent': the table does not exist in this deployment (feature not installed). 'not-configured': the store
   * exists elsewhere but this deployment was not given access to it, so nothing was deleted there.
   */
  status: 'deleted' | 'absent' | 'not-configured';
}

export interface ReceiptRetainedLine {
  table: string;
  rows: number;
  because: string;
  for: string;
}

export interface ReceiptExternalLine {
  /** e.g. "temporal.workflow-histories", "temporal.schedules", "kms.tenant-key". */
  store: string;
  items: number;
  status: 'deleted' | 'destroyed' | 'not-configured';
}

export interface DeletionReceiptBody {
  version: typeof RECEIPT_VERSION;
  receiptId: string;
  kind: SubjectKind;
  /** The workspace or user id, as the requester knows it. */
  subjectId: string;
  subjectHash: string;
  requestedAt: string;
  completedAt: string;
  deleted: ReceiptTableLine[];
  external: ReceiptExternalLine[];
  retained: ReceiptRetainedLine[];
  /** Statements the receipt commits to (backups, ledger). */
  statements: string[];
}

export interface SignedReceipt {
  body: DeletionReceiptBody;
  /** base64url Ed25519 signature over canonicalJson(body). */
  signature: string;
  keyId: string;
  algorithm: 'Ed25519';
}

export const RECEIPT_STATEMENTS: readonly string[] = [
  'Database backups are kept for at most 30 days and then expire.',
  'A record of this deletion (a keyed hash of the id and the time, nothing else) is kept in a deletion ledger outside the backups and re-applied after any restore, so a restored backup never brings this data back.',
  'The workspace encryption key was destroyed last (crypto-shredding): any copy of encrypted data that still exists, including in backups, can no longer be decrypted.',
];

export interface ReceiptSigner {
  readonly keyId: string;
  sign(body: DeletionReceiptBody): SignedReceipt;
  /** PEM (SPKI) public key to publish on the Trust page. */
  publicKeyPem(): string;
}

/** Ed25519 signer. The private key comes from configuration (PEM, PKCS#8), e.g. VC_RECEIPT_SIGNING_KEY. */
export class Ed25519ReceiptSigner implements ReceiptSigner {
  private readonly priv: KeyObject;
  private readonly pub: KeyObject;
  readonly keyId: string;

  constructor(privateKeyPem: string) {
    this.priv = createPrivateKey(privateKeyPem);
    if (this.priv.asymmetricKeyType !== 'ed25519') throw new Error('receipt signing key must be Ed25519');
    this.pub = createPublicKey(this.priv);
    this.keyId = receiptKeyId(this.publicKeyPem());
  }

  /** For tests and first-time setup: a fresh key pair as PEM. */
  static generatePem(): { privateKeyPem: string; publicKeyPem: string } {
    const { privateKey, publicKey } = generateKeyPairSync('ed25519');
    return {
      privateKeyPem: privateKey.export({ format: 'pem', type: 'pkcs8' }).toString(),
      publicKeyPem: publicKey.export({ format: 'pem', type: 'spki' }).toString(),
    };
  }

  sign(body: DeletionReceiptBody): SignedReceipt {
    const signature = sign(null, Buffer.from(canonicalJson(body), 'utf8'), this.priv).toString('base64url');
    return { body, signature, keyId: this.keyId, algorithm: 'Ed25519' };
  }

  publicKeyPem(): string {
    return this.pub.export({ format: 'pem', type: 'spki' }).toString();
  }
}

/** Key id: first 16 hex chars of sha256(public key PEM, trimmed). Published next to the key. */
export function receiptKeyId(publicKeyPem: string): string {
  return createHash('sha256').update(publicKeyPem.trim()).digest('hex').slice(0, 16);
}

/** Verifies a receipt against a published public key (also used by tools/trust/verify-receipt.mjs's logic). */
export function verifyReceipt(receipt: SignedReceipt, publicKeyPem: string): boolean {
  if (receipt.algorithm !== 'Ed25519' || receipt.keyId !== receiptKeyId(publicKeyPem)) return false;
  try {
    return verify(null, Buffer.from(canonicalJson(receipt.body), 'utf8'), createPublicKey(publicKeyPem), Buffer.from(receipt.signature, 'base64url'));
  } catch {
    return false;
  }
}

export function sha256(text: string): string {
  return createHash('sha256').update(text).digest('hex');
}

export interface StoredReceipt {
  id: string;
  receipt: SignedReceipt;
  createdAt: string;
  expiresAt: string;
}

/** Receipts are kept 400 days (more than a year, so annual audits can still check them). */
export const RECEIPT_TTL_DAYS = 400;

export class PgReceiptStore {
  constructor(private readonly db: Db) {}

  /** Stores the receipt and returns the one-time download token (never stored in clear). */
  async put(receipt: SignedReceipt, now: string): Promise<{ token: string }> {
    const token = randomBytes(24).toString('base64url');
    const expires = new Date(new Date(now).getTime() + RECEIPT_TTL_DAYS * 86_400_000).toISOString();
    await this.db.withPublic((sql) =>
      sql.query(
        `INSERT INTO erasure_receipts (id, token_hash, body, signature, key_id, created_at, expires_at) VALUES ($1, $2, $3::jsonb, $4, $5, $6::timestamptz, $7::timestamptz)`,
        [receipt.body.receiptId, sha256(token), JSON.stringify(receipt.body), receipt.signature, receipt.keyId, now, expires],
      ),
    );
    return { token };
  }

  /** The receipt if the token matches and it has not expired; null otherwise (no oracle on which part failed). */
  async get(id: string, token: string, now: string): Promise<StoredReceipt | null> {
    const { rows } = await this.db.withPublic((sql) =>
      sql.query<{ id: string; token_hash: string; body: DeletionReceiptBody | string; signature: string; key_id: string; created_at: unknown; expires_at: unknown }>(
        `SELECT id, token_hash, body, signature, key_id, created_at, expires_at FROM erasure_receipts WHERE id = $1 AND expires_at > $2::timestamptz`,
        [id, now],
      ),
    );
    const r = rows[0];
    if (!r || !timingSafeHexEqual(r.token_hash, sha256(token))) return null;
    const body = typeof r.body === 'string' ? (JSON.parse(r.body) as DeletionReceiptBody) : r.body;
    return { id: r.id, receipt: { body, signature: r.signature, keyId: r.key_id, algorithm: 'Ed25519' }, createdAt: iso(r.created_at), expiresAt: iso(r.expires_at) };
  }

  async prune(now: string): Promise<number> {
    const { rows } = await this.db.withPublic((sql) => sql.query(`DELETE FROM erasure_receipts WHERE expires_at <= $1::timestamptz RETURNING id`, [now]));
    return rows.length;
  }
}

function timingSafeHexEqual(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}
