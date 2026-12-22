import { createHmac, randomBytes } from 'node:crypto';
import type { Clock, Kms, Logger, PersonalRef, PersonalRefProvider, PersonalRefStore, TenantId } from '@cvecatcher/contracts';
import type { Db } from '../runtime/db.js';

/** AAD binding the ciphertext to its purpose; a payload encrypted for another context cannot be decrypted as a ref. */
export const PERSONAL_REF_AAD = 'personal-ref';

const PROVIDERS: readonly PersonalRefProvider[] = ['github', 'slack', 'email'];
const REF_ID = /^pr_[A-Za-z0-9_-]{1,64}$/;

/** True if `s` has the shape of a personal_refs id (ours: `pr_` + 32 hex; the contracts fake: `pr_<n>`). */
export function isPersonalRefId(s: string): boolean {
  return REF_ID.test(s);
}

export interface PgPersonalRefStoreOptions {
  /**
   * Secret pepper for lookup_hash = HMAC-SHA256(pepper, tenantId|provider|externalId). At least 16 bytes.
   * Load it from the secret store / KMS at startup; rotating it orphans existing lookups (ref() then mints new ids).
   */
  pepper: Uint8Array | string;
  kms: Kms;
  clock?: Clock;
  logger?: Logger;
  /** Ref id generator; defaults to `pr_` + 128 random bits (hex). Ids carry no information about the person. */
  newId?: () => string;
}

interface RefRow {
  id: string;
  tenant_id: string;
  provider: string;
  external_id_ciphertext: Uint8Array | null;
  created_at: Date | string;
  erased_at: Date | string | null;
}

const toIso = (v: Date | string) => (v instanceof Date ? v : new Date(v)).toISOString();

/**
 * Pseudonymous references to people (GitHub handles, Slack user ids, emails) in Postgres (table personal_refs).
 * - The external id is stored only as Kms ciphertext (aad "personal-ref").
 * - Idempotency uses a peppered HMAC, so the table alone does not reveal who is behind a ref.
 * - erase() nulls ciphertext and lookup hash; the ref id remains as a tombstone (audit events keep it, it no longer resolves).
 */
export class PgPersonalRefStore implements PersonalRefStore {
  private readonly pepper: Buffer;
  private readonly kms: Kms;
  private readonly clock: Clock;
  private readonly logger: Logger | undefined;
  private readonly newId: () => string;

  constructor(private readonly db: Db, opts: PgPersonalRefStoreOptions) {
    this.pepper = typeof opts.pepper === 'string' ? Buffer.from(opts.pepper, 'utf8') : Buffer.from(opts.pepper);
    if (this.pepper.length < 16) throw new Error('PgPersonalRefStore: pepper must be at least 16 bytes');
    this.kms = opts.kms;
    this.clock = opts.clock ?? { now: () => new Date() };
    this.logger = opts.logger;
    this.newId = opts.newId ?? (() => `pr_${randomBytes(16).toString('hex')}`);
  }

  /** HMAC-SHA256(pepper, tenantId|provider|externalId), hex. */
  lookupHash(tenantId: TenantId, provider: PersonalRefProvider, externalId: string): string {
    return createHmac('sha256', this.pepper).update(`${tenantId}|${provider}|${externalId}`, 'utf8').digest('hex');
  }

  async ref(tenantId: TenantId, provider: PersonalRefProvider, externalId: string): Promise<string> {
    if (!PROVIDERS.includes(provider)) throw new Error(`personal-ref: unknown provider ${String(provider)}`);
    if (!externalId) throw new Error('personal-ref: externalId required');
    const lookup = this.lookupHash(tenantId, provider, externalId);
    const existing = await this.findByLookup(tenantId, lookup);
    if (existing) return existing;

    // Encrypt outside the transaction (KMS is a network call in production).
    const ciphertext = await this.kms.encrypt(tenantId, new TextEncoder().encode(externalId), PERSONAL_REF_AAD);
    const id = this.newId();
    if (!isPersonalRefId(id)) throw new Error('personal-ref: newId() produced an invalid id');
    const out = await this.db.withTenant(tenantId, async (sql) => {
      const ins = await sql.query<{ id: string }>(
        `INSERT INTO personal_refs (tenant_id, id, provider, external_id_ciphertext, lookup_hash, created_at)
         VALUES ($1, $2, $3, $4, $5, $6)
         ON CONFLICT (tenant_id, lookup_hash) WHERE lookup_hash IS NOT NULL DO NOTHING
         RETURNING id`,
        [tenantId, id, provider, ciphertext, lookup, this.clock.now().toISOString()],
      );
      if (ins.rows[0]) return ins.rows[0].id;
      // Lost a race with a concurrent ref() for the same person: use the winner's id.
      const r = await sql.query<{ id: string }>(`SELECT id FROM personal_refs WHERE tenant_id = $1 AND lookup_hash = $2`, [tenantId, lookup]);
      if (!r.rows[0]) throw new Error('personal-ref: concurrent insert vanished');
      return r.rows[0].id;
    });
    this.logger?.debug('personal_ref.created', { tenant_id: tenantId, ref_id: out, provider });
    return out;
  }

  async resolve(tenantId: TenantId, refId: string): Promise<string | null> {
    const row = await this.row(tenantId, refId);
    if (!row || row.erased_at || !row.external_id_ciphertext) return null;
    const plain = await this.kms.decrypt(tenantId, new Uint8Array(row.external_id_ciphertext), PERSONAL_REF_AAD);
    return new TextDecoder().decode(plain);
  }

  async get(tenantId: TenantId, refId: string): Promise<PersonalRef | null> {
    const row = await this.row(tenantId, refId);
    if (!row) return null;
    const ref: PersonalRef = { id: row.id, tenantId: row.tenant_id, provider: row.provider as PersonalRefProvider, createdAt: toIso(row.created_at) };
    if (row.erased_at) ref.erasedAt = toIso(row.erased_at);
    return ref;
  }

  async erase(tenantId: TenantId, refId: string): Promise<void> {
    const res = await this.db.withTenant(tenantId, (sql) => sql.query<{ id: string }>(
      `UPDATE personal_refs
          SET external_id_ciphertext = NULL, lookup_hash = NULL, erased_at = COALESCE(erased_at, $3)
        WHERE tenant_id = $1 AND id = $2
        RETURNING id`,
      [tenantId, refId, this.clock.now().toISOString()],
    ));
    if (res.rows.length) this.logger?.info('personal_ref.erased', { tenant_id: tenantId, ref_id: refId });
  }

  private async findByLookup(tenantId: TenantId, lookup: string): Promise<string | null> {
    const r = await this.db.withTenant(tenantId, (sql) => sql.query<{ id: string }>(
      `SELECT id FROM personal_refs WHERE tenant_id = $1 AND lookup_hash = $2`, [tenantId, lookup],
    ));
    return r.rows[0]?.id ?? null;
  }

  private async row(tenantId: TenantId, refId: string): Promise<RefRow | null> {
    const r = await this.db.withTenant(tenantId, (sql) => sql.query<RefRow>(
      `SELECT id, tenant_id, provider, external_id_ciphertext, created_at, erased_at FROM personal_refs WHERE tenant_id = $1 AND id = $2`,
      [tenantId, refId],
    ));
    return r.rows[0] ?? null;
  }
}
