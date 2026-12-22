/**
 * contracts v0.6: Postgres-backed InventoryDeltaRepository (migration inventory_0200_deltas.sql). Every query runs in
 * db.withTenant() (RLS enforced); tenant_id is also written explicitly so the WITH CHECK policy rejects cross-tenant
 * writes.
 */
import { TenantIsolationError } from '@cvecatcher/contracts';
import type { Asset, InventoryDelta, InventoryDeltaRepository, TenantContext } from '@cvecatcher/contracts';
import type { Db, FieldEncryptionTable, TenantFieldCipher } from '@cvecatcher/platform-core';
import { KmsDecryptError, encSql, hasColumn, resolveFieldCipher, toBytes, type FieldCipherOption } from '@cvecatcher/platform-core';

interface DeltaRow {
  tenant_id: string;
  id: string;
  target_id: string;
  from_sbom_id: string | null;
  to_sbom_id: string;
  from_revision: string | null;
  to_revision: string;
  created_at: Date | string;
  /** NULL once encrypted (payload_enc, WP-119). */
  added: Asset[] | string | null;
  removed: Asset[] | string | null;
  changed: InventoryDelta['changed'] | string | null;
  /** Read as base64 text (encSql). */
  payload_enc: Uint8Array | string | null;
}

const KEY_COLUMNS = `tenant_id, id, target_id, from_sbom_id, to_sbom_id, from_revision, to_revision, created_at`;

function columns(legacy: boolean): string {
  return `${KEY_COLUMNS}, ${legacy ? 'added, removed, changed' : 'NULL::jsonb AS added, NULL::jsonb AS removed, NULL::jsonb AS changed'}, ${encSql('payload_enc')}`;
}

/** The encrypted part of a delta (one ciphertext, AAD inventory_deltas|payload|id). */
type Payload = Pick<InventoryDelta, 'added' | 'removed' | 'changed'>;
const PAYLOAD = { table: 'inventory_deltas', column: 'payload' } as const;

/** Backfill / re-encryption spec of `inventory_deltas` (platform-core kms/field-backfill.ts). */
export const INVENTORY_DELTAS_FIELD_ENCRYPTION: FieldEncryptionTable = {
  table: 'inventory_deltas',
  plaintextColumn: 'added',
  select: ['id', 'added', 'removed', 'changed'],
  pending: 'payload_enc IS NULL',
  encrypted: [{ column: 'payload_enc', aadColumn: 'payload' }],
  keyVersionColumn: 'enc_key_version',
  encrypt: (row, c) => ({
    added: null,
    removed: null,
    changed: null,
    payload_enc: c.sealJson({ ...PAYLOAD, rowId: String(row.id) }, { added: parse(row.added as string), removed: parse(row.removed as string), changed: parse(row.changed as string) }),
    enc_key_version: c.keyVersion,
  }),
};
const DEFAULT_LIMIT = 50;

const parse = <T>(v: T | string): T => (typeof v === 'string' ? (JSON.parse(v) as T) : v);

function rowToDelta(c: TenantFieldCipher | null, r: DeltaRow): InventoryDelta {
  let p: Payload;
  if (r.payload_enc !== null && r.payload_enc !== undefined) {
    if (!c) throw new KmsDecryptError('no usable data key for this tenant');
    p = c.openJson<Payload>({ ...PAYLOAD, rowId: r.id }, toBytes(r.payload_enc));
  } else {
    p = { added: parse(r.added!), removed: parse(r.removed!), changed: parse(r.changed!) };
  }
  return {
    id: r.id,
    tenantId: r.tenant_id,
    targetId: r.target_id,
    fromSbomId: r.from_sbom_id,
    toSbomId: r.to_sbom_id,
    fromRevision: r.from_revision,
    toRevision: r.to_revision,
    createdAt: new Date(r.created_at).toISOString(),
    added: p.added,
    removed: p.removed,
    changed: p.changed,
  };
}

export class PgInventoryDeltaRepository implements InventoryDeltaRepository {
  /**
   * `fieldCipher`: default is the FieldCipher of the EnvelopeKms constructed on the same Db, so the delta
   * payload is encrypted wherever a KMS is configured; `null` stores plaintext.
   */
  constructor(private readonly db: Db, private readonly opts: { fieldCipher?: FieldCipherOption } = {}) {}

  private async enc<T>(tenantId: string, write: boolean, fn: (c: TenantFieldCipher | null, legacy: boolean) => Promise<T>): Promise<T> {
    const legacy = await hasColumn(this.db, 'inventory_deltas', 'added');
    const fc = resolveFieldCipher(this.db, this.opts.fieldCipher);
    if (!fc) {
      if (!legacy) throw new KmsDecryptError('inventory deltas are stored encrypted only: configure a KMS');
      return fn(null, legacy);
    }
    return fc.run(tenantId, write, (c) => fn(c, legacy));
  }

  /** Idempotent on (tenant, id): the id is derived from (target, from SBOM, to SBOM), so a retried activity is a no-op. */
  async put(ctx: TenantContext, d: InventoryDelta): Promise<void> {
    if (d.tenantId !== ctx.tenantId) throw new TenantIsolationError('inventory delta belongs to another tenant');
    const assets = [...d.added, ...d.removed, ...d.changed.flatMap((c) => [c.before, c.after])];
    if (assets.some((a) => a.tenantId !== ctx.tenantId)) throw new TenantIsolationError('inventory delta asset belongs to another tenant');
    await this.enc(ctx.tenantId, true, (c, legacy) => {
      const keys = [ctx.tenantId, d.id, d.targetId, d.fromSbomId, d.toSbomId, d.fromRevision, d.toRevision, d.createdAt];
      if (c) {
        const payload: Payload = { added: d.added, removed: d.removed, changed: d.changed };
        return this.db.withTenant(ctx.tenantId, (sql) =>
          sql.query(
            `INSERT INTO inventory_deltas (${KEY_COLUMNS}, payload_enc, enc_key_version)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
             ON CONFLICT (tenant_id, id) DO NOTHING`,
            [...keys, c.sealJson({ ...PAYLOAD, rowId: d.id }, payload), c.keyVersion],
          ),
        );
      }
      void legacy; // without a KMS the plaintext columns must exist (checked in enc())
      return this.db.withTenant(ctx.tenantId, (sql) =>
        sql.query(
          `INSERT INTO inventory_deltas (${KEY_COLUMNS}, added, removed, changed)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9::jsonb, $10::jsonb, $11::jsonb)
           ON CONFLICT (tenant_id, id) DO NOTHING`,
          [...keys, JSON.stringify(d.added), JSON.stringify(d.removed), JSON.stringify(d.changed)],
        ),
      );
    });
  }

  async get(ctx: TenantContext, deltaId: string): Promise<InventoryDelta | null> {
    return this.enc(ctx.tenantId, false, async (c, legacy) => {
      const { rows } = await this.db.withTenant(ctx.tenantId, (sql) =>
        sql.query<DeltaRow>(`SELECT ${columns(legacy)} FROM inventory_deltas WHERE tenant_id = $1 AND id = $2`, [ctx.tenantId, deltaId]),
      );
      return rows[0] ? rowToDelta(c, rows[0]) : null;
    });
  }

  /** Newest first (created_at, then id, descending). Default limit 50. */
  async listForTarget(ctx: TenantContext, targetId: string, opts?: { limit?: number }): Promise<InventoryDelta[]> {
    const limit = opts?.limit ?? DEFAULT_LIMIT;
    if (!Number.isInteger(limit) || limit < 0) throw new RangeError(`limit must be a non-negative integer, got ${limit}`);
    return this.enc(ctx.tenantId, false, async (c, legacy) => {
      const { rows } = await this.db.withTenant(ctx.tenantId, (sql) =>
        sql.query<DeltaRow>(
          `SELECT ${columns(legacy)} FROM inventory_deltas WHERE tenant_id = $1 AND target_id = $2
           ORDER BY created_at DESC, id COLLATE "C" DESC LIMIT $3`,
          [ctx.tenantId, targetId, limit],
        ),
      );
      return rows.map((r) => rowToDelta(c, r));
    });
  }

  /**
   * Retention, aligned with SbomRepository.prune: keeps the newest `keep` deltas per target (the deltas that led to
   * the kept SBOM versions). Returns the number deleted. Not part of the contract interface (see the PR).
   */
  async prune(ctx: TenantContext, keep: number): Promise<number> {
    if (!Number.isInteger(keep) || keep < 0) throw new RangeError(`keep must be a non-negative integer, got ${keep}`);
    const { rows } = await this.db.withTenant(ctx.tenantId, (sql) =>
      sql.query<{ id: string }>(
        `DELETE FROM inventory_deltas d USING (
           SELECT id, row_number() OVER (PARTITION BY target_id ORDER BY created_at DESC, id COLLATE "C" DESC) AS rn
           FROM inventory_deltas WHERE tenant_id = $1
         ) ranked
         WHERE d.tenant_id = $1 AND d.id = ranked.id AND ranked.rn > $2
         RETURNING d.id`,
        [ctx.tenantId, keep],
      ),
    );
    return rows.length;
  }
}
