/**
 * Postgres-backed TargetRepository and SbomRepository. Every query runs in db.withTenant() (RLS enforced);
 * tenant_id is also written explicitly so the WITH CHECK policy rejects cross-tenant writes.
 */
import { canonicalJson, cpePackageKey, ecosystemOfPurlType, packageKeyString, TenantIsolationError } from '@cvecatcher/contracts';
import type { Asset, Ecosystem, Sbom, SbomRepository, Target, TargetRepository, TenantContext } from '@cvecatcher/contracts';
import type { Db, Sql } from '@cvecatcher/platform-core';
import {
  KmsDecryptError, backfillFieldEncryption, encSql, hasColumn, plaintextRemaining, reencryptFields, resolveFieldCipher, resolveRepoRouteKey, toBytes,
  type FieldCipher, type FieldCipherOption, type FieldEncryptionTable, type FieldJobOptions, type FieldJobResult, type RepoRouteKey,
  type RepoRouteKeyOption, type TenantFieldCipher,
} from '@cvecatcher/platform-core';
import { fileURLToPath } from 'node:url';
import { componentSetHash } from './cyclonedx.js';
import { INVENTORY_DELTAS_FIELD_ENCRYPTION } from './delta-store.js';

/** Directory holding inventory_*.sql, for migrate(db, [INVENTORY_MIGRATIONS_DIR, ...]). */
export const INVENTORY_MIGRATIONS_DIR = fileURLToPath(new URL('../migrations', import.meta.url));

// ------------------------------------------------------------------------------------------ field encryption

/**
 * Field-encryption context of one store call: the workspace cipher (null = plaintext, no KMS) and whether the plaintext
 * column still exists (false once the drop migration ran). Resolved before the transaction opens.
 */
interface Enc {
  c: TenantFieldCipher | null;
  legacy: boolean;
}

/** Resolves Enc and runs `fn`; re-runs it once with reloaded keys after a rotation by another process. */
async function withEnc<T>(db: Db, opt: FieldCipherOption, table: string, plaintextColumn: string, tenantId: string, write: boolean, fn: (e: Enc) => Promise<T>): Promise<T> {
  const legacy = await hasColumn(db, table, plaintextColumn);
  const fc = resolveFieldCipher(db, opt);
  if (!fc) {
    if (!legacy) throw new KmsDecryptError(`${table} is stored encrypted only: configure a KMS`);
    return fn({ c: null, legacy });
  }
  return fc.run(tenantId, write, (c) => fn({ c, legacy }));
}

function openJsonCol<T>(e: Enc, table: string, column: string, rowId: string, plain: T | string | null, enc: unknown): T | null {
  if (enc !== null && enc !== undefined) {
    if (!e.c) throw new KmsDecryptError('no usable data key for this tenant');
    return e.c.openJson<T>({ table, column, rowId }, toBytes(enc));
  }
  return plain === null ? null : parseJson(plain);
}

/** Blind-index purpose of targets.ref (shared with findings.target_ref_hmac in platform-core). */
export const TARGET_REF_INDEX = 'target.ref';
/** Blind-index purpose of the package keys of an encrypted SBOM. */
export const SBOM_PACKAGE_KEY_INDEX = 'sbom.package-key';
const HMAC_KEY_PREFIX = 'h:';

/** package_keys as stored: package names (plaintext rows) or blind-index values (encrypted rows). */
function storedKeys(c: TenantFieldCipher | null, keys: readonly string[]): string[] {
  if (!c) return [...keys];
  return keys.map((k) => (k.startsWith(HMAC_KEY_PREFIX) ? k : HMAC_KEY_PREFIX + c.blindIndex(SBOM_PACKAGE_KEY_INDEX, k).toString('hex'))).sort();
}

/** Backfill / re-encryption spec of `targets` (platform-core kms/field-backfill.ts). */
export const TARGETS_FIELD_ENCRYPTION: FieldEncryptionTable = {
  table: 'targets',
  plaintextColumn: 'ref',
  select: ['id', 'ref'],
  pending: 'ref IS NOT NULL',
  encrypted: [{ column: 'ref_enc', aadColumn: 'ref' }],
  keyVersionColumn: 'enc_key_version',
  encrypt: (row, c) => ({
    ref: null,
    ref_enc: c.seal({ table: 'targets', column: 'ref', rowId: String(row.id) }, String(row.ref)),
    ref_hmac: c.blindIndex(TARGET_REF_INDEX, String(row.ref)),
    enc_key_version: c.keyVersion,
  }),
  // Ref_route is not touched here. It is a keyed digest written by the app (upsert, rehashRepoRoutes); run
  // rehashRepoRoutes BEFORE this backfill so a row is keyed while its plaintext ref still routes it.
};

/** Backfill / re-encryption spec of `sboms` (full rows and reverse deltas; package_keys become blind-index values). */
export const SBOMS_FIELD_ENCRYPTION: FieldEncryptionTable = {
  table: 'sboms',
  plaintextColumn: 'components',
  select: ['id', 'components', 'components_delta', 'package_keys'],
  pending: 'components IS NOT NULL OR components_delta IS NOT NULL',
  encrypted: [{ column: 'components_enc', aadColumn: 'components' }, { column: 'components_delta_enc', aadColumn: 'components_delta' }],
  keyVersionColumn: 'enc_key_version',
  encrypt: (row, c) => {
    const id = String(row.id);
    const seal = (column: string, v: unknown) => (v === null || v === undefined ? null : c.seal({ table: 'sboms', column, rowId: id }, typeof v === 'string' ? v : JSON.stringify(v)));
    return {
      components: null,
      components_delta: null,
      components_enc: seal('components', row.components),
      components_delta_enc: seal('components_delta', row.components_delta),
      package_keys: Array.isArray(row.package_keys) ? storedKeys(c, row.package_keys as string[]) : null,
      enc_key_version: c.keyVersion,
    };
  },
};

/** Inventory tables with encrypted columns, in backfill order. */
export const INVENTORY_FIELD_TABLES: readonly FieldEncryptionTable[] = [TARGETS_FIELD_ENCRYPTION, SBOMS_FIELD_ENCRYPTION, INVENTORY_DELTAS_FIELD_ENCRYPTION];

/** WP-119 rollout: encrypts the workspace's plaintext inventory rows (batches of 500, idempotent, resumable). */
export function backfillInventoryFields(db: Db, cipher: FieldCipher, tenantId: string, opts?: FieldJobOptions): Promise<FieldJobResult[]> {
  return backfillFieldEncryption(db, cipher, tenantId, INVENTORY_FIELD_TABLES, opts);
}

/** Re-seals inventory ciphertext written under an older key version (after kms.rotate). */
export function reencryptInventoryFields(db: Db, cipher: FieldCipher, tenantId: string, opts?: FieldJobOptions): Promise<FieldJobResult[]> {
  return reencryptFields(db, cipher, tenantId, INVENTORY_FIELD_TABLES, opts);
}

/** Plaintext inventory rows left per table (the drop migration's gate). */
export function inventoryPlaintextRemaining(db: Db, tenantId: string): Promise<Record<string, number>> {
  return plaintextRemaining(db, tenantId, INVENTORY_FIELD_TABLES);
}

// ------------------------------------------------------------------------------------------ keyed routing hash

export interface RehashRepoRoutesResult {
  /** Routing-key version the rows were moved to. */
  version: number;
  rows: number;
  /** Repo targets of the workspace still not on `version` (0 when done). */
  remaining: number;
}

/** SQL predicate (parameter $2 = current routing-key version) for repo targets whose route is not keyed with it. */
const ROUTE_PENDING = `kind = 'repo' AND (ref_route_version IS NULL OR ref_route_version < $2)`;

/**
 * Rewrites targets.ref_route of the workspace's repo targets as HMAC(routing key, lower(ref)) under the current
 * routing-key version: rows with the old sha256 digest, with no digest, or keyed with an older version. The ref comes
 * from ref_enc (decrypted with the workspace key) or from the plaintext ref while it exists. `batchSize` (500) rows per
 * transaction, oldest id first, FOR UPDATE SKIP LOCKED; idempotent (only pending rows are selected and updated) and
 * resumable (a crash rolls back the open batch only). Logs counts only.
 */
export async function rehashRepoRoutes(
  db: Db,
  routeKey: RepoRouteKey,
  tenantId: string,
  opts: FieldJobOptions & { fieldCipher?: FieldCipherOption } = {},
): Promise<RehashRepoRoutesResult> {
  const hasher = await routeKey.current({ create: true });
  if (!hasher) throw new KmsDecryptError('routing key unavailable');
  const size = opts.batchSize ?? 500;
  let rows = 0;
  for (;;) {
    const n = await withEnc(db, opts.fieldCipher, 'targets', 'ref', tenantId, false, (e) => db.withTenant(tenantId, async (sql) => {
      const { rows: batch } = await sql.query<{ id: string; ref: string | null; ref_enc: string | Uint8Array | null }>(
        `SELECT id, ${e.legacy ? 'ref' : 'NULL::text AS ref'}, ${encSql('ref_enc')} FROM targets
          WHERE tenant_id = $1 AND ${ROUTE_PENDING} ORDER BY id COLLATE "C" LIMIT $3 FOR UPDATE SKIP LOCKED`,
        [tenantId, hasher.version, size],
      );
      for (const r of batch) {
        opts.beforeRow?.('targets', r.id);
        const ref = refOf(e, r as TargetRow);
        await sql.query(
          `UPDATE targets SET ref_route = $3, ref_route_version = $2 WHERE tenant_id = $1 AND id = $4 AND ${ROUTE_PENDING}`,
          [tenantId, hasher.version, hasher.digest(ref), r.id],
        );
      }
      return batch.length;
    }));
    rows += n;
    if (n < size) break;
  }
  const remaining = await repoRoutesRemaining(db, tenantId, hasher.version);
  opts.logger?.info('repository route rehash', { tenant_id: tenantId, key_version: hasher.version, rows, remaining });
  return { version: hasher.version, rows, remaining };
}

/** Repo targets of the workspace whose route is not keyed with `version` (null: not keyed at all). */
export async function repoRoutesRemaining(db: Db, tenantId: string, version: number | null): Promise<number> {
  const { rows } = await db.withTenant(tenantId, (sql) => sql.query<{ n: string | number }>(
    `SELECT count(*) AS n FROM targets WHERE tenant_id = $1 AND kind = 'repo' AND (ref_route_version IS NULL OR ($2::int IS NOT NULL AND ref_route_version < $2::int))`,
    [tenantId, version],
  ));
  return Number(rows[0]?.n ?? 0);
}

interface TargetRow {
  tenant_id: string;
  id: string;
  kind: Target['kind'];
  /** NULL once encrypted (ref_enc). */
  ref: string | null;
  ref_enc: Uint8Array | string | null;
  default_branch: string | null;
  internet_facing: boolean;
  environment: Target['environment'];
  vendored_scan: boolean | null;
  provider: string | null;
  host: string | null;
  connection_id: string | null;
  active: boolean;
  private: boolean | null;
}

function refOf(e: Enc, r: TargetRow): string {
  if (r.ref_enc !== null && r.ref_enc !== undefined) {
    if (!e.c) throw new KmsDecryptError('no usable data key for this tenant');
    return e.c.openText({ table: 'targets', column: 'ref', rowId: r.id }, toBytes(r.ref_enc));
  }
  return r.ref ?? '';
}

function targetCols(legacy: boolean): string {
  return `tenant_id, id, kind, ${legacy ? 'ref' : 'NULL::text AS ref'}, ${encSql('ref_enc')}, default_branch, internet_facing, environment, vendored_scan, provider, host, connection_id, active, private`;
}

function rowToTarget(e: Enc, r: TargetRow): Target {
  const t: Target = { id: r.id, tenantId: r.tenant_id, kind: r.kind, ref: refOf(e, r), internetFacing: r.internet_facing, environment: r.environment };
  if (r.default_branch !== null) t.defaultBranch = r.default_branch;
  if (r.vendored_scan) t.vendoredScan = true;
  if (r.provider !== null) t.provider = r.provider as NonNullable<Target['provider']>;
  if (r.host !== null) t.host = r.host;
  if (r.connection_id !== null) t.connectionId = r.connection_id;
  if (r.active === false) t.active = false;
  if (r.private !== null && r.private !== undefined) t.private = r.private;
  return t;
}

export interface InventoryStoreOptions {
  /**
   * WP-119 field encryption. Default: the FieldCipher of the EnvelopeKms constructed on the same Db (so every app that
   * configures a KMS encrypts these columns); `null` stores plaintext (rollout, tests without a KMS).
   */
  fieldCipher?: FieldCipherOption;
  /**
   * WP-121 routing key for targets.ref_route (repo targets). Default: the RepoRouteKey of the EnvelopeKms constructed on
   * the same Db; `null` writes no route digest (only the plaintext ref, via the legacy git_repo_route, routes the row).
   */
  routeKey?: RepoRouteKeyOption;
}

export class PgTargetRepository implements TargetRepository {
  constructor(private readonly db: Db, private readonly opts: InventoryStoreOptions = {}) {}

  private enc<T>(tenantId: string, write: boolean, fn: (e: Enc) => Promise<T>): Promise<T> {
    return withEnc(this.db, this.opts.fieldCipher, 'targets', 'ref', tenantId, write, fn);
  }

  async list(ctx: TenantContext): Promise<Target[]> {
    return this.enc(ctx.tenantId, false, async (e) => {
      const { rows } = await this.db.withTenant(ctx.tenantId, (sql) =>
        sql.query<TargetRow>(`SELECT ${targetCols(e.legacy)} FROM targets WHERE tenant_id = $1 AND active ORDER BY id COLLATE "C"`, [ctx.tenantId]),
      );
      return rows.map((r) => rowToTarget(e, r));
    });
  }

  async get(ctx: TenantContext, targetId: string): Promise<Target | null> {
    return this.enc(ctx.tenantId, false, async (e) => {
      const { rows } = await this.db.withTenant(ctx.tenantId, (sql) =>
        sql.query<TargetRow>(`SELECT ${targetCols(e.legacy)} FROM targets WHERE tenant_id = $1 AND id = $2`, [ctx.tenantId, targetId]),
      );
      return rows[0] ? rowToTarget(e, rows[0]) : null;
    });
  }

  /**
   * WP-119 (not in the contract): targets whose ref equals `ref` exactly (active or not), sorted by id. Served by the
   * ref_hmac blind index for encrypted rows and by the plaintext column for rows the backfill has not reached.
   */
  async findByRef(ctx: TenantContext, ref: string, opts: { kind?: Target['kind'] } = {}): Promise<Target[]> {
    return this.enc(ctx.tenantId, false, async (e) => {
      const h = e.c ? e.c.blindIndex(TARGET_REF_INDEX, ref) : null;
      const plain = e.legacy ? ' OR (ref IS NOT NULL AND ref = $4)' : '';
      const { rows } = await this.db.withTenant(ctx.tenantId, (sql) =>
        sql.query<TargetRow>(
          `SELECT ${targetCols(e.legacy)} FROM targets
            WHERE tenant_id = $1 AND ($2::text IS NULL OR kind = $2) AND (ref_hmac = $3::bytea${plain})
            ORDER BY id COLLATE "C"`,
          [ctx.tenantId, opts.kind ?? null, h, ...(e.legacy ? [ref] : [])],
        ),
      );
      // Belt and braces against an HMAC collision: compare the decrypted ref.
      return rows.map((r) => rowToTarget(e, r)).filter((t) => t.ref === ref);
    });
  }

  async upsert(ctx: TenantContext, target: Target): Promise<void> {
    if (target.tenantId !== ctx.tenantId) throw new TenantIsolationError('target belongs to another tenant');
    // Keyed routing digest, computed here (never in SQL) and before the transaction opens.
    const rk = target.kind === 'repo' ? resolveRepoRouteKey(this.db, this.opts.routeKey) : null;
    const hasher = rk ? await rk.current({ create: true }) : null;
    const route = hasher ? { digest: hasher.digest(target.ref), version: hasher.version } : { digest: null, version: null };
    await this.enc(ctx.tenantId, true, (e) => {
      const c = e.c;
      const enc = c
        ? { ref: null, ref_enc: c.seal({ table: 'targets', column: 'ref', rowId: target.id }, target.ref), ref_hmac: c.blindIndex(TARGET_REF_INDEX, target.ref), v: c.keyVersion }
        : { ref: target.ref, ref_enc: null, ref_hmac: null, v: null };
      const refCol = e.legacy ? 'ref, ' : '';
      const refVal = e.legacy ? '$18, ' : '';
      const refSet = e.legacy ? 'ref = EXCLUDED.ref, ' : '';
      return this.db.withTenant(ctx.tenantId, (sql) =>
        sql.query(
          `INSERT INTO targets (tenant_id, id, kind, ${refCol}ref_enc, ref_hmac, ref_route, ref_route_version, enc_key_version, default_branch, internet_facing, environment, vendored_scan, provider, host, connection_id, active, private)
           VALUES ($1, $2, $3, ${refVal}$4, $5, $15, $16, $6, $7, $8, $9, $10, $11, $12, $13, COALESCE($14, true), $17)
           ON CONFLICT (tenant_id, id) DO UPDATE SET
             kind = EXCLUDED.kind, ${refSet}ref_enc = EXCLUDED.ref_enc, ref_hmac = EXCLUDED.ref_hmac,
             ref_route = EXCLUDED.ref_route, ref_route_version = EXCLUDED.ref_route_version,
             enc_key_version = EXCLUDED.enc_key_version, default_branch = EXCLUDED.default_branch,
             internet_facing = EXCLUDED.internet_facing, environment = EXCLUDED.environment, vendored_scan = EXCLUDED.vendored_scan,
             provider = EXCLUDED.provider, host = EXCLUDED.host, connection_id = EXCLUDED.connection_id,
             active = COALESCE($14, targets.active), private = COALESCE($17, targets.private), updated_at = now()`,
          [ctx.tenantId, target.id, target.kind, enc.ref_enc, enc.ref_hmac, enc.v, target.defaultBranch ?? null, target.internetFacing, target.environment,
            target.vendoredScan === true, target.provider ?? null, target.host ?? null, target.connectionId ?? null, target.active ?? null,
            route.digest, route.version, target.private ?? null, ...(e.legacy ? [enc.ref] : [])],
        ),
      );
    });
  }

  async deactivate(ctx: TenantContext, targetId: string): Promise<void> {
    await this.db.withTenant(ctx.tenantId, (sql) =>
      sql.query(`UPDATE targets SET active = false, updated_at = now() WHERE tenant_id = $1 AND id = $2`, [ctx.tenantId, targetId]),
    );
  }
}

interface SbomRow {
  tenant_id: string;
  id: string;
  target_id: string;
  format: Sbom['format'];
  generated_at: Date | string;
  generator_name: string;
  generator_version: string;
  source_revision: string;
  /** NULL when the row is stored as a reverse delta (inventory_0400) or encrypted (components_enc, WP-119). */
  components: Asset[] | string | null;
  meta: SbomMeta | string | null;
  base_sbom_id: string | null;
  components_delta: ReverseDeltaOp[] | string | null;
  /** Ciphertext columns are read as base64 text (encSql). */
  components_enc: Uint8Array | string | null;
  components_delta_enc: Uint8Array | string | null;
}

/** inventory_0301: the SBOM's coverage gaps and dependency fingerprint (F1 / WP-73). */
interface SbomMeta {
  coverageGaps?: string[];
  gaps?: NonNullable<Sbom['gaps']>;
  dependencyFingerprint?: string;
}

function sbomColumns(legacy: boolean): string {
  const plain = legacy ? 'components, components_delta' : 'NULL::jsonb AS components, NULL::jsonb AS components_delta';
  return `tenant_id, id, target_id, format, generated_at, generator_name, generator_version, source_revision, meta, base_sbom_id, ${plain}, ${encSql('components_enc')}, ${encSql('components_delta_enc')}`;
}

/** Whether a stored row holds a full component list (either form). */
function isFull(r: { components: unknown; components_enc: unknown }): boolean {
  return (r.components !== null && r.components !== undefined) || (r.components_enc !== null && r.components_enc !== undefined);
}

function fullComponents(e: Enc, r: { id: string; components: Asset[] | string | null; components_enc: Uint8Array | string | null }): Asset[] | null {
  return openJsonCol<Asset[]>(e, 'sboms', 'components', r.id, r.components, r.components_enc);
}

function deltaOps(e: Enc, r: { id: string; components_delta: ReverseDeltaOp[] | string | null; components_delta_enc: Uint8Array | string | null }): ReverseDeltaOp[] | null {
  return openJsonCol<ReverseDeltaOp[]>(e, 'sboms', 'components_delta', r.id, r.components_delta, r.components_delta_enc);
}

const parseJson = <T>(v: T | string): T => (typeof v === 'string' ? (JSON.parse(v) as T) : v);

function metaOf(sbom: Sbom): SbomMeta | null {
  const m: SbomMeta = {
    ...(sbom.coverageGaps?.length ? { coverageGaps: sbom.coverageGaps } : {}),
    ...(sbom.gaps?.length ? { gaps: sbom.gaps } : {}),
    ...(sbom.dependencyFingerprint ? { dependencyFingerprint: sbom.dependencyFingerprint } : {}),
  };
  return Object.keys(m).length ? m : null;
}

function rowToSbom(r: SbomRow, components: Asset[]): Sbom {
  const m: SbomMeta | null = r.meta === null ? null : parseJson(r.meta);
  return {
    id: r.id,
    tenantId: r.tenant_id,
    targetId: r.target_id,
    format: r.format,
    generatedAt: new Date(r.generated_at).toISOString(),
    generator: { name: r.generator_name, version: r.generator_version },
    sourceRevision: r.source_revision,
    components,
    ...(m?.coverageGaps?.length ? { coverageGaps: m.coverageGaps } : {}),
    ...(m?.gaps?.length ? { gaps: m.gaps } : {}),
    ...(m?.dependencyFingerprint ? { dependencyFingerprint: m.dependencyFingerprint } : {}),
  };
}

// ------------------------------------------------------------------------------------------ reverse deltas

/**
 * One instruction of a reverse delta: copy `length` components of the base starting at `start` (`{ c: [start, length] }`),
 * or insert literal components (`{ a: [...] }`). Applied in order to the base (the next newer version), the ops
 * rebuild the older version exactly, including component order.
 */
export type ReverseDeltaOp = { c: [start: number, length: number] } | { a: Asset[] };

/**
 * Edit script that turns `base` into `target`, exact and order-preserving. Components are compared by canonicalJson,
 * so any field change (not only a version bump) is kept. Greedy: each run of `target` is matched against the base
 * position that continues the previous copy when possible, else the first equal base component; unmatched components
 * become literals. Deterministic: identical inputs give an identical script.
 */
export function encodeReverseDelta(base: readonly Asset[], target: readonly Asset[]): ReverseDeltaOp[] {
  const baseKeys = base.map((a) => canonicalJson(a));
  const targetKeys = target.map((a) => canonicalJson(a));
  const positions = new Map<string, number[]>();
  baseKeys.forEach((k, i) => {
    const list = positions.get(k);
    if (list) list.push(i);
    else positions.set(k, [i]);
  });
  const ops: ReverseDeltaOp[] = [];
  let literals: Asset[] = [];
  let next = -1; // base index right after the previous copy
  for (let i = 0; i < target.length; ) {
    const candidates = positions.get(targetKeys[i]!);
    if (!candidates) {
      literals.push(target[i]!);
      i++;
      continue;
    }
    const j = candidates.includes(next) ? next : candidates[0]!;
    let len = 1;
    while (i + len < target.length && j + len < base.length && baseKeys[j + len] === targetKeys[i + len]) len++;
    if (literals.length) {
      ops.push({ a: literals });
      literals = [];
    }
    const last = ops.at(-1);
    if (last && 'c' in last && last.c[0] + last.c[1] === j) last.c[1] += len;
    else ops.push({ c: [j, len] });
    next = j + len;
    i += len;
  }
  if (literals.length) ops.push({ a: literals });
  return ops;
}

/** Rebuilds the older version from its base and reverse delta. Throws on a script that does not fit the base. */
export function applyReverseDelta(base: readonly Asset[], ops: readonly ReverseDeltaOp[]): Asset[] {
  const out: Asset[] = [];
  for (const op of ops) {
    if ('c' in op) {
      const [start, length] = op.c;
      if (!Number.isInteger(start) || !Number.isInteger(length) || start < 0 || length < 1 || start + length > base.length) {
        throw new Error(`reverse delta does not fit its base (copy ${start}+${length} of ${base.length})`);
      }
      for (let k = start; k < start + length; k++) out.push(base[k]!);
    } else {
      for (const a of op.a) out.push(a);
    }
  }
  return out;
}

/** Kept for compatibility: since contracts v0.2 `SbomRepository` itself has `get(ctx, sbomId)`. */
export type SbomLookup = Pick<SbomRepository, 'get'>;

/** Default K of PgSbomRepository: a full copy at least every 10 versions of a target (delta chains of at most 9 hops). */
export const DEFAULT_SBOM_SNAPSHOT_EVERY = 10;

export interface PgSbomRepositoryOptions extends InventoryStoreOptions {
  /**
   * K: at least one full copy every K versions of a target, so get() of an old version applies at most K - 1 reverse
   * deltas. 1 stores every version in full (the layout before WP-82). Default DEFAULT_SBOM_SNAPSHOT_EVERY.
   */
  snapshotEvery?: number;
}

/** Guard against a corrupted (cyclic) chain; real chains are at most K - 1 long. */
const MAX_CHAIN = 10_000;

/**
 * SBOM history as latest + reverse deltas. The newest SBOM of a target is always stored in full, so latest()
 * and targetsUsing() read one row as before. When a newer version arrives, the previous latest is rewritten as a
 * reverse delta against it (base_sbom_id + components_delta) unless it closes a chain of K - 1 deltas, in which case it
 * stays a full snapshot. get() of an old version walks base_sbom_id to the nearest full row and applies the deltas.
 * Rows from before inventory_0400 (full) are read as they are.
 */
export class PgSbomRepository implements SbomRepository, SbomLookup {
  private readonly snapshotEvery: number;
  private readonly fieldCipher: FieldCipherOption;

  constructor(private readonly db: Db, opts: PgSbomRepositoryOptions = {}) {
    this.fieldCipher = opts.fieldCipher;
    const k = opts.snapshotEvery ?? DEFAULT_SBOM_SNAPSHOT_EVERY;
    if (!Number.isInteger(k) || k < 1) throw new RangeError(`snapshotEvery must be a positive integer, got ${k}`);
    this.snapshotEvery = k;
  }

  /** Idempotent on (tenant, id): a retried activity re-putting the same SBOM is a no-op. */
  async put(ctx: TenantContext, sbom: Sbom): Promise<void> {
    if (sbom.tenantId !== ctx.tenantId) throw new TenantIsolationError('sbom belongs to another tenant');
    if (sbom.components.some((c) => c.tenantId !== ctx.tenantId)) throw new TenantIsolationError('sbom component belongs to another tenant');
    const componentsJson = JSON.stringify(sbom.components);
    await this.enc(ctx.tenantId, true, (e) => this.db.withTenant(ctx.tenantId, async (sql) => {
      // One writer per target at a time: the previous latest is rewritten below. NO KEY UPDATE does not block the FK
      // checks (KEY SHARE) of other tables' inserts that reference the target.
      await sql.query(`SELECT 1 FROM targets WHERE tenant_id = $1 AND id = $2 FOR NO KEY UPDATE`, [ctx.tenantId, sbom.targetId]);
      const sealed = e.c ? e.c.seal({ table: 'sboms', column: 'components', rowId: sbom.id }, componentsJson) : null;
      const plainCol = e.legacy ? ', components' : '';
      const inserted = await sql.query<{ id: string }>(
        `INSERT INTO sboms (tenant_id, id, target_id, format, generated_at, generator_name, generator_version, source_revision, component_hash, component_count, components_enc, package_keys, meta, enc_key_version${plainCol})
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12::text[], $13::jsonb, $14${e.legacy ? ', $15::jsonb' : ''})
         ON CONFLICT (tenant_id, id) DO NOTHING
         RETURNING id`,
        [
          ctx.tenantId, sbom.id, sbom.targetId, sbom.format, sbom.generatedAt, sbom.generator.name, sbom.generator.version,
          sbom.sourceRevision, componentSetHash(sbom.components), sbom.components.length, sealed,
          storedKeys(e.c, indexPackageKeys(sbom.components)), (() => { const m = metaOf(sbom); return m ? JSON.stringify(m) : null; })(),
          e.c ? e.c.keyVersion : null, ...(e.legacy ? [sealed ? null : componentsJson] : []),
        ],
      );
      if (!inserted.rows.length) return;
      // Only a new LATEST version rebases its predecessor; an older version arriving late is simply stored in full.
      const { rows } = await sql.query<{ id: string }>(
        `SELECT id FROM sboms WHERE tenant_id = $1 AND target_id = $2 ORDER BY generated_at DESC, id COLLATE "C" DESC LIMIT 2`,
        [ctx.tenantId, sbom.targetId],
      );
      if (rows[0]?.id !== sbom.id || !rows[1]) return;
      await this.rebase(sql, e, ctx.tenantId, rows[1].id, sbom.id, JSON.parse(componentsJson) as Asset[]);
    }));
  }

  private enc<T>(tenantId: string, write: boolean, fn: (e: Enc) => Promise<T>): Promise<T> {
    return withEnc(this.db, this.fieldCipher, 'sboms', 'components', tenantId, write, fn);
  }

  /**
   * Rewrites the previous latest `prevId` as a reverse delta against the new latest (whose stored components are
   * `base`), unless it must stay a full snapshot: the longest delta chain ending in it would reach K, or the delta would
   * not be smaller than the full copy. The delta is verified before the full copy is dropped.
   */
  private async rebase(sql: Sql, e: Enc, tenantId: string, prevId: string, baseId: string, base: Asset[]): Promise<void> {
    if (this.snapshotEvery === 1) return;
    const plain = e.legacy ? 'p.components' : 'NULL::jsonb AS components';
    const { rows } = await sql.query<{ id: string; components: Asset[] | string | null; components_enc: string | null; seq: number | null }>(
      `SELECT p.id, ${plain}, ${encSql('p.components_enc')}, (SELECT max(d.delta_seq) FROM sboms d WHERE d.tenant_id = p.tenant_id AND d.base_sbom_id = p.id) AS seq
       FROM sboms p WHERE p.tenant_id = $1 AND p.id = $2`,
      [tenantId, prevId],
    );
    const prev = rows[0];
    if (!prev || !isFull(prev)) return; // already a delta: the latest is always full, so not expected
    const seq = (prev.seq ?? 0) + 1; // delta rows on the longest chain that would end in prev
    if (seq >= this.snapshotEvery) return;
    const before = fullComponents(e, prev)!;
    const ops = encodeReverseDelta(base, before);
    const opsJson = JSON.stringify(ops);
    if (opsJson.length >= JSON.stringify(before).length) return;
    if (canonicalJson(applyReverseDelta(base, ops)) !== canonicalJson(before)) return; // never trade data for space
    const sealed = e.c ? e.c.seal({ table: 'sboms', column: 'components_delta', rowId: prevId }, opsJson) : null;
    await sql.query(
      `UPDATE sboms SET components_enc = NULL, components_delta_enc = $5, enc_key_version = $6, base_sbom_id = $3, delta_seq = $4, package_keys = '{}'
         ${e.legacy ? ', components = NULL, components_delta = $7::jsonb' : ''}
       WHERE tenant_id = $1 AND id = $2`,
      [tenantId, prevId, baseId, seq, sealed, e.c ? e.c.keyVersion : null, ...(e.legacy ? [sealed ? null : opsJson] : [])],
    );
  }

  async latest(ctx: TenantContext, targetId: string): Promise<Sbom | null> {
    return this.enc(ctx.tenantId, false, (e) => this.db.withTenant(ctx.tenantId, async (sql) => {
      const { rows } = await sql.query<SbomRow>(
        `SELECT ${sbomColumns(e.legacy)} FROM sboms WHERE tenant_id = $1 AND target_id = $2 ORDER BY generated_at DESC, id COLLATE "C" DESC LIMIT 1`,
        [ctx.tenantId, targetId],
      );
      return rows[0] ? rowToSbom(rows[0], await componentsOf(sql, e, ctx.tenantId, rows[0])) : null;
    }));
  }

  async get(ctx: TenantContext, sbomId: string): Promise<Sbom | null> {
    return this.enc(ctx.tenantId, false, (e) => this.db.withTenant(ctx.tenantId, async (sql) => {
      const { rows } = await sql.query<SbomRow>(`SELECT ${sbomColumns(e.legacy)} FROM sboms WHERE tenant_id = $1 AND id = $2`, [ctx.tenantId, sbomId]);
      return rows[0] ? rowToSbom(rows[0], await componentsOf(sql, e, ctx.tenantId, rows[0])) : null;
    }));
  }

  /**
   * Keeps the newest `keep` SBOMs per target (generated_at, then id, descending). Returns the number deleted.
   * Chains stay consistent: a base is always newer than its deltas, so dropping the oldest versions never removes a
   * base a kept version needs. Should a kept version still depend on a dropped one, it is first rebuilt and stored in
   * full (the sboms_base_fk would reject the delete otherwise).
   */
  async prune(ctx: TenantContext, keep: number): Promise<number> {
    if (!Number.isInteger(keep) || keep < 0) throw new RangeError(`keep must be a non-negative integer, got ${keep}`);
    return this.enc(ctx.tenantId, true, (e) => this.db.withTenant(ctx.tenantId, async (sql) => {
      const { rows: doomed } = await sql.query<{ id: string }>(
        `SELECT id FROM (
           SELECT id, row_number() OVER (PARTITION BY target_id ORDER BY generated_at DESC, id COLLATE "C" DESC) AS rn
           FROM sboms WHERE tenant_id = $1
         ) ranked WHERE rn > $2 ORDER BY id COLLATE "C"`,
        [ctx.tenantId, keep],
      );
      if (!doomed.length) return 0;
      const ids = doomed.map((r) => r.id);
      const { rows: dependants } = await sql.query<SbomRow>(
        `SELECT ${sbomColumns(e.legacy)} FROM sboms WHERE tenant_id = $1 AND base_sbom_id = ANY($2::text[]) AND NOT (id = ANY($2::text[])) ORDER BY id COLLATE "C"`,
        [ctx.tenantId, ids],
      );
      for (const r of dependants) await materialize(sql, e, ctx.tenantId, r);
      const { rows: deleted } = await sql.query<{ id: string }>(
        `DELETE FROM sboms WHERE tenant_id = $1 AND id = ANY($2::text[]) RETURNING id`,
        [ctx.tenantId, ids],
      );
      return deleted.length;
    }));
  }

  /**
   * contracts v0.6 package -> targets index: ids of targets whose LATEST SBOM (generated_at, then id, as latest())
   * has any of `keys` (packageKeyString / cpePackageKey), sorted. Candidate SBOMs come from the GIN index on
   * package_keys; an SBOM counts only when no newer SBOM of its target exists. Rows from before the index are
   * backfilled first (lazy, see backfillPackageKeys). At most one row per target survives the NOT EXISTS (no DISTINCT).
   * Older versions stored as reverse deltas carry no keys, which keeps the GIN index to about one row per target.
   */
  async targetsUsing(ctx: TenantContext, keys: string[]): Promise<string[]> {
    const want = [...new Set(keys)].sort();
    if (!want.length) return [];
    await this.backfillPackageKeys(ctx);
    // Encrypted rows index blind-index values, plaintext rows (rollout) package names: ask for both.
    const fc = resolveFieldCipher(this.db, this.fieldCipher);
    const c = fc ? await fc.forTenant(ctx.tenantId, { create: false }) : null;
    const lookup = c ? [...new Set([...want, ...storedKeys(c, want)])] : want;
    const { rows } = await this.db.withTenant(ctx.tenantId, (sql) =>
      sql.query<{ target_id: string }>(
        `SELECT s.target_id FROM sboms s
         WHERE s.tenant_id = $1 AND s.package_keys && $2::text[]
           AND NOT EXISTS (
             SELECT 1 FROM sboms n
             WHERE n.tenant_id = s.tenant_id AND n.target_id = s.target_id
               AND (n.generated_at > s.generated_at OR (n.generated_at = s.generated_at AND n.id COLLATE "C" > s.id COLLATE "C"))
           )
         ORDER BY s.target_id COLLATE "C"`,
        [ctx.tenantId, lookup],
      ),
    );
    return rows.map((r) => r.target_id);
  }

  /**
   * Fills package_keys of this tenant's SBOMs stored before inventory_0300 (NULL), `batchSize` rows at a time, and
   * returns how many were indexed. Cheap once done (partial index on the NULL rows). Called by targetsUsing; can also
   * be run once per tenant after the migration (e.g. from a maintenance job).
   */
  async backfillPackageKeys(ctx: TenantContext, batchSize = 200): Promise<number> {
    let total = 0;
    for (;;) {
      const n = await this.enc(ctx.tenantId, false, (e) => this.db.withTenant(ctx.tenantId, async (sql) => {
        const { rows } = await sql.query<SbomRow>(
          `SELECT ${sbomColumns(e.legacy)} FROM sboms WHERE tenant_id = $1 AND package_keys IS NULL ORDER BY id COLLATE "C" LIMIT $2`,
          [ctx.tenantId, batchSize],
        );
        for (const r of rows) {
          const components = await componentsOf(sql, e, ctx.tenantId, r);
          // A plaintext row keeps package names (the backfill hashes them with the rest of the row).
          const keys = indexPackageKeys(components);
          await sql.query(`UPDATE sboms SET package_keys = $3::text[] WHERE tenant_id = $1 AND id = $2 AND package_keys IS NULL`,
            [ctx.tenantId, r.id, r.components_enc !== null || r.components_delta_enc !== null ? storedKeys(e.c, keys) : keys]);
        }
        return rows.length;
      }));
      total += n;
      if (n < batchSize) return total;
    }
  }
}

/**
 * Components of a stored SBOM row: the row's own (full row) or rebuilt from the nearest full row along base_sbom_id,
 * applying the reverse deltas newest to oldest. One recursive query per call.
 */
async function componentsOf(sql: Sql, e: Enc, tenantId: string, row: SbomRow): Promise<Asset[]> {
  if (isFull(row)) return fullComponents(e, row)!;
  const own = deltaOps(e, row);
  if (row.base_sbom_id === null || own === null) throw new Error(`SBOM ${row.id} has neither components nor a delta`);
  type Link = { id: string; components: Asset[] | string | null; components_enc: string | null; components_delta: ReverseDeltaOp[] | string | null; components_delta_enc: string | null };
  const plain = e.legacy ? 's.components, s.components_delta' : 'NULL::jsonb AS components, NULL::jsonb AS components_delta';
  const { rows: chain } = await sql.query<Link>(
    `WITH RECURSIVE chain (id, base_sbom_id, components, components_delta, components_enc, components_delta_enc, depth) AS (
       SELECT s.id, s.base_sbom_id, ${plain}, s.components_enc, s.components_delta_enc, 1 FROM sboms s WHERE s.tenant_id = $1 AND s.id = $2
       UNION ALL
       SELECT s.id, s.base_sbom_id, ${plain}, s.components_enc, s.components_delta_enc, c.depth + 1
       FROM chain c JOIN sboms s ON s.tenant_id = $1 AND s.id = c.base_sbom_id
       WHERE c.components IS NULL AND c.components_enc IS NULL AND c.depth < $3
     )
     SELECT id, components, ${encSql('components_enc')}, components_delta, ${encSql('components_delta_enc')} FROM chain ORDER BY depth DESC`,
    [tenantId, row.base_sbom_id, MAX_CHAIN],
  );
  const full = chain[0];
  if (!full || !isFull(full)) throw new Error(`SBOM ${row.id}: reverse-delta chain does not reach a full version`);
  let components = fullComponents(e, full)!;
  for (const link of chain.slice(1)) {
    const ops = deltaOps(e, link);
    if (ops === null) throw new Error(`SBOM ${link.id}: missing reverse delta`);
    components = applyReverseDelta(components, ops);
  }
  return applyReverseDelta(components, own);
}

/** Stores a reverse-delta row in full again (its chain is about to lose a link). */
async function materialize(sql: Sql, e: Enc, tenantId: string, row: SbomRow): Promise<void> {
  if (isFull(row)) return;
  const components = await componentsOf(sql, e, tenantId, row);
  const json = JSON.stringify(components);
  const sealed = e.c ? e.c.seal({ table: 'sboms', column: 'components', rowId: row.id }, json) : null;
  await sql.query(
    `UPDATE sboms SET components_enc = $4, components_delta_enc = NULL, enc_key_version = $5, base_sbom_id = NULL, delta_seq = NULL, package_keys = $3::text[]
       ${e.legacy ? ', components = $6::jsonb, components_delta = NULL' : ''}
     WHERE tenant_id = $1 AND id = $2`,
    [tenantId, row.id, storedKeys(e.c, indexPackageKeys(components)), sealed, e.c ? e.c.keyVersion : null, ...(e.legacy ? [sealed ? null : json] : [])],
  );
}

// ------------------------------------------------------------------------------------------ package index keys

/**
 * Index keys of an SBOM's components, sorted and distinct: every key under which detect may look a component up.
 * A superset of the contracts fake's sbomPackageKeys (packageKeyString(ecosystem, name) and cpePackageKey of the CPE),
 * so the index never misses a target the matcher would match:
 * - the ecosystem falls back to the purl type (as the matcher does) and the purl's own name is indexed too
 *   (Maven "group:artifact", npm/Go "namespace/name");
 * - OS packages (deb/apk/rpm) also under their source package (purl `upstream=`): distro advisories name the
 *   source package (libssl3 -> openssl), as matching's candidateAdvisoryQueries does;
 * - CPE vendor/product both as written and unescaped (CPE 2.3 `\` escapes), and Asset.vendor/product.
 * Extra keys only cost an extra (empty) match; a missing key would be a silent false negative.
 */
export function indexPackageKeys(components: readonly Asset[]): string[] {
  const keys = new Set<string>();
  for (const a of components) {
    const purl = a.purl ? parsePurlLite(a.purl) : null;
    const eco: Ecosystem | undefined = a.ecosystem ?? (purl ? ecosystemOfPurlType(purl.type) : undefined);
    if (eco) {
      if (a.name) keys.add(packageKeyString(eco, a.name));
      if (purl) {
        keys.add(packageKeyString(eco, purl.name));
        if (purl.namespace) keys.add(packageKeyString(eco, `${purl.namespace}${eco === 'maven' ? ':' : '/'}${purl.name}`));
        const upstream = OS_ECOSYSTEMS.has(eco) ? purl.qualifiers.get('upstream') : undefined;
        const src = upstream ? osSourceName(eco, upstream) : null;
        if (src) keys.add(packageKeyString(eco, src));
      }
    }
    const cpeText = (a.cpe ?? '').trim();
    const cpe = /^cpe:2\.3:[aho]:((?:\\.|[^:\\])+):((?:\\.|[^:\\])+):/i.exec(cpeText);
    if (cpe) {
      keys.add(cpePackageKey(cpe[1]!, cpe[2]!));
      keys.add(cpePackageKey(cpeUnescape(cpe[1]!), cpeUnescape(cpe[2]!)));
    }
    const uri = /^cpe:\/[aho]:([^:]+):([^:]+)/i.exec(cpeText); // CPE 2.2 URI form, which the matcher also reads
    if (uri) {
      const v = safeDecode(uri[1]!), p = safeDecode(uri[2]!);
      if (v && p) keys.add(cpePackageKey(v, p));
    }
    if (a.vendor && a.product) keys.add(cpePackageKey(a.vendor, a.product));
  }
  return [...keys].sort();
}

const OS_ECOSYSTEMS: ReadonlySet<Ecosystem> = new Set<Ecosystem>(['deb', 'apk', 'rpm']);

/** Source package name from an OS purl's `upstream` qualifier ("openssl@3.0.11-1", "openssl-3.0.7-27.el9.src.rpm"). */
function osSourceName(eco: Ecosystem, upstream: string): string | null {
  const u = upstream.trim();
  if (!u) return null;
  if (eco === 'rpm') return /^(.+)-[^-]+-[^-]+\.(?:no)?src\.rpm$/.exec(u)?.[1] ?? u;
  const at = u.indexOf('@');
  return at > 0 ? u.slice(0, at) : u;
}

function cpeUnescape(v: string): string {
  return v.replace(/\\(.)/g, '$1');
}

/** Just enough purl parsing for index keys: type, namespace, name, qualifiers (no normalisation: keys normalise). */
function parsePurlLite(purl: string): { type: string; namespace: string | null; name: string; qualifiers: Map<string, string> } | null {
  let s = purl.trim();
  if (!/^pkg:/i.test(s)) return null;
  s = s.slice(4).replace(/^\/+/, '');
  const hash = s.indexOf('#');
  if (hash >= 0) s = s.slice(0, hash);
  const qualifiers = new Map<string, string>();
  const q = s.indexOf('?');
  if (q >= 0) {
    for (const kv of s.slice(q + 1).split('&')) {
      const eq = kv.indexOf('=');
      if (eq > 0) qualifiers.set(kv.slice(0, eq).toLowerCase(), safeDecode(kv.slice(eq + 1)) ?? '');
    }
    s = s.slice(0, q);
  }
  const at = s.lastIndexOf('@');
  if (at > s.lastIndexOf('/')) s = s.slice(0, at);
  const segs = s.split('/').filter((x) => x.length > 0).map(safeDecode);
  if (segs.length < 2 || segs.some((x) => x === null)) return null;
  const parts = segs as string[];
  return { type: parts[0]!.toLowerCase(), namespace: parts.length > 2 ? parts.slice(1, -1).join('/') : null, name: parts.at(-1)!, qualifiers };
}

function safeDecode(s: string): string | null {
  try {
    return decodeURIComponent(s);
  } catch {
    return null;
  }
}
