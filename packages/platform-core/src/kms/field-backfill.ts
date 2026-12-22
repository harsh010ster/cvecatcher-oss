/**
 * Rollout helpers for field encryption.
 *
 * - `hasColumn(db, table, column)`: whether a plaintext column still exists (before / after the drop migration), cached
 *   per Db, so stores read both forms during the rollout and stop touching the old column once it is dropped.
 * - `backfillFieldEncryption`: encrypts rows that still hold plaintext, `batchSize` (500) rows per transaction, oldest id
 *   first. Idempotent (a row is selected only while it still holds plaintext, and updated only under the same
 *   predicate) and resumable: a crash rolls back the open batch only, the next run continues where the last committed
 *   batch ended. `FOR UPDATE SKIP LOCKED` lets several workers run it at once.
 * - `reencryptFields`: rewrites ciphertext sealed with an older key version under the current one (after rotation).
 * - `plaintextRemaining`: rows still holding plaintext, the gate for the drop migration.
 */
import type { Logger, TenantId } from '@cvecatcher/contracts';
import type { Db } from '../runtime/index.js';
import { FieldCipher, type TenantFieldCipher } from './field-cipher.js';

const columnCache = new WeakMap<Db, Map<string, Promise<boolean>>>();

/** Whether `table.column` exists (public schema). Cached per Db: migrations run before stores are used. */
export function hasColumn(db: Db, table: string, column: string): Promise<boolean> {
  let m = columnCache.get(db);
  if (!m) columnCache.set(db, (m = new Map()));
  const k = `${table}.${column}`;
  let p = m.get(k);
  if (!p) {
    p = db
      .withPublic((sql) =>
        sql.query<{ ok: boolean }>(
          `SELECT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema = 'public' AND table_name = $1 AND column_name = $2) AS ok`,
          [table, column],
        ),
      )
      .then((r) => r.rows[0]?.ok === true);
    m.set(k, p);
    p.catch(() => m!.delete(k));
  }
  return p;
}

/** Forgets cached column checks (tests that apply the drop migration to a live Db). */
export function clearColumnCache(db: Db): void {
  columnCache.delete(db);
}

/** One table's encryption, as the backfill and re-encrypt jobs see it. Rows are keyed by (tenant_id, id). */
export interface FieldEncryptionTable {
  table: string;
  /** The plaintext column whose presence marks the rollout phase (dropped by the drop migration). */
  plaintextColumn: string;
  /** Columns the jobs read (id is always selected). */
  select: readonly string[];
  /** Predicate (no parameters) for rows that still hold plaintext. */
  pending: string;
  /** Ciphertext columns and the column name bound into their AAD. */
  encrypted: readonly { column: string; aadColumn: string }[];
  /** Column holding the key version of the row's ciphertext. */
  keyVersionColumn: string;
  /** Column values that replace a plaintext row (must NULL the plaintext columns). */
  encrypt(row: Record<string, unknown>, c: TenantFieldCipher): Record<string, unknown>;
  /** Extra `col = expr` SQL for the backfill UPDATE, evaluated on the old row (e.g. a hash computed in SQL). */
  sqlSet?: string;
}

export interface FieldJobOptions {
  batchSize?: number;
  logger?: Logger;
  /** Test hook: called before each row is written; throwing aborts (rolls back) the current batch. */
  beforeRow?: (table: string, rowId: string) => void;
}

export interface FieldJobResult {
  table: string;
  rows: number;
  remaining: number;
}

const DEFAULT_BATCH = 500;

/** Encrypts the workspace's plaintext rows in every table, batch by batch. */
export async function backfillFieldEncryption(
  db: Db,
  cipher: FieldCipher,
  tenantId: TenantId,
  tables: readonly FieldEncryptionTable[],
  opts: FieldJobOptions = {},
): Promise<FieldJobResult[]> {
  const out: FieldJobResult[] = [];
  for (const t of tables) {
    if (!(await hasColumn(db, t.table, t.plaintextColumn))) {
      out.push({ table: t.table, rows: 0, remaining: 0 });
      continue;
    }
    let total = 0;
    for (;;) {
      const select = ['id', ...t.select.filter((x) => x !== 'id')].map(ident);
      const n = await cipher.run(tenantId, true, (c) => batch(db, c!, tenantId, t, select, t.pending, opts, (row, tc) => t.encrypt(row, tc), t.sqlSet));
      total += n;
      if (n < (opts.batchSize ?? DEFAULT_BATCH)) break;
    }
    const remaining = (await plaintextRemaining(db, tenantId, [t]))[t.table] ?? 0;
    opts.logger?.info('field encryption backfill', { tenant_id: tenantId, table: t.table, rows: total, remaining });
    out.push({ table: t.table, rows: total, remaining });
  }
  return out;
}

/** Re-seals ciphertext written with a key version older than the workspace's current one. */
export async function reencryptFields(
  db: Db,
  cipher: FieldCipher,
  tenantId: TenantId,
  tables: readonly FieldEncryptionTable[],
  opts: FieldJobOptions = {},
): Promise<FieldJobResult[]> {
  await cipher.refresh(tenantId); // pick up a rotation done by another process
  const out: FieldJobResult[] = [];
  for (const t of tables) {
    let total = 0;
    for (;;) {
      const n = await cipher.run(tenantId, true, (c) => {
        const tc = c!;
        const pending = `${ident(t.keyVersionColumn)} IS NOT NULL AND ${ident(t.keyVersionColumn)} < ${Number(tc.keyVersion)}`;
        const select = ['"id"', ...t.encrypted.map((e) => encSql(e.column))];
        return batch(db, tc, tenantId, t, select, pending, opts, (row) => {
          const set: Record<string, unknown> = { [t.keyVersionColumn]: tc.keyVersion };
          const id = String(row.id);
          for (const e of t.encrypted) {
            const ct = row[e.column];
            if (ct === null || ct === undefined) continue;
            const ref = { table: t.table, column: e.aadColumn, rowId: id };
            set[e.column] = tc.seal(ref, tc.open(ref, toBytes(ct)));
          }
          return set;
        });
      });
      total += n;
      if (n < (opts.batchSize ?? DEFAULT_BATCH)) break;
    }
    opts.logger?.info('field re-encryption', { tenant_id: tenantId, table: t.table, rows: total });
    out.push({ table: t.table, rows: total, remaining: 0 });
  }
  return out;
}

/** Rows of the workspace that still hold plaintext, per table (0 once the plaintext column is dropped). */
export async function plaintextRemaining(db: Db, tenantId: TenantId, tables: readonly FieldEncryptionTable[]): Promise<Record<string, number>> {
  const out: Record<string, number> = {};
  for (const t of tables) {
    if (!(await hasColumn(db, t.table, t.plaintextColumn))) { out[t.table] = 0; continue; }
    const { rows } = await db.withTenant(tenantId, (sql) =>
      sql.query<{ n: number | string }>(`SELECT count(*) AS n FROM ${ident(t.table)} WHERE tenant_id = $1 AND (${t.pending})`, [tenantId]),
    );
    out[t.table] = Number(rows[0]?.n ?? 0);
  }
  return out;
}

async function batch(
  db: Db,
  c: TenantFieldCipher,
  tenantId: TenantId,
  t: FieldEncryptionTable,
  select: readonly string[],
  pending: string,
  opts: FieldJobOptions,
  transform: (row: Record<string, unknown>, c: TenantFieldCipher) => Record<string, unknown>,
  sqlSet?: string,
): Promise<number> {
  const size = opts.batchSize ?? DEFAULT_BATCH;
  return db.withTenant(tenantId, async (sql) => {
    const { rows } = await sql.query<Record<string, unknown>>(
      `SELECT ${select.join(', ')} FROM ${ident(t.table)} WHERE tenant_id = $1 AND (${pending}) ORDER BY id COLLATE "C" LIMIT $2 FOR UPDATE SKIP LOCKED`,
      [tenantId, size],
    );
    for (const row of rows) {
      const id = String(row.id);
      opts.beforeRow?.(t.table, id);
      const set = transform(row, c);
      const names = Object.keys(set);
      const assignments = names.map((n, i) => `${ident(n)} = $${i + 3}`);
      if (sqlSet) assignments.push(sqlSet);
      await sql.query(
        `UPDATE ${ident(t.table)} SET ${assignments.join(', ')} WHERE tenant_id = $1 AND id = $2 AND (${pending})`,
        [tenantId, id, ...names.map((n) => set[n])],
      );
    }
    return rows.length;
  });
}

function ident(name: string): string {
  if (!/^[a-z_][a-z0-9_]*$/.test(name)) throw new Error(`invalid identifier: ${name}`);
  return `"${name}"`;
}

/**
 * SQL that reads a ciphertext column as base64 text, aliased to the column's name. Stores read ciphertext this way:
 * PGlite decodes bytea results in JavaScript character by character (a 1,000-row findings page took 70 ms instead of
 * 12 ms), and base64 is also cheaper on the wire than bytea's hex text format with node-postgres.
 * `expr` is a column name, optionally qualified ("s.reason_enc").
 */
export function encSql(expr: string): string {
  if (!/^([a-z_][a-z0-9_]*\.)?[a-z_][a-z0-9_]*$/.test(expr)) throw new Error(`invalid column: ${expr}`);
  const name = expr.includes('.') ? expr.slice(expr.indexOf('.') + 1) : expr;
  return `encode(${expr}, 'base64') AS ${name}`;
}

/** Ciphertext as read from the database: base64 text (encSql) or bytea (Buffer / Uint8Array). */
export function toBytes(v: unknown): Uint8Array {
  if (v instanceof Uint8Array) return v;
  if (typeof v === 'string') return Buffer.from(v, 'base64');
  throw new TypeError('expected ciphertext');
}

/** JSON column value from pg / PGlite (parsed object, or text). */
export function parseJsonColumn<T>(v: unknown): T {
  return (typeof v === 'string' ? JSON.parse(v) : v) as T;
}
