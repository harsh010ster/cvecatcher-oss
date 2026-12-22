/**
 * The deletion run. Order for a workspace:
 *   1. stop work: Temporal schedules deleted and running workflows terminated, so nothing writes while we delete;
 *   2. one database transaction deleting every 'delete' table of WORKSPACE_ERASURE_PLAN except `tenant_keys`;
 *   3. closed Temporal workflow histories deleted;
 *   4. `tenant_keys` deleted LAST (crypto-shredding), process key caches cleared, external key hook called;
 *   5. verification: nothing of the workspace is left in any 'delete' table (else the run fails and is retried).
 *
 * Runs as the database owner (`Db.admin`) with `app.tenant_id` set in the transaction, so FORCE row-level security
 * still scopes every statement to the one workspace. Table names come only from the plan, never from input.
 */
import { createHash } from 'node:crypto';
import type { Clock, Logger, PersonalRefStore, TenantId } from '@cvecatcher/contracts';
import { TENANT_GUC } from '@cvecatcher/contracts';
import { FieldCipher, type TenantFieldCipher } from '../kms/field-cipher.js';
import type { Db, Sql } from '../runtime/index.js';
import { quoteTable, splitTable, WORKSPACE_ERASURE_PLAN, wherePredicate, type TableErasure } from './plan.js';
import type { ReceiptExternalLine, ReceiptRetainedLine, ReceiptTableLine } from './receipt.js';

/** Temporal (or any workflow engine) side of a workspace deletion. Implemented in apps/worker/src/erasure. */
export interface WorkflowEraser {
  /** Deletes the workspace's schedules and terminates its running workflows. */
  stop(tenantId: TenantId): Promise<{ schedules: number; terminated: number }>;
  /** Deletes the (now closed) workflow histories of the workspace. */
  purge(tenantId: TenantId): Promise<{ histories: number }>;
}

/** Optional hook for key material held outside `tenant_keys` (e.g. a per-tenant customer-managed KMS key). */
export interface TenantKeyDestroyer {
  destroy(tenantId: TenantId): Promise<void>;
}

/** Process-local caches of unwrapped data keys (EnvelopeKms.clearCache). */
export interface KeyCache {
  clearCache(): void;
}

export interface ErasureEngineOptions {
  db: Db;
  logger: Logger;
  clock?: Clock;
  plan?: readonly TableErasure[];
  workflows?: WorkflowEraser;
  keyDestroyer?: TenantKeyDestroyer;
  keyCaches?: readonly KeyCache[];
}

export interface WorkspaceErasureResult {
  deleted: ReceiptTableLine[];
  retained: ReceiptRetainedLine[];
  external: ReceiptExternalLine[];
}

export interface AccountErasureInput {
  userId: string;
  /** The person's email before erasure (to find public scans and email-store rows); null when unknown. */
  email: string | null;
}

export interface AccountErasureDeps {
  /** contracts AccountsStore.eraseUser (identities, memberships, invites; the user row anonymised). */
  accounts?: { eraseUser(userId: string): Promise<void> };
  /** Erases the person's pseudonymous refs in each workspace they belonged to. */
  personalRefs?: PersonalRefStore;
  /** personal_refs external id of a hosted user (apps/api sessionExternalId). Default `vc-user:<id>`. */
  externalIdFor?: (userId: string) => string;
  /** packages/telemetry actor hash of a user id, to delete their product events and feedback. */
  actorHash?: (userId: string) => string;
}

export class ErasureVerificationError extends Error {
  constructor(readonly leftovers: Record<string, number>) {
    super(`erasure left rows behind in: ${Object.keys(leftovers).sort().join(', ')}`);
    this.name = 'ErasureVerificationError';
  }
}

const KEY_TABLE = 'tenant_keys';

export class ErasureEngine {
  private readonly plan: readonly TableErasure[];
  private readonly logger: Logger;
  constructor(private readonly o: ErasureEngineOptions) {
    this.plan = o.plan ?? WORKSPACE_ERASURE_PLAN;
    this.logger = o.logger.child({ component: 'erasure' });
    const last = this.plan.filter((t) => t.action === 'delete').at(-1);
    if (last?.table !== KEY_TABLE) throw new Error('erasure plan must delete tenant_keys last (crypto-shredding)');
  }

  // ---------------------------------------------------------------- workspace

  async eraseWorkspace(tenantId: TenantId): Promise<WorkspaceErasureResult> {
    assertTenantId(tenantId);
    const external: ReceiptExternalLine[] = [];
    const log = this.logger.child({ tenant_id: tenantId });

    // 1. stop work
    if (this.o.workflows) {
      const s = await this.o.workflows.stop(tenantId);
      external.push({ store: 'temporal.schedules', items: s.schedules, status: 'deleted' });
      external.push({ store: 'temporal.running-workflows', items: s.terminated, status: 'deleted' });
    } else {
      external.push({ store: 'temporal.schedules', items: 0, status: 'not-configured' });
    }

    // 2. database (everything but the key)
    const dataTables = this.plan.filter((t) => t.action === 'delete' && t.table !== KEY_TABLE);
    const deleted = await this.inTenantTx(tenantId, async (sql) => {
      const out: ReceiptTableLine[] = [];
      for (const t of dataTables) out.push(await deleteRows(sql, t, tenantId));
      return out;
    });

    // 3. workflow histories
    if (this.o.workflows) {
      const p = await this.o.workflows.purge(tenantId);
      external.push({ store: 'temporal.workflow-histories', items: p.histories, status: 'deleted' });
    }

    // 4. crypto-shredding, last
    const keyTable = this.plan.find((t) => t.table === KEY_TABLE)!;
    const keyLine = await this.inTenantTx(tenantId, (sql) => deleteRows(sql, keyTable, tenantId));
    deleted.push(keyLine);
    for (const c of this.o.keyCaches ?? []) c.clearCache();
    if (this.o.keyDestroyer) await this.o.keyDestroyer.destroy(tenantId);
    external.push({ store: 'kms.tenant-key', items: keyLine.rows, status: 'destroyed' });

    // 5. verify
    const left = await this.remainingRows(tenantId);
    if (Object.keys(left).length > 0) throw new ErasureVerificationError(left);

    const retained = await this.retainedCounts(tenantId);
    log.info('workspace erased', { tables: deleted.filter((d) => d.status === 'deleted').length, rows: deleted.reduce((n, d) => n + d.rows, 0) });
    return { deleted, retained, external };
  }

  /** Rows of the workspace still present in 'delete' tables (empty object = fully erased). */
  async remainingRows(tenantId: TenantId): Promise<Record<string, number>> {
    assertTenantId(tenantId);
    return this.inTenantTx(tenantId, async (sql) => {
      const out: Record<string, number> = {};
      for (const t of this.plan.filter((x) => x.action === 'delete')) {
        if (!(await applicable(sql, t))) continue;
        const { rows } = await sql.query<{ n: number | string }>(`SELECT count(*) AS n FROM ${quoteTable(t.table)} WHERE ${wherePredicate(t)}`, [tenantId]);
        const n = Number(rows[0]?.n ?? 0);
        if (n > 0) out[t.table] = n;
      }
      return out;
    });
  }

  async retainedCounts(tenantId: TenantId): Promise<ReceiptRetainedLine[]> {
    return this.inTenantTx(tenantId, async (sql) => {
      const out: ReceiptRetainedLine[] = [];
      for (const t of this.plan.filter((x) => x.action === 'retain')) {
        let rows = 0;
        if (await applicable(sql, t)) {
          const r = await sql.query<{ n: number | string }>(`SELECT count(*) AS n FROM ${quoteTable(t.table)} WHERE ${wherePredicate(t)}`, [tenantId]);
          rows = Number(r.rows[0]?.n ?? 0);
        }
        out.push({ table: t.table, rows, because: t.retainedBecause ?? '', for: t.retainedFor ?? '' });
      }
      return out;
    });
  }

  // ---------------------------------------------------------------- export

  /** Everything we hold for the workspace, per table (secrets, key material and session hashes excluded). */
  async exportWorkspace(tenantId: TenantId): Promise<{ tables: Record<string, Record<string, unknown>[]>; omitted: string[] }> {
    assertTenantId(tenantId);
    // Encrypted columns are decrypted for the customer's own export (keys loaded before the transaction).
    const cipher = await FieldCipher.for(this.o.db)?.forTenant(tenantId, { create: false }) ?? null;
    return this.inTenantTx(tenantId, async (sql) => {
      const tables: Record<string, Record<string, unknown>[]> = {};
      const omitted: string[] = [];
      for (const t of this.plan) {
        if (t.action === 'none') continue;
        if (!t.exported) { omitted.push(t.table); continue; }
        if (!(await applicable(sql, t))) continue;
        const { rows } = await sql.query<Record<string, unknown>>(`SELECT * FROM ${quoteTable(t.table)} WHERE ${wherePredicate(t)}`, [tenantId]);
        const omit = new Set(t.exportOmit ?? []);
        tables[t.table] = rows.map((r) => exportRow(decryptRow(t.table, r, cipher), omit));
      }
      return { tables, omitted };
    }, true);
  }

  // ---------------------------------------------------------------- account

  /**
   * Deletes a person: sessions, email-store rows for their address and their scan-done e-mail requests, product events and feedback by
   * their actor hash, their pseudonymous refs in each workspace, then AccountsStore.eraseUser (identities,
   * memberships, invites; the user row anonymised). Workspaces themselves are not touched: the caller refuses when the
   * person is the last owner of a workspace.
   */
  async eraseAccount(input: AccountErasureInput, deps: AccountErasureDeps = {}): Promise<ReceiptTableLine[]> {
    const { userId } = input;
    if (!userId) throw new Error('userId required');
    const email = input.email ? input.email.trim().toLowerCase() : null;
    const emailHash = email ? createHash('sha256').update(email).digest('hex') : null;
    const lines: ReceiptTableLine[] = [];
    const tenants = await this.membershipTenants(userId);

    await this.o.db.admin(async (sql) => {
      await sql.query('BEGIN');
      try {
        await sql.query(`SELECT set_config('app.user_id', $1, true)`, [userId]);
        if (emailHash) await sql.query(`SELECT set_config('app.email_hash', $1, true)`, [emailHash]);
        lines.push(await deleteWhere(sql, 'sessions', `user_id = $1 OR email_hash = $2`, [userId, emailHash ?? '']));
        lines.push(await deleteWhere(sql, 'email_sent', `right(idempotency_key, length($1) + 1) = ':' || $1`, [userId]));
        lines.push(await deleteWhere(sql, 'email_unsubscribes', `recipient_key = $1 OR recipient_key = $2`, [`user:${userId}`, emailHash ? `addr:${emailHash}` : '']));
        if (emailHash) lines.push(await deleteWhere(sql, 'email_undeliverable', `address_hash = $1`, [emailHash]));
        // The "scan done" e-mail requests this person made (packages/notify, at most 2 days old).
        lines.push(await deleteWhere(sql, 'scan_done_requests', `user_id = $1`, [userId]));
        await sql.query('COMMIT');
      } catch (e) {
        await sql.query('ROLLBACK').catch(() => {});
        throw e;
      }
    });

    if (deps.actorHash) {
      const actor = deps.actorHash(userId);
      for (const t of tenants) {
        const got = await this.inTenantTx(t, async (sql) => [
          await deleteWhere(sql, 'product_events', `tenant_id = $1 AND actor = $2`, [t, actor]),
          await deleteWhere(sql, 'product_feedback', `tenant_id = $1 AND actor = $2`, [t, actor]),
        ]);
        mergeLines(lines, got);
      }
    }

    if (deps.personalRefs) {
      const ext = (deps.externalIdFor ?? ((id: string) => `vc-user:${id}`))(userId);
      let n = 0;
      for (const t of tenants) {
        const ref = await deps.personalRefs.ref(t, 'email', ext);
        await deps.personalRefs.erase(t, ref);
        n++;
      }
      lines.push({ table: 'personal_refs', rows: n, status: 'deleted' });
    }

    if (deps.accounts) {
      await deps.accounts.eraseUser(userId);
      lines.push({ table: 'users', rows: 1, status: 'deleted' });
    }
    this.logger.info('account erased', { stores: lines.length, workspaces: tenants.length });
    return lines;
  }

  /** Workspaces the person belongs to (the memberships policy admits rows by app.user_id). */
  async membershipTenants(userId: string): Promise<TenantId[]> {
    return this.o.db.admin(async (sql) => {
      if (!(await tableExists(sql, 'memberships'))) return [];
      await sql.query('BEGIN');
      try {
        await sql.query(`SELECT set_config('app.user_id', $1, true)`, [userId]);
        const { rows } = await sql.query<{ tenant_id: string }>(`SELECT tenant_id FROM memberships WHERE user_id = $1 ORDER BY tenant_id`, [userId]);
        await sql.query('COMMIT');
        return rows.map((r) => r.tenant_id as TenantId);
      } catch (e) {
        await sql.query('ROLLBACK').catch(() => {});
        throw e;
      }
    });
  }

  // ---------------------------------------------------------------- helpers

  private async inTenantTx<T>(tenantId: TenantId, fn: (sql: Sql) => Promise<T>, readOnly = false): Promise<T> {
    return this.o.db.admin(async (sql) => {
      await sql.query(readOnly ? 'BEGIN READ ONLY' : 'BEGIN');
      try {
        await sql.query(`SELECT set_config($1, $2, true)`, [TENANT_GUC, tenantId]);
        const out = await fn(sql);
        await sql.query('COMMIT');
        return out;
      } catch (e) {
        await sql.query('ROLLBACK').catch(() => {});
        throw e;
      }
    });
  }
}

function assertTenantId(tenantId: string): void {
  if (typeof tenantId !== 'string' || tenantId === '') throw new Error('tenantId required');
}

async function deleteRows(sql: Sql, t: TableErasure, tenantId: TenantId): Promise<ReceiptTableLine> {
  if (!(await applicable(sql, t))) return { table: t.table, rows: 0, status: 'absent' };
  const { rows } = await sql.query(`WITH d AS (DELETE FROM ${quoteTable(t.table)} WHERE ${wherePredicate(t)} RETURNING 1) SELECT count(*) AS n FROM d`, [tenantId]);
  return { table: t.table, rows: Number((rows[0] as { n?: number | string } | undefined)?.n ?? 0), status: 'deleted' };
}

async function deleteWhere(sql: Sql, table: string, where: string, params: unknown[]): Promise<ReceiptTableLine> {
  if (!(await tableExists(sql, table))) return { table, rows: 0, status: 'absent' };
  const { rows } = await sql.query(`WITH d AS (DELETE FROM ${quoteTable(table)} WHERE ${where} RETURNING 1) SELECT count(*) AS n FROM d`, params);
  return { table, rows: Number((rows[0] as { n?: number | string } | undefined)?.n ?? 0), status: 'deleted' };
}

function mergeLines(into: ReceiptTableLine[], add: ReceiptTableLine[]): void {
  for (const l of add) {
    const prev = into.find((x) => x.table === l.table);
    if (!prev) into.push({ ...l });
    else if (l.status === 'deleted') { prev.rows += l.rows; prev.status = 'deleted'; }
  }
}

export async function tableExists(sql: Sql, name: string): Promise<boolean> {
  const { schema, table } = splitTable(name);
  const { rows } = await sql.query<{ ok: boolean }>(
    `SELECT EXISTS (SELECT 1 FROM information_schema.tables WHERE table_schema = $1 AND table_name = $2) AS ok`,
    [schema, table],
  );
  return rows[0]?.ok === true;
}

async function columnExists(sql: Sql, name: string, column: string): Promise<boolean> {
  const { schema, table } = splitTable(name);
  const { rows } = await sql.query<{ ok: boolean }>(
    `SELECT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema = $1 AND table_name = $2 AND column_name = $3) AS ok`,
    [schema, table, column],
  );
  return rows[0]?.ok === true;
}

/** The table exists here and has the column its predicate uses (a table from a feature not installed is skipped). */
async function applicable(sql: Sql, t: TableErasure): Promise<boolean> {
  if (!(await tableExists(sql, t.table))) return false;
  if (!t.where) return columnExists(sql, t.table, 'tenant_id');
  return true;
}

/** Columns whose decrypted value is JSON (the others are text: targets.ref, finding_suppressions.reason). */
const JSON_FIELDS = new Set(['body', 'components', 'components_delta', 'payload']);

/**
 * Replaces each `<col>_enc` ciphertext with the plaintext under `<col>` (AAD: table, col, row id), as every WP-119
 * store seals it. A row the cipher cannot open keeps no value for that column (the export says so in `_undecryptable`).
 */
function decryptRow(table: string, r: Record<string, unknown>, c: TenantFieldCipher | null): Record<string, unknown> {
  const out = { ...r };
  const failed: string[] = [];
  for (const [k, v] of Object.entries(r)) {
    if (!k.endsWith('_enc')) continue;
    delete out[k]; // ciphertext never leaves; its plaintext goes under the column name below
    if (v === null || v === undefined) continue;
    const column = k.slice(0, -'_enc'.length);
    const ref = { table, column, rowId: String(r['id']) };
    const ct = v instanceof Uint8Array ? v : typeof v === 'string' ? Buffer.from(v, 'base64') : null;
    if (!ct) continue;
    if (!c) { failed.push(column); continue; }
    try {
      out[column] = JSON_FIELDS.has(column) ? c.openJson(ref, ct) : c.openText(ref, ct);
    } catch {
      failed.push(column);
    }
  }
  if (failed.length) out['_undecryptable'] = failed;
  return out;
}

function exportRow(r: Record<string, unknown>, omit: ReadonlySet<string>): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(r)) {
    if (omit.has(k)) continue;
    if (v instanceof Uint8Array) continue; // ciphertext and key material never leave the database
    out[k] = v instanceof Date ? v.toISOString() : typeof v === 'bigint' ? v.toString() : v;
  }
  return out;
}
