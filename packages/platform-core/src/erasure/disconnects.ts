/**
 * Data of disconnected Git sources. When a GitHub App is uninstalled or a connection removed, its repos stop being
 * refreshed at once (the caller deactivates the targets) and their data is deleted after a retention period
 * (default 30 days, configurable) unless the same provider account is reconnected. An email goes out before deletion.
 */
import type { GitProviderKey, TenantId } from '@cvecatcher/contracts';
import type { Db, Sql } from '../runtime/index.js';
import { iso } from './ledger.js';

export const DEFAULT_DISCONNECT_RETENTION_DAYS = 30;
/** The warning email goes out this many days before deletion. */
export const DEFAULT_DISCONNECT_WARNING_DAYS = 7;

export interface DisconnectedSource {
  tenantId: TenantId;
  connectionId: string;
  provider: GitProviderKey;
  account: string;
  targetIds: string[];
  disconnectedAt: string;
  deleteAfter: string;
  warnedAt?: string;
  status: 'pending' | 'reconnected' | 'deleted';
}

/**
 * Tables holding data of one target, children first. Each entry: table and predicate over `$2` = text[] of target
 * ids (`$1` = tenant id).
 */
export const TARGET_SCOPED_TABLES: readonly { table: string; where: string }[] = [
  { table: 'notification_refs', where: `tenant_id = $1 AND finding_id IN (SELECT id FROM findings WHERE tenant_id = $1 AND target_id = ANY($2::text[]))` },
  { table: 'finding_assignments', where: `tenant_id = $1 AND target_id = ANY($2::text[])` },
  { table: 'finding_suppressions', where: `tenant_id = $1 AND target_id = ANY($2::text[])` },
  { table: 'findings', where: `tenant_id = $1 AND target_id = ANY($2::text[])` },
  { table: 'detect_coverage_gaps', where: `tenant_id = $1 AND target_id = ANY($2::text[])` },
  { table: 'detect_coverage_ecosystems', where: `tenant_id = $1 AND target_id = ANY($2::text[])` },
  { table: 'detect_coverage_scans', where: `tenant_id = $1 AND target_id = ANY($2::text[])` },
  { table: 'detect_crosscheck_rows', where: `tenant_id = $1 AND target_id = ANY($2::text[])` },
  { table: 'detect_crosscheck_runs', where: `tenant_id = $1 AND target_id = ANY($2::text[])` },
  { table: 'inventory_deltas', where: `tenant_id = $1 AND target_id = ANY($2::text[])` },
  { table: 'sboms', where: `tenant_id = $1 AND target_id = ANY($2::text[])` },
  { table: 'targets', where: `tenant_id = $1 AND id = ANY($2::text[])` },
];

interface Row {
  tenant_id: string; connection_id: string; provider: GitProviderKey; account: string; target_ids: string[] | string;
  disconnected_at: unknown; delete_after: unknown; warned_at: unknown; status: DisconnectedSource['status'];
}

function toSource(r: Row): DisconnectedSource {
  return {
    tenantId: r.tenant_id as TenantId, connectionId: r.connection_id, provider: r.provider, account: r.account,
    targetIds: typeof r.target_ids === 'string' ? (JSON.parse(r.target_ids) as string[]) : r.target_ids,
    disconnectedAt: iso(r.disconnected_at), deleteAfter: iso(r.delete_after), status: r.status,
    ...(r.warned_at ? { warnedAt: iso(r.warned_at) } : {}),
  };
}

const COLS = 'tenant_id, connection_id, provider, account, target_ids, disconnected_at, delete_after, warned_at, status';

export class PgDisconnectedSources {
  constructor(private readonly db: Db, private readonly retentionDays = DEFAULT_DISCONNECT_RETENTION_DAYS) {
    if (!(retentionDays >= 1)) throw new Error('disconnect retention must be at least 1 day');
  }

  async recordDisconnect(tenantId: TenantId, c: { connectionId: string; provider: GitProviderKey; account: string; targetIds: readonly string[] }, now: string): Promise<DisconnectedSource> {
    const deleteAfter = new Date(new Date(now).getTime() + this.retentionDays * 86_400_000).toISOString();
    const { rows } = await this.db.withTenant(tenantId, (sql) =>
      sql.query<Row>(
        `INSERT INTO disconnected_sources (tenant_id, connection_id, provider, account, target_ids, disconnected_at, delete_after, status)
         VALUES ($1, $2, $3, $4, $5::jsonb, $6::timestamptz, $7::timestamptz, 'pending') RETURNING ${COLS}`,
        [tenantId, c.connectionId, c.provider, c.account, JSON.stringify([...new Set(c.targetIds)].sort()), now, deleteAfter],
      ),
    );
    return toSource(rows[0]!);
  }

  /** The same provider account connected again: pending deletions are called off. Returns the target ids to reactivate. */
  async reconnected(tenantId: TenantId, provider: GitProviderKey, account: string, now: string): Promise<string[]> {
    const { rows } = await this.db.withTenant(tenantId, (sql) =>
      sql.query<Row>(
        `UPDATE disconnected_sources SET status = 'reconnected', resolved_at = $4::timestamptz
         WHERE tenant_id = $1 AND provider = $2 AND account = $3 AND status = 'pending' RETURNING ${COLS}`,
        [tenantId, provider, account, now],
      ),
    );
    return [...new Set(rows.flatMap((r) => toSource(r).targetIds))].sort();
  }

  async pending(tenantId: TenantId): Promise<DisconnectedSource[]> {
    const { rows } = await this.db.withTenant(tenantId, (sql) =>
      sql.query<Row>(`SELECT ${COLS} FROM disconnected_sources WHERE tenant_id = $1 AND status = 'pending' ORDER BY delete_after`, [tenantId]),
    );
    return rows.map(toSource);
  }

  /** Cross-workspace: pending rows due by `until` (ids and times only, via disconnected_sources_due). */
  async due(until: string, limit = 100): Promise<{ tenantId: TenantId; connectionId: string; disconnectedAt: string; deleteAfter: string; warnedAt?: string }[]> {
    const { rows } = await this.db.withPublic((sql) =>
      sql.query<{ tenant_id: string; connection_id: string; disconnected_at: unknown; delete_after: unknown; warned_at: unknown }>(
        `SELECT tenant_id, connection_id, disconnected_at, delete_after, warned_at FROM disconnected_sources_due($1::timestamptz, $2)`,
        [until, limit],
      ),
    );
    return rows.map((r) => ({
      tenantId: r.tenant_id as TenantId, connectionId: r.connection_id, disconnectedAt: iso(r.disconnected_at), deleteAfter: iso(r.delete_after),
      ...(r.warned_at ? { warnedAt: iso(r.warned_at) } : {}),
    }));
  }

  async get(tenantId: TenantId, connectionId: string, disconnectedAt: string): Promise<DisconnectedSource | null> {
    const { rows } = await this.db.withTenant(tenantId, (sql) =>
      sql.query<Row>(`SELECT ${COLS} FROM disconnected_sources WHERE tenant_id = $1 AND connection_id = $2 AND disconnected_at = $3::timestamptz`, [tenantId, connectionId, disconnectedAt]),
    );
    return rows[0] ? toSource(rows[0]) : null;
  }

  async markWarned(tenantId: TenantId, connectionId: string, disconnectedAt: string, now: string): Promise<void> {
    await this.db.withTenant(tenantId, (sql) =>
      sql.query(`UPDATE disconnected_sources SET warned_at = $4::timestamptz WHERE tenant_id = $1 AND connection_id = $2 AND disconnected_at = $3::timestamptz AND warned_at IS NULL`, [tenantId, connectionId, disconnectedAt, now]),
    );
  }

  /**
   * Deletes the data of the source's targets (findings, triage, coverage, SBOMs, the targets) and marks it deleted,
   * in one transaction. Targets that were re-added under another connection in the meantime are kept.
   */
  async deleteData(tenantId: TenantId, connectionId: string, disconnectedAt: string, now: string): Promise<Record<string, number>> {
    return this.db.withTenant(tenantId, async (sql) => {
      const { rows } = await sql.query<Row>(
        `SELECT ${COLS} FROM disconnected_sources WHERE tenant_id = $1 AND connection_id = $2 AND disconnected_at = $3::timestamptz AND status = 'pending' FOR UPDATE`,
        [tenantId, connectionId, disconnectedAt],
      );
      if (!rows[0]) return {};
      const src = toSource(rows[0]);
      const ids = await stillDisconnected(sql, tenantId, src.targetIds);
      const counts: Record<string, number> = {};
      for (const t of TARGET_SCOPED_TABLES) {
        if (ids.length === 0) break;
        const { rows: ex } = await sql.query<{ ok: boolean }>(`SELECT to_regclass($1) IS NOT NULL AS ok`, [`public.${t.table}`]);
        if (!ex[0]?.ok) continue;
        const r = await sql.query(`DELETE FROM ${t.table} WHERE ${t.where} RETURNING 1`, [tenantId, ids]);
        counts[t.table] = r.rows.length;
      }
      await sql.query(
        `UPDATE disconnected_sources SET status = 'deleted', resolved_at = $4::timestamptz WHERE tenant_id = $1 AND connection_id = $2 AND disconnected_at = $3::timestamptz`,
        [tenantId, connectionId, disconnectedAt, now],
      );
      return counts;
    });
  }
}

/** Targets still inactive (a target reactivated by a later connection is not deleted). */
async function stillDisconnected(sql: Sql, tenantId: TenantId, targetIds: readonly string[]): Promise<string[]> {
  if (targetIds.length === 0) return [];
  const { rows: ex } = await sql.query<{ ok: boolean }>(
    `SELECT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema = 'public' AND table_name = 'targets' AND column_name = 'active') AS ok`,
  );
  if (!ex[0]?.ok) return [...targetIds];
  const { rows } = await sql.query<{ id: string }>(`SELECT id FROM targets WHERE tenant_id = $1 AND id = ANY($2::text[]) AND active`, [tenantId, [...targetIds]]);
  const active = new Set(rows.map((r) => r.id));
  return targetIds.filter((id) => !active.has(id));
}
