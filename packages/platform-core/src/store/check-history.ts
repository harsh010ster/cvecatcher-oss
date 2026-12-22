/**
 * Postgres CheckHistoryRepository (contracts v0.12).
 *
 * One row per check of a target, quiet checks included. Besides the contract's CheckRecord, a row can carry the
 * check's `state` (which finding ids were still matched, which of them were exploited, their EPSS): detect reads it
 * back as the comparison base of the next check (`latestState`), so "new / fixed / got more urgent" are exact instead
 * of reconstructed. Finding ids only; never package names, source or personal data.
 *
 * Retention: `prune(now)` deletes rows older than the workspace's history (the `historyDays` option, by plan; default
 * DEFAULT_CHECK_HISTORY_DAYS). Every tenant query runs through db.withTenant (RLS).
 */
import type { CheckHistoryRepository, CheckRecord, Clock, TenantContext } from '@cvecatcher/contracts';
import type { Db } from '../runtime/db.js';

export const DEFAULT_CHECK_HISTORY_DAYS = 90;
export const DEFAULT_CHECK_LIST_LIMIT = 30;
export const MAX_CHECK_LIST_LIMIT = 500;
/** Hours between daily checks, for nextCheckAt. */
export const DEFAULT_DAILY_CHECK_HOURS = 24;

/** What one check saw: the base the next check of the same target is compared with. */
export interface CheckState {
  /** Finding ids still matched (the vulnerable version is present), sorted. */
  open: string[];
  /** Of `open`: on CISA KEV or a malicious package, sorted. */
  exploited: string[];
  /** EPSS score per finding id of `open`, when known. */
  epss: Record<string, number>;
  /**
   * Of `open`, the finding ids that had an advisory-linked fixed version at this check, sorted.
   * Absent on rows written before (and by checks without the fix-available e-mail): the next check then only sets the
   * baseline instead of reporting every fix as new.
   */
  fixable?: string[];
}

/** A CheckRecord plus, optionally, the state the next check compares with. */
export type CheckRecordWithState = CheckRecord & { state?: CheckState };

export interface PgCheckHistoryOptions {
  /** Days of history to keep for a workspace (its plan). Default DEFAULT_CHECK_HISTORY_DAYS. */
  historyDays?: (tenantId: string) => number | Promise<number>;
  /** Hours between daily checks (nextCheckAt). Default 24. */
  dailyCheckHours?: number;
  clock?: Clock;
}

interface Row {
  tenant_id: string;
  target_id: string;
  check_id: string;
  checked_at: string | Date;
  kind: string;
  revision: string | null;
  open_count: number;
  exploited_count: number;
  new_finding_ids: unknown;
  fixed_finding_ids: unknown;
  escalated_finding_ids: unknown;
  state?: unknown;
}

const json = <T,>(v: unknown): T => (typeof v === 'string' ? JSON.parse(v) : v) as T;
const iso = (v: string | Date): string => (v instanceof Date ? v : new Date(v)).toISOString();
const sortedUnique = (xs: readonly string[]): string[] => [...new Set(xs)].sort();

function toRecord(r: Row): CheckRecord {
  if (r.kind !== 'scan' && r.kind !== 'daily-match') throw new RangeError(`unknown check kind: ${r.kind}`);
  return {
    tenantId: r.tenant_id,
    targetId: r.target_id,
    checkId: r.check_id,
    checkedAt: iso(r.checked_at),
    kind: r.kind,
    ...(r.revision ? { revision: r.revision } : {}),
    counts: { open: Number(r.open_count), exploited: Number(r.exploited_count) },
    newFindingIds: json<string[]>(r.new_finding_ids) ?? [],
    fixedFindingIds: json<string[]>(r.fixed_finding_ids) ?? [],
    escalatedFindingIds: json<string[]>(r.escalated_finding_ids) ?? [],
  };
}

function toState(v: unknown): CheckState | null {
  if (v === null || v === undefined) return null;
  const s = json<Partial<CheckState>>(v);
  return { open: s.open ?? [], exploited: s.exploited ?? [], epss: s.epss ?? {}, ...(Array.isArray(s.fixable) ? { fixable: s.fixable } : {}) };
}

const COLUMNS = `tenant_id, target_id, check_id, checked_at, kind, revision, open_count, exploited_count,
  new_finding_ids, fixed_finding_ids, escalated_finding_ids`;

export class PgCheckHistoryRepository implements CheckHistoryRepository {
  constructor(private readonly db: Db, private readonly opts: PgCheckHistoryOptions = {}) {}

  /** Insert, or replace the same check (a retried activity writes the same row again). */
  async record(ctx: TenantContext, check: CheckRecordWithState): Promise<void> {
    if (check.tenantId !== ctx.tenantId) throw new Error('check record belongs to a different tenant');
    if (check.kind !== 'scan' && check.kind !== 'daily-match') throw new RangeError(`unknown check kind: ${String(check.kind)}`);
    if (!check.targetId || !check.checkId) throw new RangeError('targetId and checkId required');
    if (Number.isNaN(Date.parse(check.checkedAt))) throw new RangeError('checkedAt must be an ISO date');
    const state = check.state
      ? {
          open: sortedUnique(check.state.open), exploited: sortedUnique(check.state.exploited),
          epss: Object.fromEntries(Object.entries(check.state.epss).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))),
          ...(check.state.fixable ? { fixable: sortedUnique(check.state.fixable) } : {}),
        }
      : null;
    await this.db.withTenant(ctx.tenantId, (sql) =>
      sql.query(
        `INSERT INTO check_history (${COLUMNS}, state)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9::jsonb, $10::jsonb, $11::jsonb, $12::jsonb)
         ON CONFLICT (tenant_id, target_id, check_id) DO UPDATE SET
           checked_at = EXCLUDED.checked_at, kind = EXCLUDED.kind, revision = EXCLUDED.revision,
           open_count = EXCLUDED.open_count, exploited_count = EXCLUDED.exploited_count,
           new_finding_ids = EXCLUDED.new_finding_ids, fixed_finding_ids = EXCLUDED.fixed_finding_ids,
           escalated_finding_ids = EXCLUDED.escalated_finding_ids, state = EXCLUDED.state`,
        [
          ctx.tenantId, check.targetId, check.checkId, check.checkedAt, check.kind, check.revision ?? null,
          Math.max(0, Math.trunc(check.counts.open)), Math.max(0, Math.trunc(check.counts.exploited)),
          JSON.stringify(sortedUnique(check.newFindingIds)), JSON.stringify(sortedUnique(check.fixedFindingIds)),
          JSON.stringify(sortedUnique(check.escalatedFindingIds)), state ? JSON.stringify(state) : null,
        ],
      ),
    );
  }

  /** Newest first. `before` = a checkedAt to page backwards from (exclusive). */
  async list(ctx: TenantContext, targetId: string, opts: { limit?: number; before?: string } = {}): Promise<CheckRecord[]> {
    const limit = Math.min(MAX_CHECK_LIST_LIMIT, Math.max(1, Math.trunc(opts.limit ?? DEFAULT_CHECK_LIST_LIMIT) || DEFAULT_CHECK_LIST_LIMIT));
    if (opts.before !== undefined && Number.isNaN(Date.parse(opts.before))) throw new RangeError('before must be an ISO date');
    const { rows } = await this.db.withTenant(ctx.tenantId, (sql) =>
      sql.query<Row>(
        `SELECT ${COLUMNS} FROM check_history
         WHERE tenant_id = $1 AND target_id = $2 AND ($3::timestamptz IS NULL OR checked_at < $3::timestamptz)
         ORDER BY checked_at DESC, check_id DESC LIMIT $4`,
        [ctx.tenantId, targetId, opts.before ?? null, limit],
      ),
    );
    return rows.map(toRecord);
  }

  /**
   * The newest check of the target (other than `excludeCheckId`, so a retried check compares with the one before it)
   * and its state. null = the target was never checked.
   */
  async latestState(ctx: TenantContext, targetId: string, opts: { excludeCheckId?: string; atOrBefore?: string } = {}): Promise<{ check: CheckRecord; state: CheckState | null } | null> {
    const { rows } = await this.db.withTenant(ctx.tenantId, (sql) =>
      sql.query<Row>(
        `SELECT ${COLUMNS}, state FROM check_history
         WHERE tenant_id = $1 AND target_id = $2 AND ($3::text IS NULL OR check_id <> $3)
           AND ($4::timestamptz IS NULL OR checked_at <= $4::timestamptz)
         ORDER BY checked_at DESC, check_id DESC LIMIT 1`,
        [ctx.tenantId, targetId, opts.excludeCheckId ?? null, opts.atOrBefore ?? null],
      ),
    );
    const r = rows[0];
    return r ? { check: toRecord(r), state: toState(r.state) } : null;
  }

  /**
   * When the next daily check runs: the newest daily re-match plus the daily interval, rolled forward past now. null
   * when the target has no daily re-match yet (the schedule is not known from the history).
   */
  async nextCheckAt(ctx: TenantContext, targetId: string): Promise<string | null> {
    const { rows } = await this.db.withTenant(ctx.tenantId, (sql) =>
      sql.query<{ checked_at: string | Date }>(
        `SELECT checked_at FROM check_history WHERE tenant_id = $1 AND target_id = $2 AND kind = 'daily-match'
         ORDER BY checked_at DESC LIMIT 1`,
        [ctx.tenantId, targetId],
      ),
    );
    const last = rows[0];
    if (!last) return null;
    const stepMs = Math.max(1, this.opts.dailyCheckHours ?? DEFAULT_DAILY_CHECK_HOURS) * 3_600_000;
    const nowMs = (this.opts.clock?.now() ?? new Date()).getTime();
    let next = Date.parse(iso(last.checked_at)) + stepMs;
    if (next < nowMs) next += Math.ceil((nowMs - next) / stepMs) * stepMs;
    return new Date(next).toISOString();
  }

  /** Retention: deletes every workspace's checks older than its history days. Returns the number of rows deleted. */
  async prune(now: string): Promise<number> {
    const nowMs = Date.parse(now);
    if (Number.isNaN(nowMs)) throw new RangeError('now must be an ISO date');
    const { rows } = await this.db.admin((sql) => sql.query<{ tenant_id: string }>(`SELECT DISTINCT tenant_id FROM check_history ORDER BY tenant_id`));
    let deleted = 0;
    for (const { tenant_id: tenantId } of rows) {
      const days = await this.historyDays(tenantId);
      const before = new Date(nowMs - days * 86_400_000).toISOString();
      const res = await this.db.withTenant(tenantId, (sql) =>
        sql.query<{ n: number }>(
          `WITH d AS (DELETE FROM check_history WHERE tenant_id = $1 AND checked_at < $2::timestamptz RETURNING 1) SELECT count(*)::int AS n FROM d`,
          [tenantId, before],
        ),
      );
      deleted += Number(res.rows[0]?.n ?? 0);
    }
    return deleted;
  }

  private async historyDays(tenantId: string): Promise<number> {
    const d = this.opts.historyDays ? await this.opts.historyDays(tenantId) : DEFAULT_CHECK_HISTORY_DAYS;
    return Number.isFinite(d) && d >= 1 ? Math.trunc(d) : DEFAULT_CHECK_HISTORY_DAYS;
  }
}
