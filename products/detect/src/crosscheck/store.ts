/**
 * CrosscheckStore on Postgres (detect_0300_crosscheck.sql) and in memory. Tenant reads and writes go through
 * db.withTenant (RLS FORCE). The cross-tenant reads call the SECURITY DEFINER rollups, which return aggregates only
 * (no tenant, target or run id, no version, no full path) and withhold cells seen in fewer than `minWorkspaces`.
 */
import type { TenantContext, TenantId } from '@cvecatcher/contracts';
import type { Db } from '@cvecatcher/platform-core';
import { sortCrosscheckRows, type CrosscheckRow, type CrosscheckVerdict } from './compare.js';

export type CrosscheckRunStatus = 'ok' | 'truncated' | 'not-permitted' | 'disabled' | 'not-found';

export interface CrosscheckRun {
  targetId: string;
  runId: string;
  recordedAt: string;
  status: CrosscheckRunStatus;
  rows: CrosscheckRow[];
}

/** Per ecosystem, across opted-in workspaces (latest run per target in the window). */
export interface EcosystemRecallCell {
  ecosystem: string;
  workspaces: number;
  targets: number;
  both: number;
  onlyDependabot: number;
  onlyCvecatcher: number;
}

/** Only-Dependabot rows clustered by (ecosystem, package, advisory, manifest basename). */
export interface MissClusterCell {
  ecosystem: string;
  package: string;
  advisoryId: string;
  basename: string;
  workspaces: number;
  targets: number;
  rows: number;
}

export interface CrosscheckWindow { since: string; until: string; minWorkspaces: number }

export interface CrosscheckStore {
  isEnabled(ctx: TenantContext): Promise<boolean>;
  /** Opting out deletes every stored run of the workspace. */
  setEnabled(ctx: TenantContext, enabled: boolean, at: string): Promise<void>;
  /** Records a run (replacing one with the same id); does nothing once the workspace has opted out. */
  recordRun(ctx: TenantContext, run: CrosscheckRun): Promise<void>;
  /** Latest run per target (or of one target). */
  latest(ctx: TenantContext, q?: { targetId?: string }): Promise<CrosscheckRun[]>;
  /** Platform-wide, pseudonymous. */
  recallByEcosystem(w: CrosscheckWindow): Promise<EcosystemRecallCell[]>;
  missClusters(w: CrosscheckWindow & { limit: number }): Promise<MissClusterCell[]>;
}

const iso = (v: unknown): string => (v instanceof Date ? v : new Date(String(v))).toISOString();
const cmp = (a: string, b: string) => (a < b ? -1 : a > b ? 1 : 0);
/** Never fewer than 3 workspaces per cell (enforced in SQL too). */
const minOf = (n: number) => Math.max(3, Math.trunc(n) || 3);
/** Windows shorter than a week return nothing (in SQL too), so narrow windows cannot isolate one workspace. */
const WEEK_MS = 7 * 24 * 3600 * 1000;

export class PgCrosscheckStore implements CrosscheckStore {
  constructor(private readonly db: Db) {}

  async isEnabled(ctx: TenantContext): Promise<boolean> {
    const { rows } = await this.db.withTenant(ctx.tenantId, (sql) =>
      sql.query<{ enabled: boolean }>(`SELECT enabled FROM detect_crosscheck_settings WHERE tenant_id = $1`, [ctx.tenantId]));
    return rows[0]?.enabled === true;
  }

  async setEnabled(ctx: TenantContext, enabled: boolean, at: string): Promise<void> {
    await this.db.withTenant(ctx.tenantId, async (sql) => {
      await sql.query(
        `INSERT INTO detect_crosscheck_settings (tenant_id, enabled, updated_at) VALUES ($1, $2, $3)
         ON CONFLICT (tenant_id) DO UPDATE SET enabled = EXCLUDED.enabled, updated_at = EXCLUDED.updated_at`,
        [ctx.tenantId, enabled, at],
      );
      if (!enabled) await sql.query(`DELETE FROM detect_crosscheck_runs WHERE tenant_id = $1`, [ctx.tenantId]);
    });
  }

  async recordRun(ctx: TenantContext, run: CrosscheckRun): Promise<void> {
    await this.db.withTenant(ctx.tenantId, async (sql) => {
      // An opt-out that landed while this run talked to GitHub wins: nothing is stored after it (row lock vs setEnabled).
      const { rows: on } = await sql.query<{ enabled: boolean }>(`SELECT enabled FROM detect_crosscheck_settings WHERE tenant_id = $1 FOR SHARE`, [ctx.tenantId]);
      if (on[0]?.enabled !== true) return;
      const key = [ctx.tenantId, run.targetId, run.runId];
      await sql.query(`DELETE FROM detect_crosscheck_runs WHERE tenant_id = $1 AND target_id = $2 AND run_id = $3`, key);
      await sql.query(
        `INSERT INTO detect_crosscheck_runs (tenant_id, target_id, run_id, recorded_at, status) VALUES ($1, $2, $3, $4, $5)`,
        [...key, run.recordedAt, run.status],
      );
      for (const r of run.rows) {
        await sql.query(
          `INSERT INTO detect_crosscheck_rows (tenant_id, target_id, run_id, ecosystem, package, version, advisory_id, manifest_path, verdict)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) ON CONFLICT DO NOTHING`,
          [...key, r.ecosystem, r.package, r.version, r.advisoryId, r.manifestPath, r.verdict],
        );
      }
    });
  }

  async latest(ctx: TenantContext, q: { targetId?: string } = {}): Promise<CrosscheckRun[]> {
    return this.db.withTenant(ctx.tenantId, async (sql) => {
      const { rows: runs } = await sql.query<{ target_id: string; run_id: string; recorded_at: unknown; status: CrosscheckRunStatus }>(
        `SELECT DISTINCT ON (target_id) target_id, run_id, recorded_at, status FROM detect_crosscheck_runs
         WHERE ($1::text IS NULL OR target_id = $1) ORDER BY target_id, recorded_at DESC, run_id DESC`,
        [q.targetId ?? null],
      );
      const out: CrosscheckRun[] = [];
      for (const r of runs) {
        const { rows } = await sql.query<{ ecosystem: string; package: string; version: string | null; advisory_id: string; manifest_path: string; verdict: CrosscheckVerdict }>(
          `SELECT ecosystem, package, version, advisory_id, manifest_path, verdict FROM detect_crosscheck_rows
           WHERE tenant_id = $1 AND target_id = $2 AND run_id = $3`,
          [ctx.tenantId, r.target_id, r.run_id],
        );
        out.push({
          targetId: r.target_id, runId: r.run_id, recordedAt: iso(r.recorded_at), status: r.status,
          rows: sortCrosscheckRows(rows.map((x) => ({ ecosystem: x.ecosystem, package: x.package, version: x.version, advisoryId: x.advisory_id, manifestPath: x.manifest_path, verdict: x.verdict }))),
        });
      }
      return out;
    });
  }

  async recallByEcosystem(w: CrosscheckWindow): Promise<EcosystemRecallCell[]> {
    const { rows } = await this.db.withPublic((sql) => sql.query<{
      ecosystem: string; workspaces: number; targets: number; both_rows: number; only_dependabot: number; only_cvecatcher: number;
    }>(
      `SELECT ecosystem, workspaces::int AS workspaces, targets::int AS targets, both_rows::int AS both_rows,
              only_dependabot::int AS only_dependabot, only_cvecatcher::int AS only_cvecatcher
       FROM detect_crosscheck_recall_rollup($1, $2, $3) ORDER BY ecosystem`,
      [w.since, w.until, minOf(w.minWorkspaces)],
    ));
    return rows.map((r) => ({
      ecosystem: r.ecosystem, workspaces: r.workspaces, targets: r.targets, both: r.both_rows, onlyDependabot: r.only_dependabot, onlyCvecatcher: r.only_cvecatcher,
    }));
  }

  async missClusters(w: CrosscheckWindow & { limit: number }): Promise<MissClusterCell[]> {
    const { rows } = await this.db.withPublic((sql) => sql.query<{
      ecosystem: string; package: string; advisory_id: string; basename: string; workspaces: number; targets: number; rows_n: number;
    }>(
      `SELECT ecosystem, package, advisory_id, basename, workspaces::int AS workspaces, targets::int AS targets, rows_n::int AS rows_n
       FROM detect_crosscheck_miss_rollup($1, $2, $3, $4)`,
      [w.since, w.until, minOf(w.minWorkspaces), w.limit],
    ));
    return rows.map((r) => ({
      ecosystem: r.ecosystem, package: r.package, advisoryId: r.advisory_id, basename: r.basename, workspaces: r.workspaces, targets: r.targets, rows: r.rows_n,
    }));
  }
}

/** Same semantics as PgCrosscheckStore, in memory. */
export class InMemoryCrosscheckStore implements CrosscheckStore {
  private readonly enabled = new Map<TenantId, boolean>();
  private readonly runs = new Map<string, CrosscheckRun & { tenantId: TenantId }>();

  async isEnabled(ctx: TenantContext): Promise<boolean> {
    return this.enabled.get(ctx.tenantId) === true;
  }

  async setEnabled(ctx: TenantContext, enabled: boolean, _at?: string): Promise<void> {
    this.enabled.set(ctx.tenantId, enabled);
    if (!enabled) for (const [k, r] of this.runs) if (r.tenantId === ctx.tenantId) this.runs.delete(k);
  }

  async recordRun(ctx: TenantContext, run: CrosscheckRun): Promise<void> {
    if (this.enabled.get(ctx.tenantId) !== true) return;
    this.runs.set(JSON.stringify([ctx.tenantId, run.targetId, run.runId]), structuredClone({ ...run, rows: sortCrosscheckRows([...run.rows]), tenantId: ctx.tenantId }));
  }

  private latestOf(filter: (r: CrosscheckRun & { tenantId: TenantId }) => boolean) {
    const latest = new Map<string, CrosscheckRun & { tenantId: TenantId }>();
    for (const r of this.runs.values()) {
      if (!filter(r)) continue;
      const k = JSON.stringify([r.tenantId, r.targetId]);
      const p = latest.get(k);
      if (!p || cmp(p.recordedAt, r.recordedAt) < 0 || (p.recordedAt === r.recordedAt && cmp(p.runId, r.runId) < 0)) latest.set(k, r);
    }
    return [...latest.values()];
  }

  async latest(ctx: TenantContext, q: { targetId?: string } = {}): Promise<CrosscheckRun[]> {
    return this.latestOf((r) => r.tenantId === ctx.tenantId && (q.targetId === undefined || r.targetId === q.targetId))
      .sort((a, b) => cmp(a.targetId, b.targetId))
      .map(({ tenantId: _t, ...r }) => structuredClone(r));
  }

  private window(w: CrosscheckWindow) {
    const since = Date.parse(w.since);
    const until = Date.parse(w.until);
    if (!(until - since >= WEEK_MS)) return [];
    return this.latestOf((r) => {
      const t = Date.parse(r.recordedAt);
      return this.enabled.get(r.tenantId) === true && t >= since && t < until && (r.status === 'ok' || r.status === 'truncated');
    });
  }

  async recallByEcosystem(w: CrosscheckWindow): Promise<EcosystemRecallCell[]> {
    const cells = new Map<string, EcosystemRecallCell & { t: Set<string>; g: Set<string> }>();
    for (const run of this.window(w)) for (const r of run.rows) {
      const c = cells.get(r.ecosystem) ?? { ecosystem: r.ecosystem, workspaces: 0, targets: 0, both: 0, onlyDependabot: 0, onlyCvecatcher: 0, t: new Set(), g: new Set() };
      c.t.add(run.tenantId);
      c.g.add(JSON.stringify([run.tenantId, run.targetId]));
      if (r.verdict === 'both') c.both++;
      else if (r.verdict === 'only-dependabot') c.onlyDependabot++;
      else c.onlyCvecatcher++;
      cells.set(r.ecosystem, c);
    }
    return [...cells.values()].filter((c) => c.t.size >= minOf(w.minWorkspaces)).sort((a, b) => cmp(a.ecosystem, b.ecosystem))
      .map(({ t, g, ...c }) => ({ ...c, workspaces: t.size, targets: g.size }));
  }

  async missClusters(w: CrosscheckWindow & { limit: number }): Promise<MissClusterCell[]> {
    const cells = new Map<string, MissClusterCell & { t: Set<string>; g: Set<string> }>();
    for (const run of this.window(w)) for (const r of run.rows) {
      if (r.verdict !== 'only-dependabot') continue;
      const basename = r.manifestPath.replace(/^.*\//, '');
      const k = JSON.stringify([r.ecosystem, r.package, r.advisoryId, basename]);
      const c = cells.get(k) ?? { ecosystem: r.ecosystem, package: r.package, advisoryId: r.advisoryId, basename, workspaces: 0, targets: 0, rows: 0, t: new Set(), g: new Set() };
      c.t.add(run.tenantId);
      c.g.add(JSON.stringify([run.tenantId, run.targetId]));
      c.rows++;
      cells.set(k, c);
    }
    return [...cells.values()].filter((c) => c.t.size >= minOf(w.minWorkspaces))
      .map(({ t, g, ...c }) => ({ ...c, workspaces: t.size, targets: g.size }))
      .sort((a, b) => b.workspaces - a.workspaces || b.targets - a.targets || b.rows - a.rows
        || cmp(a.ecosystem, b.ecosystem) || cmp(a.package, b.package) || cmp(a.advisoryId, b.advisoryId) || cmp(a.basename, b.basename))
      .slice(0, Math.max(1, Math.min(100, Math.trunc(w.limit))));
  }
}
