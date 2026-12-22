/**
 * CoverageStatsStore on Postgres (detect_0100_coverage_stats.sql) and in memory (tests, the CLI, fakes).
 * Tenant reads and writes go through db.withTenant (RLS FORCE). The one cross-tenant read, platformGaps, calls the
 * SECURITY DEFINER function detect_coverage_gap_rollup, which only returns aggregates without tenant ids.
 */
import { readdir, readFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import { join } from 'node:path';
import type { TenantContext, TenantId } from '@cvecatcher/contracts';
import { splitSql, type Db, type Sql } from '@cvecatcher/platform-core';
import {
  DEFAULT_MIN_TENANTS, DEFAULT_TREND_LIMIT, MAX_TREND_LIMIT,
  type CoverageGapKind, type CoverageQuery, type CoverageScanStats, type CoverageStatsStore, type CoverageTrendPoint, type PlatformGapStat,
} from './stats.js';

/** Directory of detect's SQL migrations (detect_01xx). */
export const detectMigrationsDir: string = fileURLToPath(new URL('../../migrations/', import.meta.url));

/**
 * Applies detect's migrations through db.admin(), recording them in schema_migrations like platform-core's migrate().
 * TODO(contract-change): MIGRATION_PREFIX has no 'products/detect' entry, so platform-core's migrate() rejects
 * detect_*.sql. Once it has one, pass detectMigrationsDir to migrate() and drop this helper.
 */
export async function migrateDetect(db: Db): Promise<string[]> {
  const names = (await readdir(detectMigrationsDir)).filter((n) => /^detect_\d{4}_.+\.sql$/.test(n)).sort();
  return db.admin(async (sql) => {
    await sql.query(`DO $$ BEGIN IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'vc_app') THEN CREATE ROLE vc_app NOLOGIN; END IF; END $$`);
    await sql.query(`CREATE TABLE IF NOT EXISTS schema_migrations (name TEXT PRIMARY KEY, applied_at TIMESTAMPTZ NOT NULL DEFAULT now())`);
    const done = new Set((await sql.query<{ name: string }>(`SELECT name FROM schema_migrations`)).rows.map((r) => r.name));
    const applied: string[] = [];
    for (const name of names) {
      if (done.has(name)) continue;
      for (const stmt of splitSql(await readFile(join(detectMigrationsDir, name), 'utf8'))) await sql.query(stmt);
      await sql.query(`INSERT INTO schema_migrations (name) VALUES ($1)`, [name]);
      applied.push(name);
    }
    return applied;
  });
}

const iso = (v: unknown): string => (v instanceof Date ? v : new Date(String(v))).toISOString();
const orNull = (v: string): string | null => (v === '' ? null : v);
const clampLimit = (n: number | undefined) => Math.min(MAX_TREND_LIMIT, Math.max(1, Math.trunc(n ?? DEFAULT_TREND_LIMIT) || DEFAULT_TREND_LIMIT));
const cmp = (a: string, b: string) => (a < b ? -1 : a > b ? 1 : 0);

export class PgCoverageStatsStore implements CoverageStatsStore {
  constructor(private readonly db: Db) {}

  async record(ctx: TenantContext, s: CoverageScanStats): Promise<void> {
    await this.db.withTenant(ctx.tenantId, async (sql) => {
      const key = [ctx.tenantId, s.targetId, s.scanId];
      await sql.query(
        `INSERT INTO detect_coverage_scans (tenant_id, target_id, scan_id, recorded_at, total, checked) VALUES ($1, $2, $3, $4, $5, $6)
         ON CONFLICT (tenant_id, target_id, scan_id) DO UPDATE SET total = EXCLUDED.total, checked = EXCLUDED.checked`,
        [...key, s.recordedAt, s.total, s.checked],
      );
      await sql.query(`DELETE FROM detect_coverage_ecosystems WHERE tenant_id = $1 AND target_id = $2 AND scan_id = $3`, key);
      await sql.query(`DELETE FROM detect_coverage_gaps WHERE tenant_id = $1 AND target_id = $2 AND scan_id = $3`, key);
      for (const e of s.byEcosystem) {
        await sql.query(
          `INSERT INTO detect_coverage_ecosystems (tenant_id, target_id, scan_id, ecosystem, total, checked) VALUES ($1, $2, $3, $4, $5, $6)`,
          [...key, e.key, e.total, e.checked],
        );
      }
      for (const g of s.gaps) {
        await sql.query(
          `INSERT INTO detect_coverage_gaps (tenant_id, target_id, scan_id, kind, ecosystem, basename, entries, components) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
          [...key, g.kind, g.ecosystem ?? '', g.basename ?? '', g.entries, g.components],
        );
      }
    });
  }

  async current(ctx: TenantContext, q: CoverageQuery = {}): Promise<CoverageScanStats[]> {
    return this.db.withTenant(ctx.tenantId, async (sql) => {
      const { rows: scans } = await sql.query<{ target_id: string; scan_id: string; recorded_at: unknown; total: number; checked: number }>(
        `SELECT DISTINCT ON (target_id) target_id, scan_id, recorded_at, total, checked
         FROM detect_coverage_scans WHERE ($1::text IS NULL OR target_id = $1)
         ORDER BY target_id, recorded_at DESC, scan_id DESC`,
        [q.targetId ?? null],
      );
      const out: CoverageScanStats[] = [];
      for (const r of scans) out.push(await this.loadScan(sql, ctx.tenantId, r));
      return out;
    });
  }

  private async loadScan(
    sql: Sql, tenantId: TenantId, r: { target_id: string; scan_id: string; recorded_at: unknown; total: number; checked: number },
  ): Promise<CoverageScanStats> {
    const key = [tenantId, r.target_id, r.scan_id];
    const { rows: eco } = await sql.query<{ ecosystem: string; total: number; checked: number }>(
      `SELECT ecosystem, total, checked FROM detect_coverage_ecosystems WHERE tenant_id = $1 AND target_id = $2 AND scan_id = $3 ORDER BY ecosystem`, key,
    );
    const { rows: gaps } = await sql.query<{ kind: string; ecosystem: string; basename: string; entries: number; components: number }>(
      `SELECT kind, ecosystem, basename, entries, components FROM detect_coverage_gaps
       WHERE tenant_id = $1 AND target_id = $2 AND scan_id = $3 ORDER BY kind, ecosystem, basename`, key,
    );
    return {
      targetId: r.target_id, scanId: r.scan_id, recordedAt: iso(r.recorded_at), total: r.total, checked: r.checked,
      byEcosystem: eco.map((e) => ({ key: e.ecosystem, total: e.total, checked: e.checked })),
      gaps: gaps.map((g) => ({
        kind: g.kind as CoverageGapKind, ecosystem: orNull(g.ecosystem), basename: orNull(g.basename), entries: g.entries, components: g.components,
      })),
    };
  }

  async trend(ctx: TenantContext, q: CoverageQuery & { limit?: number } = {}): Promise<CoverageTrendPoint[]> {
    const { rows } = await this.db.withTenant(ctx.tenantId, (sql) => sql.query<{
      target_id: string; scan_id: string; recorded_at: unknown; total: number; checked: number; gap_entries: number;
    }>(
      `SELECT s.target_id, s.scan_id, s.recorded_at, s.total, s.checked,
              COALESCE((SELECT sum(g.entries) FROM detect_coverage_gaps g
                        WHERE g.tenant_id = s.tenant_id AND g.target_id = s.target_id AND g.scan_id = s.scan_id), 0)::int AS gap_entries
       FROM (
         SELECT *, row_number() OVER (PARTITION BY target_id ORDER BY recorded_at DESC, scan_id DESC) AS rn
         FROM detect_coverage_scans WHERE ($1::text IS NULL OR target_id = $1)
       ) s
       WHERE s.rn <= $2
       ORDER BY s.target_id, s.recorded_at, s.scan_id`,
      [q.targetId ?? null, clampLimit(q.limit)],
    ));
    return rows.map((r) => ({
      targetId: r.target_id, scanId: r.scan_id, recordedAt: iso(r.recorded_at), total: r.total, checked: r.checked, gapEntries: Number(r.gap_entries),
    }));
  }

  async platformGaps(opts: { minTenants?: number } = {}): Promise<PlatformGapStat[]> {
    const min = Math.max(1, Math.trunc(opts.minTenants ?? DEFAULT_MIN_TENANTS) || DEFAULT_MIN_TENANTS);
    const { rows } = await this.db.withPublic((sql) => sql.query<{
      kind: string; ecosystem: string; basename: string; tenants: number; targets: number; entries: number; components: number;
    }>(
      `SELECT kind, ecosystem, basename, tenants::int AS tenants, targets::int AS targets, entries::int AS entries, components::int AS components
       FROM detect_coverage_gap_rollup($1)
       ORDER BY tenants DESC, components DESC, kind, ecosystem, basename`,
      [min],
    ));
    return rows.map((r) => ({
      kind: r.kind as CoverageGapKind, ecosystem: orNull(r.ecosystem), basename: orNull(r.basename),
      tenants: r.tenants, targets: r.targets, entries: r.entries, components: r.components,
    }));
  }
}

/** Same semantics as PgCoverageStatsStore, in memory. Tenant isolation by ctx.tenantId. */
export class InMemoryCoverageStatsStore implements CoverageStatsStore {
  private readonly scans = new Map<string, CoverageScanStats & { tenantId: TenantId }>();

  async record(ctx: TenantContext, s: CoverageScanStats): Promise<void> {
    const k = JSON.stringify([ctx.tenantId, s.targetId, s.scanId]);
    const prev = this.scans.get(k);
    this.scans.set(k, structuredClone({ ...s, tenantId: ctx.tenantId, recordedAt: prev?.recordedAt ?? s.recordedAt }));
  }

  private byTarget(tenantId: TenantId, q: CoverageQuery): Map<string, CoverageScanStats[]> {
    const out = new Map<string, CoverageScanStats[]>();
    for (const s of this.scans.values()) {
      if (s.tenantId !== tenantId || (q.targetId !== undefined && s.targetId !== q.targetId)) continue;
      const { tenantId: _t, ...rest } = s;
      out.set(s.targetId, [...(out.get(s.targetId) ?? []), structuredClone(rest)]);
    }
    for (const list of out.values()) list.sort((a, b) => cmp(a.recordedAt, b.recordedAt) || cmp(a.scanId, b.scanId));
    return new Map([...out.entries()].sort(([a], [b]) => cmp(a, b)));
  }

  async current(ctx: TenantContext, q: CoverageQuery = {}): Promise<CoverageScanStats[]> {
    return [...this.byTarget(ctx.tenantId, q).values()].map((l) => l.at(-1)!);
  }

  async trend(ctx: TenantContext, q: CoverageQuery & { limit?: number } = {}): Promise<CoverageTrendPoint[]> {
    const limit = clampLimit(q.limit);
    return [...this.byTarget(ctx.tenantId, q).values()].flatMap((l) => l.slice(-limit).map((s) => ({
      targetId: s.targetId, scanId: s.scanId, recordedAt: s.recordedAt, total: s.total, checked: s.checked,
      gapEntries: s.gaps.reduce((n, g) => n + g.entries, 0),
    })));
  }

  async platformGaps(opts: { minTenants?: number } = {}): Promise<PlatformGapStat[]> {
    const min = Math.max(1, Math.trunc(opts.minTenants ?? DEFAULT_MIN_TENANTS) || DEFAULT_MIN_TENANTS);
    const latest = new Map<string, CoverageScanStats & { tenantId: TenantId }>();
    for (const s of this.scans.values()) {
      const k = JSON.stringify([s.tenantId, s.targetId]);
      const p = latest.get(k);
      if (!p || cmp(p.recordedAt, s.recordedAt) < 0 || (p.recordedAt === s.recordedAt && cmp(p.scanId, s.scanId) < 0)) latest.set(k, s);
    }
    const rows = [...latest.values()].flatMap((s) => s.gaps.map((g) => ({ ...g, tenantId: s.tenantId, targetId: s.targetId })));
    const key = (kind: string, eco: string | null, base: string | null) => JSON.stringify([kind, eco ?? '', base ?? '']);
    const spread = new Map<string, Set<string>>();
    for (const r of rows) {
      const k = key(r.kind, r.ecosystem, r.basename);
      spread.set(k, (spread.get(k) ?? new Set()).add(r.tenantId));
    }
    const out = new Map<string, PlatformGapStat & { t: Set<string>; g: Set<string> }>();
    for (const r of rows) {
      const basename = r.basename !== null && spread.get(key(r.kind, r.ecosystem, r.basename))!.size < min ? '*' : r.basename;
      const k = key(r.kind, r.ecosystem, basename);
      const b = out.get(k) ?? { kind: r.kind, ecosystem: r.ecosystem, basename, tenants: 0, targets: 0, entries: 0, components: 0, t: new Set(), g: new Set() };
      b.t.add(r.tenantId);
      b.g.add(JSON.stringify([r.tenantId, r.targetId]));
      b.entries += r.entries;
      b.components += r.components;
      out.set(k, b);
    }
    return [...out.values()]
      .map(({ t, g, ...b }) => ({ ...b, tenants: t.size, targets: g.size }))
      .sort((a, b) => b.tenants - a.tenants || b.components - a.components || cmp(a.kind, b.kind)
        || cmp(a.ecosystem ?? '', b.ecosystem ?? '') || cmp(a.basename ?? '', b.basename ?? ''));
  }
}
