/**
 * Where a repository scan is (for the scan tracker) and the per-repository scan settings.
 *
 * ScanProgressStore: one row per target, overwritten as the scan moves: queued -> fetching -> reading (N of M
 * dependency files) -> matching (P packages) -> done, or failed with a plain reason. Counts and our own messages only:
 * no package names, paths, source code or personal data. Real numbers only, never a made-up percentage.
 *
 * RepoScanSettingsStore: `includeTestFixtures` per repository (default false: dependency files under test-fixture
 * directories are skipped, see test-fixtures.ts).
 *
 * The Pg implementations need the tables in SCAN_STATE_DDL, migrated by
 * packages/inventory/migrations/inventory_1000_scan_state.sql (same text; a test keeps them equal).
 */
import { isGenericScanFailure, scanFailureCause } from './scan-failure-causes.js';
import type { Clock, InventoryProgressEvent, TenantContext } from '@cvecatcher/contracts';
import type { InventoryActivities } from '@cvecatcher/contracts/temporal';
import { TenantIsolationError } from '@cvecatcher/contracts';
import type { Db } from '@cvecatcher/platform-core';

export type ScanProgressStage = 'queued' | 'fetching' | 'reading' | 'matching' | 'done' | 'failed';
export const SCAN_PROGRESS_STAGES: readonly ScanProgressStage[] = ['queued', 'fetching', 'reading', 'matching', 'done', 'failed'];

export interface ScanProgressRecord {
  targetId: string;
  stage: ScanProgressStage;
  /** reading: dependency files read so far / to read. */
  done?: number;
  total?: number;
  /** matching / done: packages in the inventory. */
  packages?: number;
  /**
   * Dependency files the last inventory left out because they are test fixtures (0 = none). A record without it
   * (queued, fetching, done) keeps the stored count.
   */
  skippedFixtures?: number;
  /** failed: the plain reason (scan-limits.ts scanFailureReason). */
  reason?: string;
  updatedAt: string;
}

export interface ScanProgressStore {
  put(ctx: TenantContext, record: ScanProgressRecord): Promise<void>;
  /** Records for the given targets (missing ones are left out), sorted by targetId. */
  list(ctx: TenantContext, targetIds: readonly string[]): Promise<ScanProgressRecord[]>;
}

export interface RepoScanSettings {
  includeTestFixtures: boolean;
}
export const DEFAULT_REPO_SCAN_SETTINGS: Readonly<RepoScanSettings> = Object.freeze({ includeTestFixtures: false });

export interface RepoScanSettingsStore {
  get(ctx: TenantContext, targetId: string): Promise<RepoScanSettings>;
  set(ctx: TenantContext, targetId: string, settings: RepoScanSettings): Promise<void>;
}

const nonNeg = (n: number | undefined) => (n === undefined ? undefined : Math.max(0, Math.floor(n)));
const MAX_REASON = 300;

/** Keeps only the fields that belong to the stage; clamps counts; bounds the reason. */
export function normalizeProgress(r: ScanProgressRecord): ScanProgressRecord {
  const out: ScanProgressRecord = { targetId: r.targetId, stage: r.stage, updatedAt: r.updatedAt };
  if (r.stage === 'reading') {
    const total = nonNeg(r.total);
    const done = nonNeg(r.done);
    if (total !== undefined) out.total = total;
    if (done !== undefined) out.done = total !== undefined ? Math.min(done, total) : done;
  }
  if ((r.stage === 'matching' || r.stage === 'done') && r.packages !== undefined) out.packages = nonNeg(r.packages)!;
  if (r.skippedFixtures !== undefined) out.skippedFixtures = nonNeg(r.skippedFixtures)!;
  if (r.stage === 'failed') out.reason = (r.reason ?? 'The scan stopped before it finished.').slice(0, MAX_REASON);
  return out;
}

export class InMemoryScanProgressStore implements ScanProgressStore {
  private readonly rows = new Map<string, ScanProgressRecord>();
  async put(ctx: TenantContext, record: ScanProgressRecord): Promise<void> {
    const key = `${ctx.tenantId}\0${record.targetId}`;
    const r = normalizeProgress(record);
    const kept = this.rows.get(key)?.skippedFixtures;
    this.rows.set(key, r.skippedFixtures === undefined && kept !== undefined ? { ...r, skippedFixtures: kept } : r);
  }
  async list(ctx: TenantContext, targetIds: readonly string[]): Promise<ScanProgressRecord[]> {
    return [...new Set(targetIds)].sort().flatMap((id) => {
      const r = this.rows.get(`${ctx.tenantId}\0${id}`);
      return r ? [{ ...r }] : [];
    });
  }
}

export class InMemoryRepoScanSettingsStore implements RepoScanSettingsStore {
  private readonly rows = new Map<string, RepoScanSettings>();
  async get(ctx: TenantContext, targetId: string): Promise<RepoScanSettings> {
    return { ...(this.rows.get(`${ctx.tenantId}\0${targetId}`) ?? DEFAULT_REPO_SCAN_SETTINGS) };
  }
  async set(ctx: TenantContext, targetId: string, s: RepoScanSettings): Promise<void> {
    this.rows.set(`${ctx.tenantId}\0${targetId}`, { includeTestFixtures: s.includeTestFixtures === true });
  }
}

/** Tables for the Pg stores (tenant-scoped, RLS forced, granted to vc_app). See the file comment. */
export const SCAN_STATE_DDL = `-- WP-128: scan progress per target (counts and our own failure messages only) and per-repository scan settings.
CREATE TABLE IF NOT EXISTS scan_progress (
  tenant_id TEXT NOT NULL,
  target_id TEXT NOT NULL,
  stage TEXT NOT NULL CHECK (stage IN ('queued','fetching','reading','matching','done','failed')),
  done_count INTEGER CHECK (done_count >= 0),
  total_count INTEGER CHECK (total_count >= 0),
  packages INTEGER CHECK (packages >= 0),
  skipped_fixtures INTEGER CHECK (skipped_fixtures >= 0),
  reason TEXT CHECK (length(reason) <= 300),
  updated_at TIMESTAMPTZ NOT NULL,
  PRIMARY KEY (tenant_id, target_id)
);
ALTER TABLE scan_progress ENABLE ROW LEVEL SECURITY;
ALTER TABLE scan_progress FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON scan_progress
  USING (tenant_id = current_setting('app.tenant_id', true))
  WITH CHECK (tenant_id = current_setting('app.tenant_id', true));
REVOKE ALL ON scan_progress FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE, DELETE ON scan_progress TO vc_app;

CREATE TABLE IF NOT EXISTS repo_scan_settings (
  tenant_id TEXT NOT NULL,
  target_id TEXT NOT NULL,
  include_test_fixtures BOOLEAN NOT NULL DEFAULT false,
  updated_at TIMESTAMPTZ NOT NULL,
  PRIMARY KEY (tenant_id, target_id)
);
ALTER TABLE repo_scan_settings ENABLE ROW LEVEL SECURITY;
ALTER TABLE repo_scan_settings FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON repo_scan_settings
  USING (tenant_id = current_setting('app.tenant_id', true))
  WITH CHECK (tenant_id = current_setting('app.tenant_id', true));
REVOKE ALL ON repo_scan_settings FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE, DELETE ON repo_scan_settings TO vc_app;
`;

interface ProgressRow {
  target_id: string; stage: ScanProgressStage; done_count: number | null; total_count: number | null; packages: number | null;
  skipped_fixtures: number | null; reason: string | null; updated_at: Date | string;
}

const iso = (v: Date | string) => (v instanceof Date ? v.toISOString() : new Date(v).toISOString());

export class PgScanProgressStore implements ScanProgressStore {
  constructor(private readonly db: Db) {}

  async put(ctx: TenantContext, record: ScanProgressRecord): Promise<void> {
    if (!ctx.tenantId) throw new TenantIsolationError('tenantId required');
    const r = normalizeProgress(record);
    await this.db.withTenant(ctx.tenantId, (sql) => sql.query(
      `INSERT INTO scan_progress (tenant_id, target_id, stage, done_count, total_count, packages, skipped_fixtures, reason, updated_at)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
       ON CONFLICT (tenant_id, target_id) DO UPDATE SET stage = EXCLUDED.stage, done_count = EXCLUDED.done_count,
         total_count = EXCLUDED.total_count, packages = EXCLUDED.packages,
         skipped_fixtures = COALESCE(EXCLUDED.skipped_fixtures, scan_progress.skipped_fixtures),
         reason = EXCLUDED.reason, updated_at = EXCLUDED.updated_at`,
      [ctx.tenantId, r.targetId, r.stage, r.done ?? null, r.total ?? null, r.packages ?? null, r.skippedFixtures ?? null, r.reason ?? null, r.updatedAt],
    ));
  }

  async list(ctx: TenantContext, targetIds: readonly string[]): Promise<ScanProgressRecord[]> {
    const ids = [...new Set(targetIds)].sort();
    if (!ids.length) return [];
    const { rows } = await this.db.withTenant(ctx.tenantId, (sql) => sql.query<ProgressRow>(
      `SELECT target_id, stage, done_count, total_count, packages, skipped_fixtures, reason, updated_at
         FROM scan_progress WHERE tenant_id = $1 AND target_id = ANY($2::text[]) ORDER BY target_id COLLATE "C"`,
      [ctx.tenantId, ids],
    ));
    return rows.map((row) => normalizeProgress({
      targetId: row.target_id, stage: row.stage, updatedAt: iso(row.updated_at),
      ...(row.done_count !== null ? { done: row.done_count } : {}),
      ...(row.total_count !== null ? { total: row.total_count } : {}),
      ...(row.packages !== null ? { packages: row.packages } : {}),
      ...(row.skipped_fixtures !== null ? { skippedFixtures: row.skipped_fixtures } : {}),
      ...(row.reason !== null ? { reason: row.reason } : {}),
    }));
  }
}

export class PgRepoScanSettingsStore implements RepoScanSettingsStore {
  constructor(private readonly db: Db, private readonly clock: Clock) {}

  async get(ctx: TenantContext, targetId: string): Promise<RepoScanSettings> {
    const { rows } = await this.db.withTenant(ctx.tenantId, (sql) => sql.query<{ include_test_fixtures: boolean }>(
      'SELECT include_test_fixtures FROM repo_scan_settings WHERE tenant_id = $1 AND target_id = $2', [ctx.tenantId, targetId],
    ));
    return { includeTestFixtures: rows[0]?.include_test_fixtures === true };
  }

  async set(ctx: TenantContext, targetId: string, s: RepoScanSettings): Promise<void> {
    await this.db.withTenant(ctx.tenantId, (sql) => sql.query(
      `INSERT INTO repo_scan_settings (tenant_id, target_id, include_test_fixtures, updated_at) VALUES ($1, $2, $3, $4)
       ON CONFLICT (tenant_id, target_id) DO UPDATE SET include_test_fixtures = EXCLUDED.include_test_fixtures, updated_at = EXCLUDED.updated_at`,
      [ctx.tenantId, targetId, s.includeTestFixtures === true, this.clock.now().toISOString()],
    ));
  }
}

// ---------------------------------------------------------------- progress events from the inventory

/** What the inventory reports while it works (CdxgenRepoSource): contracts v0.11 InventoryProgressEvent. */
export type { InventoryProgressEvent };
export type InventoryProgressListener = (e: InventoryProgressEvent) => void;

export interface ProgressReporterOptions {
  store?: ScanProgressStore;
  ctx: TenantContext;
  targetId: string;
  clock: Clock;
  /** Temporal heartbeat (with the event as details); called for every event. */
  heartbeat?: (details: InventoryProgressEvent) => void;
  /** Minimum ms between two stored "reading" updates. Default 1000. Phase changes are always stored. */
  minIntervalMs?: number;
}

/**
 * Turns inventory events into stored progress rows (throttled) and heartbeats. Store errors are logged and swallowed:
 * progress is for display and must never fail a scan. `flush()` waits for pending writes.
 */
export function createProgressReporter(o: ProgressReporterOptions): { listener: InventoryProgressListener; put(r: Omit<ScanProgressRecord, 'targetId' | 'updatedAt'>): Promise<void>; flush(): Promise<void> } {
  const min = o.minIntervalMs ?? 1000;
  let lastStage = '';
  let lastAt = -Infinity;
  let skipped: number | undefined;
  let chain: Promise<void> = Promise.resolve();
  const write = (r: Omit<ScanProgressRecord, 'targetId' | 'updatedAt'>): Promise<void> => {
    if (!o.store) return Promise.resolve();
    const store = o.store;
    const rec: ScanProgressRecord = { ...r, targetId: o.targetId, updatedAt: o.clock.now().toISOString() };
    chain = chain.then(() => store.put(o.ctx, rec)).catch((e: unknown) => {
      o.ctx.logger.warn('scan progress not stored', { target_id: o.targetId, error: e instanceof Error ? e.name : 'unknown' });
    });
    return chain;
  };
  const listener: InventoryProgressListener = (e) => {
    try {
      o.heartbeat?.(e);
    } catch {
      // not inside an activity (tests, CLI): nothing to heartbeat
    }
    if (e.phase !== 'fetching' && e.skippedFixtures !== undefined) skipped = e.skippedFixtures;
    const stage: ScanProgressStage = e.phase === 'fetching' ? 'fetching' : e.phase === 'reading' ? 'reading' : 'matching';
    const now = o.clock.now().getTime();
    const last = e.phase === 'reading' && e.done >= e.total;
    if (stage === lastStage && !last && now - lastAt < min) return;
    lastStage = stage;
    lastAt = now;
    const extra = skipped !== undefined ? { skippedFixtures: skipped } : {};
    if (e.phase === 'fetching') void write({ stage: 'fetching' });
    else if (e.phase === 'reading') void write({ stage: 'reading', done: e.done, total: e.total, ...extra });
    else void write({ stage: 'matching', packages: e.packages, ...extra });
  };
  return {
    listener,
    put: (r) => write({ ...r, ...(skipped !== undefined && r.skippedFixtures === undefined ? { skippedFixtures: skipped } : {}) }),
    flush: () => chain,
  };
}

// ---------------------------------------------------------------- activities

/**
 * Activities the inventory workflow calls when a target's scan failed for good (after its retries, or a
 * limit), so the tracker shows the plain reason instead of "in progress" forever. contracts v0.11
 * InventoryActivities.recordScanFailure (optional there: a worker that does not register it answers NotFoundError and
 * the workflow goes on without a record).
 */
export type ScanProgressActivities = Required<Pick<InventoryActivities, 'recordScanFailure'>>;

export function createScanProgressActivities(d: {
  progress: ScanProgressStore;
  context: (tenantId: string) => Promise<TenantContext>;
  clock: Clock;
}): ScanProgressActivities {
  return {
    async recordScanFailure(tenantId, targetId, reason) {
      const ctx = await d.context(tenantId);
      // The workflow knows only "stopped" for most errors; the SBOM activity's last attempt already stored the
      // named cause (GitHub access lost, repository not found, ...). Keep that one instead of the catch-all.
      if (isGenericScanFailure(reason)) {
        const [current] = await d.progress.list(ctx, [targetId]).catch(() => []);
        if (current?.stage === 'failed' && !isGenericScanFailure(current.reason)) {
          ctx.logger.info('scan failure recorded', { target_id: targetId, cause: scanFailureCause(current.reason) });
          return;
        }
      }
      await d.progress.put(ctx, { targetId, stage: 'failed', reason, updatedAt: d.clock.now().toISOString() });
      ctx.logger.info('scan failure recorded', { target_id: targetId, cause: scanFailureCause(reason) });
    },
  };
}
