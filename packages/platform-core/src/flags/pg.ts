/**
 * PgFeatureFlags: contracts v0.10 FeatureFlags over the `feature_flags` table.
 *
 * Precedence: workspace override > global row > configured default (flagDefaultsFromEnv / BUILT_IN_FLAG_DEFAULTS).
 * The table is small (a few dozen rows), so every read is served from one in-process snapshot of all rows, reloaded
 * after `cacheTtlMs` (default 10 s) and dropped by `invalidate()` and by every write from this process. Other replicas
 * see a change within the TTL.
 *
 * Every write appends to `feature_flag_changes` (who, what, old -> new, when) in the same transaction, and, when an
 * AuditLog is given, to the hash-chained audit log: per-workspace changes in that workspace's log, global changes in
 * the platform tenant's log. `by` must be a pseudonymous actor ref (never a name or email).
 */
import { FEATURE_FLAGS, type AuditLog, type Clock, type FeatureFlagKey, type FeatureFlags, type Logger, type TenantId } from '@cvecatcher/contracts';
import type { Db, Sql } from '../runtime/db.js';
import { BUILT_IN_FLAG_DEFAULTS, isFeatureFlagKey } from './defaults.js';

export const DEFAULT_FLAG_CACHE_TTL_MS = 10_000;
const GLOBAL = '';
const MAX_BY = 256;

export interface PgFeatureFlagsOptions {
  /** What an untouched flag means (default BUILT_IN_FLAG_DEFAULTS; production passes flagDefaultsFromEnv(env)). */
  defaults?: Partial<Record<FeatureFlagKey, boolean>>;
  /** Cache lifetime; 0 disables caching (every read hits the database). */
  cacheTtlMs?: number;
  clock?: Clock;
  /** Hash-chained audit of every change (in addition to feature_flag_changes). */
  audit?: AuditLog;
  /** Audit log tenant for GLOBAL changes (the deployment/operator tenant). Required with `audit`. */
  platformTenantId?: TenantId;
  logger?: Logger;
}

export interface FeatureFlagChange {
  seq: number;
  flag: FeatureFlagKey;
  /** Absent for a global change. */
  tenantId?: TenantId;
  from: boolean | null;
  /** null: the workspace override was cleared (the workspace follows the global value again). */
  to: boolean | null;
  by: string;
  at: string;
}

export interface FeatureFlagOverview {
  flag: FeatureFlagKey;
  default: boolean;
  /** The stored global value, null when none (the default applies). */
  global: boolean | null;
  /** Effective value for a workspace without an override. */
  effective: boolean;
  /** Workspaces with an override. */
  overrides: { tenantId: TenantId; enabled: boolean; by: string; at: string }[];
  updatedBy?: string;
  updatedAt?: string;
}

interface Snapshot {
  loadedAt: number;
  global: Map<FeatureFlagKey, { enabled: boolean; by: string; at: string }>;
  /** `${tenantId}|${flag}` */
  tenant: Map<string, { enabled: boolean; by: string; at: string }>;
}

interface FlagRow {
  tenant_id: string;
  flag: string;
  enabled: boolean;
  updated_by: string;
  updated_at: Date | string;
}

const iso = (v: Date | string): string => (v instanceof Date ? v : new Date(v)).toISOString();

export class FeatureFlagError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'FeatureFlagError';
  }
}

export class PgFeatureFlags implements FeatureFlags {
  private readonly defaults: Record<FeatureFlagKey, boolean>;
  private readonly ttl: number;
  private readonly clock: Clock;
  private cache: Snapshot | null = null;
  private loading: Promise<Snapshot> | null = null;

  constructor(private readonly db: Db, private readonly o: PgFeatureFlagsOptions = {}) {
    this.defaults = { ...BUILT_IN_FLAG_DEFAULTS, ...o.defaults };
    this.ttl = o.cacheTtlMs ?? DEFAULT_FLAG_CACHE_TTL_MS;
    this.clock = o.clock ?? { now: () => new Date() };
    if (o.audit && !o.platformTenantId) throw new FeatureFlagError('platformTenantId is required with audit');
  }

  /** Drops the cached snapshot: the next read reloads from the database. */
  invalidate(): void {
    this.cache = null;
    this.loading = null;
  }

  defaultOf(flag: FeatureFlagKey): boolean {
    return this.defaults[flag];
  }

  async isEnabled(flag: FeatureFlagKey, tenantId?: TenantId): Promise<boolean> {
    return this.resolve(await this.snapshotRows(), flag, tenantId);
  }

  async snapshot(tenantId?: TenantId): Promise<Record<FeatureFlagKey, boolean>> {
    const s = await this.snapshotRows();
    const out = {} as Record<FeatureFlagKey, boolean>;
    for (const f of FEATURE_FLAGS) out[f] = this.resolve(s, f, tenantId);
    return out;
  }

  async setGlobal(flag: FeatureFlagKey, enabled: boolean, by: string): Promise<void> {
    this.check(flag, by);
    if (typeof enabled !== 'boolean') throw new FeatureFlagError('enabled must be a boolean');
    await this.write(GLOBAL, flag, enabled, by);
  }

  async setForTenant(flag: FeatureFlagKey, tenantId: TenantId, enabled: boolean | null, by: string): Promise<void> {
    this.check(flag, by);
    if (!tenantId || typeof tenantId !== 'string' || tenantId.length > 128) throw new FeatureFlagError('tenantId is required');
    if (enabled !== null && typeof enabled !== 'boolean') throw new FeatureFlagError('enabled must be a boolean or null');
    await this.write(tenantId, flag, enabled, by);
  }

  /** Every flag with its default, global value, effective value and the workspaces that override it (operator page). */
  async overview(): Promise<FeatureFlagOverview[]> {
    const s = await this.load(); // operators see the database as it is now, not a cached copy
    return FEATURE_FLAGS.map((flag) => {
      const g = s.global.get(flag);
      const overrides = [...s.tenant.entries()]
        .filter(([k]) => k.endsWith(`|${flag}`))
        .map(([k, v]) => ({ tenantId: k.slice(0, k.length - flag.length - 1) as TenantId, enabled: v.enabled, by: v.by, at: v.at }))
        .sort((a, b) => a.tenantId.localeCompare(b.tenantId));
      return {
        flag,
        default: this.defaults[flag],
        global: g ? g.enabled : null,
        effective: g ? g.enabled : this.defaults[flag],
        overrides,
        ...(g ? { updatedBy: g.by, updatedAt: g.at } : {}),
      };
    });
  }

  /** Change history, newest first. */
  async changes(opts: { flag?: FeatureFlagKey; tenantId?: TenantId; limit?: number } = {}): Promise<FeatureFlagChange[]> {
    const limit = Math.min(Math.max(opts.limit ?? 100, 1), 1000);
    const where: string[] = [];
    const params: unknown[] = [];
    if (opts.flag) { params.push(opts.flag); where.push(`flag = $${params.length}`); }
    if (opts.tenantId) { params.push(opts.tenantId); where.push(`tenant_id = $${params.length}`); }
    params.push(limit);
    const rows = await this.db.withPublic((sql) => sql.query<{ seq: string | number; tenant_id: string; flag: string; old_enabled: boolean | null; new_enabled: boolean | null; changed_by: string; changed_at: Date | string }>(
      `SELECT seq, tenant_id, flag, old_enabled, new_enabled, changed_by, changed_at FROM feature_flag_changes
       ${where.length ? `WHERE ${where.join(' AND ')}` : ''} ORDER BY seq DESC LIMIT $${params.length}`,
      params,
    ));
    return rows.rows.filter((r) => isFeatureFlagKey(r.flag)).map((r) => ({
      seq: Number(r.seq),
      flag: r.flag as FeatureFlagKey,
      ...(r.tenant_id ? { tenantId: r.tenant_id as TenantId } : {}),
      from: r.old_enabled,
      to: r.new_enabled,
      by: r.changed_by,
      at: iso(r.changed_at),
    }));
  }

  // ------------------------------------------------------------------ internals

  private check(flag: FeatureFlagKey, by: string): void {
    if (!isFeatureFlagKey(flag)) throw new FeatureFlagError(`unknown feature flag`);
    if (typeof by !== 'string' || !by.trim() || by.length > MAX_BY) throw new FeatureFlagError('by (actor ref) is required');
  }

  private resolve(s: Snapshot, flag: FeatureFlagKey, tenantId?: TenantId): boolean {
    if (tenantId) {
      const t = s.tenant.get(`${tenantId}|${flag}`);
      if (t) return t.enabled;
    }
    return s.global.get(flag)?.enabled ?? this.defaults[flag] ?? false;
  }

  private async snapshotRows(): Promise<Snapshot> {
    const now = this.clock.now().getTime();
    if (this.cache && this.ttl > 0 && now - this.cache.loadedAt < this.ttl) return this.cache;
    if (!this.loading) {
      const p = this.load().then((s) => {
        if (this.loading === p) {
          if (this.ttl > 0) this.cache = s;
          this.loading = null;
        }
        return s;
      }, (e: unknown) => {
        if (this.loading === p) this.loading = null;
        throw e;
      });
      this.loading = p;
    }
    return this.loading;
  }

  private async load(): Promise<Snapshot> {
    const rows = await this.db.withPublic((sql) => sql.query<FlagRow>(`SELECT tenant_id, flag, enabled, updated_by, updated_at FROM feature_flags`));
    const s: Snapshot = { loadedAt: this.clock.now().getTime(), global: new Map(), tenant: new Map() };
    for (const r of rows.rows) {
      if (!isFeatureFlagKey(r.flag)) continue; // a flag removed from contracts: ignored, kept for history
      const v = { enabled: r.enabled, by: r.updated_by, at: iso(r.updated_at) };
      if (r.tenant_id === GLOBAL) s.global.set(r.flag, v);
      else s.tenant.set(`${r.tenant_id}|${r.flag}`, v);
    }
    return s;
  }

  private async write(scope: string, flag: FeatureFlagKey, enabled: boolean | null, by: string): Promise<void> {
    const at = this.clock.now().toISOString();
    const changed = await this.db.withPublic(async (sql: Sql) => {
      const prev = await sql.query<{ enabled: boolean }>(`SELECT enabled FROM feature_flags WHERE tenant_id = $1 AND flag = $2 FOR UPDATE`, [scope, flag]);
      const from = prev.rows[0]?.enabled ?? null;
      if (from === enabled) return null; // no-op: nothing to record
      if (enabled === null) {
        await sql.query(`DELETE FROM feature_flags WHERE tenant_id = $1 AND flag = $2`, [scope, flag]);
      } else {
        await sql.query(
          `INSERT INTO feature_flags (tenant_id, flag, enabled, updated_by, updated_at) VALUES ($1, $2, $3, $4, $5)
           ON CONFLICT (tenant_id, flag) DO UPDATE SET enabled = EXCLUDED.enabled, updated_by = EXCLUDED.updated_by, updated_at = EXCLUDED.updated_at`,
          [scope, flag, enabled, by, at],
        );
      }
      await sql.query(
        `INSERT INTO feature_flag_changes (tenant_id, flag, old_enabled, new_enabled, changed_by, changed_at) VALUES ($1, $2, $3, $4, $5, $6)`,
        [scope, flag, from, enabled, by, at],
      );
      return { from };
    });
    this.invalidate();
    if (!changed) return;
    this.o.logger?.info('feature flag changed', { flag, scope: scope === GLOBAL ? 'global' : 'workspace', to: enabled });
    if (this.o.audit) {
      const tenantId = (scope === GLOBAL ? this.o.platformTenantId! : scope) as TenantId;
      await this.o.audit.append({
        tenantId,
        actor: { type: 'human', ref: by },
        action: scope === GLOBAL ? 'feature_flag.global_set' : 'feature_flag.workspace_set',
        subject: { type: 'feature-flag', id: flag },
        data: { flag, scope: scope === GLOBAL ? 'global' : 'workspace', from: changed.from, to: enabled, at },
      });
    }
  }
}
