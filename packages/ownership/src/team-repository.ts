/**
 * Postgres team store (table `teams`, RLS per tenant) and ownership.yaml -> store sync.
 */
import { fileURLToPath } from 'node:url';
import { TenantIsolationError, type Team, type TeamChannels, type TeamRepository, type TenantContext } from '@cvecatcher/contracts';
import type { Db } from '@cvecatcher/platform-core';
import {
  CHANNEL_KEYS,
  DEFAULT_NOTIFY_THRESHOLD,
  FALLBACK_DEFAULT_TEAM_ID,
  teamFromConfig,
  undefinedTeamReferences,
  type OwnershipConfig,
} from './config.js';

/** Directory with this package's SQL migrations (pass to platform-core `migrate`). */
export const OWNERSHIP_MIGRATIONS_DIR = fileURLToPath(new URL('../migrations/', import.meta.url));

/** TeamRepository that can also record which team is the tenant's default. */
export interface DefaultTeamStore extends TeamRepository {
  setDefaultTeamId(ctx: TenantContext, teamId: string): Promise<void>;
}

interface TeamRow {
  tenant_id: string;
  id: string;
  name: string;
  channels: unknown;
  on_call_slack_group: string | null;
  notify_threshold: Team['notifyThreshold'];
  department: Team['department'] | null;
}

function cleanChannels(channels: TeamChannels): TeamChannels {
  const out: TeamChannels = {};
  for (const k of CHANNEL_KEYS) {
    const v = channels[k];
    if (typeof v === 'string' && v) out[k] = v;
  }
  return out;
}

function toTeam(r: TeamRow): Team {
  const channels = cleanChannels((typeof r.channels === 'string' ? JSON.parse(r.channels) : r.channels) as TeamChannels);
  return {
    id: r.id,
    tenantId: r.tenant_id,
    name: r.name,
    channels,
    notifyThreshold: r.notify_threshold,
    ...(r.on_call_slack_group !== null ? { onCallSlackGroup: r.on_call_slack_group } : {}),
    ...(r.department !== null ? { department: r.department } : {}),
  };
}

const COLS = 'tenant_id, id, name, channels, on_call_slack_group, notify_threshold, department';

export class PgTeamRepository implements DefaultTeamStore {
  constructor(private readonly db: Db, private readonly fallbackDefaultTeamId: string = FALLBACK_DEFAULT_TEAM_ID) {}

  async get(ctx: TenantContext, teamId: string): Promise<Team | null> {
    const { rows } = await this.db.withTenant(ctx.tenantId, (sql) =>
      sql.query<TeamRow>(`SELECT ${COLS} FROM teams WHERE id = $1`, [teamId]),
    );
    return rows[0] ? toTeam(rows[0]) : null;
  }

  async list(ctx: TenantContext): Promise<Team[]> {
    const { rows } = await this.db.withTenant(ctx.tenantId, (sql) => sql.query<TeamRow>(`SELECT ${COLS} FROM teams ORDER BY id`));
    return rows.map(toTeam);
  }

  async upsert(ctx: TenantContext, team: Team): Promise<void> {
    if (team.tenantId !== ctx.tenantId) throw new TenantIsolationError('team.tenantId does not match the tenant context');
    await this.db.withTenant(ctx.tenantId, (sql) =>
      sql.query(
        `INSERT INTO teams (tenant_id, id, name, channels, on_call_slack_group, notify_threshold, department)
         VALUES ($1, $2, $3, $4::jsonb, $5, $6, $7)
         ON CONFLICT (tenant_id, id) DO UPDATE SET
           name = EXCLUDED.name, channels = EXCLUDED.channels, on_call_slack_group = EXCLUDED.on_call_slack_group,
           notify_threshold = EXCLUDED.notify_threshold, department = EXCLUDED.department, updated_at = now()`,
        [
          ctx.tenantId,
          team.id,
          team.name,
          JSON.stringify(cleanChannels(team.channels)),
          team.onCallSlackGroup ?? null,
          team.notifyThreshold,
          team.department ?? null,
        ],
      ),
    );
  }

  /** Deletes a team (findings keep its id as their owner). False when there was no such team. */
  async remove(ctx: TenantContext, teamId: string): Promise<boolean> {
    const { rows } = await this.db.withTenant(ctx.tenantId, (sql) =>
      sql.query<{ id: string }>(`DELETE FROM teams WHERE id = $1 RETURNING id`, [teamId]),
    );
    return rows.length > 0;
  }

  /** The team flagged as default, else the fallback id ("security-triage"). Never throws for a missing default. */
  async defaultTeamId(ctx: TenantContext): Promise<string> {
    const { rows } = await this.db.withTenant(ctx.tenantId, (sql) =>
      sql.query<{ id: string }>(`SELECT id FROM teams WHERE is_default LIMIT 1`),
    );
    return rows[0]?.id ?? this.fallbackDefaultTeamId;
  }

  /** Marks an existing team as the tenant's default (and clears the previous one). */
  async setDefaultTeamId(ctx: TenantContext, teamId: string): Promise<void> {
    await this.db.withTenant(ctx.tenantId, async (sql) => {
      const { rows } = await sql.query<{ id: string }>(`SELECT id FROM teams WHERE id = $1`, [teamId]);
      if (!rows[0]) throw new Error(`setDefaultTeamId: team "${teamId}" does not exist`);
      await sql.query(`UPDATE teams SET is_default = false, updated_at = now() WHERE is_default AND id <> $1`, [teamId]);
      await sql.query(`UPDATE teams SET is_default = true, updated_at = now() WHERE id = $1 AND NOT is_default`, [teamId]);
    });
  }
}

export interface SyncTeamsResult {
  /** Teams written from the `teams:` section (sorted). */
  upserted: string[];
  /** Teams referenced by rules/default but not defined, created as bare placeholders (sorted). */
  placeholders: string[];
  defaultTeamId: string | null;
}

/**
 * Writes ownership.yaml's teams to the store. Idempotent and deterministic.
 * - Teams under `teams:` are upserted (config is the source of truth for them).
 * - Teams only referenced by a rule or `default` are created as placeholders if missing
 *   (no channels, so notifications cannot go anywhere until they are configured); existing ones are left alone.
 * - `default` (if set and the store supports it) becomes the tenant's default team.
 * Teams no longer in the config are kept: existing findings still reference them.
 */
export async function syncTeamsFromConfig(
  ctx: TenantContext,
  store: TeamRepository & Partial<Pick<DefaultTeamStore, 'setDefaultTeamId'>>,
  config: OwnershipConfig,
): Promise<SyncTeamsResult> {
  const upserted: string[] = [];
  for (const t of config.teams) {
    await store.upsert(ctx, teamFromConfig(ctx.tenantId, t));
    upserted.push(t.id);
  }
  const placeholders: string[] = [];
  for (const id of undefinedTeamReferences(config)) {
    if (await store.get(ctx, id)) continue;
    await store.upsert(ctx, { id, tenantId: ctx.tenantId, name: id, channels: {}, notifyThreshold: DEFAULT_NOTIFY_THRESHOLD });
    placeholders.push(id);
  }
  let defaultTeamId: string | null = null;
  if (config.default) {
    if (store.setDefaultTeamId) {
      await store.setDefaultTeamId(ctx, config.default);
    } else {
      ctx.logger.warn('ownership: team store cannot record a default team; ownership.yaml default not applied', { teamId: config.default });
    }
    defaultTeamId = config.default;
  }
  if (placeholders.length) ctx.logger.warn('ownership: teams referenced but not defined in ownership.yaml', { teamIds: placeholders });
  ctx.logger.info('ownership: teams synced from config', { upserted: upserted.length, placeholders: placeholders.length });
  return { upserted, placeholders, defaultTeamId };
}

/** Id and name of the team every hosted workspace starts with. */
export const WORKSPACE_DEFAULT_TEAM_ID = 'everyone';
export const WORKSPACE_DEFAULT_TEAM_NAME = 'Everyone';

/**
 * Makes sure the workspace has a usable default team; idempotent. If the current default (flagged, or the fallback id)
 * does not resolve to a team, creates "Everyone" with `email: 'members'` and marks it default. Recipients are the
 * workspace members resolved at send time (hosted: accountsTeamDirectory), so adding or removing a member needs no
 * team update. A team that already exists is never changed. Returns true when it created the team.
 */
export async function ensureDefaultTeam(ctx: TenantContext, store: TeamRepository): Promise<boolean> {
  if (await store.get(ctx, await store.defaultTeamId(ctx))) return false;
  const existing = await store.get(ctx, WORKSPACE_DEFAULT_TEAM_ID);
  if (!existing) {
    await store.upsert(ctx, {
      id: WORKSPACE_DEFAULT_TEAM_ID,
      tenantId: ctx.tenantId,
      name: WORKSPACE_DEFAULT_TEAM_NAME,
      channels: { email: 'members' },
      notifyThreshold: DEFAULT_NOTIFY_THRESHOLD,
    });
  }
  await store.setDefaultTeamId(ctx, WORKSPACE_DEFAULT_TEAM_ID);
  return !existing;
}
