/**
 * Who is in which team (hosted People page). Table `team_members` (migration
 * ownership_0200_team_members.sql, RLS per tenant). A person is a personal_refs id (`memberRef`), never an e-mail.
 *
 * Used by the API to widen a workspace member's finding scope to their teams, and by the People page to add and
 * remove people from teams. Deleting a team removes its memberships; removing a person from the workspace removes
 * theirs.
 */
import type { TenantContext } from '@cvecatcher/contracts';
import type { Db } from '@cvecatcher/platform-core';

export interface TeamMembership {
  teamId: string;
  memberRef: string;
  addedBy: string;
  addedAt: string;
}

export interface TeamMemberStore {
  /** Every membership of the workspace, ordered by team then member. */
  list(ctx: TenantContext): Promise<TeamMembership[]>;
  /** Team ids the person is in, sorted. */
  teamsOf(ctx: TenantContext, memberRef: string): Promise<string[]>;
  /** Adds the person to the team; false when they already were in it. */
  add(ctx: TenantContext, teamId: string, memberRef: string, by: string, at: string): Promise<boolean>;
  /** Removes the person from the team; false when they were not in it. */
  remove(ctx: TenantContext, teamId: string, memberRef: string): Promise<boolean>;
  /** Removes every membership of a team (the team is being deleted). Returns how many were removed. */
  removeTeam(ctx: TenantContext, teamId: string): Promise<number>;
  /** Removes the person from every team (they left the workspace). Returns how many were removed. */
  removeMember(ctx: TenantContext, memberRef: string): Promise<number>;
  /** When the person last opened "Assigned to me" (table assignment_seen); null = never. */
  assignmentsSeenAt(ctx: TenantContext, memberRef: string): Promise<string | null>;
  markAssignmentsSeen(ctx: TenantContext, memberRef: string, at: string): Promise<void>;
}

interface Row {
  team_id: string;
  member_ref: string;
  added_by: string;
  added_at: unknown;
}

const iso = (v: unknown): string => (v instanceof Date ? v.toISOString() : new Date(String(v)).toISOString());
const toMembership = (r: Row): TeamMembership => ({ teamId: r.team_id, memberRef: r.member_ref, addedBy: r.added_by, addedAt: iso(r.added_at) });

export class PgTeamMemberStore implements TeamMemberStore {
  constructor(private readonly db: Db) {}

  async list(ctx: TenantContext): Promise<TeamMembership[]> {
    const { rows } = await this.db.withTenant(ctx.tenantId, (sql) =>
      sql.query<Row>(`SELECT team_id, member_ref, added_by, added_at FROM team_members ORDER BY team_id, member_ref`),
    );
    return rows.map(toMembership);
  }

  async teamsOf(ctx: TenantContext, memberRef: string): Promise<string[]> {
    const { rows } = await this.db.withTenant(ctx.tenantId, (sql) =>
      sql.query<{ team_id: string }>(`SELECT team_id FROM team_members WHERE member_ref = $1 ORDER BY team_id`, [memberRef]),
    );
    return rows.map((r) => r.team_id);
  }

  async add(ctx: TenantContext, teamId: string, memberRef: string, by: string, at: string): Promise<boolean> {
    const { rows } = await this.db.withTenant(ctx.tenantId, (sql) =>
      sql.query<{ team_id: string }>(
        `INSERT INTO team_members (tenant_id, team_id, member_ref, added_by, added_at) VALUES ($1, $2, $3, $4, $5)
         ON CONFLICT (tenant_id, team_id, member_ref) DO NOTHING RETURNING team_id`,
        [ctx.tenantId, teamId, memberRef, by, at],
      ),
    );
    return rows.length > 0;
  }

  async remove(ctx: TenantContext, teamId: string, memberRef: string): Promise<boolean> {
    const { rows } = await this.db.withTenant(ctx.tenantId, (sql) =>
      sql.query<{ team_id: string }>(`DELETE FROM team_members WHERE team_id = $1 AND member_ref = $2 RETURNING team_id`, [teamId, memberRef]),
    );
    return rows.length > 0;
  }

  async removeTeam(ctx: TenantContext, teamId: string): Promise<number> {
    const { rows } = await this.db.withTenant(ctx.tenantId, (sql) =>
      sql.query<{ team_id: string }>(`DELETE FROM team_members WHERE team_id = $1 RETURNING team_id`, [teamId]),
    );
    return rows.length;
  }

  async removeMember(ctx: TenantContext, memberRef: string): Promise<number> {
    const { rows } = await this.db.withTenant(ctx.tenantId, (sql) =>
      sql.query<{ team_id: string }>(`DELETE FROM team_members WHERE member_ref = $1 RETURNING team_id`, [memberRef]),
    );
    return rows.length;
  }

  async assignmentsSeenAt(ctx: TenantContext, memberRef: string): Promise<string | null> {
    const { rows } = await this.db.withTenant(ctx.tenantId, (sql) =>
      sql.query<{ seen_at: unknown }>(`SELECT seen_at FROM assignment_seen WHERE member_ref = $1`, [memberRef]),
    );
    return rows[0] ? iso(rows[0].seen_at) : null;
  }

  async markAssignmentsSeen(ctx: TenantContext, memberRef: string, at: string): Promise<void> {
    await this.db.withTenant(ctx.tenantId, (sql) =>
      sql.query(
        `INSERT INTO assignment_seen (tenant_id, member_ref, seen_at) VALUES ($1, $2, $3)
         ON CONFLICT (tenant_id, member_ref) DO UPDATE SET seen_at = EXCLUDED.seen_at`,
        [ctx.tenantId, memberRef, at],
      ),
    );
  }
}

/** In-memory TeamMemberStore (tests, local mocks). Same semantics as PgTeamMemberStore. */
export class InMemoryTeamMemberStore implements TeamMemberStore {
  private readonly rows = new Map<string, TeamMembership & { tenantId: string }>();
  private readonly seen = new Map<string, string>();
  private key = (tenantId: string, teamId: string, ref: string) => `${tenantId}\u0000${teamId}\u0000${ref}`;
  private of(ctx: TenantContext) {
    return [...this.rows.values()].filter((r) => r.tenantId === ctx.tenantId);
  }

  async list(ctx: TenantContext): Promise<TeamMembership[]> {
    return this.of(ctx)
      .map(({ tenantId: _t, ...m }) => m)
      .sort((a, b) => (a.teamId < b.teamId ? -1 : a.teamId > b.teamId ? 1 : a.memberRef < b.memberRef ? -1 : a.memberRef > b.memberRef ? 1 : 0));
  }
  async teamsOf(ctx: TenantContext, memberRef: string): Promise<string[]> {
    return this.of(ctx).filter((r) => r.memberRef === memberRef).map((r) => r.teamId).sort();
  }
  async add(ctx: TenantContext, teamId: string, memberRef: string, by: string, at: string): Promise<boolean> {
    const k = this.key(ctx.tenantId, teamId, memberRef);
    if (this.rows.has(k)) return false;
    this.rows.set(k, { tenantId: ctx.tenantId, teamId, memberRef, addedBy: by, addedAt: at });
    return true;
  }
  async remove(ctx: TenantContext, teamId: string, memberRef: string): Promise<boolean> {
    return this.rows.delete(this.key(ctx.tenantId, teamId, memberRef));
  }
  async removeTeam(ctx: TenantContext, teamId: string): Promise<number> {
    let n = 0;
    for (const r of this.of(ctx)) if (r.teamId === teamId && this.rows.delete(this.key(ctx.tenantId, r.teamId, r.memberRef))) n++;
    return n;
  }
  async removeMember(ctx: TenantContext, memberRef: string): Promise<number> {
    let n = 0;
    for (const r of this.of(ctx)) if (r.memberRef === memberRef && this.rows.delete(this.key(ctx.tenantId, r.teamId, r.memberRef))) n++;
    return n;
  }
  async assignmentsSeenAt(ctx: TenantContext, memberRef: string): Promise<string | null> {
    return this.seen.get(`${ctx.tenantId}\u0000${memberRef}`) ?? null;
  }
  async markAssignmentsSeen(ctx: TenantContext, memberRef: string, at: string): Promise<void> {
    this.seen.set(`${ctx.tenantId}\u0000${memberRef}`, at);
  }
}
