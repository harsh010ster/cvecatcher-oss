/**
 * Filtered, scoped finding queries on top of FindingRepository.listByState (keyset pages ordered by id).
 * TODO(contract-change): FindingRepository has no team/priority filters or filtered counts; we page through
 * listByState and filter in memory. A `query(ctx, { states, teamIds, tiers }, page)` on the repository would let
 * Postgres use the (tenant_id, team_id, state) index instead.
 */
import type { Finding, FindingRepository, FindingState, PriorityTier, TenantContext } from '@cvecatcher/contracts';
import { assignedToPrincipal, type FindingAssignee, type FindingScope } from './auth/principal.js';
import { HttpError } from './http.js';
import type { RequestContext } from './router.js';

export const FINDING_STATES: readonly FindingState[] = ['NEW', 'NEEDS_HUMAN', 'AFFECTED', 'FIX_AVAILABLE', 'PR_OPEN', 'AWAITING_REVIEW', 'AUTO_MERGED', 'NOT_AFFECTED', 'FIXED'];
export const PRIORITY_TIERS: readonly PriorityTier[] = ['critical', 'high', 'medium', 'low'];
const SCAN_PAGE = 500;

/** "Assigned to" filter: nobody, a team, or a person (personal_refs id; "me" is resolved by the route). */
export type AssignedFilter =
  | { kind: 'none' }
  | { kind: 'team'; teamId: string }
  | { kind: 'user'; userId: string }
  /** "Me and my teams": assigned to the person, or to any team they are in (also when a teammate holds it). */
  | { kind: 'mine'; userId: string; teamIds: readonly string[] };

export interface FindingFilter {
  states?: readonly FindingState[];
  /** Owning team OR assigned team (a finding handed to a team shows under that team too). */
  teamIds?: readonly string[];
  tiers?: readonly PriorityTier[];
  assigned?: AssignedFilter;
}

/** Narrows the requested team filter to what the caller may see; null = nothing visible. */
export function effectiveTeams(scope: FindingScope, requested: readonly string[] = []): readonly string[] | undefined | null {
  if (scope.kind === 'tenant') return requested.length ? requested : undefined;
  const allowed = requested.length ? requested.filter((t) => scope.teamIds.includes(t)) : scope.teamIds;
  return allowed.length ? allowed : null;
}

export function matchesAssigned(a: FindingAssignee | undefined, q: AssignedFilter | undefined): boolean {
  if (!q) return true;
  if (q.kind === 'none') return !a;
  if (q.kind === 'team') return a?.teamId === q.teamId;
  if (q.kind === 'mine') return !!a && (a.userId === q.userId || (a.teamId !== undefined && q.teamIds.includes(a.teamId)));
  return a?.userId === q.userId;
}

function visible(scope: FindingScope, f: Finding, a: FindingAssignee | undefined): boolean {
  if (scope.kind === 'tenant' || scope.teamIds.includes(f.owner.teamId)) return true;
  return assignedToPrincipal(scope, scope.teamIds, a);
}

function matches(f: Finding, a: FindingAssignee | undefined, filter: FindingFilter): boolean {
  const teams = filter.teamIds?.length ? filter.teamIds : undefined;
  const tiers = filter.tiers?.length ? filter.tiers : undefined;
  return (
    (!teams || teams.includes(f.owner.teamId) || (a?.teamId !== undefined && teams.includes(a.teamId))) &&
    (!tiers || tiers.includes(f.priority.tier)) &&
    matchesAssigned(a, filter.assigned)
  );
}

/** Current assignments of `findings` (empty without a triage store). */
export async function assignmentsOf(scope: FindingScope, findings: readonly Finding[]): Promise<ReadonlyMap<string, FindingAssignee>> {
  return scope.assignments && findings.length ? scope.assignments(findings) : new Map();
}

/** Calls `visit` for every matching, visible finding in id order. Stop early by returning false. */
export async function scanFindings(
  repo: FindingRepository,
  ctx: TenantContext,
  scope: FindingScope,
  filter: FindingFilter,
  visit: (f: Finding) => boolean | void,
  startAfter?: string,
): Promise<void> {
  // Without assignments a team-scoped caller sees only its teams' findings: nothing to read when it has none.
  if (scope.kind === 'teams' && !scope.assignments && !scope.teamIds.length) return;
  if (filter.assigned && !scope.assignments && filter.assigned.kind !== 'none') return;
  const needAssignments = !!scope.assignments && (scope.kind === 'teams' || !!filter.assigned || !!filter.teamIds?.length);
  const states = filter.states?.length ? [...filter.states] : [...FINDING_STATES];
  let cursor = startAfter;
  for (;;) {
    const page = await repo.listByState(ctx, states, { limit: SCAN_PAGE, ...(cursor !== undefined ? { cursor } : {}) });
    const asg = needAssignments ? await assignmentsOf(scope, page.items) : new Map<string, FindingAssignee>();
    for (const f of page.items) {
      const a = asg.get(f.id);
      if (visible(scope, f, a) && matches(f, a, filter) && visit(f) === false) return;
    }
    if (!page.cursor) return;
    cursor = page.cursor;
  }
}

export async function pageFindings(
  repo: FindingRepository,
  ctx: TenantContext,
  scope: FindingScope,
  filter: FindingFilter,
  page: { limit: number; after?: string },
): Promise<{ items: Finding[]; nextAfter: string | null }> {
  const items: Finding[] = [];
  await scanFindings(repo, ctx, scope, filter, (f) => items.push(f) <= page.limit, page.after);
  const more = items.length > page.limit;
  const out = items.slice(0, page.limit);
  return { items: out, nextAfter: more ? out.at(-1)!.id : null };
}

export async function collectFindings(repo: FindingRepository, ctx: TenantContext, scope: FindingScope, filter: FindingFilter = {}): Promise<Finding[]> {
  const out: Finding[] = [];
  await scanFindings(repo, ctx, scope, filter, (f) => {
    out.push(f);
  });
  return out;
}

export function encodeCursor(id: string): string {
  return Buffer.from(id, 'utf8').toString('base64url');
}
export function decodeCursor(c: string): string | null {
  if (!/^[A-Za-z0-9_-]{1,2048}$/.test(c)) return null;
  const id = Buffer.from(c, 'base64url').toString('utf8');
  return id.length ? id : null;
}

const ASSIGNED_ID = /^[A-Za-z0-9][A-Za-z0-9._:|-]{0,127}$/;

/** The caller's personal_refs id (the id assignments and teams store). */
export async function myRef(ctx: RequestContext): Promise<string> {
  const s = ctx.principal.findingScope;
  return s.kind === 'teams' && s.personRef ? s.personRef : ctx.principal.actorRef();
}

/** "Me and my teams": the caller and every team they are in (token teams and People-page teams). */
export async function mineFilter(ctx: RequestContext): Promise<Extract<AssignedFilter, { kind: 'mine' }>> {
  const me = await myRef(ctx);
  const teams = new Set(ctx.principal.teams);
  if (ctx.deps.teamMembers) for (const t of await ctx.deps.teamMembers.teamsOf(ctx.tenant, me)) teams.add(t);
  return { kind: 'mine', userId: me, teamIds: [...teams].sort() };
}

/**
 * `?assigned=`: `me`, `mine` (me and my teams), `none`, `team:<teamId>` or `user:<personal ref id>`.
 * "me" is the caller's personal_refs id (the same id assignments store).
 */
export async function assignedParam(ctx: RequestContext, raw: string | null): Promise<AssignedFilter | undefined> {
  if (raw === null || raw === '') return undefined;
  if (raw === 'none') return { kind: 'none' };
  if (raw === 'me') return { kind: 'user', userId: await myRef(ctx) };
  if (raw === 'mine') return mineFilter(ctx);
  const m = /^(team|user):(.+)$/.exec(raw);
  if (!m || !ASSIGNED_ID.test(m[2]!)) throw new HttpError(400, 'assigned must be me, mine, none, team:<id> or user:<id>');
  return m[1] === 'team' ? { kind: 'team', teamId: m[2]! } : { kind: 'user', userId: m[2]! };
}
