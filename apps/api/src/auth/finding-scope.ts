/**
 * Assignment is separate from the decision. The router calls `scopeToAssignments` once per request,
 * after authentication, to complete the principal's finding scope:
 *
 * - every scope gets `assignments` (the triage store's current assignment per finding, bound to the request tenant),
 *   so filters and the list can match "assigned to";
 * - a team-scoped principal (workspace role member -> team-owner) gets the teams it is in on the People page
 *   (`team_members`) added to the teams from its token, and its own personal_refs id, so it sees and
 *   decides on its teams' findings and on findings assigned to it or to one of its teams.
 *
 * Tenant-wide principals are not given a personRef here (no personal_refs row is created on a read); routes that need
 * "me" for them call principal.actorRef().
 */
import type { TenantContext } from '@cvecatcher/contracts';
import type { ApiDeps } from '../deps.js';
import type { AssignmentLookup, FindingAssignee, Principal } from './principal.js';

export function assignmentLookup(deps: Pick<ApiDeps, 'triage'>, tenant: TenantContext): AssignmentLookup | undefined {
  const store = deps.triage;
  if (!store?.assignmentsFor) return undefined;
  return async (findings) => {
    const out = new Map<string, FindingAssignee>();
    if (!findings.length) return out;
    for (const [id, a] of await store.assignmentsFor!(tenant, findings)) {
      if (a.assignee.teamId !== undefined || a.assignee.userId !== undefined) out.set(id, a.assignee);
    }
    return out;
  };
}

export async function scopeToAssignments(deps: Pick<ApiDeps, 'triage' | 'teamMembers'>, tenant: TenantContext, p: Principal): Promise<Principal> {
  const lookup = assignmentLookup(deps, tenant);
  const scope = p.findingScope;
  if (scope.kind === 'tenant') return lookup ? { ...p, findingScope: { kind: 'tenant', assignments: lookup } } : p;
  if (p.anonymous || p.keyScope || !p.can('findings.read')) return p;
  let teams = [...p.teams];
  let me: string | undefined;
  if (deps.teamMembers) {
    me = await p.actorRef();
    teams = [...new Set([...teams, ...(await deps.teamMembers.teamsOf(tenant, me))])].sort();
  }
  if (lookup && me === undefined) me = await p.actorRef();
  const teamIds = [...new Set([...scope.teamIds, ...teams])].sort();
  return {
    ...p,
    teams,
    findingScope: { kind: 'teams', teamIds, ...(me !== undefined ? { personRef: me } : {}), ...(lookup ? { assignments: lookup } : {}) },
  };
}
