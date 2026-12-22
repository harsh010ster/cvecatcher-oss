/**
 * "Assigned to me" in the menu, with an in-app count (no e-mail, no notification centre).
 *
 *   GET  /v1/assignments/new    { count, seenAt }  Findings rows assigned to me or one of my teams after I last opened
 *                                                  "Assigned to me" (all current ones when never opened), open findings
 *                                                  only, not counting assignments I made myself
 *   POST /v1/assignments/seen   { seenAt }         I opened "Assigned to me": the count starts again from now
 *
 * The time is stored per person (personal_refs id) in ownership's assignment_seen table (TeamMemberStore). Without a
 * triage store or team membership store the count is 0 and "seen" is a no-op (still audited).
 */
import { collectFindings, matchesAssigned, mineFilter } from '../findings-query.js';
import type { Route } from '../router.js';
import { isOpenFinding, rowsOf } from './reports.js';

export const assignmentRoutes: Route[] = [
  {
    method: 'GET',
    path: '/v1/assignments/new',
    permission: 'findings.read',
    async handler(ctx) {
      const triage = ctx.deps.triage;
      const store = ctx.deps.teamMembers;
      if (!triage?.assignmentsFor || !store) return { json: { count: 0, seenAt: null } };
      const mine = await mineFilter(ctx);
      const seenAt = await store.assignmentsSeenAt(ctx.tenant, mine.userId);
      const open = (await collectFindings(ctx.deps.findings, ctx.tenant, ctx.principal.findingScope, { assigned: mine })).filter(isOpenFinding);
      const asg = open.length ? await triage.assignmentsFor(ctx.tenant, open) : new Map();
      const fresh = open.filter((f) => {
        const a = asg.get(f.id);
        return !!a && matchesAssigned(a.assignee, mine) && a.by !== mine.userId && (seenAt === null || a.at > seenAt);
      });
      return { json: { count: rowsOf(fresh).length, seenAt } };
    },
  },
  {
    method: 'POST',
    path: '/v1/assignments/seen',
    permission: 'findings.read',
    async handler(ctx) {
      const me = (await mineFilter(ctx)).userId;
      const seenAt = ctx.now();
      await ctx.deps.teamMembers?.markAssignmentsSeen(ctx.tenant, me, seenAt);
      await ctx.audit('assignments.seen', { type: 'person', id: me });
      return { json: { seenAt } };
    },
  },
];
