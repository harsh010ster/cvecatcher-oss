import { applySuppressions, type SuppressionMode } from '@cvecatcher/platform-core';
import {
  canTransition,
  findingGroupKey,
  TERMINAL_STATES,
  workflowIds,
  type Finding,
  type FindingState,
  type PriorityTier,
  type VexJustification,
} from '@cvecatcher/contracts';
import { signals, type HumanVerdictSignal } from '@cvecatcher/contracts/temporal';
import type { SignalDefinition } from '@temporalio/common';
import { canActOnFinding, canSeeFinding, scopeView, type FindingAssignee } from '../auth/principal.js';
import { assignedParam, assignmentsOf, collectFindings, decodeCursor, encodeCursor, FINDING_STATES, pageFindings, PRIORITY_TIERS, type FindingFilter } from '../findings-query.js';
import { HttpError, intParam, listParam, oneOfParam, readJson, requireRecord } from '../http.js';
import type { RequestContext, Route } from '../router.js';
import { WorkflowNotRunningError } from '../temporal.js';
import { rowsOf } from './reports.js';

export const VEX_JUSTIFICATIONS: readonly VexJustification[] = [
  'component_not_present',
  'vulnerable_code_not_present',
  'vulnerable_code_not_in_execute_path',
  'vulnerable_code_cannot_be_controlled_by_adversary',
  'inline_mitigations_already_exist',
];
export const MAX_NOTE_CHARS = 2000;

/** API view of a finding: the stored finding plus the EU AI Act transparency label. */
export function findingView(f: Finding): Finding & { aiDerived: boolean } {
  return { ...f, aiDerived: f.verdict?.source === 'ai' || f.fix?.risk?.source === 'ai' || f.remediation?.aiAuthored === true };
}

/**
 * Every feature is on for everyone. The fix advice (`fix`) and the fix pull-request link
 * (`remediation`) are returned on every plan. Fix still gates the automatic pull request itself, in the worker.
 */
async function entitledView(_ctx: RequestContext): Promise<(f: Finding) => Finding & { aiDerived: boolean }> {
  return (f) => findingView(f);
}

async function filterFromQuery(ctx: RequestContext): Promise<FindingFilter> {
  const url = ctx.url;
  const assigned = await assignedParam(ctx, url.searchParams.get('assigned'));
  return {
    states: oneOfParam<FindingState>(listParam(url, 'state'), FINDING_STATES, 'state'),
    teamIds: listParam(url, 'team'),
    tiers: oneOfParam<PriorityTier>(listParam(url, 'priority'), PRIORITY_TIERS, 'priority'),
    ...(assigned ? { assigned } : {}),
  };
}

/** The finding plus its current assignment (null = nobody), as the list and detail routes return it. */
function withAssignment<F extends Finding>(f: F, asg: ReadonlyMap<string, FindingAssignee>): F & { assignment: FindingAssignee | null } {
  return { ...f, assignment: asg.get(f.id) ?? null };
}

/** Loads a finding the caller may see; out-of-scope findings are reported as missing (no existence oracle). */
export async function visibleFinding(ctx: RequestContext, id: string): Promise<Finding> {
  const f = await ctx.deps.findings.get(ctx.tenant, id);
  if (!f || !(await canSeeFinding(ctx.principal, f))) throw new HttpError(404, 'finding not found');
  return f;
}

async function actionableFinding(ctx: RequestContext, id: string): Promise<Finding> {
  const f = await visibleFinding(ctx, id);
  if (!(await canActOnFinding(ctx.principal, f))) throw new HttpError(403, 'only the owning team or a security-admin can act on this finding');
  return f;
}

async function signalLifecycle<A>(ctx: RequestContext, findingId: string, def: SignalDefinition<[A]>, arg: A) {
  const workflowId = workflowIds.lifecycle(findingId);
  try {
    await ctx.deps.workflows.signal(workflowId, def, arg);
  } catch (e) {
    if (e instanceof WorkflowNotRunningError) throw new HttpError(409, 'the finding lifecycle workflow is not running');
    throw e;
  }
  return workflowId;
}

export function countsOf(findings: readonly Finding[]) {
  const byState = Object.fromEntries(FINDING_STATES.map((s) => [s, 0])) as Record<FindingState, number>;
  const byPriority = Object.fromEntries(PRIORITY_TIERS.map((t) => [t, 0])) as Record<PriorityTier, number>;
  const byTeam: Record<string, number> = {};
  let kev = 0;
  for (const f of findings) {
    byState[f.state]++;
    byPriority[f.priority.tier]++;
    byTeam[f.owner.teamId] = (byTeam[f.owner.teamId] ?? 0) + 1;
    if (f.priority.factors.kev) kev++;
  }
  const teams = Object.keys(byTeam).sort();
  return { total: findings.length, byState, byPriority, byTeam: Object.fromEntries(teams.map((t) => [t, byTeam[t]!])), kev };
}

/**
 * Wave 14: triage on the findings list (WP-94 read helper). `?suppressed=` takes the helper's modes (flag, exclude,
 * only) and the web app's names (include = flag, hide = exclude). List default: flag (suppressed findings carry
 * `suppression`); counts default: exclude (the numbers are the actionable ones). No triage store: unchanged.
 */
function suppressionMode(url: URL, fallback: SuppressionMode): SuppressionMode {
  const raw = url.searchParams.get('suppressed');
  if (raw === null || raw === '') return fallback;
  const mode = ({ flag: 'flag', include: 'flag', exclude: 'exclude', hide: 'exclude', only: 'only' } as const)[raw as 'flag'];
  if (!mode) throw new HttpError(400, 'suppressed must be one of flag, exclude, only (or include, hide)');
  return mode;
}

async function withTriage(ctx: RequestContext, findings: Finding[], fallback: SuppressionMode): Promise<Finding[]> {
  const mode = suppressionMode(ctx.url, fallback);
  if (!ctx.deps.triage) return findings;
  return applySuppressions(ctx.deps.triage, ctx.tenant, findings, ctx.now(), mode);
}

/** One file of a Findings row: the finding of the same advisory and package version in another manifest of the repo. */
export interface FindingFile { findingId: string; manifestPath: string | null; state: FindingState }

/**
 * The Findings list shows one row per advisory + package version + repository; the finding page
 * lists the row's files (every finding the caller may see with the same contracts findingGroupKey), this one included.
 */
export async function filesOf(ctx: RequestContext, f: Finding): Promise<FindingFile[]> {
  const key = findingGroupKey(f);
  const out: FindingFile[] = [];
  const all = await collectFindings(ctx.deps.findings, ctx.tenant, ctx.principal.findingScope);
  for (const x of all) if (x.id === f.id || findingGroupKey(x) === key) out.push({ findingId: x.id, manifestPath: x.asset.location.manifestPath ?? null, state: x.state });
  if (!out.some((x) => x.findingId === f.id)) out.push({ findingId: f.id, manifestPath: f.asset.location.manifestPath ?? null, state: f.state });
  return out.sort((a, b) => ((a.manifestPath ?? '') < (b.manifestPath ?? '') ? -1 : (a.manifestPath ?? '') > (b.manifestPath ?? '') ? 1 : a.findingId < b.findingId ? -1 : 1));
}

export const findingRoutes: Route[] = [
  {
    method: 'GET',
    path: '/v1/findings',
    permission: 'findings.read',
    async handler(ctx) {
      const limit = intParam(ctx.url, 'limit', 50, 1, 500);
      const rawCursor = ctx.url.searchParams.get('cursor');
      const after = rawCursor ? decodeCursor(rawCursor) : undefined;
      if (after === null) throw new HttpError(400, 'invalid cursor');
      const page = await pageFindings(ctx.deps.findings, ctx.tenant, ctx.principal.findingScope, await filterFromQuery(ctx), { limit, ...(after ? { after } : {}) });
      // A filtered page may hold fewer than `limit` items while nextCursor is set: clients page on the cursor.
      const items = await withTriage(ctx, page.items, 'flag');
      const view = await entitledView(ctx);
      const asg = await assignmentsOf(ctx.principal.findingScope, items);
      return { json: { items: items.map((f) => withAssignment(view(f), asg)), nextCursor: page.nextAfter ? encodeCursor(page.nextAfter) : null, scope: scopeView(ctx.principal) } };
    },
  },
  {
    method: 'GET',
    path: '/v1/findings/counts',
    permission: 'findings.read',
    async handler(ctx) {
      const all = await withTriage(ctx, await collectFindings(ctx.deps.findings, ctx.tenant, ctx.principal.findingScope, await filterFromQuery(ctx)), 'exclude');
      // Counts are Findings rows (advisory + package version + repo), not one per file.
      return { json: { ...countsOf(rowsOf(all)), scope: scopeView(ctx.principal) } };
    },
  },
  {
    method: 'GET',
    path: '/v1/findings/:id',
    permission: 'findings.read',
    async handler(ctx) {
      const [f] = await withTriage(ctx, [await visibleFinding(ctx, ctx.params['id']!)], 'flag');
      const asg = await assignmentsOf(ctx.principal.findingScope, [f!]);
      return { json: { ...withAssignment((await entitledView(ctx))(f!), asg), files: await filesOf(ctx, f!) } };
    },
  },
  {
    method: 'POST',
    path: '/v1/findings/:id/verdict',
    permission: 'findings.write',
    async handler(ctx) {
      const body = requireRecord(await readJson(ctx.req, ctx.deps.maxBodyBytes));
      const verdict = body['verdict'];
      if (verdict !== 'affected' && verdict !== 'not_affected') throw new HttpError(400, 'verdict must be "affected" or "not_affected"');
      const justification = body['justification'];
      if (justification !== undefined && !VEX_JUSTIFICATIONS.includes(justification as VexJustification)) {
        throw new HttpError(400, `justification must be one of ${VEX_JUSTIFICATIONS.join(', ')}`);
      }
      if (justification !== undefined && verdict !== 'not_affected') throw new HttpError(400, 'justification only applies to not_affected');
      const note = body['note'];
      if (note !== undefined && (typeof note !== 'string' || note.length > MAX_NOTE_CHARS)) throw new HttpError(400, `note must be a string of at most ${MAX_NOTE_CHARS} characters`);
      if (verdict === 'not_affected' && justification === undefined && !note) {
        throw new HttpError(400, 'not_affected needs a justification or a note (OpenVEX requires one of them)');
      }
      const f = await actionableFinding(ctx, ctx.params['id']!);
      const to: FindingState = verdict === 'affected' ? 'AFFECTED' : 'NOT_AFFECTED';
      if (!canTransition(f.state, to)) throw new HttpError(409, 'invalid state transition', { from: f.state, to });
      const actorRef = await ctx.principal.actorRef();
      const signal: HumanVerdictSignal = {
        verdict,
        actorRef,
        ...(justification !== undefined ? { justification: justification as VexJustification } : {}),
        ...(typeof note === 'string' && note ? { note } : {}),
      };
      const workflowId = await signalLifecycle(ctx, f.id, signals.humanVerdict, signal);
      // The note is free text and may contain personal data: the audit trail records only that one was given.
      await ctx.audit('finding.verdict.requested', { type: 'finding', id: f.id }, { verdict, justification: justification ?? null, fromState: f.state, hasNote: !!note });
      return { status: 202, json: { accepted: true, findingId: f.id, workflowId, verdict } };
    },
  },
  {
    method: 'POST',
    path: '/v1/findings/:id/assign',
    permission: 'findings.write',
    async handler(ctx) {
      // Self-assignment only ("Take it"): assigning someone else would need their identity, which the API never accepts.
      const f = await actionableFinding(ctx, ctx.params['id']!);
      if (TERMINAL_STATES.includes(f.state)) throw new HttpError(409, 'finding is closed', { state: f.state });
      const actorRef = await ctx.principal.actorRef();
      const workflowId = await signalLifecycle(ctx, f.id, signals.assign, { actorRef });
      await ctx.audit('finding.assign.requested', { type: 'finding', id: f.id }, { state: f.state });
      return { status: 202, json: { accepted: true, findingId: f.id, workflowId, assigneeRef: actorRef } };
    },
  },
];
