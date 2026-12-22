/**
 * WP-94 triage API: mark a finding not affected (VEX justification), snooze it, accept the risk until a review date,
 * assign it, and read its history. Built for the Wave 14 web app: JSON in/out, typed bodies, paginated history and
 * stable error codes in `details.code`.
 *
 *   POST   /v1/findings/:id/suppress     {kind, until?, justification?, reason}
 *   DELETE /v1/findings/:id/suppress
 *   POST   /v1/findings/:id/assignment   {teamId?: string|null, userId?: string|null}   (both absent/null = unassign)
 *   GET    /v1/findings/:id/history      ?limit=1..500&cursor=
 *   POST   /v1/triage/suppress           {ids: string[1..500], kind, until?, justification?, reason}
 *   POST   /v1/triage/unsuppress         {ids}
 *   POST   /v1/triage/assign             {ids, teamId?, userId?}
 *
 * `/assignment` and `/v1/triage/*` (not `/assign`, `/v1/findings/bulk/...`) because POST /v1/findings/:id/assign is the
 * existing self-assign signal route and `/v1/findings/bulk/x` would be captured by `/v1/findings/:id/x`.
 *
 * Integrator: register `triageRoutes` in router/server and add `triage?: TriageApiStore` (PgTriageStore) to ApiDeps;
 * or use `createTriageRoutes(store)` without touching ApiDeps.
 */
import { FindingNotFoundError, InvalidTransitionError, type Finding, type Suppression, type TriageStore, type TenantContext } from '@cvecatcher/contracts';
import { canActOnFinding, canActOnTeam } from '../auth/principal.js';
import { HttpError, intParam, isoParam, readJson, requireRecord } from '../http.js';
import type { Reply, RequestContext, Route } from '../router.js';
import { visibleFinding } from './findings.js';

export const TRIAGE_BULK_MAX = 500;
export const TRIAGE_MAX_REASON_CHARS = 2000;
const MAX_ID_CHARS = 512;
const USER_ID = /^[A-Za-z0-9][A-Za-z0-9._:|-]{0,127}$/;

export const SUPPRESSION_KINDS: readonly Suppression['kind'][] = ['snooze', 'accepted-risk', 'not-affected'];
export const SUPPRESSION_JUSTIFICATIONS: readonly NonNullable<Suppression['justification']>[] = [
  'component_not_present',
  'vulnerable_code_not_present',
  'vulnerable_code_not_in_execute_path',
  'vulnerable_code_cannot_be_controlled_by_adversary',
  'inline_mitigations_already_exist',
];

/** Stable machine-readable error codes (`details.code`) the web app can switch on. */
export type TriageErrorCode =
  | 'invalid_body'
  | 'invalid_kind'
  | 'invalid_until'
  | 'invalid_justification'
  | 'invalid_reason'
  | 'invalid_assignee'
  | 'invalid_ids'
  | 'bulk_limit'
  | 'invalid_cursor'
  | 'unknown_team'
  | 'unknown_user'
  | 'not_found'
  | 'forbidden_scope'
  | 'forbidden_team'
  | 'invalid_transition'
  | 'not_suppressed'
  | 'triage_not_configured'
  | 'internal';

function fail(status: number, code: TriageErrorCode, message: string, extra: Record<string, unknown> = {}): never {
  throw new HttpError(status, message, { code, ...extra });
}

export interface TriageAssignee { teamId?: string; userId?: string }

/** A history entry as the store returns it (PgTriageStore's TriageEvent): `type` is suppressed | unsuppressed | expired | assigned. */
export type TriageHistoryEvent = { id: string; type: string; at: string } & Record<string, unknown>;

/** What the routes need: the contract TriageStore plus history (and, optionally, current assignments). PgTriageStore fits. */
export interface TriageApiStore extends TriageStore {
  history(ctx: TenantContext, findingId: string, now: string): Promise<readonly TriageHistoryEvent[]>;
  assignmentsFor?(ctx: TenantContext, findings: readonly Finding[]): Promise<Map<string, { assignee: TriageAssignee; by: string; at: string }>>;
}

/** The ApiDeps field the integrator adds (deps.ts is integrator-owned). */
export interface TriageDeps { triage?: TriageApiStore }

type StoreOf = (ctx: RequestContext) => TriageApiStore;

const fromDeps: StoreOf = (ctx) => {
  const store = (ctx.deps as unknown as TriageDeps).triage;
  if (!store) fail(503, 'triage_not_configured', 'triage is not configured');
  return store;
};

// ---------------------------------------------------------------- body parsing

function onlyKeys(b: Record<string, unknown>, allowed: readonly string[]): void {
  const unknown = Object.keys(b).filter((k) => !allowed.includes(k));
  if (unknown.length) fail(400, 'invalid_body', `unknown fields: ${unknown.sort().join(', ')}`);
}

interface SuppressInput { kind: Suppression['kind']; until?: string; justification?: Suppression['justification']; reason: string }

function parseSuppress(b: Record<string, unknown>, now: string): SuppressInput {
  const kind = b['kind'];
  if (!SUPPRESSION_KINDS.includes(kind as Suppression['kind'])) fail(400, 'invalid_kind', `kind must be one of ${SUPPRESSION_KINDS.join(', ')}`);
  const reason = b['reason'];
  if (typeof reason !== 'string' || !reason.trim() || reason.length > TRIAGE_MAX_REASON_CHARS) {
    fail(400, 'invalid_reason', `reason must be a non-empty string of at most ${TRIAGE_MAX_REASON_CHARS} characters`);
  }
  const out: SuppressInput = { kind: kind as Suppression['kind'], reason: reason.trim() };
  const justification = b['justification'];
  const until = b['until'];
  if (out.kind === 'not-affected') {
    if (!SUPPRESSION_JUSTIFICATIONS.includes(justification as NonNullable<Suppression['justification']>)) {
      fail(400, 'invalid_justification', `not-affected needs a justification: one of ${SUPPRESSION_JUSTIFICATIONS.join(', ')}`);
    }
    if (until !== undefined && until !== null) fail(400, 'invalid_until', 'not-affected does not take until');
    out.justification = justification as Suppression['justification'];
    return out;
  }
  if (justification !== undefined && justification !== null) fail(400, 'invalid_justification', 'justification only applies to not-affected');
  let u: string;
  try {
    u = isoParam(until, 'until');
  } catch {
    fail(400, 'invalid_until', `${out.kind} needs until (an ISO-8601 timestamp)`);
  }
  if (Date.parse(u) <= Date.parse(now)) fail(400, 'invalid_until', 'until must be in the future');
  out.until = u;
  return out;
}

function parseAssignee(b: Record<string, unknown>): TriageAssignee {
  const out: TriageAssignee = {};
  const teamId = b['teamId'];
  const userId = b['userId'];
  if (teamId !== undefined && teamId !== null) {
    if (typeof teamId !== 'string' || !teamId || teamId.length > 64) fail(400, 'invalid_assignee', 'teamId must be a team id');
    out.teamId = teamId;
  }
  if (userId !== undefined && userId !== null) {
    // A personal_refs id (never an email or a name: the API does not accept personal data for assignment).
    if (typeof userId !== 'string' || !USER_ID.test(userId)) fail(400, 'invalid_assignee', 'userId must be a personal ref id (not an email address)');
    out.userId = userId;
  }
  return out;
}

function parseIds(b: Record<string, unknown>): string[] {
  const ids = b['ids'];
  if (!Array.isArray(ids) || ids.length === 0) fail(400, 'invalid_ids', 'ids must be a non-empty array of finding ids');
  if (ids.length > TRIAGE_BULK_MAX) fail(400, 'bulk_limit', `at most ${TRIAGE_BULK_MAX} ids per request`, { max: TRIAGE_BULK_MAX, got: ids.length });
  for (const id of ids) if (typeof id !== 'string' || !id || id.length > MAX_ID_CHARS) fail(400, 'invalid_ids', 'ids must be non-empty strings');
  return [...new Set(ids as string[])];
}

// ---------------------------------------------------------------- per-finding operations

/** Loads a finding the caller may act on: invisible = 404 (no existence oracle), visible but another team's = 403. */
async function actionable(ctx: RequestContext, id: string): Promise<Finding> {
  let f: Finding;
  try {
    f = await visibleFinding(ctx, id);
  } catch (e) {
    if (e instanceof HttpError && e.status === 404) fail(404, 'not_found', 'finding not found');
    throw e;
  }
  if (!(await canActOnFinding(ctx.principal, f))) fail(403, 'forbidden_scope', 'only the owning or assigned team, the assigned person or a security-admin can triage this finding');
  return f;
}

/** Store errors -> HTTP errors with stable codes. */
function translate(e: unknown): never {
  if (e instanceof HttpError) throw e;
  if (e instanceof FindingNotFoundError) fail(404, 'not_found', 'finding not found');
  if (e instanceof InvalidTransitionError) fail(409, 'invalid_transition', 'invalid state transition', { from: e.from, to: e.to });
  if (e instanceof Error && e.name === 'TriageValidationError') {
    const code = (e as Error & { code?: string }).code;
    const known: TriageErrorCode[] = ['invalid_kind', 'invalid_until', 'invalid_justification', 'invalid_reason', 'invalid_assignee'];
    fail(400, known.includes(code as TriageErrorCode) ? (code as TriageErrorCode) : 'invalid_body', e.message);
  }
  throw e;
}

async function stateOf(ctx: RequestContext, id: string): Promise<Finding['state'] | null> {
  return (await ctx.deps.findings.get(ctx.tenant, id))?.state ?? null;
}

async function doSuppress(ctx: RequestContext, store: TriageApiStore, id: string, input: SuppressInput, bulk: boolean) {
  const f = await actionable(ctx, id);
  const s: Suppression = { ...input, by: await ctx.principal.actorRef(), at: ctx.now() };
  try {
    await store.suppress(ctx.tenant, f.id, s);
  } catch (e) {
    translate(e);
  }
  const state = await stateOf(ctx, f.id);
  // The reason is free text (may hold personal data): the audit trail records only that one was given.
  await ctx.audit('finding.suppressed', { type: 'finding', id: f.id }, {
    kind: s.kind, until: s.until ?? null, justification: s.justification ?? null, hasReason: true, fromState: f.state, toState: state, bulk,
  });
  return { findingId: f.id, suppression: s, state };
}

async function doUnsuppress(ctx: RequestContext, store: TriageApiStore, id: string, bulk: boolean) {
  const f = await actionable(ctx, id);
  const active = (await store.suppressions(ctx.tenant, [f.id], ctx.now())).get(f.id);
  // A not-affected decision covers every file of a Findings row (same advisory and package version): once it was
  // ended through another file, a finding it still holds closed is re-opened by the store, not refused.
  const closedByTriage = f.state === 'NOT_AFFECTED' && f.verdict?.analyzer === 'triage';
  if (!active && !closedByTriage) fail(404, 'not_suppressed', 'finding has no active suppression');
  try {
    await store.unsuppress(ctx.tenant, f.id, await ctx.principal.actorRef(), ctx.now());
  } catch (e) {
    translate(e);
  }
  const state = await stateOf(ctx, f.id);
  const kind = active?.kind ?? 'not-affected';
  await ctx.audit('finding.unsuppressed', { type: 'finding', id: f.id }, { kind, fromState: f.state, toState: state, bulk });
  return { findingId: f.id, unsuppressed: kind, state };
}

async function checkAssignee(ctx: RequestContext, a: TriageAssignee): Promise<void> {
  if (a.userId !== undefined && !(await ctx.deps.personalRefs.get(ctx.tenant.tenantId, a.userId))) fail(400, 'unknown_user', 'user not found');
  // Hosted: a person must be a member of the workspace now (deps.people lists them by personal ref id).
  if (a.userId !== undefined && ctx.deps.people && !(await ctx.deps.people.names(ctx.tenant)).has(a.userId)) fail(400, 'unknown_user', 'user not found');
  if (a.teamId === undefined) return;
  if (!(await ctx.deps.teams.get(ctx.tenant, a.teamId))) fail(400, 'unknown_team', 'team not found', { teamId: a.teamId });
  // Team-owners hand findings only to teams they own; security-admins to any team.
  if (!canActOnTeam(ctx.principal, a.teamId)) fail(403, 'forbidden_team', 'you can only assign to a team you own');
}

async function doAssign(ctx: RequestContext, store: TriageApiStore, id: string, a: TriageAssignee, bulk: boolean) {
  const f = await actionable(ctx, id);
  try {
    await store.assign(ctx.tenant, f.id, a, await ctx.principal.actorRef(), ctx.now());
  } catch (e) {
    translate(e);
  }
  await ctx.audit('finding.assigned', { type: 'finding', id: f.id }, { teamId: a.teamId ?? null, userId: a.userId ?? null, cleared: !a.teamId && !a.userId, bulk });
  return { findingId: f.id, assignee: a };
}

// ---------------------------------------------------------------- bulk

export type BulkItemResult<T> = ({ id: string; ok: true } & T) | { id: string; ok: false; status: number; code: TriageErrorCode; error: string };

/**
 * Runs `op` per id, sequentially (bounded DB load, deterministic audit order). One bad id never fails the batch:
 * each result says ok or carries the HTTP status and code it would have had alone. A summary audit event is always
 * written, so a batch where every item failed is still on the record.
 */
async function bulk<T extends object>(ctx: RequestContext, op: string, ids: string[], fn: (id: string) => Promise<T>): Promise<Reply> {
  const results: BulkItemResult<T>[] = [];
  for (const id of ids) {
    try {
      results.push({ id, ok: true, ...(await fn(id)) });
    } catch (e) {
      if (e instanceof HttpError) {
        const d = e.details as { code?: TriageErrorCode } | undefined;
        results.push({ id, ok: false, status: e.status, code: d?.code ?? 'internal', error: e.message });
      } else {
        ctx.logger.error('triage bulk item failed', { op, error: e instanceof Error ? e.name : 'unknown' });
        results.push({ id, ok: false, status: 500, code: 'internal', error: 'internal error' });
      }
    }
  }
  const succeeded = results.filter((r) => r.ok).length;
  await ctx.audit('finding.triage.bulk', { type: 'finding-batch', id: ctx.requestId }, { op, requested: ids.length, succeeded, failed: ids.length - succeeded });
  return { json: { results, succeeded, failed: ids.length - succeeded } };
}

// ---------------------------------------------------------------- history pagination

function encodeOffset(n: number): string {
  return Buffer.from(`o:${n}`).toString('base64url');
}
function decodeOffset(c: string): number {
  const m = /^o:(\d{1,9})$/.exec(Buffer.from(c, 'base64url').toString('utf8'));
  if (!m) fail(400, 'invalid_cursor', 'invalid cursor');
  return Number(m[1]);
}

// ---------------------------------------------------------------- routes

/** The triage routes, resolving the store with `storeOf` (default: `ctx.deps.triage`). */
export function createTriageRoutes(store?: TriageApiStore): Route[] {
  const storeOf: StoreOf = store ? () => store : fromDeps;
  const body = async (ctx: RequestContext) => requireRecord(await readJson(ctx.req, ctx.deps.maxBodyBytes));
  return [
    {
      method: 'POST',
      path: '/v1/findings/:id/suppress',
      permission: 'findings.write',
      async handler(ctx) {
        const s = storeOf(ctx);
        const b = await body(ctx);
        onlyKeys(b, ['kind', 'until', 'justification', 'reason']);
        return { json: await doSuppress(ctx, s, ctx.params['id']!, parseSuppress(b, ctx.now()), false) };
      },
    },
    {
      method: 'DELETE',
      path: '/v1/findings/:id/suppress',
      permission: 'findings.write',
      async handler(ctx) {
        return { json: await doUnsuppress(ctx, storeOf(ctx), ctx.params['id']!, false) };
      },
    },
    {
      method: 'POST',
      path: '/v1/findings/:id/assignment',
      permission: 'findings.write',
      async handler(ctx) {
        const s = storeOf(ctx);
        const b = await body(ctx);
        onlyKeys(b, ['teamId', 'userId']);
        const a = parseAssignee(b);
        await checkAssignee(ctx, a);
        return { json: await doAssign(ctx, s, ctx.params['id']!, a, false) };
      },
    },
    {
      method: 'GET',
      path: '/v1/findings/:id/history',
      permission: 'findings.read',
      async handler(ctx) {
        const s = storeOf(ctx);
        const limit = intParam(ctx.url, 'limit', 100, 1, 500);
        const raw = ctx.url.searchParams.get('cursor');
        const offset = raw ? decodeOffset(raw) : 0;
        let f: Finding;
        try {
          f = await visibleFinding(ctx, ctx.params['id']!);
        } catch (e) {
          if (e instanceof HttpError && e.status === 404) fail(404, 'not_found', 'finding not found');
          throw e;
        }
        const now = ctx.now();
        const [events, active, assignments] = await Promise.all([
          s.history(ctx.tenant, f.id, now).catch(translate),
          s.suppressions(ctx.tenant, [f.id], now),
          s.assignmentsFor ? s.assignmentsFor(ctx.tenant, [f]) : Promise.resolve(undefined),
        ]);
        const items = events.slice(offset, offset + limit);
        return {
          json: {
            findingId: f.id,
            state: f.state,
            current: { suppression: active.get(f.id) ?? null, assignment: assignments?.get(f.id) ?? null },
            items,
            nextCursor: offset + limit < events.length ? encodeOffset(offset + limit) : null,
          },
        };
      },
    },
    {
      method: 'POST',
      path: '/v1/triage/suppress',
      permission: 'findings.write',
      async handler(ctx) {
        const s = storeOf(ctx);
        const b = await body(ctx);
        onlyKeys(b, ['ids', 'kind', 'until', 'justification', 'reason']);
        const ids = parseIds(b);
        const input = parseSuppress(b, ctx.now());
        return bulk(ctx, 'suppress', ids, (id) => doSuppress(ctx, s, id, input, true));
      },
    },
    {
      method: 'POST',
      path: '/v1/triage/unsuppress',
      permission: 'findings.write',
      async handler(ctx) {
        const s = storeOf(ctx);
        const b = await body(ctx);
        onlyKeys(b, ['ids']);
        const ids = parseIds(b);
        return bulk(ctx, 'unsuppress', ids, (id) => doUnsuppress(ctx, s, id, true));
      },
    },
    {
      method: 'POST',
      path: '/v1/triage/assign',
      permission: 'findings.write',
      async handler(ctx) {
        const s = storeOf(ctx);
        const b = await body(ctx);
        onlyKeys(b, ['ids', 'teamId', 'userId']);
        const ids = parseIds(b);
        const a = parseAssignee(b);
        await checkAssignee(ctx, a);
        return bulk(ctx, 'assign', ids, (id) => doAssign(ctx, s, id, a, true));
      },
    },
  ];
}

/** Routes for the integrator to register; the store comes from `deps.triage` (503 triage_not_configured until wired). */
export const triageRoutes: Route[] = createTriageRoutes();
export const routes = triageRoutes;
