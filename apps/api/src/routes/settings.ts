/**
 * Workspace settings. Each workspace sets its own due dates per priority.
 *
 *   GET /v1/settings/due-policy   any member (findings.read): { policy, isDefault, defaultPolicy }
 *   PUT /v1/settings/due-policy   owners and admins (teams.write, tenant configuration):
 *                                 { exploited, critical, high, medium, low } whole days 1..3650, null = no due date
 *                                 (exploited must be a number). Audited with the old and new values.
 *
 * Tenant: ctx.tenant (the principal's workspace). The store is ApiDeps.duePolicies (platform-core's
 * PgDuePolicyRepository); without it GET answers the default policy and PUT 503 not configured.
 * Due dates are computed on every request (reports.ts duePolicyFor), so a change applies to all findings at once.
 */
import type { TenantContext } from '@cvecatcher/contracts';
import { HttpError, readJson, requireRecord } from '../http.js';
import type { RequestContext, Route } from '../router.js';
import { DEFAULT_DUE_DAYS, type DuePolicy } from './reports.js';

/** The store as the routes use it (platform-core's PgDuePolicyRepository, structurally). */
export interface DuePolicyStore {
  get(ctx: TenantContext): Promise<DuePolicy | null>;
  set(ctx: TenantContext, policy: DuePolicy): Promise<void>;
}

export const MIN_DUE_DAYS = 1;
export const MAX_DUE_DAYS = 3650;
const KEYS = ['exploited', 'critical', 'high', 'medium', 'low'] as const;

const invalid = (message: string) => new HttpError(400, message, { code: 'invalid_input' });

/** Validates a PUT body into a policy (400 invalid_input otherwise). */
export function parseDuePolicy(raw: unknown): DuePolicy {
  const b = requireRecord(raw);
  const unknown = Object.keys(b).filter((k) => !(KEYS as readonly string[]).includes(k));
  if (unknown.length) throw invalid(`unknown fields: ${unknown.sort().join(', ')}`);
  const days = (k: (typeof KEYS)[number], nullable: boolean): number | null => {
    const v = b[k];
    if ((v === null || v === undefined) && nullable) return null;
    if (typeof v !== 'number' || !Number.isInteger(v) || v < MIN_DUE_DAYS || v > MAX_DUE_DAYS) {
      throw invalid(`${k} must be a whole number of days from ${MIN_DUE_DAYS} to ${MAX_DUE_DAYS}${nullable ? ', or null for no due date' : ''}`);
    }
    return v;
  };
  return { exploited: days('exploited', false)!, critical: days('critical', true), high: days('high', true), medium: days('medium', true), low: days('low', true) };
}

async function view(ctx: RequestContext) {
  const stored = ctx.deps.duePolicies ? await ctx.deps.duePolicies.get(ctx.tenant) : null;
  return { policy: stored ?? { ...DEFAULT_DUE_DAYS }, isDefault: stored === null, defaultPolicy: { ...DEFAULT_DUE_DAYS } };
}

export const settingsRoutes: Route[] = [
  {
    method: 'GET',
    path: '/v1/settings/due-policy',
    permission: 'findings.read',
    handler: async (ctx) => ({ json: await view(ctx) }),
  },
  {
    method: 'PUT',
    path: '/v1/settings/due-policy',
    permission: 'teams.write',
    async handler(ctx) {
      const store = ctx.deps.duePolicies;
      if (!store) throw new HttpError(503, 'due-date settings are not configured', { code: 'not_configured' });
      const next = parseDuePolicy(await readJson(ctx.req, 4096));
      const before = await store.get(ctx.tenant);
      await store.set(ctx.tenant, next);
      await ctx.audit('settings.due_policy_changed', { type: 'workspace', id: ctx.tenant.tenantId }, { before: before ?? { ...DEFAULT_DUE_DAYS }, after: next });
      return { json: await view(ctx) };
    },
  },
];
