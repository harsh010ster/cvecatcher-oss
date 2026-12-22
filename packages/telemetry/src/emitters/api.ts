/**
 * apps/api router hook: turns (route pattern, status) into funnel events. The integrator calls it from the `finally`
 * of createV1Handler (router.ts), where the route label and status are already known, e.g.
 *   routeEvents({ route: routeLabel, status, tenantId: principal?.tenantId, userId: principal?.session?.userId, now })
 * Only the route PATTERN is looked at (never the raw path, query or body), so no ids or names reach an event.
 */
import type { EventSink, Logger, ProductEvent, ProductEventName, TenantId } from '@cvecatcher/contracts';
import type { ActorHasher } from '../actor.js';

export interface RouteEventInput {
  /** "METHOD /v1/pattern/:id", as router.ts builds `routeLabel`. */
  route: string;
  status: number;
  tenantId?: TenantId;
  /** The signed-in person's user id; hashed here, never stored. */
  userId?: string;
  /** ISO time; default now. */
  at?: string;
}

interface RouteRule {
  name: ProductEventName;
  props?: ProductEvent['props'];
  /** Count at most once per (workspace, actor) in this window (page views). */
  dedupeMs?: number;
}

/** The route-to-event table. Exported so tests and the README can list it. */
export const ROUTE_EVENTS: Readonly<Record<string, RouteRule>> = {
  'POST /v1/workspaces': { name: 'workspace_created', props: { source: 'web' } },
  'POST /v1/connections': { name: 'host_connected' },
  'POST /v1/connections/callback': { name: 'host_connected' },
  'POST /v1/repos': { name: 'repo_added', props: { source: 'web' } },
  'POST /v1/repos/url': { name: 'repo_added', props: { source: 'web' } },
  'POST /v1/repos/upload': { name: 'repo_added', props: { source: 'web' } },
  'GET /v1/findings': { name: 'report_viewed', props: { surface: 'report' }, dedupeMs: 30 * 60_000 },
  'GET /v1/findings/:id': { name: 'report_viewed', props: { surface: 'finding' }, dedupeMs: 30 * 60_000 },
  'POST /v1/findings/:id/suppress': { name: 'finding_triaged' },
  'POST /v1/findings/:id/verdict': { name: 'finding_triaged', props: { state: 'verdict' } },
  'POST /v1/findings/:id/assign': { name: 'finding_triaged', props: { state: 'assign' } },
  'POST /v1/findings/:id/assignment': { name: 'finding_triaged', props: { state: 'assign' } },
  'DELETE /v1/findings/:id/suppress': { name: 'finding_triaged', props: { state: 'unsuppress' } },
  'POST /v1/triage/suppress': { name: 'finding_triaged' },
  'POST /v1/triage/assign': { name: 'finding_triaged', props: { state: 'assign' } },
  'POST /v1/triage/unsuppress': { name: 'finding_triaged', props: { state: 'unsuppress' } },
  'POST /v1/workspaces/:id/invites': { name: 'invite_sent' },
};

export interface RouteEventHookOptions {
  sink: EventSink;
  actor: ActorHasher;
  logger?: Logger;
  /** Overrides/extends ROUTE_EVENTS (e.g. when a route is renamed). */
  rules?: Readonly<Record<string, RouteRule>>;
  now?: () => number;
  /** Bound of the page-view dedupe map. Default 50000 keys. */
  maxDedupeKeys?: number;
}

export type RouteEventHook = (input: RouteEventInput) => void;

/** Returns a synchronous hook: it never throws and never awaits the sink. */
export function createRouteEventHook(opts: RouteEventHookOptions): RouteEventHook {
  const rules = { ...ROUTE_EVENTS, ...opts.rules };
  const now = opts.now ?? Date.now;
  const seen = new Map<string, number>();
  const maxKeys = opts.maxDedupeKeys ?? 50_000;
  return (input) => {
    try {
      if (input.status < 200 || input.status >= 400 || !input.tenantId) return;
      const rule = rules[input.route];
      if (!rule) return;
      const actor = input.userId ? opts.actor(input.userId) : undefined;
      const t = input.at ? Date.parse(input.at) : now();
      if (rule.dedupeMs) {
        const key = `${input.tenantId}\u0000${actor ?? ''}\u0000${rule.name}\u0000${rule.props?.surface ?? ''}`;
        const last = seen.get(key);
        if (last !== undefined && t - last < rule.dedupeMs) return;
        if (seen.size >= maxKeys) seen.delete(seen.keys().next().value as string);
        seen.delete(key);
        seen.set(key, t);
      }
      const event: ProductEvent = { name: rule.name, tenantId: input.tenantId, at: new Date(t).toISOString(), ...(actor ? { actor } : {}), ...(rule.props ? { props: { ...rule.props } } : {}) };
      opts.sink.record(event).catch(() => opts.logger?.warn('product event dropped', { event: rule.name }));
    } catch {
      opts.logger?.warn('route event hook failed', { route: input.route });
    }
  };
}

/** Explicit account events the hook cannot see from a route pattern (sign-up vs sign-in is decided by AccountsStore). */
export function accountEvent(
  name: 'signed_up' | 'workspace_created',
  input: { tenantId: TenantId; userId?: string; provider?: string; at: string },
  actor: ActorHasher,
): ProductEvent {
  return {
    name, tenantId: input.tenantId, at: input.at,
    ...(input.userId ? { actor: actor(input.userId) } : {}),
    ...(input.provider ? { props: { provider: input.provider } } : {}),
  };
}
