/**
 * Route table + request pipeline: CORS -> authenticate -> RBAC -> handler -> audit check -> JSON errors.
 * Every route names its permission; mutating routes must call ctx.audit() or the request fails closed (500).
 */
import { randomUUID } from 'node:crypto';
import type { IncomingMessage, ServerResponse } from 'node:http';
import { FindingNotFoundError, InvalidTransitionError, NotEntitledError, type AuditActor, type Logger, type TenantContext } from '@cvecatcher/contracts';
import { scopeToAssignments } from './auth/finding-scope.js';
import type { Principal } from './auth/principal.js';
import type { ApiDeps } from './deps.js';
import { HttpError, sendBytes, sendJson, sendText } from './http.js';
import type { Permission } from './rbac.js';

export type Method = 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE';
const MUTATING: readonly Method[] = ['POST', 'PUT', 'PATCH', 'DELETE'];

export type Reply =
  | { status?: number; json: unknown; headers?: Record<string, string> }
  | { status?: number; text: string; contentType: string; headers?: Record<string, string> }
  | { status?: number; bytes: Uint8Array; contentType: string; headers?: Record<string, string> };

export interface RequestContext {
  req: IncomingMessage;
  url: URL;
  params: Record<string, string>;
  principal: Principal;
  deps: ApiDeps;
  /** Tenant context for repository calls; its logger carries tenant_id and request_id. */
  tenant: TenantContext;
  logger: Logger;
  requestId: string;
  /** Appends to the AuditLog with the caller as (pseudonymous) human actor. */
  audit(action: string, subject: { type: string; id: string }, data?: Record<string, unknown>): Promise<void>;
  /** ISO "now" from the injected clock. */
  now(): string;
}

export interface Route {
  method: Method;
  /** Path pattern; ":name" segments become params. */
  path: string;
  permission: Permission;
  handler(ctx: RequestContext): Promise<Reply>;
}

interface CompiledRoute extends Route {
  re: RegExp;
  keys: string[];
}

function compile(r: Route): CompiledRoute {
  const keys: string[] = [];
  const src = r.path
    .split('/')
    .map((seg) => {
      if (seg.startsWith(':')) {
        keys.push(seg.slice(1));
        return '([^/]+)';
      }
      return seg.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    })
    .join('/');
  return { ...r, re: new RegExp(`^${src}/?$`), keys };
}

export class Router {
  private readonly routes: CompiledRoute[];
  constructor(routes: Route[]) {
    const seen = new Set<string>();
    for (const r of routes) {
      const k = `${r.method} ${r.path}`;
      if (seen.has(k)) throw new Error(`duplicate route ${k}`);
      seen.add(k);
    }
    this.routes = routes.map(compile);
  }

  /** Route list for docs and the RBAC matrix test. */
  list(): readonly Route[] {
    return this.routes;
  }

  match(method: string, path: string): { route: CompiledRoute; params: Record<string, string> } | { allowed: Method[] } | null {
    const allowed: Method[] = [];
    for (const r of this.routes) {
      const m = r.re.exec(path);
      if (!m) continue;
      if (r.method !== method) {
        allowed.push(r.method);
        continue;
      }
      const params: Record<string, string> = {};
      r.keys.forEach((k, i) => {
        try {
          params[k] = decodeURIComponent(m[i + 1]!);
        } catch {
          throw new HttpError(400, 'malformed path');
        }
      });
      return { route: r, params };
    }
    return allowed.length ? { allowed } : null;
  }
}

function corsHeaders(deps: ApiDeps, req: IncomingMessage): Record<string, string> {
  const origin = req.headers.origin;
  if (typeof origin !== 'string' || !(deps.corsOrigins ?? []).includes(origin)) return {};
  return {
    'Access-Control-Allow-Origin': origin,
    'Access-Control-Allow-Credentials': 'true',
    'Access-Control-Allow-Methods': 'GET, POST, PUT, PATCH, DELETE, OPTIONS',
    'Access-Control-Allow-Headers': 'Authorization, Content-Type, X-CSRF-Token',
    'Access-Control-Max-Age': '600',
    Vary: 'Origin',
  };
}

/** Maps errors to responses. Messages of unexpected errors are never returned or logged (they may hold data). */
export function errorReply(e: unknown, logger: Logger): { status: number; body: Record<string, unknown> } {
  if (e instanceof HttpError) return { status: e.status, body: { error: e.message, ...(e.details !== undefined ? { details: e.details } : {}) } };
  if (e instanceof FindingNotFoundError) return { status: 404, body: { error: 'finding not found' } };
  if (e instanceof InvalidTransitionError) return { status: 409, body: { error: 'invalid state transition', from: e.from, to: e.to } };
  if (e instanceof NotEntitledError) return { status: 403, body: { error: 'not entitled', product: e.product } };
  logger.error('unhandled API error', { error: e instanceof Error ? e.name : 'unknown' });
  return { status: 500, body: { error: 'internal error' } };
}

export function createV1Handler(deps: ApiDeps, router: Router): (req: IncomingMessage, res: ServerResponse, url: URL) => Promise<void> {
  return async (req, res, url) => {
    const requestId = randomUUID();
    const started = Date.now();
    const logger = deps.logger.child({ request_id: requestId });
    const cors = corsHeaders(deps, req);
    const base: Record<string, string> = { ...cors, 'X-Request-Id': requestId };
    let routeLabel = 'unmatched';
    let status = 500;
    let routePrincipal: Principal | undefined; // for the WP-106 route event after the reply
    try {
      if (req.method === 'OPTIONS') {
        status = cors['Access-Control-Allow-Origin'] ? 204 : 403;
        res.writeHead(status, base).end();
        return;
      }
      const hit = router.match(req.method ?? 'GET', url.pathname);
      if (!hit) throw new HttpError(404, 'not found');
      if ('allowed' in hit) {
        base['Allow'] = hit.allowed.join(', ');
        throw new HttpError(405, 'method not allowed');
      }
      const { route, params } = hit;
      routeLabel = `${route.method} ${route.path}`;
      const authenticated = await deps.authenticator.authenticate(req);
      routePrincipal = authenticated;
      if (!authenticated.can(route.permission)) {
        logger.warn('access denied', { route: routeLabel, permission: route.permission, roles: authenticated.roles });
        throw new HttpError(403, 'forbidden', { permission: route.permission });
      }
      // Wave 13: the tenant is the authenticated principal's (hosted multi-tenant sessions), never a fixed deployment
      // tenant. Self-hosted OIDC principals carry deps.tenantId, so single-tenant deployments are unchanged.
      const tenant: TenantContext = { tenantId: authenticated.tenantId, region: deps.region, logger: logger.child({ tenant_id: authenticated.tenantId }) };
      // Findings assigned to a member or their teams are in their scope (auth/finding-scope.ts).
      const principal = await scopeToAssignments(deps, tenant, authenticated);
      let audited = 0;
      const ctx: RequestContext = {
        req,
        url,
        params,
        principal,
        deps,
        tenant,
        logger,
        requestId,
        now: () => deps.clock.now().toISOString(),
        audit: async (action, subject, data = {}) => {
          const actor: AuditActor = { type: 'human', ref: await principal.actorRef() };
          await deps.audit.append({ tenantId: principal.tenantId, actor, action, subject, data: { ...data, requestId } });
          audited++;
        },
      };
      const reply = await route.handler(ctx);
      if (MUTATING.includes(route.method) && audited === 0) {
        // Fail closed: a mutation that was not audited is a bug, never a silent success.
        logger.error('mutating route did not write an audit event', { route: routeLabel });
        throw new Error('unaudited mutation');
      }
      status = reply.status ?? 200;
      if ('json' in reply) sendJson(res, status, reply.json, { ...base, ...reply.headers });
      else if ('bytes' in reply) sendBytes(res, status, reply.contentType, reply.bytes, { ...base, ...reply.headers });
      else sendText(res, status, reply.contentType, reply.text, { ...base, ...reply.headers });
    } catch (e) {
      const { status: s, body } = errorReply(e, logger);
      status = s;
      sendJson(res, s, body, base);
    } finally {
      // Route pattern only: never the raw path/query (ids, refs) or headers (tokens).
      logger.info('request', { method: req.method, route: routeLabel, status, ms: Date.now() - started });
      if (deps.routeEvents) {
        try {
          deps.routeEvents({ route: routeLabel, status, ...(routePrincipal ? { tenantId: routePrincipal.tenantId } : {}), ...(routePrincipal?.session ? { userId: routePrincipal.session.userId } : {}) });
        } catch {
          // telemetry never breaks a request
        }
      }
    }
  };
}
