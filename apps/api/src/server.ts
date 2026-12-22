/**
 * HTTP entry: /healthz, /readyz, /v1/* (JSON API) and /codec/* (Temporal codec server, security-admin only).
 */
import { scopeView } from './auth/principal.js';
import { assignmentRoutes } from './routes/assignments.js';
import { reportRoutes, type ReportRouteOptions } from './routes/reports.js';
import { sbomRoutes } from './routes/sbom.js';
import { timelineRoutes } from './routes/timeline.js';
import { scanReportRoutes } from './routes/scan-reports.js';
import { settingsRoutes } from './routes/settings.js';
import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http';
import { createCodecServerHandler, TenantPayloadCodec, type CodecServerHandler } from '@cvecatcher/platform-core';
import type { ApiDeps } from './deps.js';
import { HttpError, sendJson } from './http.js';
import { createV1Handler, Router, type Route } from './router.js';
import { complyRoutes } from './routes/comply.js';
import { coverageRoutes } from './routes/coverage.js';
import { uploadRoutes } from './routes/uploads.js';
import { usageRoutes } from './routes/usage.js';
import { entitlementRoutes } from './routes/entitlements.js';
import { findingRoutes } from './routes/findings.js';
import { privacyRoutes } from './routes/privacy.js';
import { teamRoutes } from './routes/teams.js';
import { connectionRoutes } from './routes/connections.js';
import { repoRoutes } from './routes/repos.js';
import { scanProgressRoutes } from './routes/scan-progress.js';
import { triageRoutes } from './routes/triage.js';

const meRoutes: Route[] = [
  {
    method: 'GET',
    path: '/v1/me',
    permission: 'workspace.read',
    async handler(ctx) {
      const p = ctx.principal;
      return { json: { tenantId: p.tenantId, roles: p.roles, permissions: p.permissions, teams: p.teams, findingScope: scopeView(p) } };
    },
  },
];

export const ROUTES: readonly Route[] = [
  ...meRoutes, ...findingRoutes, ...teamRoutes, ...entitlementRoutes, ...complyRoutes, ...privacyRoutes, ...uploadRoutes,
  // Wave 13: 503 until their deps are set (ApiDeps).
  ...connectionRoutes, ...repoRoutes, ...triageRoutes,
  // Scan tracker progress ('unknown' for every target until ApiDeps.scanProgress is set).
  ...scanProgressRoutes,
  // "Assigned to me" count.
  ...assignmentRoutes,
  // Workspace settings (due dates per priority; default policy until ApiDeps.duePolicies is set).
  ...settingsRoutes,
];

/**
 * ROUTES, plus the coverage routes when the deployment has a coverage store, plus `extra` routes: the hosted
 * product's modules (Wave 13: auth, workspaces, billing, connections, repos, triage; see hosted-routes.ts). An extra
 * route replaces a built-in one with the same method and path (the hosted GET /v1/me returns a superset).
 */
export function createRouter(deps?: Pick<ApiDeps, 'coverageStats' | 'usage' | 'targets' | 'checks' | 'sboms' | 'sbomSigner' | 'scanReports'>, extra: readonly Route[] = []): Router {
  const platformAdmin = (p: { roles: readonly string[] }) => p.roles.includes('platform-admin');
  const overridden = new Set(extra.map((r) => `${r.method} ${r.path}`));
  const keep = (r: Route) => !overridden.has(`${r.method} ${r.path}`);
  // The repo filter needs TargetRepository.list (PgTargetRepository has it; deps type only promises get()).
  const t = deps?.targets as Partial<NonNullable<ReportRouteOptions['targets']>> | undefined;
  const targets = typeof t?.list === 'function' ? (t as NonNullable<ReportRouteOptions['targets']>) : undefined;
  return new Router([
    ...ROUTES.filter(keep),
    ...extra,
    ...(deps?.coverageStats ? coverageRoutes({ stats: deps.coverageStats }) : []),
    ...(deps?.usage ? usageRoutes({ usage: deps.usage, isPlatformAdmin: platformAdmin }) : []),
    // WP-115 reports for every deployment; the hosted product passes its own (with feed freshness) in `extra`.
    ...reportRoutes({ ...(deps?.coverageStats ? { coverage: deps.coverageStats } : {}), ...(targets ? { targets } : {}) }).filter(keep),
    // Per-repository timeline (rebuilt from coverage points until exact check records exist).
    ...timelineRoutes({ ...(deps?.coverageStats ? { coverage: deps.coverageStats } : {}), ...(targets ? { targets } : {}), ...(deps?.checks ? { checks: deps.checks } : {}) }).filter(keep),
    // The saved report of every completed scan (503 until ApiDeps.scanReports is set).
    ...scanReportRoutes({ ...(deps?.scanReports ? { reports: deps.scanReports } : {}) }).filter(keep),
    // CycloneDX / SPDX export, signed attestation, CRA SBOM evidence, workspace bundle (comply.read + Comply).
    ...(targets && deps?.targets && deps.sboms ? sbomRoutes({ targets: { get: (c, id) => deps.targets!.get(c, id), list: (c) => targets.list(c) }, sboms: deps.sboms, ...(deps.sbomSigner ? { signer: deps.sbomSigner } : {}) }).filter(keep) : []),
  ]);
}

/** Codec server for the tenant's namespace. Authorization: valid token with `codec.use` (security-admin). Audited. */
export function createCodecHandler(deps: ApiDeps): CodecServerHandler | null {
  if (!deps.codec) return null;
  const { namespace, kms, allowedOrigins } = deps.codec;
  const codec = new TenantPayloadCodec(deps.tenantId, kms);
  const logger = deps.logger.child({ component: 'codec', tenant_id: deps.tenantId });
  return createCodecServerHandler(
    (ns) => (ns === namespace ? codec : null),
    async (req, { namespace: ns, operation }) => {
      try {
        const principal = await deps.authenticator.authenticate(req);
        if (!principal.can('codec.use') || ns !== namespace) return false;
        // Decrypted workflow payloads are customer-confidential: every use is on the audit trail.
        await deps.audit.append({
          tenantId: deps.tenantId,
          actor: { type: 'human', ref: await principal.actorRef() },
          action: `codec.${operation}`,
          subject: { type: 'temporal-namespace', id: ns },
          data: {},
        });
        return true;
      } catch (e) {
        if (!(e instanceof HttpError)) logger.warn('codec authorization error', { error: e instanceof Error ? e.name : 'unknown' });
        return false;
      }
    },
    { ...(allowedOrigins ? { allowedOrigins } : {}), logger },
  );
}

export type ApiHandler = (req: IncomingMessage, res: ServerResponse) => Promise<void>;

export function createApiHandler(deps: ApiDeps, router: Router = createRouter(deps)): ApiHandler {
  const v1 = createV1Handler(deps, router);
  const codec = createCodecHandler(deps);
  return async (req, res) => {
    let url: URL;
    try {
      url = new URL(req.url ?? '/', 'http://api.invalid');
    } catch {
      sendJson(res, 400, { error: 'bad request' });
      return;
    }
    const path = url.pathname;
    if (path === '/healthz') {
      sendJson(res, 200, { status: 'ok' });
      return;
    }
    if (path === '/readyz') {
      const checks: Record<string, boolean> = {};
      for (const [name, check] of Object.entries(deps.readinessChecks ?? {}).sort(([a], [b]) => a.localeCompare(b))) {
        checks[name] = await check().catch(() => false);
      }
      if (deps.workflows.ready) checks['temporal'] = await deps.workflows.ready().catch(() => false);
      const ok = Object.values(checks).every(Boolean);
      sendJson(res, ok ? 200 : 503, { status: ok ? 'ready' : 'not ready', checks });
      return;
    }
    if (path === '/codec' || path.startsWith('/codec/')) {
      if (!codec) {
        sendJson(res, 404, { error: 'codec server disabled' });
        return;
      }
      await codec(req, res);
      return;
    }
    if (path === '/v1' || path.startsWith('/v1/')) {
      await v1(req, res, url);
      return;
    }
    sendJson(res, 404, { error: 'not found' });
  };
}

export function createApiServer(deps: ApiDeps, router?: Router): Server {
  const handler = createApiHandler(deps, router);
  const server = createServer((req, res) => {
    handler(req, res).catch(() => {
      sendJson(res, 500, { error: 'internal error' });
    });
  });
  server.headersTimeout = 30_000;
  server.requestTimeout = 60_000;
  return server;
}
