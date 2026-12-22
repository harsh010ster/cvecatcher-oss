/**
 * WP-105 feature flags in the API: operator routes and the gate that answers 404 `feature_disabled` for every route of
 * a capability that is switched off.
 *
 *   GET /v1/admin/flags                                  every flag: default, global, effective, overrides; recent changes
 *   PUT /v1/admin/flags                                  { "flags": { "comply": true, "auto-fix": false } } global values
 *   PUT /v1/admin/flags/:flag/workspaces/:tenantId       { "enabled": true | false | null } (null clears the override)
 *
 * Operator routes are platform-admin only: permission `coverage.admin` (the only platform-admin permission; TODO: a
 * `flags.admin` permission in rbac.ts, see the PR's contract-change requests) AND the platform-admin role.
 *
 * The gate (`gateRoutes`) wraps routes by method and path, so route modules stay unaware of flags. Flags that depend on
 * the request body (the Git host of a new connection or repo, the products of an entitlement change) read a copy of
 * the body and hand the handler an identical, unread request. A capability's own guard (e.g. BillingService's
 * FeatureDisabledError) answers the same 404.
 */
import { Readable } from 'node:stream';
import type { IncomingMessage } from 'node:http';
import { FEATURE_FLAGS, type FeatureFlagKey, type FeatureFlags, type GitConnection, type GitProviderKey, type TenantContext, type TenantId } from '@cvecatcher/contracts';
import { HttpError, isRecord, readBody, readJson, requireRecord } from '../http.js';
import type { Method, RequestContext, Route } from '../router.js';

export const FLAGS_ADMIN_PERMISSION = 'coverage.admin' as const;
export const FEATURE_DISABLED = 'feature_disabled';
const MAX_FLAG_BODY_BYTES = 16 * 1024;

/** The 404 every switched-off capability answers. The body names the flag so the web app can explain it. */
export function featureDisabled(flag: FeatureFlagKey): HttpError {
  return new HttpError(404, 'This feature is not available', { code: FEATURE_DISABLED, flag });
}

/** Repos on these hosts need a flag; GitHub is the launch host and has none. */
export const HOST_FLAGS: Readonly<Record<GitProviderKey, FeatureFlagKey | null>> = {
  github: null,
  gitlab: 'host-gitlab',
  bitbucket: 'host-bitbucket',
  'azure-devops': 'host-azure-devops',
  gitea: 'host-gitea',
  generic: 'host-generic',
};

/** Sign-in methods that need a flag; GitHub is the launch login and has none (Google needs login-google). */
export const LOGIN_FLAGS: Readonly<Record<string, FeatureFlagKey | null>> = {
  github: null,
  google: 'login-google',
  gitlab: 'login-gitlab',
  bitbucket: 'login-bitbucket',
  microsoft: 'login-microsoft',
  email: 'login-email',
};

/** Products whose grant needs a flag (PUT /v1/entitlements). */
export const PRODUCT_FLAGS: Readonly<Record<string, FeatureFlagKey>> = { fix: 'auto-fix', comply: 'comply' };

const isFlag = (v: unknown): v is FeatureFlagKey => typeof v === 'string' && (FEATURE_FLAGS as readonly string[]).includes(v);

// ---------------------------------------------------------------- operator routes

/** What the operator routes need: FeatureFlags plus PgFeatureFlags' overview and history. */
export interface FlagAdmin extends FeatureFlags {
  overview(): Promise<{ flag: FeatureFlagKey; default: boolean; global: boolean | null; effective: boolean; overrides: { tenantId: TenantId; enabled: boolean; by: string; at: string }[]; updatedBy?: string; updatedAt?: string }[]>;
  changes(opts?: { flag?: FeatureFlagKey; tenantId?: TenantId; limit?: number }): Promise<{ seq: number; flag: FeatureFlagKey; tenantId?: TenantId; from: boolean | null; to: boolean | null; by: string; at: string }[]>;
}

export interface FlagRouteOptions {
  flags: FlagAdmin;
  /** Does this workspace exist? Overrides for unknown workspaces are refused (typos). */
  tenantExists?(tenantId: TenantId): Promise<boolean>;
}

function requirePlatformAdmin(ctx: RequestContext): void {
  if (!ctx.principal.roles.includes('platform-admin')) throw new HttpError(403, 'forbidden', { permission: FLAGS_ADMIN_PERMISSION });
}

export function parseGlobalFlagsBody(raw: unknown): [FeatureFlagKey, boolean][] {
  const body = requireRecord(raw);
  const unknownFields = Object.keys(body).filter((k) => k !== 'flags');
  if (unknownFields.length) throw new HttpError(400, `unknown fields: ${unknownFields.sort().join(', ')}`, { code: 'invalid_body' });
  const flags = body['flags'];
  if (!isRecord(flags) || !Object.keys(flags).length) throw new HttpError(400, 'body must be { "flags": { "<flag>": true | false } }', { code: 'invalid_body' });
  const out: [FeatureFlagKey, boolean][] = [];
  for (const [k, v] of Object.entries(flags)) {
    if (!isFlag(k)) throw new HttpError(400, `unknown flag: ${k.slice(0, 64)}`, { code: 'unknown_flag' });
    if (typeof v !== 'boolean') throw new HttpError(400, `flags.${k} must be true or false`, { code: 'invalid_body' });
    out.push([k, v]);
  }
  return out;
}

export function flagRoutes(opts: FlagRouteOptions): Route[] {
  return [
    {
      method: 'GET',
      path: '/v1/admin/flags',
      permission: FLAGS_ADMIN_PERMISSION,
      async handler(ctx) {
        requirePlatformAdmin(ctx);
        const [flags, changes] = await Promise.all([opts.flags.overview(), opts.flags.changes({ limit: 50 })]);
        return { json: { flags, changes } };
      },
    },
    {
      method: 'PUT',
      path: '/v1/admin/flags',
      permission: FLAGS_ADMIN_PERMISSION,
      async handler(ctx) {
        requirePlatformAdmin(ctx);
        const changes = parseGlobalFlagsBody(await readJson(ctx.req, MAX_FLAG_BODY_BYTES));
        const by = await ctx.principal.actorRef();
        for (const [flag, enabled] of changes) {
          await opts.flags.setGlobal(flag, enabled, by);
          await ctx.audit('feature_flag.global_set', { type: 'feature-flag', id: flag }, { enabled });
        }
        return { json: { flags: await opts.flags.snapshot() } };
      },
    },
    {
      method: 'PUT',
      path: '/v1/admin/flags/:flag/workspaces/:tenantId',
      permission: FLAGS_ADMIN_PERMISSION,
      async handler(ctx) {
        requirePlatformAdmin(ctx);
        const flag = ctx.params['flag'];
        if (!isFlag(flag)) throw new HttpError(404, 'unknown flag', { code: 'unknown_flag' });
        const tenantId = ctx.params['tenantId'] as TenantId;
        if (!tenantId || tenantId.length > 128) throw new HttpError(400, 'invalid workspace id', { code: 'invalid_body' });
        const body = requireRecord(await readJson(ctx.req, MAX_FLAG_BODY_BYTES));
        const enabled = body['enabled'];
        if (Object.keys(body).some((k) => k !== 'enabled') || (enabled !== null && typeof enabled !== 'boolean')) {
          throw new HttpError(400, 'body must be { "enabled": true | false | null }', { code: 'invalid_body' });
        }
        if (opts.tenantExists && !(await opts.tenantExists(tenantId))) throw new HttpError(404, 'workspace not found', { code: 'workspace_not_found' });
        await opts.flags.setForTenant(flag, tenantId, enabled, await ctx.principal.actorRef());
        await ctx.audit('feature_flag.workspace_set', { type: 'feature-flag', id: flag }, { workspace: tenantId, enabled });
        return { json: { flag, tenantId, override: enabled, effective: await opts.flags.isEnabled(flag, tenantId) } };
      },
    },
  ];
}

// ---------------------------------------------------------------- the gate

/** Which flag a request needs, or null when none is needed (decided per request). */
export type FlagRequirement = (ctx: RequestContext, body: () => Promise<unknown>) => Promise<FeatureFlagKey[]>;

export interface FlagGate {
  method: Method;
  path: string;
  requires: FlagRequirement;
}

const always = (flag: FeatureFlagKey): FlagRequirement => async () => [flag];
/** https://github.com/<owner>/<repo>[.git][/]: an anonymous-https github.com repository (public; the route probes it). */
const PUBLIC_GITHUB_REPO_URL = /^https:\/\/github\.com\/[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})\/[A-Za-z0-9._-]{1,100}?(?:\.git)?\/?$/;

export interface GateDeps {
  /** A connection of the caller's workspace (for POST /v1/repos: the host of each connection named). */
  connection?(ctx: TenantContext, id: string): Promise<Pick<GitConnection, 'provider'> | null>;
}

/** What needs a flag: Comply (and the SBOM / report exports), other Git hosts, add-by-URL, uploads, paid products. */
export function featureGates(deps: GateDeps = {}): FlagGate[] {
  const hostOf = (p: unknown): FeatureFlagKey[] => {
    const f = typeof p === 'string' && p in HOST_FLAGS ? HOST_FLAGS[p as GitProviderKey] : null;
    return f ? [f] : [];
  };
  return [
    ...['/v1/comply/vex', '/v1/comply/sbom-attestation', '/v1/comply/cra', '/v1/comply/audit-export'].map((path) => ({ method: 'GET' as const, path, requires: always('comply') })),
    // WP-141 (WP-139 follow-up 7): the SBOM and report exports are Comply features: hidden like the others while it is
    // off. `/*` covers every route under the prefix, including ones added later.
    { method: 'GET', path: '/v1/sbom/*', requires: always('comply') },
    { method: 'GET', path: '/v1/reports/export', requires: always('comply') },
    {
      // A public github.com repository by link needs no flag (the free scan's "sign up, repo already added", WP-126,
      // and onboarding without the GitHub App); any other host, or a deploy key (private), needs host-generic.
      method: 'POST',
      path: '/v1/repos/url',
      requires: async (_ctx, body) => {
        const b = await body();
        const url = isRecord(b) ? b['gitUrl'] : undefined;
        const publicGitHub = typeof url === 'string' && PUBLIC_GITHUB_REPO_URL.test(url) && !(isRecord(b) && b['deployKey'] !== undefined);
        return publicGitHub ? [] : ['host-generic'];
      },
    },
    { method: 'POST', path: '/v1/repos/upload', requires: always('repo-upload') },
    {
      method: 'POST',
      path: '/v1/connections',
      requires: async (_ctx, body) => {
        const b = await body();
        return isRecord(b) ? hostOf(b['provider']) : [];
      },
    },
    {
      method: 'POST',
      path: '/v1/repos',
      requires: async (ctx, body) => {
        if (!deps.connection) return [];
        const b = await body();
        const list = Array.isArray(b) ? b : isRecord(b) && Array.isArray(b['repos']) ? b['repos'] : isRecord(b) ? [b] : [];
        const ids = new Set(list.flatMap((x: unknown) => (isRecord(x) && typeof x['connectionId'] === 'string' ? [x['connectionId']] : [])).slice(0, 100));
        const out = new Set<FeatureFlagKey>();
        for (const id of ids) {
          const c = await deps.connection(ctx.tenant, id);
          for (const f of c ? hostOf(c.provider) : []) out.add(f);
        }
        return [...out];
      },
    },
    {
      method: 'PUT',
      path: '/v1/entitlements',
      requires: async (_ctx, body) => {
        const b = await body();
        const list = isRecord(b) && Array.isArray(b['entitlements']) ? b['entitlements'] : [];
        const out = new Set<FeatureFlagKey>();
        for (const e of list) if (isRecord(e) && typeof e['product'] === 'string' && PRODUCT_FLAGS[e['product']]) out.add(PRODUCT_FLAGS[e['product']]!);
        return [...out];
      },
    },
  ];
}

/**
 * A request whose body was read once and is served again to the handler. Everything else (headers, socket, method,
 * url) is the original request's.
 */
export function replayRequest(req: IncomingMessage, body: Buffer): IncomingMessage {
  const replay = Readable.from(body.length ? [body] : []);
  return new Proxy(replay, {
    get(target, prop) {
      if (prop in target) {
        const v: unknown = Reflect.get(target, prop, target);
        return typeof v === 'function' ? (v as (...a: unknown[]) => unknown).bind(target) : v;
      }
      const v: unknown = Reflect.get(req, prop, req);
      return typeof v === 'function' ? (v as (...a: unknown[]) => unknown).bind(req) : v;
    },
  }) as unknown as IncomingMessage;
}

/**
 * Wraps every route a gate names: when one of the flags it requires is off for the caller's workspace, the request is
 * answered 404 `feature_disabled` before the handler runs. A gate path ending in `/*` covers every route under that prefix. A FeatureDisabledError thrown by a module (by name, e.g.
 * @cvecatcher/billing) is answered the same way. Unknown gates (a path no route has) are ignored.
 */
export function gateRoutes(routes: readonly Route[], flags: Pick<FeatureFlags, 'isEnabled'>, gates: readonly FlagGate[]): Route[] {
  const byKey = new Map(gates.filter((g) => !g.path.endsWith('/*')).map((g) => [`${g.method} ${g.path}`, g]));
  const prefixes = gates.filter((g) => g.path.endsWith('/*')).map((g) => ({ gate: g, prefix: g.path.slice(0, -1) }));
  return routes.map((r) => {
    const gate = byKey.get(`${r.method} ${r.path}`) ?? prefixes.find((p) => p.gate.method === r.method && r.path.startsWith(p.prefix))?.gate;
    return {
      ...r,
      async handler(ctx: RequestContext) {
        let current = ctx;
        if (gate) {
          let parsed: { value: unknown } | undefined;
          const body = async (): Promise<unknown> => {
            if (parsed) return parsed.value;
            const raw = await readBody(ctx.req, ctx.deps.maxBodyBytes);
            current = { ...ctx, req: replayRequest(ctx.req, Buffer.from(raw, 'utf8')) };
            let value: unknown;
            try { value = raw ? JSON.parse(raw) : undefined; } catch { value = undefined; } // the handler reports bad JSON
            parsed = { value };
            return value;
          };
          for (const flag of await gate.requires(ctx, body)) {
            if (!(await flags.isEnabled(flag, ctx.tenant.tenantId))) throw featureDisabled(flag);
          }
        }
        try {
          return await r.handler(current);
        } catch (e) {
          if (e instanceof Error && e.name === 'FeatureDisabledError') {
            const flag = (e as Error & { flag?: unknown }).flag;
            throw new HttpError(404, 'This feature is not available', { code: FEATURE_DISABLED, ...(isFlag(flag) ? { flag } : {}) });
          }
          throw e;
        }
      },
    };
  });
}
