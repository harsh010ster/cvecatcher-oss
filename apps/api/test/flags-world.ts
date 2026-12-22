/**
 * Test world for the feature flags: the real hosted composition with every switchable flag OFF by environment, plus an
 * operator authenticator: bearer `op-admin` is a platform-admin (operator staff, the OIDC fallback in production),
 * `op-viewer` a plain viewer. Reuses the fakes of hosted-world.ts. One world per file, closed in afterAll (lesson 14).
 */
import { randomBytes } from 'node:crypto';
import type { AddressInfo } from 'node:net';
import type { IncomingMessage, Server } from 'node:http';
import { FEATURE_FLAGS, type TenantId } from '@cvecatcher/contracts';
import { FakeGitHostClient, FakeGitHostRegistry, fixedClock, RecordingLogger } from '@cvecatcher/contracts/fakes';
import { createPgliteDb, flagEnvName, LocalKms, migrate, parseMasterKey, PgAuditLog, PgPersonalRefStore, PgSecretStore, ScriptedCommandRunner, type Db } from '@cvecatcher/platform-core';
import { CSRF_HEADER, SESSION_COOKIE } from '../src/auth/cookies.js';
import type { Authenticator, Principal } from '../src/auth/principal.js';
import { HttpError } from '../src/http.js';
import { permissionsFor, type Role } from '../src/rbac.js';
import { composeHostedApi, type HostedApi } from '../src/hosted/compose.js';
import { parseHostedConfig, type HostedConfig } from '../src/config.js';
import { createHostedServer } from '../src/hosted/http.js';
import { ExternalServices, hostedEnv, MIGRATIONS, NOW, RecordingTemporal, type Res } from './hosted-world.js';

export const OPERATOR_TENANT = 't-operator' as TenantId;

/** Every sign-in method configured, every flag off (the flags decide what is offered). */
export function flagsEnv(over: Record<string, string | undefined> = {}): Record<string, string | undefined> {
  return hostedEnv({
    VC_AUTH_GOOGLE_CLIENT_ID: 'google-client',
    VC_AUTH_GOOGLE_CLIENT_SECRET: 'google-secret-test',
    VC_AUTH_MICROSOFT_CLIENT_ID: 'ms-client',
    VC_AUTH_MICROSOFT_CLIENT_SECRET: 'ms-secret-test',
    VC_AUTH_GITLAB_CLIENT_ID: 'gl-login-client',
    VC_AUTH_GITLAB_CLIENT_SECRET: 'gl-login-secret-test',
    ...Object.fromEntries(FEATURE_FLAGS.map((f) => [flagEnvName(f), 'off'])),
    ...over,
  });
}

/** Operator staff: a fixed bearer token per role (stands in for the OIDC fallback). */
class OperatorAuthenticator implements Authenticator {
  constructor(private readonly personalRefs: PgPersonalRefStore) {}
  async authenticate(req: IncomingMessage): Promise<Principal> {
    const h = req.headers.authorization ?? '';
    const roles: Role[] | undefined = h === 'Bearer op-admin' ? ['platform-admin'] : h === 'Bearer op-viewer' ? ['viewer'] : undefined;
    if (!roles) throw new HttpError(401, 'unauthenticated');
    const permissions = permissionsFor(roles);
    return {
      tenantId: OPERATOR_TENANT, roles, permissions, teams: [], findingScope: { kind: 'tenant' },
      actorRef: () => this.personalRefs.ref(OPERATOR_TENANT, 'email', `${roles[0]}@ops.example.test`),
      can: (p) => permissions.includes(p),
    };
  }
}

export interface FlagsWorld {
  db: Db;
  api: HostedApi;
  config: HostedConfig;
  external: ExternalServices;
  temporal: RecordingTemporal;
  logger: RecordingLogger;
  audit: PgAuditLog;
  call(method: string, path: string, o?: { cookie?: string; body?: unknown; raw?: string; headers?: Record<string, string>; operator?: 'admin' | 'viewer' }): Promise<Res>;
  signIn(provider?: string): Promise<{ cookie: string; csrf: Record<string, string>; tenantId: TenantId; me: Res }>;
  close(): Promise<void>;
}

export async function startFlagsWorld(env: Record<string, string | undefined> = flagsEnv()): Promise<FlagsWorld> {
  const config = parseHostedConfig(env);
  const db = await createPgliteDb();
  await migrate(db, MIGRATIONS);
  const logger = new RecordingLogger();
  const clock = fixedClock(NOW);
  const kms = new LocalKms(db, parseMasterKey(randomBytes(32).toString('base64')), { logger });
  const secrets = new PgSecretStore(db, kms);
  const personalRefs = new PgPersonalRefStore(db, { kms, pepper: randomBytes(32).toString('base64'), logger });
  const external = new ExternalServices();
  const temporal = new RecordingTemporal();
  const gitlab = new FakeGitHostClient('gitlab');
  gitlab.repos.push({ provider: 'gitlab', fullName: 'acme-group/payments', defaultBranch: 'main', private: true, archived: false, webUrl: 'https://gitlab.com/acme-group/payments' });
  const api = await composeHostedApi({
    hosted: config,
    env,
    tenantId: OPERATOR_TENANT,
    tenantName: 'cvecatcher (operator)',
    db, kms, secrets, personalRefs, logger, clock,
    oidc: new OperatorAuthenticator(personalRefs),
    readinessChecks: { database: async () => true },
    external: {
      http: external,
      commands: new ScriptedCommandRunner({}),
      temporal: temporal.temporal,
      overrides: { gitHosts: new FakeGitHostRegistry({ gitlab }), resolveHost: async () => ['93.184.216.34'] },
    },
  });
  const server: Server = createHostedServer(api.handler);
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
  const origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;

  const call: FlagsWorld['call'] = async (method, path, o = {}) => {
    const headers: Record<string, string> = { ...o.headers };
    if (o.cookie) headers['cookie'] = o.cookie;
    if (o.operator) headers['authorization'] = `Bearer op-${o.operator}`;
    let body: string | undefined = o.raw;
    if (o.body !== undefined) {
      body = JSON.stringify(o.body);
      headers['content-type'] = 'application/json';
    }
    const res = await fetch(origin + path, { method, headers, redirect: 'manual', ...(body !== undefined ? { body } : {}) });
    const text = await res.text();
    let json: unknown = null;
    try { json = text ? JSON.parse(text) : null; } catch { json = null; }
    const cookies = res.headers.getSetCookie();
    return {
      status: res.status, json, text, headers: res.headers, location: res.headers.get('location'),
      setCookie: (name) => cookies.map((c) => c.split(';')[0]!).find((c) => c.startsWith(`${name}=`)),
    };
  };

  const signIn: FlagsWorld['signIn'] = async (provider = 'github') => {
    const start = await call('GET', `/v1/auth/${provider}/start?returnTo=/onboarding`);
    if (start.status !== 302) throw new Error(`start failed: ${start.status} ${start.text}`);
    const { code, state } = external.oauth.approve(start.location!);
    const cb = await call('GET', `/v1/auth/${provider}/callback?code=${code}&state=${state}`, { cookie: start.setCookie('__Secure-vc_login')! });
    const cookie = cb.setCookie(SESSION_COOKIE);
    if (!cookie) throw new Error(`callback failed: ${cb.status} ${cb.location}`);
    const me = await call('GET', '/v1/me', { cookie });
    return { cookie, csrf: { [CSRF_HEADER]: String(me.json?.csrfToken) }, tenantId: me.json.tenantId as TenantId, me };
  };

  return {
    db, api, config, external, temporal, logger, audit: new PgAuditLog(db, { logger }), call, signIn,
    async close() {
      await new Promise<void>((r) => server.close(() => r()));
      await db.close();
    },
  };
}
