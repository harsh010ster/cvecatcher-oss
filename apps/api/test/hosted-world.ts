import { FEATURE_FLAGS } from '@cvecatcher/contracts';
import { flagEnvName } from '@cvecatcher/platform-core';
import { TELEMETRY_MIGRATIONS_DIR } from '@cvecatcher/telemetry';
/**
 * WP-98 hosted test world: the real hosted composition (hosted/compose.ts) on PGlite with every migration, real
 * LocalKms + PgSecretStore, and fakes for every external service behind ONE HttpClient:
 *   - sign-in providers: the accounts package's FakeOAuthServer (recorded provider responses);
 *   - Postmark: records every email and answers like the real API;
 *   - GitLab: answers the token check of the connect flow.
 * Git hosts are FakeGitHostRegistry (repo listing), Temporal is a recording client per tenant. No network, no Docker.
 */
import { randomBytes } from 'node:crypto';
import type { AddressInfo } from 'node:net';
import type { Server } from 'node:http';
import { fileURLToPath } from 'node:url';
import type { HttpClient, TenantId } from '@cvecatcher/contracts';
import { FakeGitHostClient, FakeGitHostRegistry, fixedClock, RecordingLogger } from '@cvecatcher/contracts/fakes';
import { INVENTORY_MIGRATIONS_DIR } from '@cvecatcher/inventory';
import { createPgliteDb, LocalKms, migrate, parseMasterKey, PgPersonalRefStore, PgSecretStore, ScriptedCommandRunner, type Db } from '@cvecatcher/platform-core';
import { ACCOUNTS_MIGRATIONS } from '../../../packages/accounts/src/index.js';
import { FakeOAuthServer } from '../../../packages/accounts/test/fake-oauth.js';
import { NOTIFY_MIGRATIONS } from '../../../packages/notify/src/email/pg/index.js';
import { CSRF_HEADER, SESSION_COOKIE } from '../src/auth/cookies.js';
import { parseHostedConfig } from '../src/config.js';
import { composeHostedApi, type HostedApi, type HostedExternal } from '../src/hosted/compose.js';
import { createHostedServer } from '../src/hosted/http.js';
import { CachingTenantTemporal, type TenantTemporalClient } from '../src/hosted/temporal.js';

const dir = (p: string) => fileURLToPath(new URL(`../../../${p}`, import.meta.url));
export const MIGRATIONS = [
  dir('packages/platform-core/migrations'), dir('packages/advisory-plane/migrations'), INVENTORY_MIGRATIONS_DIR, dir('packages/ownership/migrations'),
  dir('products/detect/migrations'), ACCOUNTS_MIGRATIONS, NOTIFY_MIGRATIONS, TELEMETRY_MIGRATIONS_DIR,
];

export const NOW = '2026-11-29T12:00:00.000Z';
export const API = 'https://api.cvecatcher.example';
export const APP = 'https://app.cvecatcher.example';
export const POSTMARK_WEBHOOK_AUTH = 'pm-hook:pm-hook-password-test';

/** VC_FLAG_<KEY>=on for every flag: the whole product (security suites, WP-98 scenario). */
export const ALL_FLAGS_ON: Record<string, string> = Object.fromEntries(FEATURE_FLAGS.map((f) => [flagEnvName(f), 'on']));

/** A complete hosted environment (values are test-only). */
export function hostedEnv(over: Record<string, string | undefined> = {}): Record<string, string | undefined> {
  return {
    VC_HOSTED: '1',
    VC_PUBLIC_API_URL: API,
    VC_PUBLIC_APP_URL: APP,
    VC_AUTH_GITHUB_CLIENT_ID: 'client-123',
    VC_AUTH_GITHUB_CLIENT_SECRET: 'secret-xyz-do-not-log',
    VC_EMAIL_PROVIDER: 'postmark',
    VC_POSTMARK_SERVER_TOKEN: 'pm-server-token-test',
    VC_POSTMARK_WEBHOOK_BASIC_AUTH: POSTMARK_WEBHOOK_AUTH,
    VC_EMAIL_FROM: 'hello@mail.cvecatcher.example',
    VC_EMAIL_COMPANY_NAME: 'Cvecatcher Ltd',
    VC_EMAIL_POSTAL_ADDRESS: '1 Example Street, 10115 Berlin, Germany',
    VC_CONNECT_GITLAB_CLIENT_ID: 'gl-connect-client',
    VC_CONNECT_GITLAB_CLIENT_SECRET: 'gl-connect-secret-test',
    ...over,
  };
}

export interface Sent { to: string; subject: string; text: string; html: string }

/** One HttpClient for every external service. Unknown URLs fail the test loudly. */
export class ExternalServices implements HttpClient {
  readonly oauth = new FakeOAuthServer();
  readonly emails: Sent[] = [];
  readonly unexpected: string[] = [];
  readonly gitlabTokens = new Set(['glpat-hostedworld-0001']);

  async request(req: Parameters<HttpClient['request']>[0]): ReturnType<HttpClient['request']> {
    const u = new URL(req.url);
    const body = typeof req.body === 'string' ? req.body : req.body ? new TextDecoder().decode(req.body) : '';
    const reply = (status: number, json: unknown) => ({ status, headers: { 'content-type': 'application/json' }, body: new TextEncoder().encode(JSON.stringify(json)) });
    if (u.host === 'api.postmarkapp.com' && u.pathname === '/email') {
      const m = JSON.parse(body) as { To: string; Subject: string; TextBody: string; HtmlBody: string };
      this.emails.push({ to: m.To, subject: m.Subject, text: m.TextBody, html: m.HtmlBody });
      return reply(200, { ErrorCode: 0, Message: 'OK', MessageID: `pm-${this.emails.length}`, To: m.To });
    }
    if (u.host === 'gitlab.com' && u.pathname === '/api/v4/user' && req.headers?.['private-token']) {
      return this.gitlabTokens.has(req.headers['private-token']) ? reply(200, { id: 7, username: 'ada' }) : reply(401, { message: '401 Unauthorized' });
    }
    if (['github.com', 'api.github.com'].includes(u.host)) return this.oauth.request(req);
    this.unexpected.push(`${req.method} ${u.origin}${u.pathname}`);
    return reply(599, { error: 'unexpected request in test' });
  }
}

export class RecordingTemporal {
  readonly starts: { tenantId: TenantId; workflowType: string; workflowId: string; args: unknown[] }[] = [];
  readonly signals: { tenantId: TenantId; workflowId: string; name: string }[] = [];
  readonly temporal = new CachingTenantTemporal((tenantId): TenantTemporalClient => ({
    workflow: {
      getHandle: (workflowId: string) => ({
        signal: async (def: { name: string }) => {
          this.signals.push({ tenantId, workflowId, name: def.name });
        },
      }),
      start: async (workflowType: string, opts: { workflowId: string; args: unknown[] }) => {
        this.starts.push({ tenantId, workflowType, workflowId: opts.workflowId, args: opts.args });
        return {};
      },
      signalWithStart: async (workflowType: string, opts: { workflowId: string; args: unknown[] }) => {
        this.starts.push({ tenantId, workflowType, workflowId: opts.workflowId, args: opts.args });
        return {};
      },
    } as unknown as TenantTemporalClient['workflow'],
  }));
}

export interface Res {
  status: number;
  json: any;
  text: string;
  headers: Headers;
  location: string | null;
  setCookie(name: string): string | undefined;
}

export interface HostedWorld {
  db: Db;
  api: HostedApi;
  external: ExternalServices;
  temporal: RecordingTemporal;
  gitlab: FakeGitHostClient;
  secrets: PgSecretStore;
  logger: RecordingLogger;
  clock: ReturnType<typeof fixedClock>;
  call(method: string, path: string, o?: { cookie?: string; body?: unknown; raw?: string; headers?: Record<string, string> }): Promise<Res>;
  signIn(provider?: string): Promise<{ cookie: string; csrf: Record<string, string>; me: Res }>;
  close(): Promise<void>;
}

/** `overrides`: extra test seams for composeHostedApi. */
export async function startHostedWorld(
  env: Record<string, string | undefined> = hostedEnv(),
  overrides: Partial<NonNullable<HostedExternal['overrides']>> = {},
): Promise<HostedWorld> {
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
    hosted: parseHostedConfig(env),
    env,
    tenantId: 't-operator',
    tenantName: 'cvecatcher (operator)',
    db, kms, secrets, personalRefs, logger, clock,
    readinessChecks: { database: async () => true },
    external: {
      http: external,
      commands: new ScriptedCommandRunner({}),
      temporal: temporal.temporal,
      overrides: { gitHosts: new FakeGitHostRegistry({ gitlab }), resolveHost: async () => ['93.184.216.34'], ...overrides },
    },
  });
  const server: Server = createHostedServer(api.handler);
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
  const origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;

  const call: HostedWorld['call'] = async (method, path, o = {}) => {
    const headers: Record<string, string> = { ...o.headers };
    if (o.cookie) headers['cookie'] = o.cookie;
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

  const signIn: HostedWorld['signIn'] = async (provider = 'github') => {
    const start = await call('GET', `/v1/auth/${provider}/start?returnTo=/onboarding`);
    if (start.status !== 302) throw new Error(`start failed: ${start.status} ${start.text}`);
    const { code, state } = external.oauth.approve(start.location!);
    const cb = await call('GET', `/v1/auth/${provider}/callback?code=${code}&state=${state}`, { cookie: start.setCookie('__Secure-vc_login')! });
    const cookie = cb.setCookie(SESSION_COOKIE);
    if (!cookie) throw new Error(`callback failed: ${cb.status} ${cb.location}`);
    const me = await call('GET', '/v1/me', { cookie });
    return { cookie, csrf: { [CSRF_HEADER]: String(me.json?.csrfToken) }, me };
  };

  return {
    db, api, external, temporal, gitlab, secrets, logger, clock, call, signIn,
    async close() {
      await new Promise<void>((r) => server.close(() => r()));
      await db.close();
    },
  };
}
