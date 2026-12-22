/**
 * WP-104 launch fixes in the worker:
 * - VC_MIGRATIONS=external: no migrate() at start (PR #98 finding 1); the least-privilege vc_worker login starts.
 * - The hosted email unsubscribe secret comes from the SecretStore like the API, and links go to the API (findings 2-3).
 * - OAuth refresh parity with the API: Azure DevOps scope, default token URLs, self-managed hosts (finding 4).
 */
import type { AddressInfo } from 'node:net';
import { afterEach, describe, expect, it } from 'vitest';
import type { GitConnection, HttpClient } from '@cvecatcher/contracts';
import { FakeGitConnectionStore, fixedClock, InMemorySecretStore, RecordingLogger, tenantContext } from '@cvecatcher/contracts/fakes';
import { unsubscribeUrl } from '@cvecatcher/notify';
import { createPgliteDb, DefaultGitHostRegistry, migrate, PgSecretStore, RecordedHttpClient, ScriptedCommandRunner, type Db } from '@cvecatcher/platform-core';
import { migrationDirs } from '../src/compose.js';
import { createHostCredentials } from '../src/hosts/credentials.js';
import {
  AZURE_DEVOPS_OAUTH_SCOPE, connectionOAuth, hostedGitOAuth, oauthTokenUrl, parseWorkerEnv, PLATFORM_SECRET_TENANT, resolveHostedEmail,
  resolveUnsubscribeSecrets, UNSUBSCRIBE_SECRET_NAME,
} from '../src/hosted/extra-env.js';
import { MigrationsPendingError, parseMigrationsMode, pendingMigrations, runWorker, type RunningWorker, type RunWorkerOptions } from '../src/main.js';
// @ts-expect-error plain JavaScript module without types (deploy/prod's migrate service runs it as is)
import { ensureServiceRoles } from '../../../deploy/prod/migrate/roles.mjs';
import { config, fakeModules, FakeScheduleGateway, FakeWorkerFactory, workerEnv } from './helpers.js';

const running: RunningWorker[] = [];
const dbs: Db[] = [];
afterEach(async () => {
  for (const r of running.splice(0)) await r.stop();
  for (const d of dbs.splice(0)) await d.close(); // one PGlite per test, closed right away (lessons.md 14)
});

async function freshDb(): Promise<Db> {
  const db = await createPgliteDb();
  dbs.push(db);
  return db;
}

async function start(db: Db, over: Partial<RunWorkerOptions> = {}, env: Record<string, string | undefined> = {}) {
  const logger = new RecordingLogger();
  const r = await runWorker({
    config: config(env), extra: {}, db, logger, clock: fixedClock('2026-11-30T12:00:00.000Z'), port: 0,
    compose: { modules: fakeModules(), http: new RecordedHttpClient({}), runner: new ScriptedCommandRunner({}) },
    temporal: async () => ({ workers: new FakeWorkerFactory(), schedules: new FakeScheduleGateway(), close: async () => {} }),
    ...over,
  });
  running.push(r);
  return { r, logger };
}

describe('VC_MIGRATIONS', () => {
  it('parses run (default) and external; refuses anything else by name only', () => {
    expect(parseMigrationsMode({})).toBe('run');
    expect(parseMigrationsMode({ VC_MIGRATIONS: 'run' })).toBe('run');
    expect(parseMigrationsMode({ VC_MIGRATIONS: ' External ' })).toBe('external');
    expect(() => parseMigrationsMode({ VC_MIGRATIONS: 'sometimes' })).toThrow('VC_MIGRATIONS must be "run" or "external"');
  });

  it('external on an unmigrated database: refuses to start and names the first pending file; nothing is created', async () => {
    const db = await freshDb();
    const all = await pendingMigrations(db, migrationDirs());
    expect(all.length).toBeGreaterThan(10);
    const err = await start(db, { migrations: 'external' }).then(() => null, (e: unknown) => e);
    expect(err).toBeInstanceOf(MigrationsPendingError);
    expect((err as MigrationsPendingError).pending).toEqual(all);
    const { rows } = await db.admin((sql) => sql.query<{ present: boolean }>(`SELECT to_regclass('public.schema_migrations') IS NOT NULL AS present`));
    expect(rows[0]!.present).toBe(false);
  });

  it('external after the migrate job: starts without applying anything; one missing file is reported', async () => {
    const db = await freshDb();
    await migrate(db, migrationDirs());
    const { r, logger } = await start(db, { migrations: 'external' });
    expect(r.migrations).toEqual([]);
    expect(logger.lines.some((l) => l.msg === 'migrations run externally; none pending')).toBe(true);
    await r.stop();
    running.splice(0);
    const [first] = await db.admin((sql) => sql.query<{ name: string }>(`SELECT name FROM schema_migrations ORDER BY name DESC LIMIT 1`)).then((x) => x.rows);
    await db.admin((sql) => sql.query(`DELETE FROM schema_migrations WHERE name = $1`, [first!.name]));
    expect(await pendingMigrations(db, migrationDirs())).toEqual([first!.name]);
  });

  it('as the least-privilege vc_worker login of deploy/prod (no CREATE): migrate() is refused, external mode starts', async () => {
    const db = await freshDb();
    await migrate(db, migrationDirs());
    await db.admin((sql) => ensureServiceRoles(sql, { passwords: { vc_api: 'a'.repeat(20), vc_worker: 'w'.repeat(20), vc_bridge: 'b'.repeat(20) } }));
    await db.admin((sql) => sql.query('SET ROLE vc_worker'));
    try {
      // The failing case of PR #98 finding 1: migrate() checks CREATE even when nothing is pending.
      await expect(migrate(db, migrationDirs())).rejects.toThrow(/permission denied/);
      const { r } = await start(db, { migrations: 'external' });
      expect(r.migrations).toEqual([]);
      expect(r.workers.length).toBeGreaterThan(0);
      const res = await fetch(`http://127.0.0.1:${(r.server.address() as AddressInfo).port}/readyz`);
      expect(res.status).toBe(200);
    } finally {
      for (const x of running.splice(0)) await x.stop();
      await db.admin((sql) => sql.query('RESET ROLE'));
    }
  });
});

const EMAIL_ENV = {
  VC_HOSTED: '1', VC_APP_BASE_URL: 'https://app.x.example', VC_PUBLIC_API_URL: 'https://api.x.example',
  VC_EMAIL_PROVIDER: 'resend', VC_RESEND_API_KEY: 're_test', VC_EMAIL_FROM: 'alerts@mail.x.example',
  VC_EMAIL_COMPANY_NAME: 'X Ltd', VC_EMAIL_POSTAL_ADDRESS: '1 Street, City',
};

describe('hosted email: unsubscribe secret and link base', () => {
  it('parseWorkerEnv no longer needs VC_EMAIL_UNSUBSCRIBE_SECRETS (the old parser threw)', () => {
    const p = parseWorkerEnv(EMAIL_ENV);
    expect(p.extra.hosted?.appBaseUrl).toBe('https://app.x.example');
    expect(p.extra.hosted?.email).toBeUndefined(); // filled in once the SecretStore is open
    expect(p.hostedEmailEnv?.['VC_EMAIL_PROVIDER']).toBe('resend');
    expect(parseWorkerEnv({ VC_HOSTED: '1', VC_APP_BASE_URL: 'https://app.x.example' }).hostedEmailEnv).toBeUndefined();
    expect(parseWorkerEnv({ VC_EMAIL_PROVIDER: 'resend' }).extra.hosted).toBeUndefined(); // self-hosted: unchanged
  });

  it('env wins; else the API\'s SecretStore entry; else one is created and read back', async () => {
    const secrets = new InMemorySecretStore();
    const logger = new RecordingLogger();
    expect(await resolveUnsubscribeSecrets({ VC_EMAIL_UNSUBSCRIBE_SECRETS: 'e'.repeat(40) }, secrets, logger)).toBe('e'.repeat(40));
    expect(await secrets.get(PLATFORM_SECRET_TENANT, UNSUBSCRIBE_SECRET_NAME)).toBeNull();
    await secrets.put(PLATFORM_SECRET_TENANT, UNSUBSCRIBE_SECRET_NAME, 's'.repeat(43)); // what the API created
    expect(await resolveUnsubscribeSecrets({}, secrets, logger)).toBe('s'.repeat(43));
    const empty = new InMemorySecretStore();
    const made = await resolveUnsubscribeSecrets({}, empty, logger);
    expect(made.length).toBeGreaterThanOrEqual(32);
    expect(await empty.get(PLATFORM_SECRET_TENANT, UNSUBSCRIBE_SECRET_NAME)).toBe(made);
    expect(JSON.stringify(logger.lines)).not.toContain(made);
  });

  it('worker email links to the API, signed with the shared secret', async () => {
    const secrets = new InMemorySecretStore();
    await secrets.put(PLATFORM_SECRET_TENANT, UNSUBSCRIBE_SECRET_NAME, 'k'.repeat(43));
    const c = await resolveHostedEmail(EMAIL_ENV, secrets, new RecordingLogger());
    expect(new URL(unsubscribeUrl(c.appBaseUrl, 't')).origin).toBe('https://api.x.example');
    expect(c.unsubscribe.secrets).toEqual(['k'.repeat(43)]);
    const logger = new RecordingLogger();
    const legacy = await resolveHostedEmail({ ...EMAIL_ENV, VC_PUBLIC_API_URL: undefined }, secrets, logger);
    expect(legacy.appBaseUrl).toBe('https://app.x.example');
    expect(logger.lines.some((l) => l.level === 'warn' && /VC_PUBLIC_API_URL/.test(l.msg))).toBe(true);
  });

  it('runWorker (hosted): reads the secret the API stored in the Postgres SecretStore and builds the mailer', async () => {
    const db = await freshDb();
    const env = workerEnv(EMAIL_ENV);
    const parsed = parseWorkerEnv(env);
    const { r } = await start(db, {
      config: config(EMAIL_ENV), extra: parsed.extra, hostedEmailEnv: parsed.hostedEmailEnv!,
      compose: { modules: fakeModules(), http: new RecordedHttpClient({}), runner: new ScriptedCommandRunner({}), hosted: { registry: new DefaultGitHostRegistry([]) } },
    });
    expect(r.composition.hosted?.mailer).toBeDefined();
    const store = new PgSecretStore(db, r.composition.kms);
    const stored = await store.get(PLATFORM_SECRET_TENANT, UNSUBSCRIBE_SECRET_NAME);
    expect(stored).toMatch(/^[A-Za-z0-9_-]{43}$/); // created once; the API reads the same entry
    // A restart reads it back instead of creating another one.
    await r.stop();
    running.splice(0);
    const again = await start(db, {
      config: config(EMAIL_ENV), extra: parsed.extra, hostedEmailEnv: parsed.hostedEmailEnv!,
      compose: { modules: fakeModules(), http: new RecordedHttpClient({}), runner: new ScriptedCommandRunner({}), hosted: { registry: new DefaultGitHostRegistry([]) } },
    });
    expect(again.logger.lines.some((l) => l.msg === 'created a platform secret (first start)')).toBe(false);
    expect(await store.get(PLATFORM_SECRET_TENANT, UNSUBSCRIBE_SECRET_NAME)).toBe(stored);
  });
});

describe('OAuth refresh parity with the API', () => {
  it('Azure DevOps sends the Entra ID scope; token URLs default to the API\'s; Bitbucket uses basic client auth', () => {
    const o = hostedGitOAuth({
      VC_GIT_AZURE_DEVOPS_CLIENT_ID: 'a', VC_GIT_AZURE_DEVOPS_CLIENT_SECRET: 'as',
      VC_GIT_BITBUCKET_CLIENT_ID: 'b', VC_GIT_BITBUCKET_CLIENT_SECRET: 'bs',
      VC_GIT_GITLAB_CLIENT_ID: 'g', VC_GIT_GITLAB_CLIENT_SECRET: 'gs', VC_GIT_GITLAB_TOKEN_URL: 'https://login.example.com/token',
      VC_GIT_GITEA_CLIENT_ID: 'only-half',
    });
    expect(o['azure-devops']).toEqual({ tokenUrl: 'https://login.microsoftonline.com/common/oauth2/v2.0/token', clientId: 'a', clientSecret: 'as', scope: AZURE_DEVOPS_OAUTH_SCOPE });
    expect(o.bitbucket).toEqual({ tokenUrl: 'https://bitbucket.org/site/oauth2/access_token', clientId: 'b', clientSecret: 'bs', clientAuth: 'basic' });
    expect(o.gitlab?.tokenUrl).toBe('https://login.example.com/token'); // pinned by the operator
    expect(o.gitea).toBeUndefined();
    expect(parseWorkerEnv({ VC_HOSTED: '1', VC_APP_BASE_URL: 'https://app.x', VC_GIT_AZURE_DEVOPS_CLIENT_ID: 'a', VC_GIT_AZURE_DEVOPS_CLIENT_SECRET: 's' }).extra.hosted?.gitOAuth['azure-devops']?.scope).toBe(AZURE_DEVOPS_OAUTH_SCOPE);
  });

  it('self-managed GitLab and Gitea refresh at their own host; pinned URLs and other providers are left alone', () => {
    const gl = { tokenUrl: oauthTokenUrl('gitlab'), clientId: 'g', clientSecret: 's' };
    expect(connectionOAuth('gitlab', gl, 'https://git.acme.example/').tokenUrl).toBe('https://git.acme.example/oauth/token');
    expect(connectionOAuth('gitea', { ...gl, tokenUrl: oauthTokenUrl('gitea') }, 'https://code.acme.example').tokenUrl).toBe('https://code.acme.example/login/oauth/access_token');
    expect(connectionOAuth('gitlab', gl, undefined)).toBe(gl);
    expect(connectionOAuth('gitlab', { ...gl, tokenUrl: 'https://pinned.example/token' }, 'https://git.acme.example').tokenUrl).toBe('https://pinned.example/token');
    const az = { tokenUrl: oauthTokenUrl('azure-devops'), clientId: 'a', clientSecret: 's', scope: AZURE_DEVOPS_OAUTH_SCOPE };
    expect(connectionOAuth('azure-devops', az, 'https://tfs.acme.example')).toBe(az);
  });

  it('createHostCredentials refreshes a self-managed GitLab connection at its host, a gitlab.com one at gitlab.com', async () => {
    const calls: { url: string; body: string }[] = [];
    const http: HttpClient = {
      request: async (r) => {
        calls.push({ url: r.url, body: String(r.body) });
        return { status: 200, headers: {}, body: new TextEncoder().encode(JSON.stringify({ access_token: `new-${calls.length}`, expires_in: 7200 })) };
      },
    };
    const connections = new FakeGitConnectionStore();
    const secrets = new InMemorySecretStore();
    const ctx = tenantContext('t-acme');
    const expired = JSON.stringify({ accessToken: 'old', refreshToken: 'rt', expiresAt: '2026-01-01T00:00:00.000Z' });
    const mk = async (host: string | undefined, ref: string): Promise<GitConnection> => {
      await secrets.put('t-acme', ref, expired);
      return connections.create(ctx, { provider: 'gitlab', auth: 'oauth', account: `user:${ref}`, secretRef: ref, createdBy: 'u', ...(host ? { host } : {}) }, '2026-11-30T00:00:00Z');
    };
    const selfManaged = await mk('https://git.acme.example', 'sm');
    const cloud = await mk(undefined, 'cl');
    const creds = createHostCredentials({
      connections, secrets, http, clock: fixedClock('2026-11-30T12:00:00.000Z'),
      oauth: hostedGitOAuth({ VC_GIT_GITLAB_CLIENT_ID: 'g', VC_GIT_GITLAB_CLIENT_SECRET: 'gs' }),
    });
    const a = await creds.forTarget(ctx, 'gitlab', { ref: 'grp/a', connectionId: selfManaged.id });
    const b = await creds.forTarget(ctx, 'gitlab', { ref: 'grp/b', connectionId: cloud.id });
    expect(calls.map((c) => c.url)).toEqual(['https://git.acme.example/oauth/token', 'https://gitlab.com/oauth/token']);
    expect(a.credential).toMatchObject({ kind: 'oauth', accessToken: 'new-1' });
    expect(b.credential).toMatchObject({ kind: 'oauth', accessToken: 'new-2' });
  });
});
