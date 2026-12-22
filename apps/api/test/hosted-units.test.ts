/** The hosted adapters on their own (connect exchange, Git URL probe, tenant Temporal routing, repo targets, secrets). */
import { describe, expect, it } from 'vitest';
import { defineSignal } from '@temporalio/workflow';
import type { HttpClient, Target } from '@cvecatcher/contracts';
import { InMemorySecretStore, InMemoryTargetRepository, RecordingLogger, tenantContext } from '@cvecatcher/contracts/fakes';
import { DeploymentConfigError } from '@cvecatcher/platform-core';
import { HOSTED_SECRETS } from '../src/config.js';
import { AnonymousActorAuditLog, WorkspaceSetupAccounts } from '../src/hosted/adapters.js';
import { HostConnectExchanger, HttpGitUrlProbe, registryOAuthConfig } from '../src/hosted/connect.js';
import { PLATFORM_TENANT, SecretResolver } from '../src/hosted/secrets.js';
import { CachingTenantTemporal, TenantWorkflowSignaler, withRequestTenant, tenantRecordingAuthenticator, type TenantTemporalClient } from '../src/hosted/temporal.js';
import type { Principal } from '../src/auth/principal.js';
import type { AccountsPort } from '../src/auth/ports.js';

type Req = Parameters<HttpClient['request']>[0];
class ScriptedHttp implements HttpClient {
  readonly calls: Req[] = [];
  constructor(private readonly answer: (r: Req) => { status: number; json?: unknown; headers?: Record<string, string> }) {}
  async request(r: Req) {
    this.calls.push(r);
    const a = this.answer(r);
    return { status: a.status, headers: a.headers ?? {}, body: new TextEncoder().encode(a.json === undefined ? '' : JSON.stringify(a.json)) };
  }
}

const GH = { appId: '1', slug: 'vc', clientId: 'Iv1.x', clientSecret: 'gh-secret', privateKey: HOSTED_SECRETS.githubAppPrivateKey };

describe('HostConnectExchanger', () => {
  it('GitHub: confirms the installation through the user token', async () => {
    const http = new ScriptedHttp((r) => r.url.endsWith('/login/oauth/access_token')
      ? { status: 200, json: { access_token: 'ghu_x' } }
      : { status: 200, json: { installations: [{ id: 11 }, { id: 42 }] } });
    const ex = new HostConnectExchanger({ http, github: GH, oauth: {} });
    expect(await ex.complete({ provider: 'github', code: 'c', installationId: '42', redirectUri: 'https://app/cb' })).toEqual({ account: '42', auth: 'app' });
    expect(http.calls[1]!.headers!['authorization']).toBe('Bearer ghu_x');
    await expect(ex.complete({ provider: 'github', code: 'c', installationId: '99', redirectUri: 'https://app/cb' })).rejects.toThrow(/not accessible/);
    await expect(ex.complete({ provider: 'github', installationId: '42', redirectUri: 'https://app/cb' })).rejects.toThrow(/Request user authorization/);
  });

  it('GitHub sign-in page: lists the installations the person can access (pages), read-only ones when required', async () => {
    const page2 = Array.from({ length: 100 }, (_, i) => ({ id: 1000 + i, permissions: { contents: 'read' } }));
    const http = new ScriptedHttp((r) => r.url.endsWith('/login/oauth/access_token')
      ? { status: 200, json: { access_token: 'ghu_x' } }
      : r.url.includes('page=1&') || r.url.endsWith('page=1')
        ? { status: 200, json: { installations: page2 } }
        : { status: 200, json: { installations: [{ id: 42, permissions: { contents: 'read', metadata: 'read' } }, { id: 7, permissions: { contents: 'write' } }] } });
    const all = await new HostConnectExchanger({ http, github: GH, oauth: {} }).githubInstallations({ code: 'c', redirectUri: 'https://app/cb' });
    expect(all).toHaveLength(102);
    expect(all.slice(-2)).toEqual(['42', '7']);
    expect(new URLSearchParams(String(http.calls[0]!.body)).get('redirect_uri')).toBe('https://app/cb');
    const readOnly = await new HostConnectExchanger({ http, github: GH, oauth: {}, requireReadOnlyGitHubApp: true }).githubInstallations({ code: 'c', redirectUri: 'https://app/cb' });
    expect(readOnly).toHaveLength(101);
    expect(readOnly).not.toContain('7');
    const onlyWritable = new ScriptedHttp((r) => r.url.endsWith('/login/oauth/access_token') ? { status: 200, json: { access_token: 'ghu_x' } } : { status: 200, json: { installations: [{ id: 7, permissions: { contents: 'write' } }] } });
    await expect(new HostConnectExchanger({ http: onlyWritable, github: GH, oauth: {}, requireReadOnlyGitHubApp: true }).githubInstallations({ code: 'c', redirectUri: 'https://app/cb' })).rejects.toMatchObject({ details: { code: 'app_not_read_only' } });
    const none = new ScriptedHttp((r) => r.url.endsWith('/login/oauth/access_token') ? { status: 200, json: { access_token: 'ghu_x' } } : { status: 200, json: { installations: [] } });
    expect(await new HostConnectExchanger({ http: none, github: GH, oauth: {}, requireReadOnlyGitHubApp: true }).githubInstallations({ code: 'c', redirectUri: 'https://app/cb' })).toEqual([]);
  });

  it('GitLab OAuth: exchanges the code, stores access + refresh token, account "*" and the person\'s user id', async () => {
    const http = new ScriptedHttp((r) => r.url.endsWith('/api/v4/user')
      ? { status: 200, json: { id: 4711, username: 'not-read', email: 'not-read@example.com' } }
      : { status: 200, json: { access_token: 'gl-at', refresh_token: 'gl-rt', expires_in: 7200 } });
    const ex = new HostConnectExchanger({ http, oauth: { gitlab: { clientId: 'id', clientSecret: 'sec' } } });
    const r = await ex.complete({ provider: 'gitlab', host: 'https://gitlab.acme.example', code: 'c', redirectUri: 'https://app/cb' });
    expect(r.account).toBe('*');
    expect(r.userId).toBe('4711');
    expect(r.auth).toBe('oauth');
    expect(http.calls[1]).toMatchObject({ method: 'GET', url: 'https://gitlab.acme.example/api/v4/user', headers: { authorization: 'Bearer gl-at' } });
    expect(JSON.stringify(r)).not.toContain('not-read');
    expect(JSON.parse(r.credential!)).toMatchObject({ accessToken: 'gl-at', refreshToken: 'gl-rt' });
    expect(http.calls[0]!.url).toBe('https://gitlab.acme.example/oauth/token');
    expect(new URLSearchParams(String(http.calls[0]!.body)).get('client_secret')).toBe('sec');
  });

  it('Bitbucket uses HTTP basic client auth; Azure DevOps resolves the one organisation', async () => {
    const http = new ScriptedHttp((r) => {
      if (r.url.includes('profiles/me')) return { status: 200, json: { id: 'me-1' } };
      if (r.url.includes('_apis/accounts')) return { status: 200, json: { value: [{ accountName: 'acme' }] } };
      if (r.url === 'https://api.bitbucket.org/2.0/user') return { status: 200, json: { uuid: '{b1e5-uuid}' } };
      return { status: 200, json: { access_token: 'at' } };
    });
    const ex = new HostConnectExchanger({ http, oauth: { bitbucket: { clientId: 'b', clientSecret: 'bs' }, 'azure-devops': { clientId: 'a', clientSecret: 'as' } } });
    expect(await ex.complete({ provider: 'bitbucket', code: 'c', redirectUri: 'https://app/cb' })).toMatchObject({ account: '*', userId: '{b1e5-uuid}' });
    expect(http.calls[0]!.headers!['authorization']).toBe(`Basic ${Buffer.from('b:bs').toString('base64')}`);
    expect(http.calls[1]!.headers!['authorization']).toBe('Bearer at');
    expect((await ex.complete({ provider: 'azure-devops', code: 'c', redirectUri: 'https://app/cb' })).account).toBe('acme');
  });

  it('refuses unconfigured providers, missing codes and rejected tokens; never echoes secrets', async () => {
    const http = new ScriptedHttp(() => ({ status: 401, json: { message: 'bad' } }));
    const ex = new HostConnectExchanger({ http, oauth: {} });
    await expect(ex.complete({ provider: 'gitea', code: 'c', redirectUri: 'x' })).rejects.toThrow(/not configured/);
    const err = await ex.inspectToken({ provider: 'gitlab', token: 'glpat-SECRET' }).catch((e: Error) => e);
    expect(String(err)).toMatch(/HTTP 401/);
    expect(String(err)).not.toContain('glpat-SECRET');
    await expect(ex.inspectToken({ provider: 'github', token: 'x' })).rejects.toThrow();
  });

  // WP-104 (PR #99 finding A): the person's provider user id, so a second person in the same workspace can connect.
  it('gitlab token: names the person', async () => {
    const http = new ScriptedHttp((r) => r.url === 'https://gitlab.com/api/v4/user' ? { status: 200, json: { id: 4711 } } : { status: 404 });
    const ex = new HostConnectExchanger({ http, oauth: {} });
    expect(await ex.inspectToken({ provider: 'gitlab', token: 'glpat-x' })).toEqual({ account: '*', userId: '4711' });
    expect(http.calls[0]!.headers!['private-token']).toBe('glpat-x');
  });

  it('gitea and bitbucket tokens: name the person (self-managed Gitea host honoured)', async () => {
    const http = new ScriptedHttp((r) => {
      if (r.url === 'https://git.acme.example/api/v1/user') return { status: 200, json: { id: 12, login: 'x' } };
      if (r.url === 'https://api.bitbucket.org/2.0/user') return { status: 200, json: { uuid: '{0f0e-1}', display_name: 'x' } };
      return { status: 404 };
    });
    const ex = new HostConnectExchanger({ http, oauth: {} });
    expect(await ex.inspectToken({ provider: 'gitea', host: 'https://git.acme.example', token: 'gt' })).toEqual({ account: '*', userId: '12' });
    expect(http.calls[0]!.headers!['authorization']).toBe('token gt');
    expect(await ex.inspectToken({ provider: 'bitbucket', token: 'bb' })).toEqual({ account: '*', userId: '{0f0e-1}' });
    expect(http.calls[1]!.headers!['authorization']).toBe('Bearer bb');
  });

  it('gitea OAuth: the access token goes in the "token" scheme to /api/v1/user', async () => {
    const http = new ScriptedHttp((r) => r.url.endsWith('/api/v1/user') ? { status: 200, json: { id: 7 } } : { status: 200, json: { access_token: 'ga' } });
    const ex = new HostConnectExchanger({ http, oauth: { gitea: { clientId: 'g', clientSecret: 'gs' } } });
    expect(await ex.complete({ provider: 'gitea', code: 'c', redirectUri: 'https://app/cb' })).toMatchObject({ account: '*', userId: '7' });
    expect(http.calls[1]).toMatchObject({ url: 'https://gitea.com/api/v1/user', headers: { authorization: 'token ga' } });
  });

  it('refuses a host answer without a usable user id, never echoing the token', async () => {
    for (const json of [{}, { id: '' }, { id: 'a b' }, { id: 1.5 }, null]) {
      const ex = new HostConnectExchanger({ http: new ScriptedHttp(() => ({ status: 200, json })), oauth: {} });
      const err = await ex.inspectToken({ provider: 'gitlab', token: 'glpat-SECRET' }).catch((e: Error) => e);
      expect(String(err)).toMatch(/no user id/);
      expect(String(err)).not.toContain('glpat-SECRET');
    }
  });

  it('refresh settings per provider', () => {
    const r = registryOAuthConfig({ bitbucket: { clientId: 'b', clientSecret: 'bs' }, 'azure-devops': { clientId: 'a', clientSecret: 'as' } });
    expect(r.bitbucket).toMatchObject({ clientAuth: 'basic', tokenUrl: 'https://bitbucket.org/site/oauth2/access_token' });
    expect(r['azure-devops']?.scope).toContain('offline_access');
  });
});

describe('HttpGitUrlProbe', () => {
  it('accepts upload-pack advertisements and auth challenges, rejects web pages', async () => {
    const http = new ScriptedHttp((r): { status: number; headers?: Record<string, string> } => r.url.startsWith('https://git.example.com/ok.git')
      ? { status: 200, headers: { 'Content-Type': 'application/x-git-upload-pack-advertisement' } }
      : r.url.startsWith('https://git.example.com/private') ? { status: 401 } : { status: 200, headers: { 'content-type': 'text/html' } });
    const probe = new HttpGitUrlProbe(http);
    expect(await probe.isGitRepository({ cloneUrl: 'https://git.example.com/ok.git' })).toBe(true);
    expect(http.calls[0]!.url).toBe('https://git.example.com/ok.git/info/refs?service=git-upload-pack');
    expect(await probe.isGitRepository({ cloneUrl: 'https://git.example.com/private/x.git' })).toBe(true);
    expect(await probe.isGitRepository({ cloneUrl: 'https://git.example.com/page' })).toBe(false);
    expect(await probe.isGitRepository({ cloneUrl: 'ssh://git@git.example.com/x.git' })).toBe(true);
    expect(await probe.isGitRepository({ cloneUrl: 'http://git.example.com/x.git' })).toBe(false);
  });
});

describe('tenant Temporal routing', () => {
  const sig = defineSignal<[{ v: number }]>('humanVerdict');
  const recorded: string[] = [];
  const temporal = new CachingTenantTemporal((t) => ({
    workflow: { getHandle: (id: string) => ({ signal: async () => { recorded.push(`${t}:${id}`); } }) } as unknown as TenantTemporalClient['workflow'],
  }));
  const principal = (tenantId: string, anonymous = false) => ({ tenantId, ...(anonymous ? { anonymous: true } : {}) }) as unknown as Principal;

  it('signals with the authenticated tenant\'s client; fails closed without one', async () => {
    const signaler = new TenantWorkflowSignaler(temporal);
    const auth = tenantRecordingAuthenticator({ authenticate: async () => principal('t-a') });
    await withRequestTenant(async () => {
      await auth.authenticate({} as never);
      await signaler.signal('lifecycle:f1', sig, { v: 1 });
    });
    expect(recorded).toEqual(['t-a:lifecycle:f1']);
    await expect(withRequestTenant(() => signaler.signal('lifecycle:f2', sig, { v: 1 }))).rejects.toThrow(/no tenant/);
    const anon = tenantRecordingAuthenticator({ authenticate: async () => principal('t-op', true) });
    await expect(withRequestTenant(async () => { await anon.authenticate({} as never); await signaler.signal('x', sig, { v: 1 }); })).rejects.toThrow(/no tenant/);
    expect(await temporal.clientFor('t-a')).toBe(await temporal.clientFor('t-a'));
  });
});

describe('adapters', () => {
  it('WorkspaceSetupAccounts grants the products and never fails sign-up for it', async () => {
    const started: string[] = [];
    const inner = { createWorkspace: async () => ({ tenantId: 't-new' }) } as unknown as AccountsPort;
    const logger = new RecordingLogger();
    const ok = new WorkspaceSetupAccounts(inner, async (t) => started.push(t), logger);
    expect(await ok.createWorkspace({ name: 'x', ownerId: 'u', region: 'eu' }, 'now')).toEqual({ tenantId: 't-new' });
    expect(started).toEqual(['t-new']);
    const failing = new WorkspaceSetupAccounts(inner, async () => { throw new TypeError('db down'); }, logger);
    expect(await failing.createWorkspace({ name: 'x', ownerId: 'u', region: 'eu' }, 'now')).toEqual({ tenantId: 't-new' });
    expect(logger.lines.find((l) => l.level === 'error')?.fields).toMatchObject({ tenant_id: 't-new', error: 'TypeError' });
  });

  it('AnonymousActorAuditLog records anonymous public actions as a system actor', async () => {
    const seen: unknown[] = [];
    const log = new AnonymousActorAuditLog({ append: async (e) => { seen.push(e.actor); return e as never; }, list: async () => [], verify: async () => ({ ok: true }) });
    await log.append({ tenantId: 't', actor: { type: 'human', ref: 'anonymous' }, action: 'a', subject: { type: 's', id: 'i' }, data: {} });
    await log.append({ tenantId: 't', actor: { type: 'human', ref: 'pr_1' }, action: 'a', subject: { type: 's', id: 'i' }, data: {} });
    expect(seen).toEqual([{ type: 'system', ref: 'anonymous' }, { type: 'human', ref: 'pr_1' }]);
  });
});

describe('SecretResolver', () => {
  it('env wins, then the SecretStore, then auto-create; missing ones are listed together without values', async () => {
    const secrets = new InMemorySecretStore();
    await secrets.put(PLATFORM_TENANT, 'email.unsubscribe_secret', 'stored-value');
    const r = new SecretResolver({ VC_GITHUB_APP_PRIVATE_KEY: 'from-env' }, secrets, new RecordingLogger());
    expect(await r.get(HOSTED_SECRETS.githubAppPrivateKey)).toBe('from-env');
    expect(await r.get(HOSTED_SECRETS.unsubscribe)).toBe('stored-value');
    const created = await r.get(HOSTED_SECRETS.connectState);
    expect(created.length).toBeGreaterThanOrEqual(32);
    expect(await r.get(HOSTED_SECRETS.connectState)).toBe(created);
    r.assertComplete();
    const empty = new SecretResolver({}, new InMemorySecretStore(), new RecordingLogger());
    await empty.get(HOSTED_SECRETS.githubAppPrivateKey);
    const err = (() => { try { empty.assertComplete(); } catch (e) { return e; } return null; })();
    expect(err).toBeInstanceOf(DeploymentConfigError);
    expect((err as DeploymentConfigError).problems).toEqual([
      'VC_GITHUB_APP_PRIVATE_KEY (or SecretStore "platform/github.app_private_key") is required',
    ]);
  });
});
