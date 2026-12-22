/**
 * Installation tokens are minted read-only (request body), with a repository-only fallback for personal
 * accounts, by both GitHub clients; and the hosted installation locator (git connections), the root cause of the
 * stopped hosted scan.
 */
import { generateKeyPairSync } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import type { GitConnection, HttpClient, TenantId } from '@cvecatcher/contracts';
import { fixedClock, InMemorySecretStore, tenantContext } from '@cvecatcher/contracts/fakes';
import { ScriptedCommandRunner } from '../../src/runtime/commands.js';
import {
  FirstInstallationLocator, GitConnectionInstallationLocator, GITHUB_INSTALLATION_SECRET, GitHubApiError, GitHubAppClient, GitHubNotInstalledError,
  READ_ONLY_TOKEN_PERMISSIONS, REPOSITORY_READ_TOKEN_PERMISSIONS, SecretStoreInstallationLocator, StaticInstallationLocator,
} from '../../src/github/index.js';
import { GitHubHostClient } from '../../src/git/github.js';

const PEM = generateKeyPairSync('rsa', { modulusLength: 2048 }).privateKey.export({ type: 'pkcs1', format: 'pem' }).toString();
const API = 'https://api.github.com';
const TOKEN_URL = `${API}/app/installations/42/access_tokens`;

/** Records method, url and body; answers the token endpoint with the scripted statuses in order. */
class TokenHttp implements HttpClient {
  readonly calls: { method: string; url: string; body: unknown }[] = [];
  constructor(private readonly tokenStatuses: number[], private readonly rest: Record<string, object> = {}) {}
  async request(req: Parameters<HttpClient['request']>[0]) {
    const body = typeof req.body === 'string' ? JSON.parse(req.body) as unknown : req.body;
    this.calls.push({ method: req.method, url: req.url, body });
    const enc = (o: object, status = 200) => ({ status, headers: {}, body: new TextEncoder().encode(JSON.stringify(o)) });
    if (req.url === TOKEN_URL) {
      const status = this.tokenStatuses.shift() ?? 500;
      return status === 201 ? enc({ token: 'ghs_' + 'b'.repeat(36), expires_at: '2026-12-03T02:00:00Z' }, 201) : enc({ message: 'no' }, status);
    }
    const hit = this.rest[`${req.method} ${req.url}`];
    if (!hit) throw new Error(`no recording for ${req.method} ${req.url}`);
    return enc(hit);
  }
}

const app = (http: HttpClient) => new GitHubAppClient({
  appId: '6013722', privateKeyPem: PEM, http, commands: new ScriptedCommandRunner({}),
  installations: new StaticInstallationLocator({ 't-acme': '42' }), clock: fixedClock('2026-12-03T00:00:00.000Z'),
});

describe('read-only installation tokens', () => {
  it('GitHubAppClient asks for contents, metadata and members read only', async () => {
    const http = new TokenHttp([201]);
    await app(http).installationToken('t-acme' as TenantId);
    expect(http.calls).toEqual([{ method: 'POST', url: TOKEN_URL, body: { permissions: { contents: 'read', metadata: 'read', members: 'read' } } }]);
    expect(READ_ONLY_TOKEN_PERMISSIONS).toEqual({ contents: 'read', metadata: 'read', members: 'read' });
    // Never a write permission in any request we can send.
    for (const p of [READ_ONLY_TOKEN_PERMISSIONS, REPOSITORY_READ_TOKEN_PERMISSIONS]) expect(Object.values(p).every((v) => v === 'read')).toBe(true);
  });

  it('a personal account (no members permission, 422) gets a contents + metadata read token', async () => {
    const http = new TokenHttp([422, 201]);
    expect(await app(http).installationToken('t-acme' as TenantId)).toMatch(/^ghs_/);
    expect(http.calls.map((c) => c.body)).toEqual([
      { permissions: { contents: 'read', metadata: 'read', members: 'read' } },
      { permissions: { contents: 'read', metadata: 'read' } },
    ]);
  });

  it('other refusals are not retried with fewer permissions', async () => {
    const http = new TokenHttp([401]);
    await expect(app(http).installationToken('t-acme' as TenantId)).rejects.toBeInstanceOf(GitHubApiError);
    expect(http.calls).toHaveLength(1);
  });

  it('GitHubHostClient (listRepos per installation) mints the same read-only token', async () => {
    const http = new TokenHttp([201], { [`GET ${API}/installation/repositories?per_page=100&page=1`]: { repositories: [] } });
    const host = new GitHubHostClient({ app: app(http), http, secrets: new InMemorySecretStore(), clock: fixedClock('2026-12-03T00:00:00.000Z') });
    const conn = { id: 'c1', provider: 'github', auth: 'app', account: '42' } as GitConnection;
    await host.listRepos(tenantContext('t-acme'), conn);
    expect(http.calls[0]).toEqual({ method: 'POST', url: TOKEN_URL, body: { permissions: { contents: 'read', metadata: 'read', members: 'read' } } });
  });
});

describe('hosted installation locator (WP-141 root cause)', () => {
  const conns = (list: Partial<GitConnection>[]) => ({ list: async () => list as GitConnection[] });
  const ctxFor = (t: TenantId) => tenantContext(t);

  it('finds the installation in the workspace git connections (what the API connect flow stores)', async () => {
    const l = new GitConnectionInstallationLocator(conns([
      { id: 'c2', provider: 'github', auth: 'app', account: '77' },
      { id: 'c1', provider: 'github', auth: 'app', account: '42' },
      { id: 'c0', provider: 'gitlab', auth: 'token', account: 'me' },
      { id: 'a0', provider: 'github', auth: 'app', account: '9', host: 'ghe.example.com' },
    ]), ctxFor);
    expect(await l.installationId('t-acme' as TenantId)).toBe('42');
    expect(await new GitConnectionInstallationLocator(conns([]), ctxFor).installationId('t-acme' as TenantId)).toBeNull();
  });

  it('the secret-store locator alone does not see a hosted installation: the App client fails before fetching', async () => {
    const secrets = new InMemorySecretStore();
    const onlySecrets = new GitHubAppClient({
      appId: '6013722', privateKeyPem: PEM, http: new TokenHttp([201]), commands: new ScriptedCommandRunner({}), installations: new SecretStoreInstallationLocator(secrets),
    });
    await expect(onlySecrets.checkoutFiles(tenantContext('t-acme'), 'acme/cvecatcher', 'main', () => true)).rejects.toBeInstanceOf(GitHubNotInstalledError);
    // With the hosted chain (connections first, then the secret) the same tenant resolves.
    const chain = new FirstInstallationLocator([new GitConnectionInstallationLocator(conns([{ id: 'c1', provider: 'github', auth: 'app', account: '42' }]), ctxFor), new SecretStoreInstallationLocator(secrets)]);
    expect(await chain.installationId('t-acme' as TenantId)).toBe('42');
    // Self-hosted (no connections) keeps reading the secret.
    await secrets.put('t-self', GITHUB_INSTALLATION_SECRET, '5');
    expect(await new FirstInstallationLocator([new GitConnectionInstallationLocator(conns([]), ctxFor), new SecretStoreInstallationLocator(secrets)]).installationId('t-self' as TenantId)).toBe('5');
  });
});
