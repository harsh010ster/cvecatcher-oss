import { describe, expect, it } from 'vitest';
import { createVerify, generateKeyPairSync } from 'node:crypto';
import { stat } from 'node:fs/promises';
import type { CommandRunner } from '@cvecatcher/contracts';
import { fixedClock, InMemorySecretStore, RecordingLogger, tenantContext } from '@cvecatcher/contracts/fakes';
import { RecordedHttpClient } from '../../src/runtime/http.js';
import { ScriptedCommandRunner } from '../../src/runtime/commands.js';
import {
  createAppJwt,
  GitHubApiError,
  GitHubAppClient,
  GitHubNotInstalledError,
  GITHUB_INSTALLATION_SECRET,
  SecretStoreInstallationLocator,
  StaticInstallationLocator,
} from '../../src/github/index.js';

const { privateKey, publicKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
const PEM = privateKey.export({ type: 'pkcs1', format: 'pem' }).toString();
const API = 'https://api.github.com';
const TOKEN_URL = `POST ${API}/app/installations/42/access_tokens`;
const TOKEN = 'ghs_' + 'a'.repeat(36);

function tokenRecording(expiresAt = '2026-01-01T01:00:00Z', token = TOKEN) {
  return { status: 201, body: { token, expires_at: expiresAt } };
}

function makeClient(recordings: ConstructorParameters<typeof RecordedHttpClient>[0], extra: { commands?: CommandRunner; clock?: ReturnType<typeof fixedClock>; http?: RecordedHttpClient } = {}) {
  const http = extra.http ?? new RecordedHttpClient(recordings);
  const clock = extra.clock ?? fixedClock('2026-01-01T00:00:00.000Z');
  const client = new GitHubAppClient({
    appId: '1234',
    privateKeyPem: PEM,
    http,
    commands: extra.commands ?? new ScriptedCommandRunner({}),
    installations: new StaticInstallationLocator({ 't-acme': '42' }),
    clock,
  });
  return { client, http, clock };
}

describe('createAppJwt', () => {
  it('produces an RS256 JWT verifiable with the app public key, back-dated and short-lived', () => {
    const now = new Date('2026-01-01T00:00:00.000Z');
    const jwt = createAppJwt('1234', PEM, now);
    const [h, p, s] = jwt.split('.') as [string, string, string];
    expect(JSON.parse(Buffer.from(h, 'base64url').toString())).toEqual({ alg: 'RS256', typ: 'JWT' });
    const payload = JSON.parse(Buffer.from(p, 'base64url').toString());
    const nowSec = now.getTime() / 1000;
    expect(payload).toEqual({ iss: '1234', iat: nowSec - 60, exp: nowSec + 540 });
    const v = createVerify('RSA-SHA256');
    v.update(`${h}.${p}`);
    expect(v.verify(publicKey, Buffer.from(s, 'base64url'))).toBe(true);
  });
});

describe('GitHubAppClient installation tokens', () => {
  it('caches the installation token until shortly before it expires', async () => {
    const files = `GET ${API}/repos/acme/app/contents/README.md`;
    const { client, http, clock } = makeClient({
      [TOKEN_URL]: tokenRecording('2026-01-01T01:00:00Z'),
      [files]: { body: { type: 'file', encoding: 'base64', content: Buffer.from('hi').toString('base64') } },
    });
    const ctx = tenantContext('t-acme');
    await client.readFile(ctx, 'acme/app', 'README.md');
    await client.readFile(ctx, 'acme/app', 'README.md');
    expect(http.requests.filter((r) => r === TOKEN_URL)).toHaveLength(1);
    clock.set('2026-01-01T00:56:00.000Z'); // inside the 5 minute refresh margin
    await client.readFile(ctx, 'acme/app', 'README.md');
    expect(http.requests.filter((r) => r === TOKEN_URL)).toHaveLength(2);
  });

  it('dedupes concurrent token requests', async () => {
    const files = `GET ${API}/repos/acme/app/contents/a`;
    const { client, http } = makeClient({ [TOKEN_URL]: tokenRecording(), [files]: { status: 404, body: {} } });
    const ctx = tenantContext('t-acme');
    await Promise.all([client.readFile(ctx, 'acme/app', 'a'), client.readFile(ctx, 'acme/app', 'a'), client.readFile(ctx, 'acme/app', 'a')]);
    expect(http.requests.filter((r) => r === TOKEN_URL)).toHaveLength(1);
  });

  it('sends the app JWT when minting and the installation token on API calls', async () => {
    const seen: Record<string, string | undefined> = {};
    const http = new RecordedHttpClient({ [TOKEN_URL]: tokenRecording(), [`GET ${API}/repos/acme/app/contents/x`]: { status: 404, body: {} } });
    const spy = { request: async (req: Parameters<RecordedHttpClient['request']>[0]) => { seen[`${req.method} ${req.url}`] = req.headers?.authorization; return http.request(req); } };
    const client = new GitHubAppClient({ appId: '1234', privateKeyPem: PEM, http: spy, commands: new ScriptedCommandRunner({}), installations: new StaticInstallationLocator({ 't-acme': '42' }), clock: fixedClock() });
    await client.readFile(tenantContext('t-acme'), 'acme/app', 'x');
    expect(seen[TOKEN_URL]).toMatch(/^Bearer [\w-]+\.[\w-]+\.[\w-]+$/);
    expect(seen[`GET ${API}/repos/acme/app/contents/x`]).toBe(`token ${TOKEN}`);
  });

  it('fails clearly when the tenant has no installation', async () => {
    const { client } = makeClient({});
    await expect(client.readFile(tenantContext('t-other'), 'acme/app', 'x')).rejects.toBeInstanceOf(GitHubNotInstalledError);
  });

  it('surfaces token minting failures and retries on the next call', async () => {
    const { client } = makeClient({ [TOKEN_URL]: { status: 401, body: { message: 'Bad credentials' } } });
    await expect(client.installationToken('t-acme')).rejects.toBeInstanceOf(GitHubApiError);
    await expect(client.installationToken('t-acme')).rejects.toBeInstanceOf(GitHubApiError);
  });

  it('reads the installation id from the SecretStore', async () => {
    const secrets = new InMemorySecretStore();
    await secrets.put('t-acme', GITHUB_INSTALLATION_SECRET, '42');
    const locator = new SecretStoreInstallationLocator(secrets);
    expect(await locator.installationId('t-acme')).toBe('42');
    expect(await locator.installationId('t-other')).toBeNull();
  });
});

describe('GitHubAppClient.readFile', () => {
  const ctx = tenantContext('t-acme');
  it('decodes base64 contents and passes the ref', async () => {
    const content = Buffer.from('* @acme/payments\n').toString('base64').replace(/(.{4})/g, '$1\n');
    const { client } = makeClient({
      [TOKEN_URL]: tokenRecording(),
      [`GET ${API}/repos/acme/app/contents/.github/CODEOWNERS?ref=main`]: { body: { type: 'file', encoding: 'base64', content } },
    });
    expect(await client.readFile(ctx, 'acme/app', '.github/CODEOWNERS', 'main')).toBe('* @acme/payments\n');
  });

  it('returns null for missing files and directories', async () => {
    const { client } = makeClient({
      [TOKEN_URL]: tokenRecording(),
      [`GET ${API}/repos/acme/app/contents/nope`]: { status: 404, body: { message: 'Not Found' } },
      [`GET ${API}/repos/acme/app/contents/src`]: { body: [{ type: 'file', name: 'a.ts' }] },
    });
    expect(await client.readFile(ctx, 'acme/app', 'nope')).toBeNull();
    expect(await client.readFile(ctx, 'acme/app', 'src')).toBeNull();
  });

  it('falls back to the raw blob for large files', async () => {
    const sha = 'a'.repeat(40);
    const { client } = makeClient({
      [TOKEN_URL]: tokenRecording(),
      [`GET ${API}/repos/acme/app/contents/package-lock.json`]: { body: { type: 'file', encoding: 'none', content: '', sha } },
      [`GET ${API}/repos/acme/app/git/blobs/${sha}`]: { body: '{"lockfileVersion":3}' },
    });
    expect(await client.readFile(ctx, 'acme/app', 'package-lock.json')).toBe('{"lockfileVersion":3}');
  });

  it('encodes path segments and rejects malformed repos and refs', async () => {
    const { client, http } = makeClient({
      [TOKEN_URL]: tokenRecording(),
      [`GET ${API}/repos/acme/app/contents/dir%20x/a%23b.txt`]: { status: 404, body: {} },
    });
    expect(await client.readFile(ctx, 'acme/app', 'dir x/a#b.txt')).toBeNull();
    expect(http.requests).toContain(`GET ${API}/repos/acme/app/contents/dir%20x/a%23b.txt`);
    await expect(client.readFile(ctx, '../evil', 'x')).rejects.toThrow(/invalid repository/);
    await expect(client.readFile(ctx, 'acme/app', 'x', '--upload-pack=sh')).rejects.toThrow(/invalid git ref/);
  });

  it('throws on unexpected statuses', async () => {
    const { client } = makeClient({ [TOKEN_URL]: tokenRecording(), [`GET ${API}/repos/acme/app/contents/x`]: { status: 500, body: {} } });
    await expect(client.readFile(ctx, 'acme/app', 'x')).rejects.toMatchObject({ name: 'GitHubApiError', status: 500 });
  });
});

describe('GitHubAppClient.listRepoTeams', () => {
  it('paginates, normalizes permissions and sorts by slug', async () => {
    const page1 = Array.from({ length: 100 }, (_, i) => ({ slug: `team-${String(i).padStart(3, '0')}`, permission: i === 0 ? 'triage' : 'push' }));
    const { client, http } = makeClient({
      [TOKEN_URL]: tokenRecording(),
      [`GET ${API}/repos/acme/app/teams?per_page=100&page=1`]: { body: page1 },
      [`GET ${API}/repos/acme/app/teams?per_page=100&page=2`]: { body: [{ slug: 'admins', permission: 'admin' }, { slug: 'maint', permission: 'maintain' }] },
    });
    const teams = await client.listRepoTeams(tenantContext('t-acme'), 'acme/app');
    expect(teams).toHaveLength(102);
    expect(teams[0]).toEqual({ slug: 'admins', permission: 'admin' });
    expect(teams[1]).toEqual({ slug: 'maint', permission: 'maintain' });
    expect(teams.find((t) => t.slug === 'team-000')?.permission).toBe('pull');
    expect(http.requests.filter((r) => r.includes('/teams'))).toHaveLength(2);
  });
});

describe('GitHubAppClient.mergePullRequest / getPullRequest', () => {
  it('merges with the requested method', async () => {
    const bodies: string[] = [];
    const rec = new RecordedHttpClient({ [TOKEN_URL]: tokenRecording(), [`PUT ${API}/repos/acme/app/pulls/7/merge`]: { body: { merged: true } } });
    const http = { request: async (r: Parameters<RecordedHttpClient['request']>[0]) => { if (r.method === 'PUT') bodies.push(String(r.body)); return rec.request(r); } };
    const client = new GitHubAppClient({ appId: '1', privateKeyPem: PEM, http, commands: new ScriptedCommandRunner({}), installations: new StaticInstallationLocator({ 't-acme': '42' }), clock: fixedClock() });
    await client.mergePullRequest(tenantContext('t-acme'), 'acme/app', 7, 'squash');
    expect(JSON.parse(bodies[0]!)).toEqual({ merge_method: 'squash' });
  });

  it('throws when GitHub refuses to merge', async () => {
    const { client } = makeClient({ [TOKEN_URL]: tokenRecording(), [`PUT ${API}/repos/acme/app/pulls/7/merge`]: { status: 405, body: { message: 'not mergeable' } } });
    await expect(client.mergePullRequest(tenantContext('t-acme'), 'acme/app', 7, 'merge')).rejects.toMatchObject({ status: 405 });
    await expect(client.mergePullRequest(tenantContext('t-acme'), 'acme/app', 0, 'merge')).rejects.toThrow(/invalid pull request/);
  });

  it('reads a pull request', async () => {
    const { client } = makeClient({
      [TOKEN_URL]: tokenRecording(),
      [`GET ${API}/repos/acme/app/pulls/7`]: { body: { number: 7, body: 'x <!-- cvecatcher:finding=f1 -->', head: { ref: 'cvecatcher/lodash-4.17.21' }, merged: false, html_url: 'https://github.com/acme/app/pull/7' } },
      [`GET ${API}/repos/acme/app/pulls/8`]: { status: 404, body: {} },
    });
    expect(await client.getPullRequest(tenantContext('t-acme'), 'acme/app', 7)).toEqual({ number: 7, body: 'x <!-- cvecatcher:finding=f1 -->', headRef: 'cvecatcher/lodash-4.17.21', merged: false, htmlUrl: 'https://github.com/acme/app/pull/7' });
    expect(await client.getPullRequest(tenantContext('t-acme'), 'acme/app', 8)).toBeNull();
  });
});

describe('GitHubAppClient.checkout', () => {
  class CapturingRunner implements CommandRunner {
    readonly calls: { args: string[]; env: Record<string, string> | undefined }[] = [];
    constructor(private readonly failAt?: string) {}
    async run(cmd: Parameters<CommandRunner['run']>[0]) {
      this.calls.push({ args: cmd.args, env: cmd.env });
      return { exitCode: this.failAt && cmd.args.includes(this.failAt) ? 128 : 0, stdout: '', stderr: 'fatal: something' };
    }
  }

  it('shallow-clones into a temp dir without putting the token on the command line, and cleans up', async () => {
    const runner = new CapturingRunner();
    const { client } = makeClient({ [TOKEN_URL]: tokenRecording() }, { commands: runner });
    const ctx = tenantContext('t-acme');
    const co = await client.checkout(ctx, 'acme/app', 'main');
    expect((await stat(co.path)).isDirectory()).toBe(true);
    expect(runner.calls.map((c) => c.args.map((a) => (a === co.path ? '<dir>' : a)).join(' '))).toEqual([
      'init -q <dir>',
      '-C <dir> remote add origin https://github.com/acme/app.git',
      '-C <dir> fetch -q --depth 1 --no-tags origin main',
      '-C <dir> checkout -q --detach FETCH_HEAD',
    ]);
    for (const c of runner.calls) {
      expect(c.args.join(' ')).not.toContain(TOKEN);
      expect(c.env?.GIT_CONFIG_KEY_0).toBe('http.https://github.com/.extraheader');
      expect(Buffer.from(c.env!.GIT_CONFIG_VALUE_0!.replace('AUTHORIZATION: basic ', ''), 'base64').toString()).toBe(`x-access-token:${TOKEN}`);
    }
    await co.cleanup();
    await co.cleanup(); // idempotent
    await expect(stat(co.path)).rejects.toThrow();
    const logged = JSON.stringify((ctx.logger as RecordingLogger).lines);
    expect(logged).not.toContain(TOKEN);
  });

  it('removes the temp dir and throws when git fails', async () => {
    const runner = new CapturingRunner('fetch');
    const { client } = makeClient({ [TOKEN_URL]: tokenRecording() }, { commands: runner });
    const ctx = tenantContext('t-acme');
    await expect(client.checkout(ctx, 'acme/app', 'deadbeef')).rejects.toThrow(/exit 128/);
    const dir = runner.calls[0]!.args[2]!;
    await expect(stat(dir)).rejects.toThrow();
    expect(JSON.stringify((ctx.logger as RecordingLogger).lines)).not.toContain('fatal: something');
  });

  it('rejects option-like refs before running anything', async () => {
    const runner = new CapturingRunner();
    const { client } = makeClient({ [TOKEN_URL]: tokenRecording() }, { commands: runner });
    await expect(client.checkout(tenantContext('t-acme'), 'acme/app', '-oProxyCommand=x')).rejects.toThrow(/invalid git ref/);
    expect(runner.calls).toHaveLength(0);
  });
});

describe('GitHubAppClient.readFile path safety (WP-90 finding)', () => {
  it('rejects `..` segments before any request', async () => {
    const { client } = makeClient({});
    await expect(client.readFile(tenantContext('t-acme'), 'acme/app', '../../../other/repo/contents/x')).rejects.toThrow('invalid repository file path');
  });
});
