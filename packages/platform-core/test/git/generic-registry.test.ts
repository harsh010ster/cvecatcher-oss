import { existsSync, readFileSync, statSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import type { CommandRunner, GitHostClient } from '@cvecatcher/contracts';
import { FakeGitConnectionStore, FakeGitHostClient, InMemorySecretStore, tenantContext } from '@cvecatcher/contracts/fakes';
import { RecordedHttpClient } from '../../src/runtime/http.js';
import { ScriptedCommandRunner } from '../../src/runtime/commands.js';
import {
  DefaultGitHostRegistry, GenericGitClient, GitConnectionMissingError, GitHostUnsupportedError, createGitHostRegistry, isGitCoverageGapError, isPrivateHost, parseGitUrl,
} from '../../src/git/index.js';
import { FakeGitRunner, MODEL, PKG, match } from './fixtures.js';

const KEY = '-----BEGIN OPENSSH PRIVATE KEY-----\nAAAAfake\n-----END OPENSSH PRIVATE KEY-----\n';

describe('parseGitUrl', () => {
  it('accepts https, ssh and scp-like URLs', () => {
    expect(parseGitUrl('https://git.example.com/acme/app.git')).toMatchObject({ transport: 'https', host: 'git.example.com', path: 'acme/app' });
    expect(parseGitUrl('ssh://git@git.example.com:2222/acme/app.git')).toMatchObject({ transport: 'ssh', host: 'git.example.com', path: 'acme/app' });
    expect(parseGitUrl('git@codeberg.org:acme/app.git')).toMatchObject({ transport: 'ssh', host: 'codeberg.org', path: 'acme/app' });
  });
  it('rejects other transports, embedded credentials, options, traversal and private hosts', () => {
    for (const bad of [
      'file:///etc', 'ext::sh -c id', 'git://example.com/a', 'http://example.com/a', '-uhttps://x/a', 'https://user:pw@example.com/a',
      'https://example.com/a?x=1', 'https://example.com/../a', 'https://localhost/a', 'https://127.0.0.1/a', 'https://10.1.2.3/a',
      'https://169.254.169.254/latest', 'https://[::1]/a', 'https://[fd00::1]/a', 'https://intranet/a', 'https://git.corp.internal/a', 'git@192.168.1.5:a/b',
    ]) expect(() => parseGitUrl(bad), bad).toThrow();
    expect(parseGitUrl('https://10.1.2.3/a', { allowPrivateHosts: true }).host).toBe('10.1.2.3');
  });
  it('classifies private hosts', () => {
    expect(isPrivateHost('172.16.0.1')).toBe(true);
    expect(isPrivateHost('100.64.0.1')).toBe(true);
    expect(isPrivateHost('::ffff:127.0.0.1')).toBe(true);
    expect(isPrivateHost('8.8.8.8')).toBe(false);
    expect(isPrivateHost('github.com')).toBe(false);
  });
});

describe('GenericGitClient', () => {
  async function world(secret: string, host = 'git@git.example.com:acme/app.git', auth: 'deploy-key' | 'token' = 'deploy-key') {
    const ctx = tenantContext('t-acme');
    const connections = new FakeGitConnectionStore();
    const secrets = new InMemorySecretStore();
    await secrets.put('t-acme', 'k', secret);
    const connection = await connections.create(ctx, { provider: 'generic', auth, account: 'acme', host, secretRef: 'k', createdBy: 'u1' }, '2026-01-01T00:00:00.000Z');
    return { ctx, connections, secrets, connection };
  }

  it('SSH: the deploy key goes to a 0600 file used through GIT_SSH_COMMAND and is removed afterwards', async () => {
    const w = await world(JSON.stringify({ privateKey: KEY, knownHosts: 'git.example.com ssh-ed25519 AAAA\n' }));
    let keyPath = '';
    let mode = 0;
    const git = new FakeGitRunner(MODEL);
    const spy: CommandRunner = {
      run: async (cmd) => {
        const m = /-i '([^']+)'/.exec(cmd.env?.GIT_SSH_COMMAND ?? '');
        if (m && !keyPath) {
          keyPath = m[1]!;
          mode = statSync(keyPath).mode & 0o777;
          expect(readFileSync(keyPath, 'utf8')).toBe(KEY);
        }
        return git.run(cmd);
      },
    };
    const client = new GenericGitClient({ commands: spy, secrets: w.secrets, connections: w.connections });
    const co = await client.checkoutFiles(w.ctx, 'git@git.example.com:acme/app.git', 'main', match);
    await co.cleanup();
    expect(mode).toBe(0o600);
    expect(existsSync(keyPath)).toBe(false);
    const env = git.calls[0]!.env;
    expect(env.GIT_SSH_COMMAND).toContain('StrictHostKeyChecking=yes');
    expect(env.GIT_SSH_COMMAND).toContain('IdentitiesOnly=yes');
    expect(git.calls.flatMap((c) => c.args).join(' ')).not.toContain('AAAAfake');
  });

  it('never makes a full checkout in checkoutFiles; checkout() is the explicit full one', async () => {
    const w = await world('tok', 'https://git.example.com/acme/app.git', 'token');
    const git = new FakeGitRunner(MODEL);
    const client = new GenericGitClient({ commands: git, secrets: w.secrets, connections: w.connections });
    const co = await client.checkoutFiles(w.ctx, 'https://git.example.com/acme/app.git', 'main', match);
    await co.cleanup();
    const fetch = git.calls.find((c) => c.args[0] === 'fetch')!;
    expect(fetch.args).toEqual(['fetch', '-q', '--filter=blob:none', '--depth', '1', '--no-tags', 'origin', 'main']);
    expect(git.calls.filter((c) => c.args[0] === 'checkout').every((c) => c.args.includes('--'))).toBe(true);
    expect(fetch.env.GIT_LITERAL_PATHSPECS).toBe('1');
    const full = await client.checkout(w.ctx, 'https://git.example.com/acme/app.git', 'main');
    await full.cleanup();
    expect(git.calls.some((c) => c.args.join(' ') === 'checkout -q --detach FETCH_HEAD')).toBe(true);
  });

  it('resolves a path below the bound target host, and lists the one repository of a connection', async () => {
    const w = await world('tok', 'https://git.example.com/acme/app.git', 'token');
    const git = new FakeGitRunner(MODEL);
    const client = new GenericGitClient({ commands: git, secrets: w.secrets, connections: w.connections });
    expect(await client.bind({ host: 'https://git.example.com/acme/app.git', connectionId: w.connection.id }).readFile(w.ctx, 'acme/app', 'package.json')).toBe(PKG);
    expect(await client.listRepos(w.ctx, w.connection)).toEqual([
      { provider: 'generic', fullName: 'acme/app', defaultBranch: 'trunk', private: true, archived: false, webUrl: 'https://git.example.com/acme/app' },
    ]);
    expect(await client.listRepoTeams()).toEqual([]);
  });

  it('a target bound to its own clone URL is fetched from that URL, whether repo is "o/r" or "host/o/r"', async () => {
    const ctx = tenantContext('t-acme');
    for (const repo of ['HKUDS/CLI-Anything', 'github.com/HKUDS/CLI-Anything', 'HKUDS/CLI-Anything.git']) {
      const git = new FakeGitRunner(MODEL);
      const client = new GenericGitClient({ commands: git, secrets: new InMemorySecretStore(), connections: new FakeGitConnectionStore() });
      await client.bind({ host: 'https://github.com/HKUDS/CLI-Anything.git' }).readFile(ctx, repo, 'package.json');
      const remote = git.calls.find((c) => c.args[0] === 'remote')!;
      expect(remote.args.at(-1), repo).toBe('https://github.com/HKUDS/CLI-Anything.git');
    }
  });

  it('public HTTPS works anonymously by default; SSH without a connection is a coverage gap', async () => {
    const ctx = tenantContext('t-acme');
    const git = new FakeGitRunner(MODEL);
    const client = new GenericGitClient({ commands: git, secrets: new InMemorySecretStore(), connections: new FakeGitConnectionStore() });
    expect(await client.readFile(ctx, 'https://codeberg.org/acme/app.git', 'package.json')).toBe(PKG);
    expect(git.calls[0]!.env.GIT_CONFIG_KEY_0).toBeUndefined();
    const err = await client.readFile(ctx, 'git@codeberg.org:acme/app.git', 'package.json').then(() => null, (e: Error) => e);
    expect(err).toBeInstanceOf(GitConnectionMissingError);
    expect(isGitCoverageGapError(err)).toBe(true);
    await expect(client.readFile(ctx, 'https://169.254.169.254/latest', 'package.json')).rejects.toThrow(/private/);
  });

  it('git failures do not log stderr', async () => {
    const ctx = tenantContext('t-acme');
    const client = new GenericGitClient({
      commands: new ScriptedCommandRunner({ 'git init -q': {}, 'git remote*': {}, 'git fetch*': { exitCode: 128, stderr: 'fatal: secret-path leaked' } }),
      secrets: new InMemorySecretStore(), connections: new FakeGitConnectionStore(),
    });
    await expect(client.checkoutFiles(ctx, 'https://codeberg.org/acme/app.git', 'main', match)).rejects.toThrow(/git fetch of acme\/app failed/);
    expect(JSON.stringify((ctx.logger as unknown as { lines: unknown[] }).lines)).not.toContain('secret-path');
  });
});

describe('DefaultGitHostRegistry', () => {
  it('forTarget: absent provider means github; host and connectionId bind the client', async () => {
    const gh = new FakeGitHostClient('github');
    const generic = new GenericGitClient({ commands: new FakeGitRunner(MODEL), secrets: new InMemorySecretStore(), connections: new FakeGitConnectionStore() });
    const reg = new DefaultGitHostRegistry([gh, generic]);
    expect(reg.forTarget({})).toBe(gh);
    expect(reg.forTarget({ provider: 'github', connectionId: 'c1' })).toBe(gh); // not bindable: as is
    expect(reg.forTarget({ provider: 'generic' })).toBe(generic);
    const bound = reg.forTarget({ provider: 'generic', host: 'https://codeberg.org/acme/app.git' });
    expect(bound).not.toBe(generic);
    expect(await bound.readFile(tenantContext('t-acme'), 'acme/app', 'package.json')).toBe(PKG);
  });

  it('a provider without a client is a typed coverage-gap error', () => {
    const reg = new DefaultGitHostRegistry([new FakeGitHostClient('github')]);
    const err = (() => { try { reg.forTarget({ provider: 'gitlab' }); return null; } catch (e) { return e; } })();
    expect(err).toBeInstanceOf(GitHostUnsupportedError);
    expect(isGitCoverageGapError(err)).toBe(true);
    expect(() => new DefaultGitHostRegistry([new FakeGitHostClient('github'), new FakeGitHostClient('github')])).toThrow(/duplicate/);
  });

  it('createGitHostRegistry wires every provider (github only with an App client)', () => {
    const reg = createGitHostRegistry({ http: new RecordedHttpClient({}), commands: new ScriptedCommandRunner({}), secrets: new InMemorySecretStore(), connections: new FakeGitConnectionStore() });
    expect(reg.providers()).toEqual(['azure-devops', 'bitbucket', 'generic', 'gitea', 'gitlab']);
    const keys = reg.providers().map((p) => (reg.forProvider(p) as GitHostClient).key);
    expect(keys).toEqual(reg.providers());
  });
});
