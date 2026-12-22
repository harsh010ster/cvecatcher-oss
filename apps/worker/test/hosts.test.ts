/**
 * The worker's host layer: routing (GitHub unchanged), Fix on every host. WP-104: the products/fix remediators
 * are registered directly with the worker's HostAccessResolver (the wrapper is gone).
 */
import { mkdir, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import type { CommandRunner, GitHostClient, GitHubClient, InventorySource, RemediationRequest, Remediator, Sbom, Target, TenantContext } from '@cvecatcher/contracts';
import { fixedClock, RecordingLogger, sampleFinding, sampleFix, sampleTarget, sampleAsset } from '@cvecatcher/contracts/fakes';
import { DefaultGitHostRegistry, GitConnectionMissingError } from '@cvecatcher/platform-core';
import type { HostCredentials } from '../src/hosts/credentials.js';
import { HostRoutingInventorySource } from '../src/hosts/inventory.js';
import { LockfileEditRemediator, RenovateRemediator } from '@cvecatcher/fix';
import { InMemorySecretStore } from '@cvecatcher/contracts/fakes';
import { hostAccessResolver } from '../src/hosts/credentials.js';
import { gitAuthorization } from '../src/hosts/platforms.js';
import { TargetGitRouter } from '../src/hosts/router.js';

const ctx: TenantContext = { tenantId: 't-acme', region: 'eu', logger: new RecordingLogger() };

function github(calls: string[], withCheckoutFiles = true): GitHubClient {
  const c: GitHubClient = {
    readFile: async (_c, repo, path) => { calls.push(`read ${repo} ${path}`); return 'x'; },
    listRepoTeams: async () => [],
    mergePullRequest: async (_c, repo, n) => { calls.push(`merge ${repo} ${n}`); },
    checkout: async () => ({ path: '/x', cleanup: async () => {} }),
  };
  if (withCheckoutFiles) c.checkoutFiles = async () => ({ path: '/x', commit: 'c', files: [{ path: 'a', blobSha: 'b1' }], cleanup: async () => {} });
  return c;
}

describe('TargetGitRouter', () => {
  it('GitHub targets (provider absent or github) are served by the worker GitHubClient, optional methods preserved', async () => {
    const calls: string[] = [];
    const router = new TargetGitRouter({ github: github(calls, false), registry: new DefaultGitHostRegistry([]) });
    const a = router.forTarget({});
    expect(router.forTarget({ provider: 'github', host: 'https://ghe.example' })).toBe(a);
    await a.readFile(ctx, 'acme/app', 'package.json');
    await a.mergePullRequest!(ctx, 'acme/app', 3, 'squash');
    expect(calls).toEqual(['read acme/app package.json', 'merge acme/app 3']);
    expect(a.checkoutFiles).toBeUndefined();
    expect(a.openPullRequest).toBeUndefined(); // no App in the registry
  });

  it('other providers go to the registry; without one they are unsupported', () => {
    const gl = { key: 'gitlab' } as GitHostClient;
    expect(new TargetGitRouter({ github: github([]), registry: new DefaultGitHostRegistry([gl]) }).forTarget({ provider: 'gitlab' })).toBe(gl);
    expect(() => new TargetGitRouter({ github: github([]) }).forTarget({ provider: 'gitlab' })).toThrow(/No Git host client is configured for gitlab/);
  });

  it('GitHub blob ids are visible under both names', async () => {
    const router = new TargetGitRouter({ github: github([]) });
    const co = await router.forTarget({}).checkoutFiles!(ctx, 'acme/app', 'main', () => true);
    expect(co.files[0]).toMatchObject({ path: 'a', blobSha: 'b1', sha: 'b1' });
  });
});

describe('HostRoutingInventorySource', () => {
  const sbom = (id: string): Sbom => ({ id, tenantId: 't-acme', targetId: 'tgt-payments', format: 'cyclonedx-1.6', generatedAt: 'x', generator: { name: 'g', version: '1' }, sourceRevision: 'r', components: [] });
  it('GitHub targets use the original source instance; other hosts a source over their client', async () => {
    const used: string[] = [];
    const original: InventorySource = { key: 'cdxgen-repo', supports: () => true, generateSbom: async () => { used.push('github'); return sbom('s-gh'); } };
    const gl = { key: 'gitlab', readFile: async () => null } as unknown as GitHostClient;
    const src = new HostRoutingInventorySource({
      github: original, router: new TargetGitRouter({ github: github([]), registry: new DefaultGitHostRegistry([gl]) }), clock: fixedClock('2026-12-01T00:00:00Z'),
      sourceFor: () => ({ key: 'cdxgen-repo', supports: () => true, generateSbom: async () => { used.push('gitlab'); return sbom('s-gl'); } }),
    });
    expect((await src.generateSbom(ctx, sampleTarget())).id).toBe('s-gh');
    expect((await src.generateSbom(ctx, sampleTarget({ provider: 'gitlab' }))).id).toBe('s-gl');
    expect(used).toEqual(['github', 'gitlab']);
  });

  it('a missing connection becomes a gap that keeps the previous components; other errors still fail', async () => {
    const original: InventorySource = { key: 'cdxgen-repo', supports: () => true, generateSbom: async () => sbom('x') };
    let fail: Error = new GitConnectionMissingError('gitlab', 'https://gitlab.example.com');
    const src = new HostRoutingInventorySource({
      github: original, router: new TargetGitRouter({ github: github([]), registry: new DefaultGitHostRegistry([{ key: 'gitlab' } as GitHostClient]) }),
      clock: fixedClock('2026-12-01T00:00:00Z'), sourceFor: () => ({ key: 'cdxgen-repo', supports: () => true, generateSbom: async () => { throw fail; } }),
    });
    const previous = { ...sbom('prev'), components: [sampleAsset('lodash', '4.17.20')], dependencyFingerprint: 'fp' };
    const out = await src.generateSbom(ctx, sampleTarget({ provider: 'gitlab' }), { previous });
    expect(out.id).not.toBe('prev');
    expect(out.components).toEqual(previous.components);
    expect(out.dependencyFingerprint).toBe('fp');
    expect(out.coverageGaps![0]).toContain('No gitlab connection for https://gitlab.example.com');
    fail = new Error('HTTP 500');
    await expect(src.generateSbom(ctx, sampleTarget({ provider: 'gitlab' }))).rejects.toThrow('HTTP 500');
  });
});

describe('HostAccessResolver over connection credentials', () => {
  const conn = (over: Record<string, unknown> = {}) => ({ id: 'c', tenantId: 't-acme', provider: 'gitlab' as const, auth: 'token' as const, account: 'o', secretRef: 's', createdAt: '', createdBy: '', ...over });
  const req = (t: Partial<Target>): RemediationRequest => ({ ctx, finding: sampleFinding(), target: sampleTarget(t), fix: sampleFix(), context: '' });

  it('git Authorization per credential kind (OAuth bearer on Azure DevOps, deploy keys refused)', () => {
    expect(gitAuthorization('gitlab', { kind: 'token', token: 'abc' })).toBe(`Basic ${Buffer.from('oauth2:abc').toString('base64')}`);
    expect(gitAuthorization('azure-devops', { kind: 'oauth', accessToken: 'at', refreshToken: 'rt' })).toBe('Bearer at');
    expect(() => gitAuthorization('gitea', { kind: 'ssh', privateKey: 'k' })).toThrow(/deploy key/);
  });

  it('names the connection host, the Bitbucket app-password user and the header', async () => {
    const seen: unknown[] = [];
    const creds: HostCredentials = {
      forTarget: async (_c, provider, target) => {
        seen.push([provider, target.ref]);
        return provider === 'bitbucket'
          ? { connection: conn({ provider: 'bitbucket' }), credential: { kind: 'basic', username: 'bot', password: 'app-pw' } }
          : { connection: conn({ host: 'https://git.example.com' }), credential: { kind: 'token', token: 'tok' } };
      },
    };
    const access = hostAccessResolver(creds);
    expect(await access(req({ provider: 'gitlab', ref: 'g/r' }), 'gitlab')).toEqual({ token: 'tok', host: 'https://git.example.com', authorization: `Basic ${Buffer.from('oauth2:tok').toString('base64')}` });
    expect(await access(req({ provider: 'bitbucket', ref: 'w/r' }), 'bitbucket')).toEqual({ token: 'app-pw', username: 'bot', authorization: `Basic ${Buffer.from('bot:app-pw').toString('base64')}` });
    expect(seen).toEqual([['gitlab', 'g/r'], ['bitbucket', 'w/r']]);
  });

  it('RenovateRemediator registered directly: GitHub stays on github.token, GitLab uses the connection, generic gets no PR', async () => {
    const runs: { args: string[]; env: Record<string, string> }[] = [];
    const runner: CommandRunner = { run: async (c) => { runs.push({ args: c.args, env: { ...(c.env ?? {}) } }); return { exitCode: 0, stdout: c.args[0] === '--version' ? '45.3.2\n' : '', stderr: '' }; } };
    const secrets = new InMemorySecretStore();
    await secrets.put('t-acme', 'github.token', 'ghs_x');
    const creds: HostCredentials = { forTarget: async () => ({ connection: conn({ host: 'https://git.example.com' }), credential: { kind: 'token', token: 'glpat-x' } }) };
    const r = new RenovateRemediator({ runner, secrets, access: hostAccessResolver(creds) });
    expect(r.supports(req({}))).toBe(true);
    expect(r.supports(req({ provider: 'gitlab' }))).toBe(true);
    expect(r.supports(req({ provider: 'generic' }))).toBe(false);
    // Both runs end without a PR in the (empty) log; what matters here is the platform and the token each one got.
    await r.propose(req({ provider: 'gitlab', ref: 'grp/app' })).catch(() => undefined);
    await r.propose(req({ ref: 'acme/app' })).catch(() => undefined);
    const main = runs.filter((x) => x.env.RENOVATE_CONFIG);
    expect(main.map((x) => [x.args[0], JSON.parse(x.env.RENOVATE_CONFIG!).platform ?? 'github', x.env.RENOVATE_TOKEN])).toEqual([
      ['grp/app', 'gitlab', 'glpat-x'],
      ['acme/app', 'github', 'ghs_x'],
    ]);
    expect(JSON.parse(main[0]!.env.RENOVATE_CONFIG!).endpoint).toBe('https://git.example.com/api/v4/');
    for (const x of runs) expect(x.args.join(' ')).not.toMatch(/glpat-x|ghs_x/);
  });
});

describe('LockfileEditRemediator on a host (registered directly, WP-104)', () => {
  it('pushes with the credential in git env (never argv) and opens the PR through the host client', async () => {
    const asset = sampleAsset('aeson', '2.1.2.0', 'hackage', { location: { targetId: 'tgt-payments', manifestPath: 'cabal.project.freeze', direct: true } });
    const req: RemediationRequest = {
      ctx, finding: sampleFinding(asset), target: sampleTarget({ provider: 'gitea', host: 'https://codeberg.org', ref: 'o/r' }),
      fix: sampleFix({ currentVersion: '2.1.2.0', targetVersion: '2.1.2.1' }), context: 'Security fix',
    };
    const runs: { args: string[]; env: Record<string, string> }[] = [];
    const runner: CommandRunner = {
      run: async (c) => {
        runs.push({ args: c.args, env: { ...(c.env ?? {}) } });
        if (c.args[0] === 'clone') {
          const dir = c.args[c.args.length - 1]!;
          await mkdir(dir, { recursive: true });
          await writeFile(join(dir, 'cabal.project.freeze'), 'constraints: any.aeson ==2.1.2.0,\n             any.text ==2.0.2\n');
        }
        return { exitCode: 0, stdout: '', stderr: '' };
      },
    };
    const opened: { repo: string; head: string; base: string; body: string }[] = [];
    const gitea = { key: 'gitea', openPullRequest: async (_c: TenantContext, repo: string, pr: { base: string; head: string; title: string; body: string }) => { opened.push({ repo, ...pr }); return { number: 5, url: 'https://codeberg.org/o/r/pulls/5' }; } } as unknown as GitHostClient;
    const creds: HostCredentials = { forTarget: async () => ({ connection: { id: 'c', tenantId: 't-acme', provider: 'gitea', host: 'https://codeberg.org', auth: 'token', account: 'o', secretRef: 's', createdAt: '', createdBy: '' }, credential: { kind: 'token', token: 'tok123' } }) };
    const r = new LockfileEditRemediator({ runner, http: { request: async () => { throw new Error('no HTTP on the host path'); } }, secrets: new InMemorySecretStore(), access: hostAccessResolver(creds), git: new DefaultGitHostRegistry([gitea]) });
    expect(r.supports(req)).toBe(true);
    const out = await r.propose(req);
    expect(out).toMatchObject({ kind: 'pr', provider: 'gitea', id: '5', url: 'https://codeberg.org/o/r/pulls/5', remediator: 'lockfile-edit', aiAuthored: false });
    expect(runs.map((x) => x.args[0])).toEqual(['clone', 'checkout', 'add', '-c', 'push']);
    for (const x of runs) {
      expect(x.args.join(' ')).not.toContain('tok123');
      expect(x.env.GIT_CONFIG_VALUE_0).toBe(`AUTHORIZATION: Basic ${Buffer.from('oauth2:tok123').toString('base64')}`);
      expect(x.env.GIT_CONFIG_KEY_0).toBe('http.https://codeberg.org/.extraheader');
    }
    expect(runs[0]!.args).toContain('https://codeberg.org/o/r.git');
    expect(opened).toEqual([expect.objectContaining({ repo: 'o/r', head: 'cvecatcher/aeson-2.1.2.1', base: 'main' })]);
    expect(opened[0]!.body).toContain('Security fix');
  });
});
