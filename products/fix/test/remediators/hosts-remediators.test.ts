/**
 * Renovate and lockfile-edit remediators on GitLab, Bitbucket, Azure DevOps and Gitea. PR #94 findings 2-3:
 * the log parser built GitHub-shaped links (a GitLab merge request link 404'd) and both remediators hard-coded
 * provider "github", so apps/worker had to wrap them.
 */
import { describe, expect, it } from 'vitest';
import type { GitHostClient, GitProviderKey, RemediationRequest, Target, TenantContext } from '@cvecatcher/contracts';
import { FakeGitHostRegistry, InMemorySecretStore, sampleAsset, sampleFinding, sampleFix, sampleTarget, T, tenantContext } from '@cvecatcher/contracts/fakes';
import { DockerfileBaseImageRemediator, LockfileEditRemediator, RenovateRemediator } from '../../src/remediators/index.js';
import { fixture, RecordingRunner, VERSION_OK } from './helpers.js';

const TOKEN = 'glpat-SECRET-TOKEN-xyz';

interface HostCase {
  provider: Exclude<GitProviderKey, 'github' | 'generic'>;
  ref: string;
  host?: string;
  /** Repository name Renovate is given and logs. */
  renovateRepo: string;
  platform: string;
  endpoint: string;
  url: (n: number) => string;
}

const CASES: HostCase[] = [
  { provider: 'gitlab', ref: 'acme/payments', renovateRepo: 'acme/payments', platform: 'gitlab', endpoint: 'https://gitlab.com/api/v4/', url: (n) => `https://gitlab.com/acme/payments/-/merge_requests/${n}` },
  { provider: 'gitlab', ref: 'group/sub/payments', host: 'https://git.example.com/gitlab/', renovateRepo: 'group/sub/payments', platform: 'gitlab', endpoint: 'https://git.example.com/gitlab/api/v4/', url: (n) => `https://git.example.com/gitlab/group/sub/payments/-/merge_requests/${n}` },
  { provider: 'bitbucket', ref: 'acme/payments', renovateRepo: 'acme/payments', platform: 'bitbucket', endpoint: 'https://api.bitbucket.org/2.0/', url: (n) => `https://bitbucket.org/acme/payments/pull-requests/${n}` },
  { provider: 'azure-devops', ref: 'acme/Pay Ments/payments', renovateRepo: 'Pay Ments/payments', platform: 'azure', endpoint: 'https://dev.azure.com/acme/', url: (n) => `https://dev.azure.com/acme/Pay%20Ments/_git/payments/pullrequest/${n}` },
  { provider: 'azure-devops', ref: 'coll/proj/payments', host: 'https://tfs.example.com/tfs', renovateRepo: 'proj/payments', platform: 'azure', endpoint: 'https://tfs.example.com/tfs/coll/', url: (n) => `https://tfs.example.com/tfs/coll/proj/_git/payments/pullrequest/${n}` },
  { provider: 'gitea', ref: 'acme/payments', renovateRepo: 'acme/payments', platform: 'gitea', endpoint: 'https://gitea.com/api/v1/', url: (n) => `https://gitea.com/acme/payments/pulls/${n}` },
  { provider: 'gitea', ref: 'acme/payments', host: 'https://code.example.org', renovateRepo: 'acme/payments', platform: 'gitea', endpoint: 'https://code.example.org/api/v1/', url: (n) => `https://code.example.org/acme/payments/pulls/${n}` },
];

/** Renovate's JSON log for a created PR: only the number (and branch) is logged on these platforms. */
function prCreatedLog(repo: string, n: number): string {
  return [
    { level: 30, msg: 'Repository started', repository: repo },
    { level: 30, msg: 'PR created', repository: repo, pr: n, prTitle: 'Update dependency lodash to v4.17.21', branch: 'cvecatcher/lodash-4.17.21' },
    { level: 30, msg: 'Repository finished', repository: repo, result: 'done' },
  ].map((l) => JSON.stringify(l)).join('\n');
}

function request(target: Target): RemediationRequest {
  return { ctx: tenantContext(), finding: sampleFinding(), target, fix: sampleFix(), context: 'body' };
}

describe('RenovateRemediator on every Git host', () => {
  for (const c of CASES) {
    it(`${c.provider}${c.host ? ' (self-managed)' : ''}: runs Renovate on the host's platform and links the host's PR`, async () => {
      const runner = new RecordingRunner({ ...VERSION_OK, [`renovate ${c.renovateRepo}`]: { stdout: prCreatedLog(c.renovateRepo, 17) } });
      const secrets = new InMemorySecretStore();
      const r = new RenovateRemediator({ runner, secrets, access: async () => ({ token: TOKEN }) });
      const target = sampleTarget({ provider: c.provider, ref: c.ref, ...(c.host ? { host: c.host } : {}) });
      expect(r.supports(request(target))).toBe(true);
      const ref = await r.propose(request(target));
      expect(ref).toEqual({ kind: 'pr', provider: c.provider, id: '17', url: c.url(17), branch: 'cvecatcher/lodash-4.17.21', aiAuthored: false, remediator: 'renovate' });
      const config = runner.config();
      expect(config['platform']).toBe(c.platform);
      expect(config['endpoint']).toBe(c.endpoint);
      expect(config['repositories']).toEqual([c.renovateRepo]);
      const env = runner.cmds.find((x) => x.env?.['RENOVATE_CONFIG'])!.env!;
      expect(env['RENOVATE_TOKEN']).toBe(TOKEN);
      expect(JSON.stringify(runner.cmds.map((x) => x.args))).not.toContain(TOKEN);
    });
  }

  it('without an access resolver, reads the host token from the SecretStore as "<provider>.token"', async () => {
    const runner = new RecordingRunner({ ...VERSION_OK, 'renovate acme/payments': { stdout: prCreatedLog('acme/payments', 3) } });
    const secrets = new InMemorySecretStore();
    await secrets.put(T, 'gitea.token', TOKEN);
    const r = new RenovateRemediator({ runner, secrets });
    const ref = await r.propose(request(sampleTarget({ provider: 'gitea' })));
    expect(ref).toMatchObject({ provider: 'gitea', url: 'https://gitea.com/acme/payments/pulls/3' });
  });

  it('Bitbucket app passwords: username in the config, the secret as RENOVATE_PASSWORD (never RENOVATE_TOKEN)', async () => {
    const runner = new RecordingRunner({ ...VERSION_OK, 'renovate acme/payments': { stdout: prCreatedLog('acme/payments', 5) } });
    const r = new RenovateRemediator({ runner, secrets: new InMemorySecretStore(), access: async () => ({ token: TOKEN, username: 'bot-user' }) });
    await r.propose(request(sampleTarget({ provider: 'bitbucket' })));
    expect(runner.config()['username']).toBe('bot-user');
    const env = runner.cmds.find((x) => x.env?.['RENOVATE_CONFIG'])!.env!;
    expect(env['RENOVATE_PASSWORD']).toBe(TOKEN);
    expect(env['RENOVATE_TOKEN']).toBeUndefined();
  });

  it('the connection host from the access resolver wins over the target host', async () => {
    const runner = new RecordingRunner({ ...VERSION_OK, 'renovate acme/payments': { stdout: prCreatedLog('acme/payments', 8) } });
    const r = new RenovateRemediator({ runner, secrets: new InMemorySecretStore(), access: async () => ({ token: TOKEN, host: 'https://gl.internal' }) });
    const ref = await r.propose(request(sampleTarget({ provider: 'gitlab', host: 'https://stale.example' })));
    expect(ref).toMatchObject({ url: 'https://gl.internal/acme/payments/-/merge_requests/8' });
    expect(runner.config()['endpoint']).toBe('https://gl.internal/api/v4/');
  });

  it('an explicit provider/host option overrides the target', async () => {
    const runner = new RecordingRunner({ ...VERSION_OK, 'renovate acme/payments': { stdout: prCreatedLog('acme/payments', 4) } });
    const r = new RenovateRemediator({ runner, secrets: new InMemorySecretStore(), provider: 'gitea', host: 'https://gitea.corp', access: async () => ({ token: TOKEN }) });
    const ref = await r.propose(request(sampleTarget()));
    expect(ref).toMatchObject({ provider: 'gitea', url: 'https://gitea.corp/acme/payments/pulls/4' });
  });

  it('until apps/worker drops its wrapper: explicit tokenSecretName and endpoint are honoured; Azure "project/repo" takes the org from the endpoint', async () => {
    const runner = new RecordingRunner({ ...VERSION_OK, 'renovate proj/payments': { stdout: prCreatedLog('proj/payments', 6) } });
    const secrets = new InMemorySecretStore();
    await secrets.put(T, 'git-host.token', TOKEN);
    const r = new RenovateRemediator({ runner, secrets, tokenSecretName: 'git-host.token', endpoint: 'https://dev.azure.com/acme/' });
    const ref = await r.propose(request(sampleTarget({ provider: 'azure-devops', ref: 'proj/payments' })));
    expect(ref).toMatchObject({ provider: 'azure-devops', url: 'https://dev.azure.com/acme/proj/_git/payments/pullrequest/6' });
    expect(runner.config()).toMatchObject({ platform: 'azure', endpoint: 'https://dev.azure.com/acme/', repositories: ['proj/payments'] });
  });

  it('generic (read-only) repositories are not supported', () => {
    const r = new RenovateRemediator({ runner: new RecordingRunner({}), secrets: new InMemorySecretStore() });
    expect(r.supports(request(sampleTarget({ provider: 'generic', host: 'https://git.example.com/x.git' })))).toBe(false);
  });

  it('the token never reaches an error message', async () => {
    const runner = new RecordingRunner({ ...VERSION_OK, 'renovate acme/payments': { exitCode: 1, stdout: JSON.stringify({ level: 60, msg: `auth failed for ${TOKEN}` }) } });
    const r = new RenovateRemediator({ runner, secrets: new InMemorySecretStore(), access: async () => ({ token: TOKEN }) });
    const err = await r.propose(request(sampleTarget({ provider: 'gitlab' }))).then(() => new Error('resolved'), (e: unknown) => e as Error);
    expect(err.message).not.toBe('resolved');
    expect(err).toBeInstanceOf(Error);
    expect(err.message).not.toContain(TOKEN);
  });

  it('DockerfileBaseImageRemediator also links the host PR', async () => {
    const runner = new RecordingRunner({ ...VERSION_OK, 'renovate acme/payments': { stdout: fixture('base-image-created.jsonl') } });
    const r = new DockerfileBaseImageRemediator({ runner, secrets: new InMemorySecretStore(), access: async () => ({ token: TOKEN }) });
    const asset = sampleAsset('node', '22.10.0-alpine3.20', 'oci', {
      kind: 'image', purl: 'pkg:docker/library/node@22.10.0-alpine3.20', location: { targetId: 'tgt-payments', manifestPath: 'Dockerfile', direct: true },
    });
    const req: RemediationRequest = {
      ctx: tenantContext(), finding: sampleFinding(asset), target: sampleTarget({ provider: 'gitlab' }),
      fix: sampleFix({ currentVersion: '22.10.0-alpine3.20', targetVersion: '22.11.0-alpine3.20', bump: 'minor', fixedVersions: ['22.11.0-alpine3.20'] }), context: '',
    };
    expect(r.supports(req)).toBe(true);
    const ref = await r.propose(req);
    expect(ref).toMatchObject({ provider: 'gitlab', id: '77', url: 'https://gitlab.com/acme/payments/-/merge_requests/77', remediator: 'base-image-bump' });
    expect(runner.config()['platform']).toBe('gitlab');
  });
});

// ---------------------------------------------------------------- lockfile edit (Hackage freeze files)

const FREEZE = 'constraints: any.aeson ==2.1.2.1,\n             any.text ==2.0.2\n';

function hackageRequest(target: Target): RemediationRequest {
  const finding = sampleFinding(sampleAsset('aeson', '2.1.2.1', 'hackage', {
    purl: 'pkg:hackage/aeson@2.1.2.1', location: { targetId: target.id, manifestPath: 'cabal.project.freeze', direct: true },
  }));
  return { ctx: tenantContext(), finding, target, fix: sampleFix({ currentVersion: '2.1.2.1', targetVersion: '2.2.1.0' }), context: '' };
}

class HostPrs {
  readonly opened: { repo: string; head: string; base: string; title: string; body: string }[] = [];
  client(key: GitProviderKey): GitHostClient {
    return {
      key, readFile: async () => null, checkout: async () => { throw new Error('no'); }, listRepos: async () => [], listRepoTeams: async () => [],
      openPullRequest: async (_c: TenantContext, repo: string, pr) => { this.opened.push({ repo, ...pr }); return { number: 21, url: 'https://whatever.invalid/21' }; },
    };
  }
}

/** git runner that writes the freeze file on clone (the clone dir is the last argument). */
function gitRunner(): RecordingRunner & { pushes: string[] } {
  const r = new RecordingRunner({}) as RecordingRunner & { pushes: string[] };
  r.pushes = [];
  const run = r.run.bind(r);
  r.run = async (cmd) => {
    r.cmds.push(cmd);
    if (cmd.bin === 'git' && cmd.args[0] === 'clone') {
      const { mkdir, writeFile } = await import('node:fs/promises');
      const dir = cmd.args[cmd.args.length - 1]!;
      await mkdir(dir, { recursive: true });
      await writeFile(`${dir}/cabal.project.freeze`, FREEZE);
    }
    if (cmd.bin === 'git' && cmd.args[0] === 'push') r.pushes.push(cmd.args.join(' '));
    void run;
    return { exitCode: 0, stdout: '', stderr: '' };
  };
  return r;
}

describe('LockfileEditRemediator on every Git host', () => {
  const LF_CASES: { provider: HostCase['provider']; ref: string; host?: string; clone: string; url: string }[] = [
    { provider: 'gitlab', ref: 'acme/hs', clone: 'https://gitlab.com/acme/hs.git', url: 'https://gitlab.com/acme/hs/-/merge_requests/21' },
    { provider: 'gitlab', ref: 'acme/hs', host: 'https://gl.example.com', clone: 'https://gl.example.com/acme/hs.git', url: 'https://gl.example.com/acme/hs/-/merge_requests/21' },
    { provider: 'bitbucket', ref: 'acme/hs', clone: 'https://bitbucket.org/acme/hs.git', url: 'https://bitbucket.org/acme/hs/pull-requests/21' },
    { provider: 'azure-devops', ref: 'acme/proj/hs', clone: 'https://dev.azure.com/acme/proj/_git/hs', url: 'https://dev.azure.com/acme/proj/_git/hs/pullrequest/21' },
    { provider: 'gitea', ref: 'acme/hs', host: 'https://gitea.example.org', clone: 'https://gitea.example.org/acme/hs.git', url: 'https://gitea.example.org/acme/hs/pulls/21' },
  ];
  for (const c of LF_CASES) {
    it(`${c.provider}${c.host ? ' (self-managed)' : ''}: pushes with the credential in git env only and opens the PR through the host client`, async () => {
      const runner = gitRunner();
      const prs = new HostPrs();
      const r = new LockfileEditRemediator({
        runner, http: { request: async () => { throw new Error('no GitHub API on other hosts'); } }, secrets: new InMemorySecretStore(),
        git: new FakeGitHostRegistry({ [c.provider]: prs.client(c.provider) }), access: async () => ({ token: TOKEN }),
      });
      const target = sampleTarget({ provider: c.provider, ref: c.ref, ...(c.host ? { host: c.host } : {}) });
      const req = hackageRequest(target);
      expect(r.supports(req)).toBe(true);
      const ref = await r.propose(req);
      expect(ref).toEqual({ kind: 'pr', provider: c.provider, id: '21', url: c.url, branch: 'cvecatcher/aeson-2.2.1.0', aiAuthored: false, remediator: 'lockfile-edit' });
      const clone = runner.cmds.find((x) => x.args[0] === 'clone')!;
      expect(clone.args).toContain(c.clone);
      for (const cmd of runner.cmds) expect(cmd.args.join(' ')).not.toContain(TOKEN);
      expect(clone.env?.['GIT_CONFIG_VALUE_0']).toMatch(/^AUTHORIZATION: (Basic|Bearer) /);
      expect(prs.opened).toEqual([expect.objectContaining({ repo: c.ref, head: 'cvecatcher/aeson-2.2.1.0', base: 'main' })]);
    });
  }

  it('a host without a GitHostRegistry cannot be served (clear error, no clone)', async () => {
    const runner = gitRunner();
    const r = new LockfileEditRemediator({ runner, http: { request: async () => { throw new Error('x'); } }, secrets: new InMemorySecretStore(), access: async () => ({ token: TOKEN }) });
    const req = hackageRequest(sampleTarget({ provider: 'gitlab', ref: 'acme/hs' }));
    expect(r.supports(req)).toBe(false);
    await expect(r.propose(req)).rejects.toThrow(/gitlab/);
    expect(runner.cmds).toEqual([]);
  });
});
