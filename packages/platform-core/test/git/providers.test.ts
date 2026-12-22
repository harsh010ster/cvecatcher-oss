import { describe, expect, it } from 'vitest';
import { FakeGitConnectionStore, InMemorySecretStore, fixedClock, tenantContext } from '@cvecatcher/contracts/fakes';
import { RecordedHttpClient } from '../../src/runtime/http.js';
import { ScriptedCommandRunner } from '../../src/runtime/commands.js';
import { GitLabClient, GitConnectionAmbiguousError, GitConnectionMissingError, GitCredentialError, GitHostApiError, parseCredential } from '../../src/git/index.js';
import {
  ADO_REPO, COMMIT, FakeGitRunner, EXPECTED_FILES, MODEL, PKG, azureWorld, bitbucketWorld, giteaWorld, githubWorld, gitlabRecordings, gitlabWorld, match,
} from './fixtures.js';

const BASE = 'ba5e'.padEnd(40, '0');
const HEAD = 'bead'.padEnd(40, '0');
const P = 'https://gitlab.com/api/v4/projects/acme%2Fapp';
const BB = 'https://api.bitbucket.org/2.0/repositories/acme/app';
const ADO = 'https://dev.azure.com/acme/Platform%20Team/_apis/git/repositories/app';
const GT = 'https://codeberg.org/api/v1/repos/acme/app';

describe('changedPaths', () => {
  it('gitlab: compare diffs incl. renames; null on force push, zero sha or capped diffs', async () => {
    const w = await gitlabWorld({}, {
      [`GET ${P}/repository/merge_base?refs[]=${BASE}&refs[]=${HEAD}`]: { body: { id: BASE } },
      [`GET ${P}/repository/compare?from=${BASE}&to=${HEAD}&straight=true`]: { body: { diffs: [{ old_path: 'a/package.json', new_path: 'b/package.json' }, { old_path: 'go.mod', new_path: 'go.mod' }] } },
      [`GET ${P}/repository/merge_base?refs[]=${HEAD}&refs[]=${BASE}`]: { body: { id: 'f'.repeat(40) } },
    });
    expect(await w.client.changedPaths!(w.ctx, w.repo, BASE, HEAD)).toEqual(['a/package.json', 'b/package.json', 'go.mod']);
    expect(await w.client.changedPaths!(w.ctx, w.repo, HEAD, BASE)).toBeNull();
    expect(await w.client.changedPaths!(w.ctx, w.repo, '0'.repeat(40), HEAD)).toBeNull();
  });

  it('bitbucket: diffstat pages; null when base is not the merge base', async () => {
    const w = await bitbucketWorld({}, {
      [`GET ${BB}/merge-base/${HEAD}..${BASE}`]: { body: { hash: BASE } },
      [`GET ${BB}/diffstat/${HEAD}..${BASE}?topic=false&pagelen=500`]: { body: { values: [{ old: null, new: { path: 'package.json' } }], next: `${BB}/diffstat/${HEAD}..${BASE}?topic=false&pagelen=500&page=2` } },
      [`GET ${BB}/diffstat/${HEAD}..${BASE}?topic=false&pagelen=500&page=2`]: { body: { values: [{ old: { path: 'old/go.mod' }, new: { path: 'new/go.mod' } }] } },
      [`GET ${BB}/merge-base/${BASE}..${HEAD}`]: { body: { hash: "f".repeat(40) } },
    });
    expect(await w.client.changedPaths!(w.ctx, w.repo, BASE, HEAD)).toEqual(['new/go.mod', 'old/go.mod', 'package.json']);
    expect(await w.client.changedPaths!(w.ctx, w.repo, HEAD, BASE)).toBeNull();
  });

  it('azure-devops: diffs/commits; null unless the common commit is base or when changes are capped', async () => {
    const q = (b: string, h: string) => `GET ${ADO}/diffs/commits?baseVersion=${b}&baseVersionType=commit&targetVersion=${h}&targetVersionType=commit&diffCommonCommit=false&$top=2000&api-version=7.1`;
    const w = await azureWorld({}, {
      [q(BASE, HEAD)]: { body: { commonCommit: BASE, allChangesIncluded: true, changes: [{ item: { path: '/svc/package.json', gitObjectType: 'blob' } }, { item: { path: '/svc', isFolder: true } }, { item: { path: '/n.json', gitObjectType: 'blob' }, sourceServerItem: '/o.json' }] } },
      [q(HEAD, BASE)]: { body: { commonCommit: 'f'.repeat(40), allChangesIncluded: true, changes: [] } },
      [q(BASE, 'c'.repeat(40))]: { body: { commonCommit: BASE, allChangesIncluded: false, changes: [] } },
    });
    expect(await w.client.changedPaths!(w.ctx, ADO_REPO, BASE, HEAD)).toEqual(['n.json', 'o.json', 'svc/package.json']);
    expect(await w.client.changedPaths!(w.ctx, ADO_REPO, HEAD, BASE)).toBeNull();
    expect(await w.client.changedPaths!(w.ctx, ADO_REPO, BASE, 'c'.repeat(40))).toBeNull();
    expect(await w.client.changedPaths!(w.ctx, ADO_REPO, 'main', HEAD)).toBeNull(); // branch names: cannot say
  });

  it('gitea: union of commit files; null when base is not an ancestor', async () => {
    const w = await giteaWorld({}, {
      [`GET ${GT}/compare/${HEAD}...${BASE}`]: { body: { total_commits: 0, commits: [] } },
      [`GET ${GT}/compare/${BASE}...${HEAD}`]: { body: { total_commits: 2, commits: [{ files: [{ filename: 'package.json' }] }, { files: [{ filename: 'go.mod' }, { filename: 'package.json' }] }] } },
      [`GET ${GT}/compare/${BASE}...${'c'.repeat(40)}`]: { body: { total_commits: 1, commits: [] } },
      [`GET ${GT}/compare/${'c'.repeat(40)}...${BASE}`]: { body: { total_commits: 0, commits: [] } },
    });
    expect(await w.client.changedPaths!(w.ctx, w.repo, BASE, HEAD)).toEqual(['go.mod', 'package.json']);
    expect(await w.client.changedPaths!(w.ctx, w.repo, BASE, 'c'.repeat(40))).toBeNull(); // capped commit list
  });
});

describe('commitStatus', () => {
  it('gitlab: latest status per name', async () => {
    const w = await gitlabWorld({}, {
      [`GET ${P}/repository/commits/${COMMIT}/statuses?per_page=100`]: { body: [{ name: 'test', status: 'failed' }, { name: 'build', status: 'success' }, { name: 'test', status: 'success' }] },
    });
    expect(await w.client.commitStatus!(w.ctx, w.repo, COMMIT)).toEqual({ state: 'failure', checks: [{ name: 'build', state: 'success' }, { name: 'test', state: 'failure' }] });
  });

  it('bitbucket, azure-devops, gitea and github map host states', async () => {
    const bb = await bitbucketWorld({}, { [`GET ${BB}/commit/${COMMIT}/statuses?pagelen=100`]: { body: { values: [{ key: 'ci', name: 'Pipeline', state: 'INPROGRESS' }] } } });
    expect(await bb.client.commitStatus!(bb.ctx, bb.repo, COMMIT)).toEqual({ state: 'pending', checks: [{ name: 'Pipeline', state: 'pending' }] });
    const az = await azureWorld({}, { [`GET ${ADO}/commits/${COMMIT}/statuses?latestOnly=true&api-version=7.1`]: { body: { value: [{ state: 'succeeded', context: { genre: 'ci', name: 'build' } }, { state: 'notApplicable', context: { name: 'x' } }] } } });
    expect(await az.client.commitStatus!(az.ctx, ADO_REPO, 'main')).toEqual({ state: 'success', checks: [{ name: 'ci/build', state: 'success' }] });
    const gt = await giteaWorld({}, { [`GET ${GT}/commits/main/status`]: { body: { state: 'success', statuses: null } } });
    expect(await gt.client.commitStatus!(gt.ctx, gt.repo, 'main')).toEqual({ state: 'none', checks: [] });
    const gh = await githubWorld({}, {
      'GET https://api.github.com/repos/acme/app/commits/main/status?per_page=100': { body: { state: 'success', statuses: [{ context: 'ci/legacy', state: 'success' }] } },
      'GET https://api.github.com/repos/acme/app/commits/main/check-runs?per_page=100': { body: { check_runs: [{ name: 'test', status: 'in_progress', conclusion: null }] } },
    });
    expect(await gh.client.commitStatus!(gh.ctx, gh.repo, 'main')).toEqual({ state: 'pending', checks: [{ name: 'ci/legacy', state: 'success' }, { name: 'test', state: 'pending' }] });
  });
});

describe('listRepoTeams', () => {
  it('gitlab: owning group admin, shared groups by access level', async () => {
    const w = await gitlabWorld();
    expect(await w.client.listRepoTeams(w.ctx, w.repo)).toEqual([
      { slug: 'acme', permission: 'admin' }, { slug: 'acme/ops', permission: 'maintain' }, { slug: 'acme/security', permission: 'push' },
    ]);
  });
  it('bitbucket: [] without admin access; groups mapped when readable', async () => {
    const denied = await bitbucketWorld({}, { [`GET ${BB}/permissions-config/groups?pagelen=100`]: { status: 403, body: {} } });
    expect(await denied.client.listRepoTeams(denied.ctx, denied.repo)).toEqual([]);
    const ok = await bitbucketWorld({}, { [`GET ${BB}/permissions-config/groups?pagelen=100`]: { body: { values: [{ permission: 'write', group: { slug: 'devs' } }, { permission: 'admin', group: { slug: 'admins' } }] } } });
    expect(await ok.client.listRepoTeams(ok.ctx, ok.repo)).toEqual([{ slug: 'admins', permission: 'admin' }, { slug: 'devs', permission: 'push' }]);
  });
  it('gitea: teams by permission, [] for user repos; azure: project teams', async () => {
    const gt = await giteaWorld({}, { [`GET ${GT}/teams`]: { body: [{ name: 'Owners', permission: 'owner' }, { name: 'Readers', permission: 'read' }] } });
    expect(await gt.client.listRepoTeams(gt.ctx, gt.repo)).toEqual([{ slug: 'Owners', permission: 'admin' }, { slug: 'Readers', permission: 'pull' }]);
    const az = await azureWorld({}, { 'GET https://dev.azure.com/acme/_apis/projects/Platform%20Team/teams?$top=100&$skip=0&api-version=7.1-preview.3': { body: { value: [{ name: 'Platform Team Team' }] } } });
    expect(await az.client.listRepoTeams(az.ctx, ADO_REPO)).toEqual([{ slug: 'Platform Team Team', permission: 'push' }]);
  });
});

describe('host specifics', () => {
  it('bitbucket readFile of a directory is null', async () => {
    const w = await bitbucketWorld();
    expect(await w.client.readFile(w.ctx, w.repo, 'services', 'main')).toBeNull();
  });

  it('a pagination link to another origin is refused (the token never leaves the API host)', async () => {
    const w = await bitbucketWorld({}, {
      'GET https://api.bitbucket.org/2.0/repositories/acme?sort=full_name&pagelen=100': { body: { values: [], next: 'https://evil.example.com/steal' } },
    });
    await expect(w.client.listRepos(w.ctx, w.connection)).rejects.toThrow(/another origin/);
    expect(w.http.requests.some((r) => r.includes('evil'))).toBe(false);
  });

  it('azure-devops PATs go as Basic with an empty user, PR descriptions are capped at 4000 chars', async () => {
    const seen: { url: string; headers?: Record<string, string>; body?: string | Uint8Array }[] = [];
    const w = await azureWorld();
    const orig = w.http.request.bind(w.http);
    w.http.request = async (req) => { seen.push(req); return orig(req); };
    await w.client.openPullRequest!(w.ctx, ADO_REPO, { base: 'main', head: 'vc/x', title: 't', body: 'x'.repeat(5000) });
    expect(seen[0]!.headers!.authorization).toBe(`Basic ${Buffer.from(`:glpat-${'x'.repeat(20)}`).toString('base64')}`);
    expect((JSON.parse(String(seen[0]!.body)) as { description: string }).description).toHaveLength(4000);
  });

  it('host errors surface as GitHostApiError without URLs or tokens', async () => {
    const w = await gitlabWorld({}, { [`GET ${P}/repository/commits/broken`]: { status: 500, body: 'boom' } });
    const err = await w.client.checkoutFiles!(w.ctx, w.repo, 'broken', match).then(() => null, (e: Error) => e);
    expect(err).toBeInstanceOf(GitHostApiError);
    expect(err!.message).toBe('gitlab API resolve ref failed with HTTP 500');
  });
});

describe('REST hosts fall back to a partial clone for large file sets', () => {
  it('gitlab with maxApiFiles=1 checks out through git; the token travels in env, never argv', async () => {
    const ctx = tenantContext('t-acme');
    const connections = new FakeGitConnectionStore();
    const secrets = new InMemorySecretStore();
    await secrets.put('t-acme', 'git.conn', 'glpat-secret');
    await connections.create(ctx, { provider: 'gitlab', auth: 'token', account: 'acme', secretRef: 'git.conn', createdBy: 'u1' }, '2026-01-01T00:00:00.000Z');
    const git = new FakeGitRunner(MODEL);
    const client = new GitLabClient({ http: new RecordedHttpClient(gitlabRecordings()), commands: git, secrets, connections, maxFileBytes: 200, maxApiFiles: 1 });
    const co = await client.checkoutFiles(ctx, 'acme/app', 'main', match);
    try {
      expect(co.via).toBe('partial-clone');
      expect(co.files.map((f) => f.path)).toEqual(EXPECTED_FILES);
      expect(co.skipped.map((s) => s.reason).sort()).toEqual(['symlink', 'too-large', 'unsafe-path']);
    } finally {
      await co.cleanup();
    }
    const remote = git.calls.find((c) => c.args[0] === 'remote')!;
    expect(remote.args).toContain('https://gitlab.com/acme/app.git');
    expect(git.calls.flatMap((c) => c.args).join(' ')).not.toContain('glpat-secret');
    expect(remote.env.GIT_CONFIG_VALUE_0).toBe(`AUTHORIZATION: Basic ${Buffer.from('oauth2:glpat-secret').toString('base64')}`);
    expect(remote.env.GIT_CONFIG_KEY_0).toBe('http.https://gitlab.com/.extraheader');
    expect(remote.env.GIT_ALLOW_PROTOCOL).toBe('https:ssh');
  });
});

describe('connections and credentials', () => {
  async function setup(conns: { host?: string; account?: string; secret?: string }[]) {
    const ctx = tenantContext('t-acme');
    const connections = new FakeGitConnectionStore();
    const secrets = new InMemorySecretStore();
    for (const [i, c] of conns.entries()) {
      await secrets.put('t-acme', `s${i}`, c.secret ?? `tok${i}`);
      await connections.create(ctx, { provider: 'gitlab', auth: c.secret?.includes('accessToken') ? 'oauth' : 'token', account: c.account ?? 'acme', secretRef: `s${i}`, createdBy: 'u1', ...(c.host ? { host: c.host } : {}) }, '2026-01-01T00:00:00.000Z');
    }
    return { ctx, connections, secrets };
  }
  const FILE = (host: string) => `GET ${host}/api/v4/projects/acme%2Fapp/repository/files/package.json?ref=main`;

  it('picks the connection by bound host, by account, or fails typed', async () => {
    const s = await setup([{}, { host: 'https://gitlab.example.com', account: 'acme' }]);
    const auths: string[] = [];
    const http = new RecordedHttpClient({
      [FILE('https://gitlab.com')]: { body: { encoding: 'base64', content: Buffer.from(PKG).toString('base64') } },
      [FILE('https://gitlab.example.com')]: { body: { encoding: 'base64', content: Buffer.from('self').toString('base64') } },
    });
    const orig = http.request.bind(http);
    http.request = async (r) => { auths.push(r.headers!.authorization!); return orig(r); };
    const client = new GitLabClient({ http, commands: new ScriptedCommandRunner({}), secrets: s.secrets, connections: s.connections });
    await expect(client.readFile(s.ctx, 'acme/app', 'package.json', 'main')).rejects.toBeInstanceOf(GitConnectionAmbiguousError);
    expect(await client.bind({ host: 'https://GitLab.example.com/' }).readFile(s.ctx, 'acme/app', 'package.json', 'main')).toBe('self');
    expect(auths).toEqual(['Bearer tok1']);
    expect(await client.bind({ connectionId: 'conn_1' }).readFile(s.ctx, 'acme/app', 'package.json', 'main')).toBe(PKG);
    await expect(client.bind({ host: 'https://other.example.com' }).readFile(s.ctx, 'acme/app', 'package.json', 'main')).rejects.toBeInstanceOf(GitConnectionMissingError);
    await expect(client.bind({ connectionId: 'conn_404' }).readFile(s.ctx, 'acme/app', 'package.json', 'main')).rejects.toBeInstanceOf(GitConnectionMissingError);
  });

  it('refreshes an expiring OAuth token, stores the rotated one, and retries once on 401', async () => {
    const s = await setup([{ secret: JSON.stringify({ kind: 'oauth', accessToken: 'old', refreshToken: 'r1', expiresAt: '2026-01-01T00:01:00.000Z' }) }]);
    const bodies: string[] = [];
    const http = new RecordedHttpClient({
      'POST https://gitlab.com/oauth/token': { body: { access_token: 'new', refresh_token: 'r2', expires_in: 7200 } },
      [FILE('https://gitlab.com')]: { body: { encoding: 'base64', content: Buffer.from(PKG).toString('base64') } },
    });
    const orig = http.request.bind(http);
    const auths: string[] = [];
    http.request = async (r) => { if (r.body) bodies.push(String(r.body)); if (r.headers?.authorization) auths.push(r.headers.authorization); return orig(r); };
    const client = new GitLabClient({
      http, commands: new ScriptedCommandRunner({}), secrets: s.secrets, connections: s.connections, clock: fixedClock('2026-01-01T00:00:00.000Z'),
      oauth: { tokenUrl: 'https://gitlab.com/oauth/token', clientId: 'cid', clientSecret: 'csecret' },
    });
    expect(await client.readFile(s.ctx, 'acme/app', 'package.json', 'main')).toBe(PKG);
    expect(auths).toEqual(['Bearer new']);
    expect(new URLSearchParams(bodies[0]).get('refresh_token')).toBe('r1');
    expect(parseCredential('gitlab', (await s.secrets.get('t-acme', 's0'))!)).toEqual({ kind: 'oauth', accessToken: 'new', refreshToken: 'r2', expiresAt: '2026-01-01T02:00:00.000Z' });
    const logs = JSON.stringify((s.ctx.logger as unknown as { lines: unknown[] }).lines);
    expect(logs).not.toMatch(/"new"|r2|csecret/);

    // A 401 with a fresh-looking token: refresh once and retry.
    await s.secrets.put('t-acme', 's0', JSON.stringify({ accessToken: 'revoked', refreshToken: 'r2', expiresAt: '2027-01-01T00:00:00.000Z' }));
    let first = true;
    http.request = async (r) => {
      if (first && r.url.includes('/repository/files/')) { first = false; return { status: 401, headers: {}, body: new Uint8Array() }; }
      return orig(r);
    };
    expect(await client.readFile(s.ctx, 'acme/app', 'package.json', 'main')).toBe(PKG);
  });

  it('parses credential shapes and rejects junk', () => {
    expect(parseCredential('gitlab', 'tok')).toEqual({ kind: 'token', token: 'tok' });
    expect(parseCredential('gitlab', '{"token":"t"}')).toEqual({ kind: 'token', token: 't' });
    expect(parseCredential('bitbucket', '{"username":"u","appPassword":"p"}')).toEqual({ kind: 'basic', username: 'u', password: 'p' });
    expect(parseCredential('generic', '-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n')).toMatchObject({ kind: 'ssh' });
    expect(() => parseCredential('gitlab', '{"nope":1}')).toThrow(GitCredentialError);
    expect(() => parseCredential('gitlab', '{bad json')).toThrow(GitCredentialError);
  });
});
