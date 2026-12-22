import { createHash } from 'node:crypto';
import { afterEach, describe, expect, it } from 'vitest';
import { T } from '@cvecatcher/contracts/fakes';
import { workflowIds } from '@cvecatcher/contracts';
import { classifyHostLiteral, classifyIp, cursorPage, parseGitUrl, repoTargetId, TemporalScanStarter } from '../src/routes/repos.js';
import { HttpError } from '../src/http.js';
import { ctxA, ctxOther, startRepoWorld, VIEWER, type RepoWorld } from './repos-world.js';

let w: RepoWorld;
afterEach(async () => w?.close());

async function connect() {
  const a = ctxA();
  const gh = await w.connections.create(a, { provider: 'github', auth: 'app', account: '1', secretRef: 's', createdBy: 'u' }, '2026-01-01T00:00:00Z');
  const gl = await w.connections.create(a, { provider: 'gitlab', auth: 'oauth', account: 'acme-group', host: 'https://gitlab.example.com', secretRef: 's', createdBy: 'u' }, '2026-01-01T00:00:00Z');
  const key = await w.connections.create(a, { provider: 'generic', auth: 'deploy-key', account: 'SHA256:x', secretRef: 's', createdBy: 'u' }, '2026-01-01T00:00:00Z');
  const foreign = await w.connections.create(ctxOther(), { provider: 'github', auth: 'app', account: '2', secretRef: 's', createdBy: 'u' }, '2026-01-01T00:00:00Z');
  return { gh, gl, key, foreign };
}

describe('POST /v1/repos', () => {
  it('adds one repo: target with provider/connection, audited, first scan started', async () => {
    w = await startRepoWorld();
    const { gh } = await connect();
    const r = await w.api('POST', '/v1/repos', { body: { connectionId: gh.id, fullName: 'acme/payments', environment: 'staging', internetFacing: true } });
    expect(r.status).toBe(201);
    const id = repoTargetId('github', undefined, 'acme/payments');
    expect(r.json).toEqual({
      added: [{ id, kind: 'repo', provider: 'github', host: null, ref: 'acme/payments', defaultBranch: 'main', environment: 'staging', internetFacing: true, connectionId: gh.id, vendoredScan: false, private: true }],
      skipped: [],
      firstScan: { status: 'started', targetIds: [id] },
    });
    expect(await w.repoTargets.get(ctxA(), id)).toMatchObject({ tenantId: T, kind: 'repo', provider: 'github', connectionId: gh.id, private: true });
    expect(w.scans.started).toEqual([[id]]);
    expect(w.audit.events.get(T)!.find((e) => e.action === 'repo.add')).toMatchObject({ subject: { type: 'target', id }, data: { provider: 'github', private: true } });
  });

  it('keeps the operator-seed id for GitHub cloud (repos added before v0.8 count as added)', () => {
    // apps/worker admin seed: `repo-${sha256Hex(ref).slice(0, 12)}`
    expect(repoTargetId('github', undefined, 'acme/payments')).toBe('repo-' + createHash('sha256').update('acme/payments').digest('hex').slice(0, 12));
    expect(repoTargetId('gitlab', undefined, 'acme/payments')).not.toBe(repoTargetId('github', undefined, 'acme/payments'));
    expect(repoTargetId('gitlab', 'https://gitlab.example.com', 'a/b')).not.toBe(repoTargetId('gitlab', undefined, 'a/b'));
  });

  it('adds many across connections; already added and archived are skipped', async () => {
    w = await startRepoWorld();
    const { gh, gl } = await connect();
    await w.api('POST', '/v1/repos', { body: { connectionId: gh.id, fullName: 'acme/payments' } });
    const r = await w.api('POST', '/v1/repos', {
      body: { repos: [
        { connectionId: gh.id, fullName: 'ACME/Payments' },
        { connectionId: gh.id, fullName: 'acme/web', environment: 'dev' },
        { connectionId: gh.id, fullName: 'acme/old' },
        { connectionId: gl.id, fullName: 'acme-group/backend/api' },
      ] },
    });
    expect(r.status).toBe(201);
    expect(r.json.added.map((x: { ref: string; host: string | null }) => [x.ref, x.host])).toEqual([['acme/web', null], ['acme-group/backend/api', 'https://gitlab.example.com']]);
    expect(r.json.skipped.map((x: { reason: string }) => x.reason)).toEqual(['already_added', 'archived']);
    expect(w.scans.started[1]).toHaveLength(2);
    const again = await w.api('POST', '/v1/repos', { body: [{ connectionId: gh.id, fullName: 'acme/web' }] });
    expect(again).toMatchObject({ status: 200, json: { added: [], firstScan: { status: 'already_started' } } });
  });

  it('refuses repos the connection cannot see, other workspaces\' connections and bad bodies', async () => {
    w = await startRepoWorld();
    const { gh, foreign, key } = await connect();
    expect(await w.api('POST', '/v1/repos', { body: { connectionId: gh.id, fullName: 'evil/secret' } })).toMatchObject({ status: 404, json: { details: { code: 'repo_not_found' } } });
    expect(await w.api('POST', '/v1/repos', { body: { connectionId: foreign.id, fullName: 'acme/payments' } })).toMatchObject({ status: 404, json: { details: { code: 'connection_not_found' } } });
    expect((await w.api('POST', '/v1/repos', { body: { connectionId: key.id, fullName: 'a/b' } })).json.details.code).toBe('invalid_request');
    for (const body of [{}, { repos: [] }, { connectionId: gh.id }, { connectionId: gh.id, fullName: 'acme/web', environment: 'qa' }, { connectionId: gh.id, fullName: 'acme/web', internetFacing: 'yes' }, [{ connectionId: gh.id, fullName: 'a/b' }, { connectionId: gh.id, fullName: 'A/B' }]]) {
      expect((await w.api('POST', '/v1/repos', { body })).status, JSON.stringify(body)).toBe(400);
    }
    expect((await w.api('POST', '/v1/repos', { body: { repos: Array.from({ length: 101 }, (_, i) => ({ connectionId: gh.id, fullName: `a/${i}` })) } })).status).toBe(400);
    expect((await w.api('POST', '/v1/repos', { token: VIEWER(), body: { connectionId: gh.id, fullName: 'acme/web' } })).status).toBe(403);
    expect(w.repoTargets.rows.size).toBe(0);
  });

  it('plan limit: private repos beyond the plan are refused with a typed error and nothing is written', async () => {
    w = await startRepoWorld();
    const { gh } = await connect();
    w.plans.usage.set(`${T}|privateRepos`, 5); // at the limit of 5 private repos
    const r = await w.api('POST', '/v1/repos', { body: { repos: [{ connectionId: gh.id, fullName: 'acme/payments' }, { connectionId: gh.id, fullName: 'acme/web' }] } });
    expect(r.status).toBe(409);
    expect(r.json).toMatchObject({ details: { code: 'limit_reached', resource: 'privateRepos', limit: 5, requested: 1 } });
    expect(w.repoTargets.rows.size).toBe(0);
    expect(w.scans.started).toHaveLength(0);
    // Public repos do not count against the private limit; they have their own (20).
    w.plans.usage.set(`${T}|publicRepos`, 20);
    expect((await w.api('POST', '/v1/repos', { body: { connectionId: gh.id, fullName: 'acme/web' } })).json).toMatchObject({ details: { code: 'limit_reached', resource: 'publicRepos', limit: 20 } });
    w.plans.usage.set(`${T}|publicRepos`, 19);
    expect((await w.api('POST', '/v1/repos', { body: { connectionId: gh.id, fullName: 'acme/web' } })).status).toBe(201);
    w.plans.perTenant.set(T, { privateRepos: null });
    expect((await w.api('POST', '/v1/repos', { body: { connectionId: gh.id, fullName: 'acme/payments' } })).status).toBe(201);
  });

  it('a first scan that cannot start does not undo the add', async () => {
    w = await startRepoWorld();
    const { gh } = await connect();
    w.scans.fail = true;
    const r = await w.api('POST', '/v1/repos', { body: { connectionId: gh.id, fullName: 'acme/web' } });
    expect(r).toMatchObject({ status: 201, json: { firstScan: { status: 'failed' } } });
  });
});

describe('POST /v1/repos/url', () => {
  it('adds a public https Git URL as a generic target (public: its own limit)', async () => {
    w = await startRepoWorld();
    w.plans.usage.set(`${T}|privateRepos`, 3);
    const r = await w.api('POST', '/v1/repos/url', { body: { gitUrl: 'https://git.example.com/team/app.git', internetFacing: true, defaultBranch: 'trunk' } });
    expect(r.status).toBe(201);
    expect(r.json.added[0]).toMatchObject({ provider: 'generic', ref: 'git.example.com/team/app', host: 'https://git.example.com/team/app.git', defaultBranch: 'trunk', connectionId: null });
    expect(w.scans.started).toHaveLength(1);
    expect((await w.api('POST', '/v1/repos/url', { body: { gitUrl: 'https://git.example.com/team/app' } })).json.details.code).toBe('repo_exists');
  });

  it('SSH needs a deploy key; with one it is private and counts against the private limit', async () => {
    w = await startRepoWorld();
    const { key, gh } = await connect();
    expect((await w.api('POST', '/v1/repos/url', { body: { gitUrl: 'git@git.example.com:team/app.git' } })).json.details.code).toBe('invalid_git_url');
    expect((await w.api('POST', '/v1/repos/url', { body: { gitUrl: 'https://git.example.com/team/app.git', deployKey: key.id } })).json.details.code).toBe('invalid_git_url');
    expect((await w.api('POST', '/v1/repos/url', { body: { gitUrl: 'git@git.example.com:team/app.git', deployKey: gh.id } })).json.details.code).toBe('connection_not_found');
    w.plans.usage.set(`${T}|privateRepos`, 5);
    expect((await w.api('POST', '/v1/repos/url', { body: { gitUrl: 'git@git.example.com:team/app.git', deployKey: key.id } })).json.details.code).toBe('limit_reached');
    w.plans.usage.set(`${T}|privateRepos`, 0);
    const r = await w.api('POST', '/v1/repos/url', { body: { gitUrl: 'git@git.example.com:team/app.git', deployKey: key.id } });
    expect(r.json.added[0]).toMatchObject({ host: 'ssh://git@git.example.com/team/app.git', connectionId: key.id });
  });

  it.each([
    ['http://git.example.com/team/app.git', 'invalid_git_url'],
    ['ftp://git.example.com/team/app.git', 'invalid_git_url'],
    ['file:///etc/passwd', 'invalid_git_url'],
    ['git://git.example.com/team/app.git', 'invalid_git_url'],
    ['https://git.example.com/app', 'invalid_git_url'],
    ['https://git.example.com/team/index.html', 'invalid_git_url'],
    ['https://git.example.com/team/app.git?x=1', 'invalid_git_url'],
    ['https://git.example.com/team/../app', 'invalid_git_url'],
    ['https://user:token@git.example.com/team/app.git', 'invalid_git_url'],
    ['not a url', 'invalid_git_url'],
    ['https://unresolvable.example.org/team/app', 'invalid_git_url'],
    ['https://localhost/team/app.git', 'private_network_url'],
    ['https://api.localhost/team/app.git', 'private_network_url'],
    ['https://127.0.0.1/team/app.git', 'private_network_url'],
    ['https://2130706433/team/app.git', 'private_network_url'],
    ['https://0x7f.1/team/app.git', 'private_network_url'],
    ['https://169.254.169.254/latest/meta-data', 'private_network_url'],
    ['https://metadata.google.internal/team/app', 'private_network_url'],
    ['https://10.1.2.3/team/app.git', 'private_network_url'],
    ['https://172.16.0.1/team/app.git', 'private_network_url'],
    ['https://192.168.1.10/team/app.git', 'private_network_url'],
    ['https://100.64.0.1/team/app.git', 'private_network_url'],
    ['https://[::1]/team/app.git', 'private_network_url'],
    ['https://[::ffff:127.0.0.1]/team/app.git', 'private_network_url'],
    ['https://[fe80::1]/team/app.git', 'private_network_url'],
    ['https://[fd00::1]/team/app.git', 'private_network_url'],
    ['https://0.0.0.0/team/app.git', 'private_network_url'],
    ['https://gitserver/team/app.git', 'private_network_url'],
    ['https://rebind.example.com/team/app.git', 'private_network_url'],
  ])('rejects %s (%s)', async (gitUrl, code) => {
    w = await startRepoWorld();
    w.dns.set('rebind.example.com', ['93.184.216.34', '10.0.0.7']);
    const r = await w.api('POST', '/v1/repos/url', { body: { gitUrl } });
    expect(r.status).toBe(400);
    expect(r.json.details.code).toBe(code);
    expect(w.repoTargets.rows.size).toBe(0);
  });

  it('self-hosted mode allows RFC 1918 hosts but never loopback or link-local', async () => {
    w = await startRepoWorld({ deps: { selfHosted: true } });
    w.dns.set('gitserver', ['10.0.0.8']);
    expect((await w.api('POST', '/v1/repos/url', { body: { gitUrl: 'https://10.1.2.3/team/app.git' } })).status).toBe(201);
    expect((await w.api('POST', '/v1/repos/url', { body: { gitUrl: 'https://gitserver/team/other.git' } })).status).toBe(201);
    for (const gitUrl of ['https://127.0.0.1/a/b.git', 'https://169.254.169.254/a/b', 'https://localhost/a/b.git', 'https://[::1]/a/b.git']) {
      expect((await w.api('POST', '/v1/repos/url', { body: { gitUrl } })).json.details.code, gitUrl).toBe('private_network_url');
    }
  });

  it('a URL that does not serve Git is rejected by the probe', async () => {
    w = await startRepoWorld();
    w.probeAnswers.set('https://git.example.com/team/blog.git', false);
    expect(await w.api('POST', '/v1/repos/url', { body: { gitUrl: 'https://git.example.com/team/blog' } })).toMatchObject({ status: 400, json: { details: { code: 'not_a_git_repository' } } });
  });
});

describe('POST /v1/repos/upload', () => {
  const lockfile = { files: [{ path: 'package-lock.json', content: '{"lockfileVersion":3,"packages":{}}' }] };

  it('creates an upload target without any Git connection and ingests the files', async () => {
    w = await startRepoWorld();
    const r = await w.api('POST', '/v1/repos/upload?name=billing%20service&environment=staging', { body: lockfile });
    expect(r.status).toBe(201);
    expect(r.json).toMatchObject({ created: true, target: { kind: 'upload', provider: 'generic', ref: 'billing service', environment: 'staging', connectionId: null, host: null }, upload: { outcome: 'stored', components: 3 } });
    expect(w.uploadsSeen).toEqual([{ targetId: r.json.target.id, kind: 'files' }]);
    const again = await w.api('POST', '/v1/repos/upload?name=Billing%20Service', { body: lockfile });
    expect(again.json).toMatchObject({ created: false, target: { id: r.json.target.id } });
    expect((await w.api('GET', '/v1/repos?provider=upload')).json.items).toHaveLength(1);
  });

  it('a new upload target counts against the private limit; re-uploads do not', async () => {
    w = await startRepoWorld();
    await w.api('POST', '/v1/repos/upload?name=one', { body: lockfile });
    w.plans.usage.set(`${T}|privateRepos`, 5);
    expect((await w.api('POST', '/v1/repos/upload?name=two', { body: lockfile })).json.details.code).toBe('limit_reached');
    expect((await w.api('POST', '/v1/repos/upload?name=one', { body: lockfile })).status).toBe(201);
  });

  it('a rejected upload leaves no target behind; bad names and bodies never reach the ingestor', async () => {
    const rejected = Object.assign(new Error('not a lockfile'), { name: 'UploadRejectedError', code: 'unsupported_file', status: 400 });
    w = await startRepoWorld({ ingest: async () => { throw rejected; } });
    const r = await w.api('POST', '/v1/repos/upload?name=x', { body: lockfile });
    expect(r).toMatchObject({ status: 400, json: { details: { code: 'upload_rejected', reason: 'unsupported_file' } } });
    expect((await w.api('GET', '/v1/repos')).json.items).toHaveLength(0);
    expect((await w.api('POST', '/v1/repos/upload', { body: lockfile })).json.details.code).toBe('invalid_request');
    expect((await w.api('POST', '/v1/repos/upload?name=..%2Fx', { body: lockfile })).json.details.code).toBe('invalid_request');
    expect((await w.api('POST', '/v1/repos/upload?name=ok', { body: { nothing: true } })).status).toBe(400);
  });
});

describe('GET / PUT / DELETE /v1/repos', () => {
  it('lists with filters and pages; updates; deactivates', async () => {
    w = await startRepoWorld();
    const { gh, gl } = await connect();
    await w.api('POST', '/v1/repos', { body: [{ connectionId: gh.id, fullName: 'acme/payments' }, { connectionId: gh.id, fullName: 'acme/web' }, { connectionId: gl.id, fullName: 'acme-group/backend/api' }] });
    const all = await w.api('GET', '/v1/repos', { token: VIEWER() });
    expect(all.json.items).toHaveLength(3);
    const ids = all.json.items.map((x: { id: string }) => x.id);
    expect([...ids].sort()).toEqual(ids);
    const p1 = await w.api('GET', '/v1/repos?limit=2');
    const p2 = await w.api('GET', `/v1/repos?limit=2&cursor=${p1.json.nextCursor}`);
    expect([...p1.json.items, ...p2.json.items].map((x: { id: string }) => x.id)).toEqual(ids);
    expect(p2.json.nextCursor).toBeNull();
    expect((await w.api('GET', '/v1/repos?provider=gitlab')).json.items.map((x: { ref: string }) => x.ref)).toEqual(['acme-group/backend/api']);
    expect((await w.api('GET', `/v1/repos?connectionId=${gh.id}&q=web`)).json.items.map((x: { ref: string }) => x.ref)).toEqual(['acme/web']);
    expect((await w.api('GET', '/v1/repos?limit=0')).status).toBe(400);

    const id = repoTargetId('github', undefined, 'acme/web');
    const up = await w.api('PUT', `/v1/repos/${id}`, { body: { environment: 'dev', internetFacing: true, vendoredScan: true } });
    expect(up.json).toMatchObject({ repo: { environment: 'dev', internetFacing: true, vendoredScan: true }, changed: ['environment', 'internetFacing', 'vendoredScan'] });
    expect((await w.api('PUT', `/v1/repos/${id}`, { body: { provider: 'gitlab' } })).json.details.code).toBe('invalid_request');
    expect((await w.api('PUT', `/v1/repos/${id}`, { body: { defaultBranch: '../x' } })).json.details.code).toBe('invalid_request');
    expect((await w.api('PUT', `/v1/repos/${id}`, { token: VIEWER(), body: { environment: 'dev' } })).status).toBe(403);

    expect(await w.api('DELETE', `/v1/repos/${id}`)).toMatchObject({ status: 200, json: { deactivated: id } });
    expect((await w.api('GET', '/v1/repos')).json.items).toHaveLength(2);
    expect((await w.api('DELETE', `/v1/repos/${id}`)).json.details.code).toBe('target_not_found');
    expect((await w.api('PUT', '/v1/repos/not-an-id', { body: {} })).json.details.code).toBe('invalid_request');
    expect(w.audit.events.get(T)!.map((e) => e.action)).toEqual(expect.arrayContaining(['repo.add', 'repo.update', 'repo.remove']));
  });

  it('never shows another workspace\'s targets', async () => {
    w = await startRepoWorld();
    await w.repoTargets.upsert(ctxOther(), { id: 'repo-aaaaaaaaaaaa', tenantId: 't-other', kind: 'repo', ref: 'x/y', internetFacing: false, environment: 'prod' } as never);
    expect((await w.api('GET', '/v1/repos')).json.items).toHaveLength(0);
    expect((await w.api('DELETE', '/v1/repos/repo-aaaaaaaaaaaa')).status).toBe(404);
  });
});

describe('units', () => {
  it('classifies addresses', () => {
    expect(classifyIp('8.8.8.8')).toBe('public');
    expect(classifyIp('10.0.0.1')).toBe('private');
    expect(classifyIp('127.0.0.53')).toBe('loopback');
    expect(classifyIp('169.254.1.1')).toBe('link-local');
    expect(classifyIp('224.0.0.1')).toBe('reserved');
    expect(classifyIp('2606:4700::1111')).toBe('public');
    expect(classifyIp('::ffff:10.0.0.1')).toBe('private');
    expect(classifyIp('::ffff:7f00:1')).toBe('loopback');
    expect(classifyIp('64:ff9b::a9fe:a9fe')).toBe('link-local');
    expect(classifyIp('fe80::1')).toBe('link-local');
    expect(classifyIp('::')).toBe('reserved');
    expect(classifyHostLiteral('GitHub.com')).toBe('public');
    expect(classifyHostLiteral('box.local')).toBe('private');
  });

  it('parses Git URLs into canonical clone URLs', () => {
    expect(parseGitUrl('https://GitLab.Example.com/Group/Sub/Repo.git/')).toEqual({ scheme: 'https', hostname: 'gitlab.example.com', cloneUrl: 'https://gitlab.example.com/Group/Sub/Repo.git', ref: 'gitlab.example.com/Group/Sub/Repo' });
    expect(parseGitUrl('ssh://deploy@git.example.com:2222/a/b')).toMatchObject({ scheme: 'ssh', cloneUrl: 'ssh://deploy@git.example.com:2222/a/b.git', ref: 'git.example.com/a/b' });
    expect(parseGitUrl('git@git.example.com:a/b.git').cloneUrl).toBe('ssh://git@git.example.com/a/b.git');
    expect(() => parseGitUrl(42)).toThrow(HttpError);
  });

  it('pages by key', () => {
    const items = ['a', 'b', 'c'];
    const p = cursorPage(items, (x) => x, new URL('http://x/?'), 2);
    expect(p.items).toEqual(['a', 'b']);
    expect(cursorPage(items, (x) => x, new URL(`http://x/?cursor=${p.nextCursor}`), 2)).toEqual({ items: ['c'], nextCursor: null });
  });

  it('TemporalScanStarter starts inventoryWorkflow for exactly the added targets, idempotently', async () => {
    const started: { type: string; workflowId: string; taskQueue: string; args: unknown[] }[] = [];
    const client = {
      workflow: {
        async start(type: string, o: { workflowId: string; taskQueue: string; args: unknown[] }) {
          if (started.some((s) => s.workflowId === o.workflowId)) throw Object.assign(new Error('dup'), { name: 'WorkflowExecutionAlreadyStartedError' });
          started.push({ type, ...o });
        },
      },
    };
    const s = new TemporalScanStarter(async () => client);
    expect(await s.startScan(ctxA(), ['repo-b', 'repo-a'])).toBe('started');
    expect(await s.startScan(ctxA(), ['repo-a', 'repo-b'])).toBe('already_started');
    expect(started).toHaveLength(1);
    expect(started[0]).toMatchObject({ type: 'inventoryWorkflow', taskQueue: 'vc-detect', args: [{ tenantId: T, targetIds: ['repo-a', 'repo-b'] }] });
    expect(started[0]!.workflowId.startsWith(`${workflowIds.inventory(T)}:add:`)).toBe(true);
  });
});
