import { describe, expect, it, vi } from 'vitest';
import { HttpApiClient, errorFrom, findingsQueryString, parseScanProgressList, signInUrl, type FetchInit, type FetchLike } from '../src/api/client.js';
import { MockApiClient, createMockUpstream } from '../src/api/mock.js';
import { ApiError, type Coverage } from '../src/api/types.js';

interface Call {
  url: string;
  init: FetchInit;
}

/** A FetchLike answering from a route table; records every call. */
function fakeFetch(routes: Record<string, { status?: number; body?: unknown }>): { fetch: FetchLike; calls: Call[] } {
  const calls: Call[] = [];
  const fetch: FetchLike = async (url, init) => {
    calls.push({ url, init });
    const r = routes[`${init.method} ${url}`];
    if (!r) return { status: 404, ok: false, json: async () => ({ error: 'not found' }) };
    const status = r.status ?? 200;
    return { status, ok: status < 400, json: async () => r.body };
  };
  return { fetch, calls };
}

/** HttpApiClient against the mock served over HTTP semantics (the dev server path), without a socket. */
function overMock(api: MockApiClient): { client: HttpApiClient; calls: Call[] } {
  const upstream = createMockUpstream(api);
  const calls: Call[] = [];
  const client = new HttpApiClient({
    fetch: async (url, init) => {
      calls.push({ url, init });
      const res = await upstream({ method: init.method as 'GET', path: url, headers: init.headers, ...(init.body ? { body: new TextEncoder().encode(init.body) } : {}) });
      const text = new TextDecoder().decode(res.body);
      return { status: res.status, ok: res.status < 400, json: async () => JSON.parse(text) };
    },
  });
  return { client, calls };
}

describe('HttpApiClient', () => {
  it('builds stable finding queries; suppressed=hide is the default and not sent', () => {
    expect(findingsQueryString({})).toBe('');
    expect(findingsQueryString({ cursor: 'c', priority: 'high', team: 'web team', repo: 'acme/web', fix: 'yes', suppressed: 'hide', limit: 5 })).toBe('?team=web%20team&priority=high&repo=acme%2Fweb&fix=yes&limit=5&cursor=c');
    expect(findingsQueryString({ suppressed: 'only' })).toBe('?suppressed=only');
  });

  it('sign-in URLs go through /v1 with returnTo and the self-managed host', () => {
    expect(signInUrl('github')).toBe('/v1/auth/github/start');
    expect(signInUrl('gitlab', { returnTo: '/invite/i1?token=t', host: 'https://gitlab.example.com' })).toBe('/v1/auth/gitlab/start?returnTo=%2Finvite%2Fi1%3Ftoken%3Dt&host=https%3A%2F%2Fgitlab.example.com');
  });

  it('remembers the CSRF token from /v1/me and sends it on every mutation, never on reads', async () => {
    const { client, calls } = overMock(new MockApiClient());
    await client.getSession();
    await client.listTeams();
    await client.assign(['nope'], null);
    const get = calls.find((c) => c.url === '/v1/teams')!;
    const post = calls.find((c) => c.url === '/v1/triage/assign')!;
    expect(get.init.headers['x-csrf-token']).toBeUndefined();
    expect(post.init.headers['x-csrf-token']).toBe('csrf-mock-token');
    expect(post.init.headers['content-type']).toBe('application/json');
    expect(JSON.parse(post.init.body!)).toEqual({ ids: ['nope'], teamId: null, userId: null });
  });

  it('getScanProgress reads GET /v1/scan-progress; unknown targets fall back to coverage, a 404 api to coverage only', async () => {
    const coverage = { targets: [{ targetId: 'repo-bbbbbbbbbbbb' }] } as unknown as Coverage;
    const routes = fakeFetch({
      'GET /v1/scan-progress?targets=repo-aaaaaaaaaaaa,repo-bbbbbbbbbbbb,repo-cccccccccccc': {
        body: { items: [
          { targetId: 'repo-aaaaaaaaaaaa', stage: 'failed', detail: 'x', reason: 'This repository is too large for one scan: 60,000 packages; the limit is 50,000.', skippedFixtures: 880 },
          { targetId: 'repo-bbbbbbbbbbbb', stage: 'unknown', detail: null },
          { targetId: 'repo-cccccccccccc', stage: 'fetching', detail: 'Reading 312 of 901 dependency files', skippedFixtures: null },
        ] },
      },
    });
    const client = new HttpApiClient({ fetch: routes.fetch });
    vi.spyOn(client, 'getCoverage').mockResolvedValue(coverage);
    expect(await client.getScanProgress(['repo-aaaaaaaaaaaa', 'repo-bbbbbbbbbbbb', 'repo-cccccccccccc'])).toEqual([
      { targetId: 'repo-aaaaaaaaaaaa', stage: 'failed', detail: 'x', reason: 'This repository is too large for one scan: 60,000 packages; the limit is 50,000.', skippedFixtures: 880 },
      { targetId: 'repo-bbbbbbbbbbbb', stage: 'done' },
      { targetId: 'repo-cccccccccccc', stage: 'fetching', detail: 'Reading 312 of 901 dependency files' },
    ]);
    const old = new HttpApiClient({ fetch: fakeFetch({}).fetch });
    vi.spyOn(old, 'getCoverage').mockResolvedValue(coverage);
    expect(await old.getScanProgress(['repo-bbbbbbbbbbbb', 'repo-cccccccccccc'])).toEqual([
      { targetId: 'repo-bbbbbbbbbbbb', stage: 'done' },
      { targetId: 'repo-cccccccccccc', stage: 'unknown' },
    ]);
  });

  it('maps { error, details: { code } } to ApiError with code and details', async () => {
    const e = errorFrom(402, { error: 'the free plan allows 1', details: { code: 'plan_limit', resource: 'privateRepos', limit: 1, plan: 'free' } });
    expect(e).toBeInstanceOf(ApiError);
    expect(e.code).toBe('plan_limit');
    expect(e.details['limit']).toBe(1);
    expect(errorFrom(500, undefined).code).toBeUndefined();
    const { fetch } = fakeFetch({});
    const failing = new HttpApiClient({ fetch: async () => Promise.reject(new Error('offline')) });
    await expect(failing.listTeams()).rejects.toMatchObject({ status: 0, code: 'network' });
    await expect(new HttpApiClient({ fetch }).listTeams()).rejects.toMatchObject({ status: 404 });
  });

  it('reads products from /v1/me, else entitlements; fails closed when neither is readable', async () => {
    const me = { tenantId: 't1', roles: ['tenant-admin'], workspaces: [{ tenantId: 't1', name: 'Acme', role: 'owner', joinedAt: 'x', current: true }], session: { tenantId: 't1', role: 'owner' }, csrfToken: 'c', user: { id: 'u1', email: 'a@b.c', displayName: 'A', emailVerified: true } };
    const ent = fakeFetch({
      'GET /v1/me': { body: me },
      'GET /v1/entitlements': { body: { entitlements: [{ product: 'watch' }, { product: 'fix', expiresAt: '2000-01-01T00:00:00Z' }, { product: 'bogus' }] } },
    });
    const s1 = await new HttpApiClient({ fetch: ent.fetch }).getSession();
    expect(s1).toMatchObject({ tenantId: 't1', tenantName: 'Acme', role: 'owner', products: ['detect', 'watch'], entitlementsKnown: true, csrfToken: 'c' });
    expect(s1.user?.email).toBe('a@b.c');

    const none = fakeFetch({ 'GET /v1/me': { body: me } });
    expect(await new HttpApiClient({ fetch: none.fetch }).getSession()).toMatchObject({ products: ['detect'], entitlementsKnown: false });

    const signedOut = fakeFetch({ 'GET /v1/me': { status: 401, body: { error: 'sign-in required', details: { code: 'session_required' } } } });
    await expect(new HttpApiClient({ fetch: signedOut.fetch }).getSession()).rejects.toMatchObject({ status: 401, code: 'session_required' });
  });

  it('applies the filters the api does not serve yet (repo, fix, suppressed) client-side', async () => {
    const api = new MockApiClient({ products: ['detect', 'watch', 'fix'] });
    const { client } = overMock(api);
    await client.getSession();
    const all = await client.listFindings({ suppressed: 'include' });
    const target = all.items.find((f) => f.targetRef === 'acme/web')!;
    await client.suppress([target.id], { kind: 'snooze', until: '2099-01-01T00:00:00.000Z', reason: 'planned' });
    expect((await client.listFindings({})).items.some((f) => f.id === target.id)).toBe(false);
    expect((await client.listFindings({ suppressed: 'only' })).items.map((f) => f.id)).toEqual([target.id]);
    expect((await client.listFindings({ repo: 'acme/orders', suppressed: 'include' })).items.every((f) => f.targetRef === 'acme/orders')).toBe(true);
    expect((await client.listFindings({ fix: 'no', suppressed: 'include' })).items.every((f) => !f.fix)).toBe(true);
    const h = await client.getHistory(target.id);
    expect(h.current.suppression?.kind).toBe('snooze');
    expect(h.items.map((e) => e.type)).toEqual(['suppressed']);
  });

  it('covers every Wave 13 endpoint the app uses against the mock', async () => {
    const api = new MockApiClient({ world: 'new', now: () => Date.parse('2026-06-01T00:00:00Z'), scanMs: 0 });
    const { client, calls } = overMock(api);
    await client.getSession();
    expect((await client.listProviders()).map((p) => p.key)).toContain('email');
    await client.startEmailSignIn('you@acme.example', '/repos');
    const start = await client.startConnection({ provider: 'github' });
    expect(start.flow).toBe('redirect');
    const q = new URL(start.flow === 'redirect' ? start.url : '', 'http://x').searchParams;
    const conn = await client.finishConnection({ state: q.get('state')!, installationId: q.get('installation_id')! });
    const picker = await client.listRemoteRepos(conn.id, 'acme');
    expect(picker.items.find((r) => r.archived)?.fullName).toBe('acme/old-site');
    const added = await client.addRepos([{ connectionId: conn.id, fullName: 'acme/web', environment: 'prod', internetFacing: true }]);
    expect(added.firstScan.status).toBe('started');
    expect((await client.listRemoteRepos(conn.id)).items.find((r) => r.fullName === 'acme/web')?.alreadyAdded).toBe(true);
    expect((await client.addRepoByUrl({ gitUrl: 'https://git.example.com/team/app.git' })).added[0]!.ref).toBe('team/app');
    expect((await client.uploadFiles('checkout', [{ path: 'package-lock.json', content: '{}' }])).target.kind).toBe('upload');
    expect((await client.getCoverage()).targets.length).toBe(3);
    expect((await client.listRepos()).items).toHaveLength(3);
    await client.removeRepo('upload-checkout');
    const form = await client.startConnection({ provider: 'bitbucket', auth: 'token' });
    expect(form.flow).toBe('form');
    const created = await client.startConnection({ provider: 'generic' });
    expect(created.flow === 'created' && created.deployKey?.publicKey).toMatch(/^ssh-ed25519 /);
    expect((await client.deleteConnection(conn.id)).deactivatedTargets).toEqual(['repo-github-acme-web']);
    expect(await client.listConnections()).toHaveLength(1);
    const inv = await client.createInvite('t-acme', 'kim@acme.example', 'admin');
    expect(inv.inviteUrl).toContain(`/invite/${inv.invite.id}?token=`);
    expect((await client.listInvites('t-acme')).map((i) => i.email)).toEqual(['kim@acme.example']);
    expect((await client.listMembers('t-acme'))[0]!.email).toBe('you@acme.example');
    const team = (await client.listTeams())[0]!;
    expect((await client.updateTeam({ ...team, channels: { email: 'members' } })).channels).toEqual({ email: 'members' });
    const ws = await client.createWorkspace('Side project');
    await client.switchWorkspace('t-acme');
    expect(ws.tenantId).toMatch(/^t-/);
    await client.signOut();
    await expect(client.getSession()).rejects.toMatchObject({ status: 401 });
    // Every mutation carried the CSRF token.
    expect(calls.filter((c) => c.init.method !== 'GET' && !c.url.startsWith('/v1/auth/')).every((c) => c.init.headers['x-csrf-token'] === 'csrf-mock-token')).toBe(true);
  });

  it('accepts an invite and maps the membership', async () => {
    const api = new MockApiClient();
    const { id, token } = api.seedInvite('member');
    const { client } = overMock(api);
    await client.getSession();
    await expect(client.acceptInvite(id, 'wrong')).rejects.toMatchObject({ code: 'invite_invalid' });
    expect(await client.acceptInvite(id, token)).toEqual({ tenantId: 't-globex', role: 'member' });
  });

  it('rejects malformed responses with a plain bad_response error', async () => {
    const { fetch } = fakeFetch({ 'GET /v1/findings': { body: { items: [{ id: 'x' }] } } });
    const c = new HttpApiClient({ fetch });
    await expect(c.listFindings({})).rejects.toMatchObject({ code: 'bad_response' });
  });
});

describe('WP-140 HttpApiClient additions', () => {
  it('parseScanProgressList passes the real counts, the cause code and when the scan last moved; drops malformed ones', () => {
    expect(parseScanProgressList({ items: [
      { targetId: 'repo-aaaaaaaaaaaa', stage: 'fetching', detail: 'Reading 3 of 14 dependency files', done: 3, total: 14, packages: null, cause: null, updatedAt: '2026-12-03T10:00:00.000Z' },
      { targetId: 'repo-bbbbbbbbbbbb', stage: 'failed', reason: 'Too many files.', cause: 'too_many_files', packages: 312 },
      { targetId: 'repo-cccccccccccc', stage: 'failed', cause: '<b>500</b>', done: -1, total: 'x', updatedAt: 'yesterday' },
    ] })).toEqual([
      { targetId: 'repo-aaaaaaaaaaaa', stage: 'fetching', detail: 'Reading 3 of 14 dependency files', done: 3, total: 14, updatedAt: '2026-12-03T10:00:00.000Z' },
      { targetId: 'repo-bbbbbbbbbbbb', stage: 'failed', reason: 'Too many files.', cause: 'too_many_files', packages: 312 },
      { targetId: 'repo-cccccccccccc', stage: 'failed' },
    ]);
  });

  it('a stopped scan\'s cause comes from GET /v1/scans; an api without that route keeps the reason', async () => {
    const A = 'repo-aaaaaaaaaaaa';
    const failed = { items: [{ targetId: A, stage: 'failed', detail: null, reason: 'GitHub refused access.', updatedAt: '2026-12-03T08:00:00Z' }] };
    const withScans = fakeFetch({
      [`GET /v1/scan-progress?targets=${A}`]: { body: failed },
      [`GET /v1/scans?targets=${A}`]: { body: { items: [{ targetId: A, stage: 'failed', cause: 'github_access_lost', needsAction: true }] } },
    });
    const [p] = await new HttpApiClient({ fetch: withScans.fetch }).getScanProgress([A]);
    expect(p).toMatchObject({ stage: 'failed', cause: 'github_access_lost', reason: 'GitHub refused access.' });
    const without = fakeFetch({ [`GET /v1/scan-progress?targets=${A}`]: { body: failed } });
    const [q] = await new HttpApiClient({ fetch: without.fetch }).getScanProgress([A]);
    expect(q).toMatchObject({ stage: 'failed', reason: 'GitHub refused access.' });
    expect(q!.cause).toBeUndefined();
  });

  it('rescanRepo, updateRepo, listRepos repoLimit and the data-rights calls hit the API routes', async () => {
    const { fetch, calls } = fakeFetch({
      'POST /v1/scans/repo-aaaaaaaaaaaa/retry': { status: 202, body: { targetId: 'repo-aaaaaaaaaaaa', status: 'started' } },
      'PUT /v1/repos/repo-aaaaaaaaaaaa': { body: { repo: { id: 'repo-aaaaaaaaaaaa', kind: 'repo', provider: 'github', host: null, ref: 'acme/web', defaultBranch: 'main', environment: 'staging', internetFacing: false, connectionId: 'c', vendoredScan: false } } },
      'GET /v1/repos?limit=100': { body: { items: [], nextCursor: null } },
      'GET /v1/data/export': { body: { workspace: 't', tables: {} } },
      'GET /v1/data/account-deletion': { body: { id: 'd-1', scope: 'account', status: 'pending', requestedAt: '2026-12-03T00:00:00Z', executeAfter: '2026-12-10T00:00:00Z', undoable: true, undoWindowDays: 7 } },
      'POST /v1/data/account-deletion': { status: 202, body: { id: 'd-1', scope: 'account', status: 'pending', requestedAt: '2026-12-03T00:00:00Z', executeAfter: '2026-12-10T00:00:00Z', undoable: true } },
      'DELETE /v1/data/account-deletion': { body: { id: 'd-1', scope: 'account', status: 'cancelled', requestedAt: '2026-12-03T00:00:00Z', executeAfter: '2026-12-10T00:00:00Z', undoable: false } },
    });
    const client = new HttpApiClient({ fetch, now: () => new Date('2026-12-03T09:00:00Z') });
    expect(await client.rescanRepo('repo-aaaaaaaaaaaa')).toEqual({ status: 'started', targetIds: ['repo-aaaaaaaaaaaa'] });
    expect((await client.updateRepo('repo-aaaaaaaaaaaa', { environment: 'staging' })).environment).toBe('staging');
    expect(JSON.parse(calls.find((c) => c.init.method === 'PUT')!.init.body!)).toEqual({ environment: 'staging' });
    const file = await client.downloadMyData();
    expect(file).toMatchObject({ name: 'cvecatcher-my-data-2026-12-03.json', type: 'application/json' });
    expect(JSON.parse(file.data as string)).toEqual({ workspace: 't', tables: {} });
    expect(await client.getAccountDeletion()).toMatchObject({ id: 'd-1', status: 'pending', undoable: true, undoWindowDays: 7 });
    expect(await client.requestAccountDeletion()).toMatchObject({ status: 'pending' });
    expect(JSON.parse(calls.find((c) => c.init.method === 'POST' && c.url === '/v1/data/account-deletion')!.init.body!)).toEqual({ confirm: 'delete my account' });
    expect(await client.cancelAccountDeletion()).toMatchObject({ status: 'cancelled', undoable: false });
  });

  it('account deletion: reads the api\'s real answer, where the request sits under "deletion" (live bug 2026-12-04)', async () => {
    const d = { id: 'd-9', scope: 'account', status: 'pending', requestedAt: '2026-12-04T12:00:00Z', executeAfter: '2026-12-11T12:00:00Z', undoable: true };
    const { fetch } = fakeFetch({
      'GET /v1/data/account-deletion': { body: { deletion: d, undoWindowDays: 7 } },
      'POST /v1/data/account-deletion': { status: 202, body: { deletion: d, undoWindowDays: 7, workspaces: ['t-1'] } },
      'DELETE /v1/data/account-deletion': { body: { deletion: { ...d, status: 'cancelled', undoable: false, cancelledAt: '2026-12-04T12:05:00Z' } } },
    });
    const client = new HttpApiClient({ fetch });
    expect(await client.requestAccountDeletion()).toEqual({ id: 'd-9', status: 'pending', requestedAt: d.requestedAt, executeAfter: d.executeAfter, undoable: true, undoWindowDays: 7 });
    expect(await client.getAccountDeletion()).toMatchObject({ id: 'd-9', status: 'pending', undoable: true, undoWindowDays: 7 });
    expect(await client.cancelAccountDeletion()).toMatchObject({ id: 'd-9', status: 'cancelled', undoable: false });
    // Nothing requested: `{ deletion: null }`.
    const none = new HttpApiClient({ fetch: fakeFetch({ 'GET /v1/data/account-deletion': { body: { deletion: null, undoWindowDays: 7 } } }).fetch });
    expect(await none.getAccountDeletion()).toBeNull();
  });

  it('downloadAccessLog asks for the CSV and names the file from the response', async () => {
    const urls: string[] = [];
    const csv = 'at,repository\n2026-12-03T00:00:00Z,acme/web\n';
    const client = new HttpApiClient({
      fetch: async (url) => {
        urls.push(url);
        return { status: 200, ok: true, json: async () => ({}), arrayBuffer: async () => new TextEncoder().encode(csv).buffer as ArrayBuffer, headers: { get: (n: string) => (n.toLowerCase() === 'content-disposition' ? 'attachment; filename="access-log.csv"' : null) } };
      },
    });
    expect(await client.downloadAccessLog()).toEqual({ name: 'access-log.csv', type: 'text/csv', data: csv });
    expect(urls).toEqual(['/v1/data/access-log?format=csv&limit=1000']);
  });

  it('no deletion requested reads as null; the data routes not switched on are a 404 ApiError', async () => {
    const { fetch } = fakeFetch({ 'GET /v1/data/account-deletion': { body: {} } });
    const client = new HttpApiClient({ fetch });
    expect(await client.getAccountDeletion()).toBeNull();
    await expect(client.downloadMyData()).rejects.toMatchObject({ status: 404 });
    await expect(client.requestAccountDeletion()).rejects.toMatchObject({ status: 404 });
  });

  it('over the mock: a GitHub install without our state links when GitHub\'s code is there; the scan route works', async () => {
    const api = new MockApiClient({ world: 'new' });
    const { client } = overMock(api);
    await client.getSession();
    const c = await client.finishConnection({ installationId: '77', code: 'c0de' });
    expect(c).toMatchObject({ provider: 'github', account: '77' });
    await expect(client.finishConnection({ installationId: '78' })).rejects.toMatchObject({ code: 'invalid_state' });
    const added = await client.addRepoByUrl({ gitUrl: 'https://github.com/expressjs/express' });
    expect(added.added[0]).toMatchObject({ provider: 'github', ref: 'expressjs/express', private: false });
    expect((await client.rescanRepo(added.added[0]!.id)).status).toBe('started');
  });
});
