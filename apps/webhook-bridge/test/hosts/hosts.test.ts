import { describe, expect, it } from 'vitest';
import { T } from '@cvecatcher/contracts/fakes';
import { workflowIds } from '@cvecatcher/contracts';
import { normaliseAzureDevOps, normaliseBitbucket, normaliseGitea, normaliseGitLab, hostOf } from '../../src/hosts/normalise.js';
import { InMemoryDeliveryLog } from '../../src/hosts/routing.js';
import { signHost, verifyAzureDevOpsBasicAuth, verifyBitbucketSignature, verifyGiteaSignature, verifyGitLabToken, verifyHostWebhook } from '../../src/hosts/verify.js';
import { AFTER, BETA, BETA_MARKER, FINDING, fixture, hostRequest, SECRETS, world } from './world.js';

type PushCase = { provider: 'gitlab' | 'bitbucket' | 'azure-devops' | 'gitea'; event: string; fixture: string; target: string; repo: string };
const PUSHES: PushCase[] = [
  { provider: 'gitlab', event: 'Push Hook', fixture: 'gitlab-push', target: 'tgt-gl', repo: 'acme-group/backend/api' },
  { provider: 'bitbucket', event: 'repo:push', fixture: 'bitbucket-push', target: 'tgt-bb', repo: 'acme-ws/api' },
  { provider: 'azure-devops', event: 'git.push', fixture: 'azure-push', target: 'tgt-ado', repo: 'acmeorg/Payments/api' },
  { provider: 'gitea', event: 'push', fixture: 'gitea-push', target: 'tgt-gitea', repo: 'acme/api' },
];

describe('host webhook verification', () => {
  const body = Buffer.from('{"a":1}');
  it('accepts each host scheme with the right secret and rejects a wrong one', () => {
    expect(verifyGitLabToken('s3cret', signHost.gitlab('s3cret'))).toBe(true);
    expect(verifyGitLabToken('s3cret', signHost.gitlab('other'))).toBe(false);
    expect(verifyGitLabToken('s3cret', {})).toBe(false);
    expect(verifyBitbucketSignature('k', body, signHost.bitbucket('k', body))).toBe(true);
    expect(verifyBitbucketSignature('k', body, signHost.bitbucket('k', '{"a":2}'))).toBe(false);
    expect(verifyAzureDevOpsBasicAuth('pw', signHost['azure-devops']('pw'))).toBe(true);
    expect(verifyAzureDevOpsBasicAuth('pw', signHost['azure-devops']('nope'))).toBe(false);
    expect(verifyAzureDevOpsBasicAuth('pw', { authorization: 'Bearer pw' })).toBe(false);
    expect(verifyAzureDevOpsBasicAuth('pw', signHost['azure-devops']('pw', 'svc'), 'other-user')).toBe(false);
    expect(verifyGiteaSignature('g', body, signHost.gitea('g', body))).toBe(true);
    expect(verifyGiteaSignature('g', body, { 'x-gitea-signature': 'sha256=' + signHost.gitea('g', body)['x-gitea-signature'] })).toBe(false);
    expect(verifyHostWebhook('github', 'h', body, signHost.github('h', body))).toBe(true);
    expect(verifyHostWebhook('github', '', body, signHost.github('', body))).toBe(false);
  });

  it('delivery log reports a replay within the window only', async () => {
    const log = new InMemoryDeliveryLog(1000, 3);
    expect(await log.firstSeen('a', 0)).toBe(true);
    expect(await log.firstSeen('a', 500)).toBe(false);
    expect(await log.firstSeen('a', 1600)).toBe(true);
    for (const k of ['b', 'c', 'd', 'e']) await log.firstSeen(k, 1700);
    expect(await log.firstSeen('e', 1701)).toBe(false); // bounded size keeps the newest
  });
});

describe('normalisers', () => {
  it('map recorded payloads to GitHostEvent with the connection account convention', () => {
    const gl = normaliseGitLab('Push Hook', JSON.parse(fixture('gitlab-push')));
    expect(gl).toMatchObject({ ok: true, value: { event: { kind: 'push', provider: 'gitlab', connectionAccount: 'acme-group', repo: 'acme-group/backend/api', ref: 'refs/heads/main', after: AFTER }, defaultBranch: 'main' } });
    expect(gl.ok && gl.value.host).toBeUndefined();
    const bb = normaliseBitbucket('pullrequest:fulfilled', JSON.parse(fixture('bitbucket-pr-fulfilled')));
    expect(bb).toMatchObject({ ok: true, value: { event: { kind: 'pull-request', connectionAccount: 'acme-ws', number: 12, action: 'merged' }, pr: { headRef: 'cvecatcher/lodash-4.17.21' } } });
    const ado = normaliseAzureDevOps(JSON.parse(fixture('azure-pr-merged')));
    expect(ado).toMatchObject({ ok: true, value: { event: { kind: 'pull-request', connectionAccount: 'acmeorg', repo: 'acmeorg/Payments/api', number: 3, action: 'merged' } } });
    const gt = normaliseGitea('push', JSON.parse(fixture('gitea-push')));
    expect(gt).toMatchObject({ ok: true, value: { event: { connectionAccount: 'acme', repo: 'acme/api' }, host: 'https://git.acme.example' } });
    const pipe = normaliseGitLab('Pipeline Hook', JSON.parse(fixture('gitlab-pipeline')));
    expect(pipe).toMatchObject({ ok: true, value: { event: { kind: 'ci-status', state: 'failure' }, ci: { prNumbers: [7] } } });
  });

  it('ignores unhandled events and payloads without a repository', () => {
    expect(normaliseGitLab('Note Hook', { object_kind: 'note', project: { path_with_namespace: 'a/b' } }).ok).toBe(false);
    expect(normaliseBitbucket('repo:push', {}).ok).toBe(false);
    expect(normaliseAzureDevOps({ eventType: 'git.push', resource: {} }).ok).toBe(false);
    expect(normaliseGitea('push', { repository: {} }).ok).toBe(false);
    expect(hostOf('gitlab', 'https://gitlab.com/x/y')).toBeUndefined();
    expect(hostOf('gitlab', 'https://GitLab.Example.com/x/y')).toBe('https://gitlab.example.com');
  });
});

describe.each(PUSHES)('$provider webhooks', (c) => {
  it('valid signature: a default-branch push starts an incremental inventory for that repo only', async () => {
    const w = await world();
    const r = await w.send(hostRequest(c.provider, c.event, fixture(c.fixture)));
    expect(r.status).toBe(200);
    expect(r.body).toMatchObject({ ok: true, started: 1 });
    expect(w.gateway.starts).toHaveLength(1);
    expect(w.gateway.starts[0]).toMatchObject({
      tenantId: T,
      workflowType: 'inventoryWorkflow',
      workflowId: `${workflowIds.inventory(T)}:push:${c.provider}:${c.repo}@${AFTER}`,
      args: [{ tenantId: T, targetIds: [c.target] }],
    });
  });

  it('invalid signature: 401 and nothing started', async () => {
    const w = await world();
    const r = await w.send(hostRequest(c.provider, c.event, fixture(c.fixture), { badSignature: true }));
    expect(r.status).toBe(401);
    expect(w.gateway.starts).toHaveLength(0);
    expect(w.gateway.signals).toHaveLength(0);
  });

  it('missing signature: 401', async () => {
    const w = await world();
    const req = hostRequest(c.provider, c.event, fixture(c.fixture));
    for (const h of ['x-gitlab-token', 'x-hub-signature', 'authorization', 'x-gitea-signature']) delete req.headers[h];
    expect((await w.send(req)).status).toBe(401);
    expect(w.gateway.starts).toHaveLength(0);
  });

  it('replayed delivery: acknowledged as duplicate, nothing started twice', async () => {
    const w = await world();
    const body = fixture(c.fixture);
    const first = await w.send(hostRequest(c.provider, c.event, body, { delivery: 'same-delivery' }));
    const again = await w.send(hostRequest(c.provider, c.event, body, { delivery: 'same-delivery' }));
    expect(first.status).toBe(200);
    expect(again).toEqual({ status: 200, body: { ok: true, duplicate: true } });
    expect(w.gateway.starts).toHaveLength(1);
  });

  it('a push to another branch is ignored', async () => {
    const w = await world();
    // Only the pushed ref changes; the default branch stays "main".
    const body = fixture(c.fixture)
      .replace('"ref":"refs/heads/main"', '"ref":"refs/heads/feature"')
      .replace('"name":"refs/heads/main"', '"name":"refs/heads/feature"')
      .replace(/"name":"main","target"/g, '"name":"feature","target"');
    const r = await w.send(hostRequest(c.provider, c.event, body));
    expect(r.status).toBe(202);
    expect(w.gateway.starts).toHaveLength(0);
  });
});

describe('routing', () => {
  it('unknown account: 202 ignored, nothing started or signalled', async () => {
    const w = await world();
    const body = fixture('gitlab-push').replace(/acme-group/g, 'stranger-group');
    const r = await w.send(hostRequest('gitlab', 'Push Hook', body));
    expect(r).toEqual({ status: 202, body: { ok: true, ignored: 'unknown account' } });
    expect(w.gateway.starts).toHaveLength(0);
  });

  it('unknown account with a bad signature is still rejected', async () => {
    const w = await world();
    const body = fixture('gitlab-push').replace(/acme-group/g, 'stranger-group');
    expect((await w.send(hostRequest('gitlab', 'Push Hook', body, { badSignature: true }))).status).toBe(401);
  });

  it('never crosses tenants: the same repo name in another tenant is not scanned', async () => {
    const w = await world();
    await w.send(hostRequest('gitlab', 'Push Hook', fixture('gitlab-push')));
    const targetIds = w.gateway.starts.flatMap((s) => (s.args[0] as { targetIds: string[] }).targetIds);
    expect(targetIds).toEqual(['tgt-gl']);
    expect(w.gateway.starts.every((s) => s.tenantId === T)).toBe(true);
    // The other tenant's account routes to the other tenant only, and it has no target for that namespace's repo.
    const beta = fixture('gitlab-push').replace(/acme-group\/backend\/api/g, 'beta-group/other');
    const r = await w.send(hostRequest('gitlab', 'Push Hook', beta));
    expect(r.body).toMatchObject({ ignored: 'no target for repository' });
    expect(w.gateway.starts).toHaveLength(1);
  });

  it('a self-managed host must match: the same account on gitlab.com does not route to a self-managed connection', async () => {
    const w = await world();
    // gitea connection is on https://git.acme.example; the same owner on gitea.com is someone else.
    const body = fixture('gitea-push').replace(/https:\/\/git\.acme\.example/g, 'https://gitea.com');
    const r = await w.send(hostRequest('gitea', 'push', body));
    expect(r.body).toMatchObject({ ignored: 'unknown account' });
    expect(w.gateway.starts).toHaveLength(0);
  });

  it('a finding marker of another tenant is ignored', async () => {
    const w = await world();
    const r = await w.send(hostRequest('gitlab', 'Merge Request Hook', fixture('gitlab-mr-merged', BETA_MARKER).replace('cvecatcher/lodash-4.17.21', 'feature/x')));
    expect(r.status).toBe(202);
    expect(w.gateway.signals).toHaveLength(0);
  });

  it('prefers the per-connection secret over the provider-wide one', async () => {
    const w = await world({ extra: { connectionSecret: async (route) => (route.tenantId === T ? 'per-connection' : null) } });
    expect((await w.send(hostRequest('gitlab', 'Push Hook', fixture('gitlab-push')))).status).toBe(401);
    expect((await w.send(hostRequest('gitlab', 'Push Hook', fixture('gitlab-push'), { secret: 'per-connection' }))).status).toBe(200);
  });
});

describe('Fix signals', () => {
  it.each([
    ['gitlab', 'Merge Request Hook', 'gitlab-mr-merged', '7'],
    ['bitbucket', 'pullrequest:fulfilled', 'bitbucket-pr-fulfilled', '12'],
    ['azure-devops', 'git.pullrequest.merged', 'azure-pr-merged', '3'],
    ['gitea', 'pull_request', 'gitea-pr-merged', '5'],
  ] as const)('%s merged PR -> merged signal to the remediation workflow', async (provider, event, fx, prId) => {
    const w = await world();
    const r = await w.send(hostRequest(provider, event, fixture(fx)));
    expect(r.status).toBe(200);
    expect(w.gateway.signals).toEqual([{ tenantId: T, workflowId: workflowIds.remediation(FINDING.id), signalName: 'merged', arg: { prId } }]);
  });

  it('gitlab pipeline on a remediation MR -> ciResult (via the PR body reader)', async () => {
    const w = await world({ extra: { prReader: { pullRequestBody: async (t, p, repo, n) => (t === T && p === 'gitlab' && repo === 'acme-group/backend/api' && n === 7 ? fixtureBody() : null) } } });
    const r = await w.send(hostRequest('gitlab', 'Pipeline Hook', fixture('gitlab-pipeline')));
    expect(r.status).toBe(200);
    expect(w.gateway.signals[0]).toMatchObject({ workflowId: workflowIds.remediation(FINDING.id), signalName: 'ciResult', arg: { prId: '7', status: 'failure', summary: 'pipeline failed' } });
  });

  it('bitbucket commit status on a remediation branch -> ciResult via the branch locator', async () => {
    const w = await world({
      extra: { branchLocator: { findingForBranch: async (t, repo, branch) => (t === T && repo === 'acme-ws/api' && branch === 'cvecatcher/lodash-4.17.21' ? FINDING.id : null) } },
    });
    const r = await w.send(hostRequest('bitbucket', 'repo:commit_status_updated', fixture('bitbucket-status')));
    expect(r.status).toBe(200);
    expect(w.gateway.signals[0]).toMatchObject({ signalName: 'ciResult', arg: { prId: 'cvecatcher/lodash-4.17.21', status: 'success' } });
  });

  it('a non-remediation PR merge is ignored', async () => {
    const w = await world();
    const r = await w.send(hostRequest('gitea', 'pull_request', fixture('gitea-pr-merged', 'no marker').replace('cvecatcher/lodash-4.17.21', 'feature/x')));
    expect(r.status).toBe(202);
    expect(w.gateway.signals).toHaveLength(0);
  });
});

function fixtureBody() {
  return `<!-- cvecatcher:finding=${FINDING.id} -->`;
}

describe('push filter', () => {
  const isDep = (p: string) => /(^|\/)(package-lock\.json|go\.sum)$/.test(p);
  it('skips a gitlab push that lists no dependency file', async () => {
    const w = await world({ isDependencyFile: isDep });
    const r = await w.send(hostRequest('gitlab', 'Push Hook', fixture('gitlab-push').replace('package-lock.json', 'README.md')));
    expect(r.body).toMatchObject({ ignored: 'no dependency file changed' });
    expect(w.gateway.starts).toHaveLength(0);
  });
  it('runs a gitea push that changed go.sum', async () => {
    const w = await world({ isDependencyFile: isDep });
    expect((await w.send(hostRequest('gitea', 'push', fixture('gitea-push')))).status).toBe(200);
    expect(w.gateway.starts).toHaveLength(1);
  });
  it('bitbucket lists no paths: asks the host compare API', async () => {
    const asked: string[] = [];
    const w = await world({ isDependencyFile: isDep, extra: { changedPaths: { changedPaths: async (t, p, repo) => (asked.push(`${t} ${p} ${repo}`), ['docs/x.md']) } } });
    const r = await w.send(hostRequest('bitbucket', 'repo:push', fixture('bitbucket-push')));
    expect(asked).toEqual([`${T} bitbucket acme-ws/api`]);
    expect(r.body).toMatchObject({ ignored: 'no dependency file changed' });
  });
});

describe('GitHub through the connection store', () => {
  it('routes a push by installation via the connection store (not the static file)', async () => {
    const w = await world();
    const r = await w.send(hostRequest('github', 'push', fixture('github-push')));
    expect(r.status).toBe(200);
    expect(w.gateway.starts[0]).toMatchObject({ tenantId: T, args: [{ tenantId: T, targetIds: ['tgt-gh'] }] });
  });

  it('falls back to the static routing file for self-hosted installations', async () => {
    const w = await world();
    const r = await w.send(hostRequest('github', 'push', fixture('github-push').replace('"id":555', '"id":111')));
    expect(r.status).toBe(200);
    expect(w.gateway.starts[0]?.tenantId).toBe(T);
  });

  it('installation deleted -> connection removed and its targets deactivated', async () => {
    const w = await world();
    const r = await w.send(hostRequest('github', 'installation', fixture('github-installation-deleted')));
    expect(r).toMatchObject({ status: 200, body: { removed: w.conn.github.id, deactivatedTargets: 1 } });
    expect(await w.connections.get({ tenantId: T, region: 'eu', logger: w.logger }, w.conn.github.id)).toBeNull();
    expect(w.deactivated).toEqual([{ tenantId: T, connectionId: w.conn.github.id }]);
    // The other tenant's installation is untouched.
    expect(await w.connections.routeByAccount('github', '666')).toMatchObject({ tenantId: BETA });
  });

  it('installation created: hosted waits for the connect callback; static routing creates the connection', async () => {
    const w = await world();
    const unknown = await w.send(hostRequest('github', 'installation', fixture('github-installation-created').replace('"id":111', '"id":999')));
    expect(unknown.body).toMatchObject({ ignored: 'awaiting connect callback' });
    const known = await w.send(hostRequest('github', 'installation', fixture('github-installation-created')));
    expect(known.status).toBe(201);
    expect(await w.connections.routeByAccount('github', '111')).toMatchObject({ tenantId: T });
    const again = await w.send(hostRequest('github', 'installation', fixture('github-installation-created')));
    expect(again.body).toMatchObject({ ignored: 'already connected' });
  });

  it('installation_repositories removed -> those repos deactivated', async () => {
    const w = await world();
    const body = JSON.stringify({ action: 'removed', installation: { id: 555 }, repositories_removed: [{ full_name: 'acme/payments' }] });
    const r = await w.send(hostRequest('github', 'installation_repositories', body));
    expect(r.body).toMatchObject({ deactivatedTargets: 1 });
    expect(w.deactivated).toEqual([{ tenantId: T, connectionId: w.conn.github.id, repos: ['acme/payments'] }]);
  });

  it('bad signature and replay are handled before any routing', async () => {
    const w = await world();
    expect((await w.send(hostRequest('github', 'installation', fixture('github-installation-deleted'), { badSignature: true }))).status).toBe(401);
    expect(await w.connections.routeByAccount('github', '555')).not.toBeNull();
    await w.send(hostRequest('github', 'push', fixture('github-push'), { delivery: 'x' }));
    expect((await w.send(hostRequest('github', 'push', fixture('github-push'), { delivery: 'x' }))).body).toEqual({ ok: true, duplicate: true });
    expect(w.gateway.starts).toHaveLength(1);
  });

  it('the handler map leaves out hosts without a secret', async () => {
    const w = await world({ extra: { secrets: { github: SECRETS.github } } });
    expect(Object.keys(w.handlers)).toEqual(['github']);
  });
});
