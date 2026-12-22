// Many workspaces on the same Git host (webhooks routed by repository), and pushes for paused / removed targets
// start nothing.
import { describe, expect, it } from 'vitest';
import { workflowIds, type TenantId } from '@cvecatcher/contracts';
import { sampleTarget, T, tenantContext } from '@cvecatcher/contracts/fakes';
import {
  IGNORED_TARGET_INACTIVE, IGNORED_TARGET_PAUSED, scannableTargets, TargetRepositoryConnectionTargets, type RepositoryRouter, type TargetScanPolicy,
} from '../../src/hosts/routing.js';
import { AFTER, BETA, fixture, hostRequest, SECRETS, world } from './world.js';

const GAMMA = 't-gamma' as TenantId;
const REPO = 'acme-group/backend/api';

/** A policy that pauses some targets. */
class OverLimitPolicy implements TargetScanPolicy {
  readonly paused = new Set<string>();
  async rescanPolicy(tenantId: TenantId, targetId: string) {
    return this.paused.has(`${tenantId}/${targetId}`) ? { allowed: false, reason: 'paused' } : { allowed: true };
  }
}

/** Two workspaces that each connected gitlab.com with their own person's token (account user:<id>, WP-101). */
async function personWorld(opts: { providerWideSecret?: boolean; scanPolicy?: TargetScanPolicy } = {}) {
  const ownSecrets = new Map<string, string>();
  const routerCalls: string[] = [];
  let routes: RepositoryRouter | undefined;
  const w = await world({
    extra: {
      // No provider-wide GitLab secret: each workspace's hook is signed with its connection's own secret.
      secrets: opts.providerWideSecret ? { ...SECRETS } : { github: SECRETS.github },
      connectionSecret: async (r) => ownSecrets.get(`${r.tenantId}/${r.connectionId}`) ?? null,
      repoRoutes: { routeByRepository: (p, repo, host) => routes!.routeByRepository(p, repo, host) },
      ...(opts.scanPolicy ? { scanPolicy: opts.scanPolicy } : {}),
    },
  });
  const base = { provider: 'gitlab' as const, auth: 'token' as const, secretRef: 's', createdBy: 'u' };
  const a = tenantContext(T);
  const b = tenantContext(BETA, 'us');
  const g = tenantContext(GAMMA);
  await w.connections.remove(a, w.conn.gitlab.id); // A connected gitlab.com as a person, not through its group
  const connA = await w.connections.create(a, { ...base, account: 'user:1001' }, '2026-01-01T00:00:00Z');
  const connB = await w.connections.create(b, { ...base, account: 'user:2002' }, '2026-01-01T00:00:00Z');
  const connG = await w.connections.create(g, { ...base, account: 'user:3003' }, '2026-01-01T00:00:00Z');
  ownSecrets.set(`${T}/${connA.id}`, 'secret-of-workspace-a');
  ownSecrets.set(`${BETA}/${connB.id}`, 'secret-of-workspace-b');
  ownSecrets.set(`${GAMMA}/${connG.id}`, 'secret-of-workspace-g');
  // The world's tenant A target for this repo is read through an org-scoped connection; replace it with the person's.
  await w.targets.upsert(a, sampleTarget({ id: 'tgt-gl', ref: REPO, provider: 'gitlab', connectionId: connA.id }));
  await w.targets.upsert(b, sampleTarget({ id: 'tgt-beta-gl', tenantId: BETA, ref: REPO, provider: 'gitlab', connectionId: connB.id }));
  await w.targets.upsert(g, sampleTarget({ id: 'tgt-gamma-gl', tenantId: GAMMA, ref: 'acme-group/backend/API', provider: 'gitlab', connectionId: connG.id }));
  // RepositoryRouter as git_repo_route answers it: ids of active repo targets across workspaces.
  routes = {
    async routeByRepository(provider, repo, host) {
      routerCalls.push(`${provider}|${host ?? ''}|${repo}`);
      const out: { tenantId: TenantId; targetId: string }[] = [];
      for (const ctx of [a, b, g]) {
        for (const t of await w.targets.list(ctx)) {
          if (t.kind === 'repo' && (t.provider ?? 'github') === provider && (t.host ?? undefined) === host && t.ref.toLowerCase() === repo.toLowerCase()) out.push({ tenantId: ctx.tenantId, targetId: t.id });
        }
      }
      return out;
    },
  };
  // gitlab.com push from a personal namespace: no connection account matches (routing by account finds nothing).
  const push = fixture('gitlab-push');
  return { ...w, a, b, g, connA, connB, connG, push, routerCalls };
}

const startedFor = (w: { gateway: { starts: { tenantId: string; args: unknown[] }[] } }) =>
  w.gateway.starts.map((s) => `${s.tenantId}:${(s.args[0] as { targetIds: string[] }).targetIds.join(',')}`).sort();

describe('person-scoped connections: webhooks routed by repository', () => {
  it('two workspaces connect gitlab.com with different tokens and both receive their own pushes', async () => {
    const w = await personWorld();
    await w.connections.remove(w.g, w.connG.id); // only A and B in this case
    await w.targets.deactivate(w.g, 'tgt-gamma-gl');
    const ra = await w.send(hostRequest('gitlab', 'Push Hook', w.push, { secret: 'secret-of-workspace-a' }));
    expect(ra).toMatchObject({ status: 200, body: { ok: true, started: 1 } });
    expect(startedFor(w)).toEqual([`${T}:tgt-gl`]);
    expect(w.gateway.starts[0]!.workflowId).toBe(`${workflowIds.inventory(T)}:push:gitlab:${REPO}@${AFTER}`);
    const rb = await w.send(hostRequest('gitlab', 'Push Hook', w.push, { secret: 'secret-of-workspace-b' }));
    expect(rb).toMatchObject({ status: 200, body: { ok: true, started: 1 } });
    expect(startedFor(w)).toEqual([`${T}:tgt-gl`, `${BETA}:tgt-beta-gl`]);
    expect(w.routerCalls).toEqual([`gitlab||${REPO}`, `gitlab||${REPO}`]);
  });

  it('a delivery signed by no workspace\'s secret is rejected and starts nothing', async () => {
    const w = await personWorld();
    const r = await w.send(hostRequest('gitlab', 'Push Hook', w.push, { secret: 'someone-elses-secret' }));
    expect(r.status).toBe(401);
    expect(w.gateway.starts).toHaveLength(0);
  });

  it('a provider-wide secret (one hook secret for the deployment) serves every workspace using the repo', async () => {
    const w = await personWorld({ providerWideSecret: true });
    // Own secrets take precedence when configured; drop them to exercise the provider-wide path.
    w.deps.connectionSecret = async () => null;
    const r = await w.send(hostRequest('gitlab', 'Push Hook', w.push));
    expect(r).toMatchObject({ status: 200, body: { ok: true, started: 3, workspaces: 3 } });
    expect(startedFor(w)).toEqual([`${BETA}:tgt-beta-gl`, `${T}:tgt-gl`, `${GAMMA}:tgt-gamma-gl`].sort());
    // Each workspace's inventory runs in its own namespace with its own deterministic id.
    expect(new Set(w.gateway.starts.map((s) => s.workflowId)).size).toBe(3);
  });

  it('a replayed delivery is acknowledged once, after verification', async () => {
    const w = await personWorld();
    const body = w.push;
    expect((await w.send(hostRequest('gitlab', 'Push Hook', body, { secret: 'secret-of-workspace-b', delivery: 'same' }))).status).toBe(200);
    expect(await w.send(hostRequest('gitlab', 'Push Hook', body, { secret: 'secret-of-workspace-b', delivery: 'same' }))).toEqual({ status: 200, body: { ok: true, duplicate: true } });
    expect(w.gateway.starts).toHaveLength(1);
  });

  it('a repository no workspace scans is ignored without a lookup of any workspace', async () => {
    const w = await personWorld();
    const r = await w.send(hostRequest('gitlab', 'Push Hook', w.push.replace(/acme-group\/backend\/api/g, 'stranger/repo'), { secret: 'secret-of-workspace-a' }));
    expect(r).toEqual({ status: 202, body: { ok: true, ignored: 'unknown account' } });
    expect(w.gateway.starts).toHaveLength(0);
  });

  it('routing by repository failing falls back to routing by account (logged by name only)', async () => {
    const w = await world({ extra: { repoRoutes: { routeByRepository: async () => { throw new TypeError('db down secret-token'); } } } });
    const r = await w.send(hostRequest('gitlab', 'Push Hook', fixture('gitlab-push')));
    expect(r).toMatchObject({ status: 200, body: { started: 1 } });
    expect(JSON.stringify(w.logger.lines)).not.toContain('secret-token');
    expect(w.logger.lines.some((l) => l.msg === 'routing by repository unavailable' && l.fields['error'] === 'TypeError')).toBe(true);
  });

  it('organisation-scoped connections still route by account (unchanged)', async () => {
    const w = await world({ extra: { repoRoutes: { routeByRepository: async () => [] } } });
    const r = await w.send(hostRequest('gitlab', 'Push Hook', fixture('gitlab-push')));
    expect(r).toMatchObject({ status: 200, body: { started: 1 } });
    expect(startedFor(w)).toEqual([`${T}:tgt-gl`]);
  });
});

describe('pushes skip targets paused by a policy or removed', () => {
  it('gitlab: a push for a paused target starts nothing and answers 202 with the reason', async () => {
    const policy = new OverLimitPolicy();
    policy.paused.add(`${T}/tgt-gl`);
    const w = await world({ extra: { scanPolicy: policy } });
    const r = await w.send(hostRequest('gitlab', 'Push Hook', fixture('gitlab-push')));
    expect(r).toEqual({ status: 202, body: { ok: true, ignored: IGNORED_TARGET_PAUSED } });
    expect(w.gateway.starts).toHaveLength(0);
  });

  it('github: a push for a paused target starts nothing and answers 202 with the reason', async () => {
    const policy = new OverLimitPolicy();
    policy.paused.add(`${T}/tgt-gh`);
    const w = await world({ extra: { scanPolicy: policy } });
    const r = await w.send(hostRequest('github', 'push', fixture('github-push')));
    expect(r).toEqual({ status: 202, body: { ok: true, ignored: IGNORED_TARGET_PAUSED } });
    expect(w.gateway.starts).toHaveLength(0);
  });

  it('github: of two targets for one repo, only the one not paused is scanned', async () => {
    const policy = new OverLimitPolicy();
    policy.paused.add(`${T}/tgt-gh`);
    const w = await world({ extra: { scanPolicy: policy } });
    await w.targets.upsert(tenantContext(T), sampleTarget({ id: 'tgt-gh-2', ref: 'acme/payments', provider: 'github', connectionId: w.conn.github.id }));
    const r = await w.send(hostRequest('github', 'push', fixture('github-push')));
    expect(r.status).toBe(200);
    expect(w.gateway.starts[0]).toMatchObject({ args: [{ tenantId: T, targetIds: ['tgt-gh-2'] }] });
  });

  it('person-scoped: only the workspace whose target is not paused scans', async () => {
    const policy = new OverLimitPolicy();
    policy.paused.add(`${BETA}/tgt-beta-gl`);
    const w = await personWorld({ providerWideSecret: true, scanPolicy: policy });
    w.deps.connectionSecret = async () => null;
    const r = await w.send(hostRequest('gitlab', 'Push Hook', w.push));
    expect(r).toMatchObject({ status: 200, body: { started: 2, workspaces: 3 } });
    expect(startedFor(w)).toEqual([`${T}:tgt-gl`, `${GAMMA}:tgt-gamma-gl`].sort());
    policy.paused.add(`${T}/tgt-gl`);
    policy.paused.add(`${GAMMA}/tgt-gamma-gl`);
    const all = await w.send(hostRequest('gitlab', 'Push Hook', w.push.replace(AFTER, '3'.repeat(40))));
    expect(all).toEqual({ status: 202, body: { ok: true, ignored: IGNORED_TARGET_PAUSED, workspaces: 3 } });
    expect(w.gateway.starts).toHaveLength(2);
  });

  it('a removed (deactivated) target is not scanned by a push, on any host', async () => {
    const w = await world();
    await w.targets.deactivate(tenantContext(T), 'tgt-gl');
    await w.targets.deactivate(tenantContext(T), 'tgt-gh');
    expect((await w.send(hostRequest('gitlab', 'Push Hook', fixture('gitlab-push')))).body).toMatchObject({ ignored: 'no target for repository' });
    expect((await w.send(hostRequest('github', 'push', fixture('github-push')))).status).toBe(202);
    expect(w.gateway.starts).toHaveLength(0);
  });

  it('scannableTargets: inactive before paused; reasons', async () => {
    const policy = new OverLimitPolicy();
    policy.paused.add(`${T}/p`);
    const s = await scannableTargets(T, [{ id: 'a' }, { id: 'p' }, { id: 'x', active: false }], policy);
    expect(s).toEqual({ allowed: [{ id: 'a' }], paused: [{ id: 'p' }], inactive: [{ id: 'x', active: false }] });
    expect((await scannableTargets(T, [{ id: 'x', active: false }], policy)).allowed).toEqual([]);
    expect(IGNORED_TARGET_INACTIVE).toBe('target inactive');
  });
});

describe('TargetRepositoryConnectionTargets (contracts v0.9 deactivate)', () => {
  it('a removed GitHub installation deactivates its targets in the TargetRepository the worker reads', async () => {
    const w = await world();
    w.deps.connectionTargets = new TargetRepositoryConnectionTargets(w.targets);
    const handlers = (await import('../../src/hosts/handler.js')).createHostWebhookHandlers(w.deps);
    const r = await handlers.github!.handle(hostRequest('github', 'installation', fixture('github-installation-deleted')));
    expect(r).toMatchObject({ status: 200, body: { deactivatedTargets: 1 } });
    expect((await w.targets.list(tenantContext(T))).map((t) => t.id)).not.toContain('tgt-gh');
    expect(await w.targets.get(tenantContext(T), 'tgt-gh')).toMatchObject({ active: false });
    // Other tenants' targets of the same name are untouched.
    expect((await w.targets.list(tenantContext(BETA, 'us'))).map((t) => t.id)).toContain('tgt-beta-gh');
  });

  it('deactivateRepos: only the named repos of that connection', async () => {
    const w = await world();
    const ct = new TargetRepositoryConnectionTargets(w.targets);
    const ctx = tenantContext(T);
    expect(await ct.deactivateRepos(ctx, w.conn.gitlab.id, ['ACME-GROUP/backend/api', 'acme/payments'])).toEqual(['tgt-gl']);
    expect(await ct.deactivateForConnection(ctx, w.conn.github.id)).toEqual(['tgt-gh']);
    expect((await w.targets.list(ctx)).map((t) => t.id).sort()).toEqual(['tgt-ado', 'tgt-bb', 'tgt-gitea']);
  });
});
