/**
 * Private and public repositories count separately, against the stored `Target.private`, through the real LimitsService
 * (not the fake guard). With a limit of 5 private + 20 public, the next of either kind is refused with 409 limit_reached.
 */
import { afterEach, describe, expect, it } from 'vitest';
import type { Target } from '@cvecatcher/contracts';
import { FakeAccountsStore, T } from '@cvecatcher/contracts/fakes';
import { limitsFromEnv, LimitsService } from '@cvecatcher/limits';
import { ctxA, startRepoWorld, InMemoryRepoTargets, type RepoWorld } from './repos-world.js';

let w: RepoWorld | undefined;
afterEach(async () => w?.close());

const seed = (n: number, isPrivate: boolean | undefined, prefix: string): Target[] =>
  Array.from({ length: n }, (_, i) => ({
    id: `repo-${prefix}${String(i).padStart(10, '0')}`, tenantId: T, kind: 'repo', ref: `acme/${prefix}-${i}`, internetFacing: false, environment: 'prod',
    provider: 'github', connectionId: 'conn-seed', ...(isPrivate === undefined ? {} : { private: isPrivate }),
  }));

async function limitedWorld(seeded: Target[]) {
  const repoTargets = new InMemoryRepoTargets();
  for (const t of seeded) await repoTargets.upsert(ctxA(), t);
  const limits = new LimitsService({
    limits: limitsFromEnv({ VC_LIMITS: '{"privateRepos":5,"publicRepos":20}' }),
    targets: repoTargets, accounts: new FakeAccountsStore(), entitlements: { list: async () => [], grant: async () => undefined }, contextFor: () => ctxA(),
  });
  w = await startRepoWorld({ deps: { repoTargets, limitGuard: limits } });
  const gh = await w.connections.create(ctxA(), { provider: 'github', auth: 'app', account: '1', secretRef: 's', createdBy: 'u' }, '2026-01-01T00:00:00Z');
  return { limits, repoTargets, gh };
}

describe('limits of 5 private + 20 public (stored visibility)', () => {
  it('is full at 5 private + 20 public; the next private or public repo is refused, each against its own limit', async () => {
    const { gh } = await limitedWorld([...seed(5, true, 'p'), ...seed(20, false, 'u')]);
    // acme/payments is private on the host, acme/web public (repos-world).
    const priv = await w!.api('POST', '/v1/repos', { body: { connectionId: gh.id, fullName: 'acme/payments' } });
    expect(priv.json).toMatchObject({ details: { code: 'limit_reached', resource: 'privateRepos', limit: 5 } });
    const pub = await w!.api('POST', '/v1/repos', { body: { connectionId: gh.id, fullName: 'acme/web' } });
    expect(pub.json).toMatchObject({ details: { code: 'limit_reached', resource: 'publicRepos', limit: 20 } });
    const url = await w!.api('POST', '/v1/repos/url', { body: { gitUrl: 'https://git.example.com/team/app.git' } });
    expect(url.json).toMatchObject({ details: { code: 'limit_reached', resource: 'publicRepos' } });
  });

  it('4 private + 19 public: one more of each fits, and both are stored with their visibility', async () => {
    const { repoTargets, gh } = await limitedWorld([...seed(4, true, 'p'), ...seed(19, false, 'u')]);
    expect((await w!.api('POST', '/v1/repos', { body: { connectionId: gh.id, fullName: 'acme/payments' } })).status).toBe(201);
    expect((await w!.api('POST', '/v1/repos/url', { body: { gitUrl: 'https://git.example.com/team/app.git' } })).status).toBe(201);
    const added = [...repoTargets.rows.values()].filter((t) => !t.id.startsWith('repo-p') && !t.id.startsWith('repo-u'));
    expect(added.map((t) => [t.ref, t.private]).sort()).toEqual([['acme/payments', true], ['git.example.com/team/app', false]]);
    expect((await w!.api('POST', '/v1/repos/url', { body: { gitUrl: 'https://git.example.com/team/other.git' } })).status).toBe(409);
  });

  it('a public repo made private counts against the private limit; unknown visibility counts as private', async () => {
    const { limits, repoTargets } = await limitedWorld([...seed(4, true, 'p'), ...seed(2, false, 'u'), ...seed(1, undefined, 'x')]);
    await expect(limits.assertCanAdd(T, 'privateRepos', 1)).rejects.toThrow();
    await limits.assertCanAdd(T, 'publicRepos', 18);
    await expect(limits.assertCanAdd(T, 'publicRepos', 19)).rejects.toThrow();
    const t = (await repoTargets.get(ctxA(), 'repo-u0000000000'))!;
    await repoTargets.upsert(ctxA(), { ...t, private: true }); // repository.privatized
    await limits.assertCanAdd(T, 'publicRepos', 19);
  });

  it('an upload target counts as private', async () => {
    await limitedWorld(seed(5, true, 'p'));
    const r = await w!.api('POST', '/v1/repos/upload?name=build', { raw: '{"bomFormat":"CycloneDX","specVersion":"1.5","components":[]}', headers: { 'content-type': 'application/vnd.cyclonedx+json' } });
    expect(r.json).toMatchObject({ details: { code: 'limit_reached', resource: 'privateRepos' } });
  });
});
