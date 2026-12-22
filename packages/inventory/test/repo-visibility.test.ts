import { describe, expect, it } from 'vitest';
import type { GitConnection, Target } from '@cvecatcher/contracts';
import { FakeGitHostClient, FakeGitHostRegistry, InMemoryTargetRepository, T, tenantContext } from '@cvecatcher/contracts/fakes';
import { syncRepoVisibility } from '../src/repo-visibility.js';

const ctx = tenantContext(T);
const conn: GitConnection = { id: 'conn-gh', tenantId: T, provider: 'github', auth: 'app', account: '42', createdAt: '2026-12-01T00:00:00Z' } as GitConnection;
const base = (id: string, ref: string, over: Partial<Target> = {}): Target => ({ id, tenantId: T, kind: 'repo', ref, internetFacing: false, environment: 'prod', provider: 'github', connectionId: 'conn-gh', ...over });

function setup(remote: { fullName: string; private: boolean }[]) {
  const gh = new FakeGitHostClient('github');
  gh.repos.push(...remote.map((r) => ({ provider: 'github' as const, fullName: r.fullName, defaultBranch: 'main', private: r.private, archived: false, webUrl: `https://github.com/${r.fullName}` })));
  const targets = new InMemoryTargetRepository();
  const connections = { get: async (_: unknown, id: string) => (id === conn.id ? conn : null) };
  return { targets, deps: { targets, connections, hosts: new FakeGitHostRegistry({ github: gh }) } };
}

describe('syncRepoVisibility (contracts v0.13)', () => {
  it('looks unknown repos up, follows publicized/privatized repos, and leaves unlisted ones unknown', async () => {
    const { targets, deps } = setup([{ fullName: 'acme/api', private: true }, { fullName: 'acme/site', private: false }, { fullName: 'acme/lib', private: false }]);
    await targets.upsert(ctx, base('t-api', 'acme/api'));
    await targets.upsert(ctx, base('t-site', 'acme/site', { private: true })); // made public since
    await targets.upsert(ctx, base('t-lib', 'acme/lib', { private: false }));
    await targets.upsert(ctx, base('t-gone', 'acme/gone')); // no longer listed
    await targets.upsert(ctx, base('t-url', 'acme/x', { provider: 'generic', host: 'https://gitlab.com/acme/x.git', connectionId: undefined }));
    await targets.upsert(ctx, base('t-up', 'build', { provider: 'generic', connectionId: undefined }));
    const r = await syncRepoVisibility(deps, ctx);
    expect(r).toEqual({ checked: 6, changed: 4, unknown: 1, failed: 0 });
    const vis = Object.fromEntries((await targets.list(ctx)).map((t) => [t.id, t.private]));
    expect(vis).toEqual({ 't-api': true, 't-site': false, 't-lib': false, 't-gone': undefined, 't-url': false, 't-up': true });
    expect(await syncRepoVisibility(deps, ctx)).toMatchObject({ changed: 0 });
  });

  it('a failing host keeps the stored values (unknown stays private for the limits)', async () => {
    const { targets, deps } = setup([]);
    deps.hosts = new FakeGitHostRegistry({}); // forProvider throws
    await targets.upsert(ctx, base('t-a', 'acme/a'));
    await targets.upsert(ctx, base('t-b', 'acme/b', { private: false }));
    expect(await syncRepoVisibility(deps, ctx)).toEqual({ checked: 2, changed: 0, unknown: 1, failed: 1 });
    expect((await targets.get(ctx, 't-b'))?.private).toBe(false);
  });

  it('onlyUnknown checks just the rows without a visibility', async () => {
    const { targets, deps } = setup([{ fullName: 'acme/a', private: false }, { fullName: 'acme/b', private: false }]);
    await targets.upsert(ctx, base('t-a', 'acme/a'));
    await targets.upsert(ctx, base('t-b', 'acme/b', { private: true }));
    expect(await syncRepoVisibility(deps, ctx, { onlyUnknown: true })).toEqual({ checked: 1, changed: 1, unknown: 0, failed: 0 });
    expect((await targets.get(ctx, 't-b'))?.private).toBe(true);
  });
});
