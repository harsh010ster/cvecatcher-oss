/** Ownership on every Git host (CODEOWNERS paths per host, repo teams, unreachable hosts fall through). */
import { describe, expect, it } from 'vitest';
import type { GitProviderKey, Target, TenantContext } from '@cvecatcher/contracts';
import { RecordingLogger, sampleAsset, sampleTarget } from '@cvecatcher/contracts/fakes';
import { CODEOWNERS_PATHS, CODEOWNERS_PATHS_BY_PROVIDER, CodeownersSource, GitHubTeamsSource, isGitHostGap, type OwnershipGitClient } from '../src/index.js';

const ctx: TenantContext = { tenantId: 't-acme', region: 'eu', logger: new RecordingLogger() };
const asset = sampleAsset('lodash', '4.17.20', 'npm', { location: { targetId: 'tgt-payments', manifestPath: 'services/api/package.json', direct: true } });

function client(files: Record<string, string>, reads: string[]): OwnershipGitClient {
  return {
    readFile: async (_c, repo, path) => { reads.push(`${repo}:${path}`); return files[path] ?? null; },
    listRepoTeams: async () => [{ slug: 'platform', permission: 'admin' }],
  };
}
const failing: OwnershipGitClient = { readFile: async () => { throw new Error('github used'); }, listRepoTeams: async () => { throw new Error('github used'); } };

describe('CodeownersSource on other hosts', () => {
  it('GitHub order is unchanged; GitLab reads .gitlab/CODEOWNERS; Gitea .gitea/CODEOWNERS first', () => {
    expect(CODEOWNERS_PATHS_BY_PROVIDER.github).toEqual([...CODEOWNERS_PATHS]);
    expect(CODEOWNERS_PATHS_BY_PROVIDER.gitlab).toContain('.gitlab/CODEOWNERS');
    expect(CODEOWNERS_PATHS_BY_PROVIDER.gitea[0]).toBe('.gitea/CODEOWNERS');
  });

  it('reads through the target client and matches as on GitHub', async () => {
    const reads: string[] = [];
    const gl = client({ '.gitlab/CODEOWNERS': '/services/api/ @grp/api-team\n' }, reads);
    const src = new CodeownersSource({ github: failing, git: { forTarget: () => gl as never }, cacheTtlMs: 0 });
    const m = await src.resolve(ctx, asset, sampleTarget({ provider: 'gitlab', ref: 'grp/app' }));
    expect(m).toMatchObject({ resolvedBy: 'codeowners', teamId: 'api-team' });
    expect(reads).toEqual(['grp/app:CODEOWNERS', 'grp/app:docs/CODEOWNERS', 'grp/app:.gitlab/CODEOWNERS']);
  });

  it('caches per host: the same repo name on GitHub and GitLab are different files', async () => {
    const reads: string[] = [];
    const byProvider: Partial<Record<GitProviderKey, OwnershipGitClient>> = {
      github: client({ '.github/CODEOWNERS': '* @acme/gh-team\n' }, reads),
      gitlab: client({ CODEOWNERS: '* @acme/gl-team\n' }, reads),
    };
    const src = new CodeownersSource({ github: failing, git: { forTarget: (t) => byProvider[t.provider ?? 'github'] as never } });
    const gh = await src.resolve(ctx, asset, sampleTarget());
    const gl = await src.resolve(ctx, asset, sampleTarget({ provider: 'gitlab' }));
    expect([gh?.teamId, gl?.teamId]).toEqual(['gh-team', 'gl-team']);
  });

  it('an unreachable host is no match (falls through), other errors still throw', async () => {
    const gap = (name: string) => ({ forTarget: (_t: Pick<Target, 'provider'>): never => { const e = new Error('x'); e.name = name; throw e; } });
    const t = sampleTarget({ provider: 'bitbucket' });
    expect(await new CodeownersSource({ github: failing, git: gap('GitHostUnsupportedError') as never, cacheTtlMs: 0 }).resolve(ctx, asset, t)).toBeNull();
    expect(await new GitHubTeamsSource({ github: failing, git: gap('GitConnectionMissingError') as never }).resolve(ctx, asset, t)).toBeNull();
    await expect(new GitHubTeamsSource({ github: failing, git: gap('TypeError') as never }).resolve(ctx, asset, t)).rejects.toThrow();
    expect(isGitHostGap(new Error('x'))).toBe(false);
  });

  it('repo teams of any host route like GitHub teams', async () => {
    const reads: string[] = [];
    const m = await new GitHubTeamsSource({ github: failing, git: { forTarget: () => client({}, reads) as never } }).resolve(ctx, asset, sampleTarget({ provider: 'azure-devops', ref: 'org/proj/repo' }));
    expect(m).toMatchObject({ resolvedBy: 'github-teams', teamId: 'platform' });
  });
});
