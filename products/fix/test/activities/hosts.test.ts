/** Fix activities on other Git hosts (merge, CI from commit status) and the plan's auto-fix gate. */
import { describe, expect, it } from 'vitest';
import type { CommitStatus, GitHostClient, RemediationRef, TenantContext } from '@cvecatcher/contracts';
import { FakeGitHostRegistry, FakeLimitGuard, sampleFix, sampleTarget, T } from '@cvecatcher/contracts/fakes';
import { createFixActivities, isGitHostProvider } from '../../src/activities/index.js';
import { fixture } from './helpers.js';

const glPr = (over: Partial<RemediationRef> = {}): RemediationRef => ({
  kind: 'pr', provider: 'gitlab', id: '7', url: 'https://gitlab.com/acme/payments/-/merge_requests/7', branch: 'cvecatcher/lodash-4.x',
  aiAuthored: false, remediator: 'renovate', ...over,
});

class GitLab {
  readonly merged: number[] = [];
  readonly asked: string[] = [];
  status: CommitStatus = { state: 'success', checks: [{ name: 'build', state: 'success' }] };
  client(): GitHostClient {
    return {
      key: 'gitlab', readFile: async () => null, checkout: async () => { throw new Error('no'); }, listRepos: async () => [], listRepoTeams: async () => [],
      mergePullRequest: async (_c: TenantContext, _r: string, n: number) => { this.merged.push(n); },
      getPullRequest: async (_c: TenantContext, _r: string, n: number) => ({ number: n, body: '', headRef: 'x', merged: this.merged.includes(n) }),
      commitStatus: async (_c: TenantContext, repo: string, ref: string) => { this.asked.push(`${repo}@${ref}`); return this.status; },
    };
  }
}

async function setup(plan?: FakeLimitGuard) {
  const f = await fixture();
  const gl = new GitLab();
  await f.targets.upsert(f.ctx, sampleTarget({ provider: 'gitlab' }));
  const finding = (await f.findings.get(f.ctx, f.findingId))!;
  await f.findings.transition(f.ctx, f.findingId, 'PR_OPEN', { remediation: glPr() });
  const activities = createFixActivities({ ...f.deps, git: new FakeGitHostRegistry({ gitlab: gl.client() }), ...(plan ? { plan } : {}) });
  return { f, gl, activities, finding };
}

describe('Fix on other Git hosts', () => {
  it('knows which providers are Git hosts', () => {
    expect(['gitlab', 'bitbucket', 'azure-devops', 'gitea'].every(isGitHostProvider)).toBe(true);
    expect(isGitHostProvider('github') || isGitHostProvider('jira') || isGitHostProvider('generic')).toBe(false);
  });

  it('merges a GitLab merge request through the target client, idempotently; GitHub is untouched', async () => {
    const { f, gl, activities } = await setup();
    await activities.mergeRemediation(T, glPr());
    await activities.mergeRemediation(T, glPr());
    expect(gl.merged).toEqual([7]);
    expect(f.github.merges).toEqual([]);
  });

  it('refuses a host PR no open finding references, and AI-authored changes as before', async () => {
    const { activities } = await setup();
    await expect(activities.mergeRemediation(T, glPr({ url: 'https://gitlab.com/x/y/-/merge_requests/1' }))).rejects.toThrow(/no open finding/);
    await expect(activities.mergeRemediation(T, glPr({ aiAuthored: true }))).rejects.toThrow(/ai-authored/);
  });

  it('a CI timeout on a host PR reads the branch commit status once', async () => {
    const { gl, activities } = await setup();
    gl.status = { state: 'failure', checks: [{ name: 'unit', state: 'failure' }, { name: 'lint', state: 'success' }] };
    const d = await activities.evaluateAutoMerge(T, sampleFix(), glPr(), { status: 'timeout' });
    expect(gl.asked).toEqual(['acme/payments@cvecatcher/lodash-4.x']);
    expect(d.merge).toBe(false);
  });

  it('GitHub PRs never ask a host for commit status (webhook-only, unchanged)', async () => {
    const { gl, activities } = await setup();
    await activities.evaluateAutoMerge(T, sampleFix(), glPr({ provider: 'github', url: 'https://github.com/acme/payments/pull/7' }), { status: 'timeout' });
    expect(gl.asked).toEqual([]);
  });

  it('the autoFix limit gates automatic merges', async () => {
    const guard = new FakeLimitGuard();
    guard.perTenant.set(T, { autoFix: false });
    const { activities } = await setup(guard);
    const risk = { breaking: false, areas: [], confidence: 0.99, source: 'deterministic' as const };
    const off = await activities.evaluateAutoMerge(T, sampleFix({ risk }), glPr(), { status: 'success' });
    expect(off).toEqual({ merge: false, reasons: ['automatic fixes are switched off for this workspace'] });
    guard.perTenant.set(T, { autoFix: true });
    const on = await activities.evaluateAutoMerge(T, sampleFix({ risk }), glPr(), { status: 'success' });
    expect(on.reasons.join(' ')).not.toContain('switched off');
  });
});
