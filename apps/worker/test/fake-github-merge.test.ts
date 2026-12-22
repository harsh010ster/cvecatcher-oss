/**
 * WP-104 (PR #97 finding 1): FakeGitHubClient.getPullRequest, so Fix's "already merged" check is exercised in tests:
 * the worker's mergeRemediation path (products/fix createFixActivities over the GitHub client) merges once.
 */
import { describe, expect, it } from 'vitest';
import { FactoryRegistry, type GitHubClient, type RemediationRef, type Remediator, type RemediatorKey, type TenantContext } from '@cvecatcher/contracts';
import { FakeGitHubClient, InMemoryAdvisoryStore, InMemoryFindingRepository, InMemoryTargetRepository, RecordingLogger, sampleTarget, T } from '@cvecatcher/contracts/fakes';
import { createFixActivities } from '@cvecatcher/fix';

const pr: RemediationRef = {
  kind: 'pr', provider: 'github', id: '7', url: 'https://github.example/acme/payments/pull/7', branch: 'cvecatcher/lodash-4.17.21', aiAuthored: false, remediator: 'renovate',
};

async function activities(github: FakeGitHubClient) {
  const ctx: TenantContext = { tenantId: T, region: 'eu', logger: new RecordingLogger() };
  const targets = new InMemoryTargetRepository();
  await targets.upsert(ctx, sampleTarget());
  return createFixActivities({
    contextFor: async () => ctx, findings: new InMemoryFindingRepository(), targets, advisories: new InMemoryAdvisoryStore(),
    remediators: new FactoryRegistry<RemediatorKey, Remediator>('Remediator'), github,
  });
}

describe('FakeGitHubClient.getPullRequest', () => {
  it('a retried mergeRemediation merges the GitHub PR once', async () => {
    const github = new FakeGitHubClient();
    const acts = await activities(github);
    await acts.mergeRemediation(T, pr);
    await acts.mergeRemediation(T, pr); // Temporal retry after a lost response
    expect(github.merges).toEqual([{ repo: 'acme/payments', pr: 7 }]);
  });

  it('unknown PRs are null; seeded ones are open until merged; repo names compare case-insensitively', async () => {
    const fake = new FakeGitHubClient();
    const github = fake as FakeGitHubClient & Required<Pick<GitHubClient, 'getPullRequest'>>;
    const ctx: TenantContext = { tenantId: T, region: 'eu', logger: new RecordingLogger() };
    expect(await github.getPullRequest(ctx, 'acme/payments', 1)).toBeNull();
    github.addPullRequest('acme/payments', 2, { body: '<!-- cvecatcher:finding f1 -->', headRef: 'cvecatcher/x' });
    expect(await github.getPullRequest(ctx, 'Acme/Payments', 2)).toEqual({ number: 2, body: '<!-- cvecatcher:finding f1 -->', headRef: 'cvecatcher/x', merged: false });
    await github.mergePullRequest(ctx, 'acme/payments', 2);
    expect((await github.getPullRequest(ctx, 'acme/payments', 2))?.merged).toBe(true);
  });
});
