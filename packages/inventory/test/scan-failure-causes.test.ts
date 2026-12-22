/**
 * Every way a scan stops has a stable cause code and one plain sentence, stored with the scan progress (the
 * sentence) and derived back to the code. One test per cause, through the inventory activity where the activity sees
 * the error, plus the workflow's final record keeping the named cause.
 */
import { describe, expect, it } from 'vitest';
import { FactoryRegistry, type InventorySource, type InventorySourceKey } from '@cvecatcher/contracts';
import {
  FakeDependencyTrackClient, InMemorySbomRepository, InMemoryTargetRepository, InMemoryTenantRepository, RecordingLogger, T,
  fixedClock, sampleTarget, sampleTenant, tenantContext,
} from '@cvecatcher/contracts/fakes';
import { GitHostApiError, GitHubApiError, GitHubNotInstalledError, GitHubRateLimitError } from '@cvecatcher/platform-core';
import { createInventoryActivities } from '../src/activities.js';
import { InMemoryScanProgressStore, createScanProgressActivities } from '../src/scan-state.js';
import { ScanStageTimeoutError, ScanTooLargeError, scanFailureReason } from '../src/scan-limits.js';
import {
  NEEDS_ACTION_CAUSES, SCAN_FAILURE_CAUSES, SCAN_FAILURE_SENTENCES, classifyScanError, isGenericScanFailure, scanFailureCause, type ScanFailureCause,
} from '../src/scan-failure-causes.js';

const clock = fixedClock('2026-12-03T10:00:00.000Z');
const ctx = tenantContext(T);
const TARGET = sampleTarget();

/** An inventory source that fails with `err` (what GitHubAppClient.checkoutFiles throws during "Fetching"). */
async function failingScan(err: unknown) {
  const tenants = new InMemoryTenantRepository();
  await tenants.upsert(sampleTenant());
  const targets = new InMemoryTargetRepository();
  await targets.upsert(ctx, TARGET);
  const source: InventorySource = {
    key: 'cdxgen-repo',
    supports: () => true,
    async generateSbom(_c, _t, opts) {
      opts?.progress?.({ phase: 'fetching' });
      throw err;
    },
  };
  const progress = new InMemoryScanProgressStore();
  const acts = createInventoryActivities({
    tenants, targets, sboms: new InMemorySbomRepository(), sources: new FactoryRegistry<InventorySourceKey, InventorySource>('inventory').register(source),
    dependencyTrack: new FakeDependencyTrackClient(), logger: new RecordingLogger(), clock, progress,
  });
  const thrown = await acts.generateAndStoreSbom(T, TARGET.id).catch((e: unknown) => e);
  expect(thrown).toBe(err); // the activity still fails (Temporal retries or stops it)
  // The workflow then records its own (often generic) reason, as products/detect does.
  const final = scanFailureReason(err);
  await createScanProgressActivities({ progress, clock, context: async (t) => tenantContext(t) }).recordScanFailure(T, TARGET.id, final);
  const [row] = await progress.list(ctx, [TARGET.id]);
  return { row, cause: scanFailureCause(row?.reason) };
}

const temporalTimeout = Object.assign(new Error('activity heartbeat timeout'), { name: 'ActivityFailure', cause: Object.assign(new Error('heartbeat'), { name: 'TimeoutFailure' }) });

const CASES: [ScanFailureCause, unknown][] = [
  ['too_many_files', new ScanTooLargeError(60_000, 50_000)],
  ['too_many_files', new Error('dependency files of acme/cvecatcher exceed the checkout size cap')],
  ['took_too_long', new ScanStageTimeoutError('fetch', 600_000)],
  ['github_access_lost', new GitHubNotInstalledError(T)],
  ['github_access_lost', new GitHubApiError(401, 'list tree')],
  ['github_access_lost', new GitHostApiError('github', 403, 'create installation token')],
  ['repo_not_found', new GitHubApiError(404, 'resolve ref')],
  ['rate_limited', new GitHubRateLimitError(3_600_000)],
  ['rate_limited', new GitHubApiError(429, 'read blob')],
  ['internal', new Error('ENOENT /tmp/vc-files-abc/package.json')],
];

describe('scan failure causes', () => {
  it('every cause has one sentence, a code derived back from it, and fits the stored column', () => {
    expect([...SCAN_FAILURE_CAUSES]).toEqual(['too_many_files', 'took_too_long', 'stopped_responding', 'github_access_lost', 'repo_not_found', 'rate_limited', 'internal']);
    for (const c of SCAN_FAILURE_CAUSES) {
      expect(SCAN_FAILURE_SENTENCES[c].length).toBeLessThanOrEqual(300);
      if (c !== 'took_too_long') expect(scanFailureCause(SCAN_FAILURE_SENTENCES[c])).toBe(c);
    }
    expect(scanFailureCause(null)).toBe('internal');
    expect(scanFailureCause('something else')).toBe('internal');
    expect(isGenericScanFailure(SCAN_FAILURE_SENTENCES.internal)).toBe(true);
    expect([...NEEDS_ACTION_CAUSES].sort()).toEqual(['github_access_lost', 'repo_not_found']);
  });

  it.each(CASES)('%s: classified from the error, stored with the progress, kept over the workflow\'s final record', async (cause, err) => {
    expect(classifyScanError(err).cause).toBe(cause);
    const { row, cause: stored } = await failingScan(err);
    expect(row?.stage).toBe('failed');
    expect(stored).toBe(cause);
    // Never a raw message (paths, repository names) unless it is one of our own limit messages.
    expect(row?.reason).not.toMatch(/tmp|acme/);
  });

  it('stopped_responding: a heartbeat timeout seen by the workflow', async () => {
    expect(classifyScanError(temporalTimeout).cause).toBe('stopped_responding');
    const progress = new InMemoryScanProgressStore();
    await progress.put(ctx, { targetId: TARGET.id, stage: 'fetching', updatedAt: clock.now().toISOString() });
    await createScanProgressActivities({ progress, clock, context: async (t) => tenantContext(t) }).recordScanFailure(T, TARGET.id, scanFailureReason(temporalTimeout));
    expect(scanFailureCause((await progress.list(ctx, [TARGET.id]))[0]?.reason)).toBe('stopped_responding');
  });

  it('a named failure from an earlier attempt is replaced when a retry gets further and then stops for another reason', async () => {
    const progress = new InMemoryScanProgressStore();
    await progress.put(ctx, { targetId: TARGET.id, stage: 'failed', reason: SCAN_FAILURE_SENTENCES.rate_limited, updatedAt: clock.now().toISOString() });
    await progress.put(ctx, { targetId: TARGET.id, stage: 'reading', done: 1, total: 4, updatedAt: clock.now().toISOString() }); // the retry
    await createScanProgressActivities({ progress, clock, context: async (t) => tenantContext(t) }).recordScanFailure(T, TARGET.id, SCAN_FAILURE_SENTENCES.internal);
    expect(scanFailureCause((await progress.list(ctx, [TARGET.id]))[0]?.reason)).toBe('internal');
  });
});
