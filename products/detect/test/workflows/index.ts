/**
 * Test workflow bundle: the real detect workflows plus stand-ins for the Watch and Fix children
 * (fixWatchWorkflow / remediationWorkflow are owned by other work packages and started by name).
 */
import { condition, defineSignal, proxyActivities, setHandler } from '@temporalio/workflow';
import type { FixCandidate } from '@cvecatcher/contracts';
import { signals, type FixWatchInput, type FixWatchResult, type PlatformActivities, type RemediationInput, type RemediationResult } from '@cvecatcher/contracts/temporal';

export * from '../../src/workflows/index.js';

const platform = proxyActivities<PlatformActivities>({ startToCloseTimeout: '1 minute' });

export const STUB_FIX: FixCandidate = {
  currentVersion: '4.17.20', targetVersion: '4.17.21', bump: 'patch', fixedVersions: ['4.17.21'], remainingAdvisories: [],
  withinConstraint: true, foundAt: '2026-01-01T00:00:00.000Z',
};

/** Watch stand-in: waits for registryReleased, then AFFECTED -> FIX_AVAILABLE and returns the fix. */
export async function fixWatchWorkflow(input: FixWatchInput): Promise<FixWatchResult> {
  let released = false;
  setHandler(signals.registryReleased, () => {
    released = true;
  });
  await condition(() => released);
  const fix = { ...STUB_FIX, foundAt: new Date().toISOString() };
  await platform.transitionFinding(input.tenantId, input.findingId, 'FIX_AVAILABLE', { fix, updatedAt: new Date().toISOString() });
  return { fix };
}

export const finishRemediation = defineSignal('finishRemediation');

/** Fix stand-in: FIX_AVAILABLE -> PR_OPEN, waits for finishRemediation, -> AUTO_MERGED. */
export async function remediationWorkflow(input: RemediationInput): Promise<RemediationResult> {
  let done = false;
  setHandler(finishRemediation, () => {
    done = true;
  });
  const remediation = { kind: 'pr' as const, provider: 'github' as const, id: '1', url: 'https://github.example/acme/x/pull/1', aiAuthored: false, remediator: 'renovate' as const };
  await platform.transitionFinding(input.tenantId, input.findingId, 'PR_OPEN', { remediation, updatedAt: new Date().toISOString() });
  await condition(() => done);
  await platform.transitionFinding(input.tenantId, input.findingId, 'AUTO_MERGED', { updatedAt: new Date().toISOString() });
  return { state: 'AUTO_MERGED', remediation, decision: { merge: true, reasons: ['stub'] } };
}
