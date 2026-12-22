// Sample workflows used to test the Temporal helpers. Same import rules as product workflow code.
import { condition, proxyActivities, setHandler, sleep } from '@temporalio/workflow';
import type { FindingState } from '@cvecatcher/contracts';
import { queries, signals, type PlatformActivities, type WatchActivities } from '@cvecatcher/contracts/temporal';

const { getFinding } = proxyActivities<PlatformActivities>({ startToCloseTimeout: '1 minute' });
const { checkFixAvailability } = proxyActivities<WatchActivities>({ startToCloseTimeout: '1 minute' });

/** Waits up to 7 days for a human verdict, exposing the state via the contracts query. */
export async function humanVerdictWorkflow(tenantId: string, findingId: string): Promise<string> {
  let state: FindingState = 'NEEDS_HUMAN';
  let verdict: string | undefined;
  setHandler(queries.state, () => state);
  setHandler(signals.humanVerdict, (s) => { verdict = s.verdict; state = s.verdict === 'affected' ? 'AFFECTED' : 'NOT_AFFECTED'; });
  const finding = await getFinding(tenantId, findingId);
  if (!finding) return 'missing';
  const got = await condition(() => verdict !== undefined, '7 days');
  return got ? `${finding.advisoryId}:${verdict}` : 'timeout';
}

/** Sleeps 6h between registry checks (the fixWatch timer shape); `skip` checks report "no fix" to force waits. */
export async function sixHourPollWorkflow(tenantId: string, findingId: string, at: string, skip: number): Promise<{ polls: number; target: string | null; elapsedMs: number }> {
  const start = Date.now(); // workflow time: deterministic and time-skipped
  let polls = 0;
  for (;;) {
    polls++;
    const fix = polls > skip ? await checkFixAvailability(tenantId, findingId, at) : null;
    if (fix || polls >= 5) return { polls, target: fix?.targetVersion ?? null, elapsedMs: Date.now() - start };
    await sleep('6 hours');
  }
}
