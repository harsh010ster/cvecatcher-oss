import { continueAsNew, sleep, workflowInfo } from '@temporalio/workflow';
import type { AdvisorySyncInput } from '@cvecatcher/contracts/temporal';
import { advisory, type Duration } from './shared.js';

/**
 * Optional knobs on top of the contract input (all JSON, all optional, so a plain AdvisorySyncInput works).
 * TODO(contract-change): fold `pollInterval` into AdvisorySyncInput if the integrator prefers daemon mode over Schedules.
 */
export interface AdvisorySyncOptions {
  /**
   * Daemon mode: once caught up, sleep this long and continueAsNew with the cursor (one run per poll round).
   * Omitted (Schedule mode, the default): return once the feed reports hasMore=false.
   */
  pollInterval?: Duration;
  /** Pages per run before continueAsNew (keeps history small). Default 100. */
  maxPagesPerRun?: number;
}

export interface AdvisorySyncResult {
  source: AdvisorySyncInput['source'];
  cursor: string | null;
  pages: number;
  upserted: number;
  enriched: number;
}

const DEFAULT_MAX_PAGES = 100;

/**
 * Pages one advisory feed (task queue vc-advisory) with fetchAdvisoryPage until hasMore=false.
 * The cursor lives in workflow state and is carried over with continueAsNew whenever the run gets long
 * (page budget or Temporal's continueAsNewSuggested), and after each poll round in daemon mode.
 * A null cursor makes the activity resume from the cursor stored in the advisory plane.
 */
export async function advisorySyncWorkflow(input: AdvisorySyncInput & AdvisorySyncOptions): Promise<AdvisorySyncResult> {
  const maxPages = Math.max(1, input.maxPagesPerRun ?? DEFAULT_MAX_PAGES);
  let cursor = input.cursor;
  let pages = 0;
  let upserted = 0;
  let enriched = 0;
  for (;;) {
    const page = await advisory.fetchAdvisoryPage(input.source, cursor);
    pages++;
    upserted += page.upserted;
    enriched += page.enriched;
    cursor = page.nextCursor ?? cursor;
    if (!page.hasMore) break;
    if (pages >= maxPages || workflowInfo().continueAsNewSuggested) {
      await continueAsNew<typeof advisorySyncWorkflow>({ ...input, cursor });
    }
  }
  if (input.pollInterval !== undefined) {
    await sleep(input.pollInterval);
    await continueAsNew<typeof advisorySyncWorkflow>({ ...input, cursor });
  }
  return { source: input.source, cursor, pages, upserted, enriched };
}
