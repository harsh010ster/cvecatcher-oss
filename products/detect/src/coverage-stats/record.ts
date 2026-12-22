/** The one call detect's coverage activity makes, kept here so activities/index.ts changes by one line. */
import type { CoverageGap, CoverageSummary, Sbom, TenantContext } from '@cvecatcher/contracts';
import { coverageStatsFor, type CoverageStatsStore } from './stats.js';

export type { CoverageStatsStore } from './stats.js';

/**
 * Records the scan's content-free stats when a store is configured. Telemetry never fails a detect round: an error is
 * logged by name only (messages may hold data) and the detect.coverage_gaps audit event still carries the facts.
 */
export async function recordCoverageStats(
  store: CoverageStatsStore | undefined, ctx: TenantContext,
  input: { targetId: string; sbom: Pick<Sbom, 'id'>; summary: CoverageSummary; gaps: readonly CoverageGap[]; now: Date },
): Promise<void> {
  if (!store) return;
  const stats = coverageStatsFor({ targetId: input.targetId, scanId: input.sbom.id, recordedAt: input.now.toISOString(), summary: input.summary, gaps: input.gaps });
  try {
    await store.record(ctx, stats);
  } catch (err) {
    ctx.logger.warn('coverage stats not recorded', { target_id: input.targetId, sbom_id: input.sbom.id, error: (err as Error)?.name ?? 'Error' });
  }
}
