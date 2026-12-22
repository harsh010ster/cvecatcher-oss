/**
 * The saved report of every completed scan. detect's recordCheck hands over the findings a scan
 * matched; this adds what the report shows besides them (the repository name, the triage decisions active at the scan
 * time, the scan's coverage and gaps) and stores it (platform-core's PgScanReportRepository, sealed per workspace).
 */
import type { TargetRepository, TenantContext } from '@cvecatcher/contracts';
import type { CoverageStatsStore, ScanReportSink } from '@cvecatcher/detect';
import { applySuppressions, buildScanReport, type ScanReport, type SuppressionReader } from '@cvecatcher/platform-core';

export interface ScanReportWriterDeps {
  reports: { record(ctx: TenantContext, report: ScanReport): Promise<void> };
  targets: Pick<TargetRepository, 'get'>;
  triage?: SuppressionReader;
  coverage?: Pick<CoverageStatsStore, 'current'>;
}

export function scanReportWriter(deps: ScanReportWriterDeps): ScanReportSink {
  return {
    async snapshot(ctx, input) {
      const target = await deps.targets.get(ctx, input.targetId);
      const findings = deps.triage ? await applySuppressions(deps.triage, ctx, input.findings, input.checkedAt, 'flag') : [...input.findings];
      // The coverage recorded for this target's latest scan (detect records it while matching, before this check).
      const cov = deps.coverage ? (await deps.coverage.current(ctx, { targetId: input.targetId })).find((s) => s.targetId === input.targetId) : undefined;
      const report = buildScanReport({
        tenantId: ctx.tenantId, targetId: input.targetId, targetRef: target?.ref ?? findings[0]?.targetRef ?? input.targetId,
        checkId: input.checkId, scannedAt: input.checkedAt, revision: input.revision, findings,
        coverage: cov ? { checked: cov.checked, total: cov.total } : null, gaps: cov?.gaps ?? [], missing: input.missing,
      });
      await deps.reports.record(ctx, report);
      ctx.logger.info('scan report saved', { target_id: input.targetId, found: report.counts.found, open: report.counts.open, missing: report.missing });
    },
  };
}
