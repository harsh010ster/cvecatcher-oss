/**
 * What the hosted "scan done" e-mail reads (@cvecatcher/notify ScanDoneEmailService): the repository's
 * latest scan record and the numbers its report's summary tiles show (open problems, with a fix), counted the same way
 * as GET /v1/reports/summary?repo= (open = not closed and not suppressed by triage; with a fix = has `fix`).
 */
import type { FindingRepository, TenantContext } from '@cvecatcher/contracts';
import type { ScanProgressStore } from '@cvecatcher/inventory';
import type { ScanEnd } from '@cvecatcher/notify';
import { applySuppressions, type SuppressionReader } from '@cvecatcher/platform-core';
import { collectFindings } from '../findings-query.js';
import type { RepoTargetStore } from '../routes/repos.js';
import { isOpenFinding } from '../routes/reports.js';

export interface ScanDoneReportDeps {
  findings: FindingRepository;
  triage?: SuppressionReader;
  targets: Pick<RepoTargetStore, 'get'>;
  progress: Pick<ScanProgressStore, 'list'>;
}

/** The repository's latest scan record (stage, time, packages), or null. */
export async function latestScanEnd(d: Pick<ScanDoneReportDeps, 'progress'>, ctx: TenantContext, targetId: string): Promise<ScanEnd | null> {
  const [r] = await d.progress.list(ctx, [targetId]);
  return r ? { stage: r.stage, updatedAt: r.updatedAt, ...(r.packages !== undefined ? { packages: r.packages } : {}) } : null;
}

/** The repository's name and its report's open / with-fix tiles; null when the repository is gone. */
export async function repoReportTiles(d: ScanDoneReportDeps, ctx: TenantContext, targetId: string, now: string): Promise<{ repo: string; problems: number; withFix: number } | null> {
  const target = await d.targets.get(ctx, targetId);
  if (!target || target.tenantId !== ctx.tenantId) return null;
  const all = (await collectFindings(d.findings, ctx, { kind: 'tenant' })).filter((f) => f.asset.location.targetId === targetId);
  const findings = d.triage ? await applySuppressions(d.triage, ctx, all, now, 'flag') : all;
  const open = findings.filter((f) => isOpenFinding(f) && !('suppression' in f && f.suppression));
  return { repo: target.ref, problems: open.length, withFix: open.filter((f) => !!f.fix).length };
}
