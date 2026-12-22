/**
 * /repos/<repo>: one repository. "Findings is the working list; everything else is information."
 * The page shows the repository's latest saved scan report as it is (what we found, the status then, what we could
 * not check), with links to the repository's findings and to its earlier reports. No action cards, no ranking.
 *
 * Data: GET /v1/reports/summary?repo= (the repository, open findings now), /v1/reports/scans?repo=&limit=1 (the latest
 * report; GET /v1/reports/scans/:id for its rows).
 */
import type { FindingItem, ReportSummary, ScanReport } from '../../api/types.js';
import { checkPath } from '../components/checkTimeline.js';
import { fill, h } from '../dom.js';
import { plural } from '../model.js';
import type { ExploitationMap } from '../urgency.js';
import { errorPage, loading, pageHeader, type AppContext } from '../ui.js';
import { findingsForRepo } from './findings.js';
import { auditExportLink } from './reports.js';
import { renderFilterableScanReport, scanReportPath, scanReportsPath, scanTime } from './scanReports.js';

export const repoReportPath = (repo: string): string => checkPath(repo);
export const MAX_REPORT_FINDINGS = 2000;

/** Every finding of a query, all states, suppressed included (pages of 200, at most 2,000). Used by the audit export. */
export async function loadAllFindings(ctx: AppContext, repoRef?: string): Promise<{ items: FindingItem[]; truncated: boolean }> {
  const items: FindingItem[] = [];
  let cursor: string | undefined;
  for (;;) {
    const page = await ctx.api.listFindings({ ...(repoRef ? { repo: repoRef } : {}), suppressed: 'include', limit: 200, ...(cursor ? { cursor } : {}) });
    items.push(...page.items);
    if (!page.nextCursor || items.length >= MAX_REPORT_FINDINGS) return { items: items.slice(0, MAX_REPORT_FINDINGS), truncated: !!page.nextCursor };
    cursor = page.nextCursor;
  }
}

export const exploitationOf = (s: ReportSummary): ExploitationMap => new Map(Object.entries(s.exploitation));

export async function showRepoReport(ctx: AppContext, el: HTMLElement, repoId: string, _query = ''): Promise<void> {
  fill(el, pageHeader('Repository'), loading('Loading the repository…'));
  let summary: ReportSummary;
  let latest: ScanReport | null = null;
  try {
    const [s, page] = await Promise.all([ctx.api.getReportSummary(repoId), ctx.api.listScanReports({ repo: repoId, limit: 1 }).catch(() => null)]);
    summary = s;
    const head = page?.items[0];
    if (head) latest = await ctx.api.getScanReport(head.id).catch(() => null);
  } catch (e) {
    if (ctx.alive()) fill(el, errorPage('Could not load this repository', e));
    return;
  }
  if (!ctx.alive()) return;
  const ref = summary.scope.kind === 'repo' ? summary.scope.ref : repoId;
  const scans = summary.repos.find((r) => r.targetId === repoId);
  const lastAt = latest?.scannedAt ?? scans?.lastScanAt ?? null;
  const open = summary.tiles.open;
  fill(
    el,
    pageHeader(
      ref,
      [h('span', { class: 'stamp-line' }, lastAt ? `Last scanned ${scanTime(lastAt)}` : 'Not scanned yet'), h('span', { class: 'muted' }, ` · ${plural(open, 'open finding', 'open findings')} now`)],
      h('div', { class: 'scope-bar' }, h('a', { class: 'button subtle', href: '/repos' }, 'All repositories'), auditExportLink(ctx, repoId)),
    ),
    h(
      'p',
      { class: 'repo-links' },
      h('a', { class: 'button primary', href: findingsForRepo(ref) }, 'Findings of this repository'),
      ' ',
      h('a', { class: 'button', href: scanReportsPath(repoId) }, 'All reports for this repository'),
      latest ? [' ', h('a', { class: 'button subtle', href: scanReportPath(latest.id) }, 'Open this report to download it')] : null,
    ),
    latest
      ? h('section', { class: 'latest-report', 'aria-label': 'Latest report' }, ...renderFilterableScanReport(latest))
      : h('p', { class: 'empty' }, 'No saved report yet. One is saved when the next scan of this repository finishes.'),
  );
}
