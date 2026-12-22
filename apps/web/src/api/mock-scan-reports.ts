/**
 * The mock api's saved scan reports: what platform-core's buildScanReport saves after a scan, made
 * from the mock's findings. One row per advisory + package version + repository, the status the finding had then.
 */
import { findingGroupKey, type PriorityTier } from '@cvecatcher/contracts';
import { PRIORITY_TIERS, type CoverageTarget, type FindingItem, type ScanReport, type ScanReportGapGroup, type ScanReportRow, type ScanReportStatus } from './types.js';

const TIER_RANK: Record<PriorityTier, number> = { critical: 0, high: 1, medium: 2, low: 3 };
const STATUS_RANK: Record<ScanReportStatus, number> = { open: 0, snoozed: 1, accepted: 2, 'not-affected': 3, fixed: 4 };
const cmp = (a: string, b: string) => (a < b ? -1 : a > b ? 1 : 0);

export function statusOf(f: FindingItem): ScanReportStatus {
  if (f.state === 'FIXED') return 'fixed';
  if (f.state === 'NOT_AFFECTED') return 'not-affected';
  if (f.suppression?.kind === 'snooze') return 'snoozed';
  if (f.suppression?.kind === 'accepted-risk') return 'accepted';
  if (f.suppression?.kind === 'not-affected') return 'not-affected';
  return 'open';
}

export function mockScanReport(o: { id: string; targetId: string; targetRef: string; scannedAt: string; revision: string | null; findings: readonly FindingItem[]; coverage?: CoverageTarget }): ScanReport {
  const groups = new Map<string, FindingItem[]>();
  for (const f of o.findings) groups.set(findingGroupKey(f), [...(groups.get(findingGroupKey(f)) ?? []), f]);
  const rows: ScanReportRow[] = [...groups.values()].map((list) => {
    const lead = [...list].sort((a, b) => STATUS_RANK[statusOf(a)] - STATUS_RANK[statusOf(b)] || b.priority.score - a.priority.score || cmp(a.id, b.id))[0]!;
    return {
      advisoryId: lead.advisoryId, aliases: [...new Set(list.flatMap((f) => f.aliases))].sort(), packageName: lead.asset.name, version: lead.asset.version,
      ecosystem: lead.asset.ecosystem ?? null, files: [...new Set(list.map((f) => f.asset.location.manifestPath ?? '').filter(Boolean))].sort(),
      tier: list.map((f) => f.priority.tier).sort((a, b) => TIER_RANK[a] - TIER_RANK[b])[0]!,
      exploited: list.some((f) => f.priority.factors.kev === true), fixVersion: lead.fix?.targetVersion ?? null, status: statusOf(lead),
      teamIds: [...new Set(list.map((f) => f.owner.teamId))].sort(), findingIds: list.map((f) => f.id).sort(),
    };
  });
  rows.sort((a, b) => Number(b.exploited) - Number(a.exploited) || TIER_RANK[a.tier] - TIER_RANK[b.tier] || cmp(a.advisoryId, b.advisoryId) || cmp(a.packageName, b.packageName));
  const byKind = new Map<string, ScanReportGapGroup>();
  for (const g of o.coverage?.gaps ?? []) {
    const x = byKind.get(g.kind) ?? { kind: g.kind, entries: 0, components: 0, files: [], ecosystems: [] };
    x.entries += g.entries;
    x.components += g.components;
    if (g.basename && !x.files.includes(g.basename)) x.files.push(g.basename);
    if (g.ecosystem && !x.ecosystems.includes(g.ecosystem)) x.ecosystems.push(g.ecosystem);
    byKind.set(g.kind, x);
  }
  const gaps = [...byKind.values()].sort((a, b) => b.components - a.components || cmp(a.kind, b.kind));
  const open = rows.filter((r) => r.status === 'open');
  const by = (s: ScanReportStatus) => rows.filter((r) => r.status === s).length;
  return {
    id: o.id, targetId: o.targetId, targetRef: o.targetRef, scannedAt: o.scannedAt, revision: o.revision,
    coverage: o.coverage ? { checked: o.coverage.checked, total: o.coverage.total } : null,
    counts: {
      found: rows.length, open: open.length, snoozed: by('snoozed'), accepted: by('accepted'), notAffected: by('not-affected'), fixed: by('fixed'),
      openByTier: Object.fromEntries(PRIORITY_TIERS.map((t) => [t, open.filter((r) => r.tier === t).length])) as Record<PriorityTier, number>,
      exploitedOpen: open.filter((r) => r.exploited).length, notChecked: gaps.reduce((n, g) => n + g.components, 0),
    },
    findings: rows, gaps, missing: 0,
  };
}
