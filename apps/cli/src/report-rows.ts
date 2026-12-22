/** Findings grouped into report rows: one per vulnerability and package version, wherever it is installed. */
import type { ScanFinding } from './scan.js';

const cmp = (a: string, b: string) => (a < b ? -1 : a > b ? 1 : 0);

/** One vulnerability in one package version, wherever it is installed. */
export interface ReportRow {
  advisoryId: string;
  aliases: string[];
  summary: string;
  ecosystem?: string;
  name: string;
  version: string;
  /** Highest-priority finding of the group (its tier and score are the row's). */
  top: ScanFinding;
  findings: ScanFinding[];
  /** Sorted, unique; '' when a finding had no manifest path. */
  manifests: string[];
  direct: boolean;
  kev: boolean;
  malicious: boolean;
  /** Every finding of the group is dev-only. */
  devOnly: boolean;
  uncertain?: string;
  fixed: boolean;
  noFixReleased: boolean;
}

/** Groups findings per (advisory, ecosystem, package, version), sorted by priority (score, then KEV, name, advisory). */
export function groupFindings(findings: readonly ScanFinding[]): ReportRow[] {
  const groups = new Map<string, ScanFinding[]>();
  for (const f of findings) {
    const key = [f.advisoryId, f.asset.ecosystem ?? '', f.asset.name, f.asset.version].join('\0');
    const g = groups.get(key);
    if (g) g.push(f); else groups.set(key, [f]);
  }
  const rows: ReportRow[] = [];
  for (const unsorted of groups.values()) {
    // Highest priority first, then by manifest: the row does not depend on the order of the findings.
    const g = [...unsorted].sort((a, b) => b.priority.score - a.priority.score || cmp(a.asset.manifestPath ?? '', b.asset.manifestPath ?? ''));
    const top = g[0]!;
    const uncertain = g.find((f) => f.uncertain)?.uncertain;
    rows.push({
      advisoryId: top.advisoryId,
      aliases: [...new Set(g.flatMap((f) => f.aliases))].sort(cmp),
      summary: top.summary,
      ...(top.asset.ecosystem ? { ecosystem: top.asset.ecosystem } : {}),
      name: top.asset.name,
      version: top.asset.version,
      top,
      findings: g,
      manifests: [...new Set(g.map((f) => f.asset.manifestPath ?? ''))].sort(cmp),
      direct: g.some((f) => f.asset.direct),
      kev: g.some((f) => f.kev),
      malicious: g.some((f) => f.malicious),
      devOnly: g.every((f) => f.priority.factors.devOnly),
      ...(uncertain ? { uncertain } : {}),
      fixed: g.some((f) => f.fix),
      noFixReleased: !g.some((f) => f.fix) && g.some((f) => f.fixStatus === 'not-released'),
    });
  }
  return rows.sort((a, b) =>
    b.top.priority.score - a.top.priority.score || Number(b.kev) - Number(a.kev) || Number(b.malicious) - Number(a.malicious)
    || cmp(a.name, b.name) || cmp(a.version, b.version) || cmp(a.advisoryId, b.advisoryId));
}
