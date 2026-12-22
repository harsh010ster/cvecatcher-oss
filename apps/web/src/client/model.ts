import { findingGroupKey, type GitProviderKey, type WorkspaceRole } from '@cvecatcher/contracts';
import type { FindingItem, SuppressionView } from '../api/types.js';
/**
 * Pure view-model helpers. Deterministic: identical input gives identical output (stable sort with full tie-breaks).
 * Browser-safe (no Node APIs; from contracts only types and the pure findingGroupKey).
 */
import type { Finding, FindingState, PriorityTier, Product, VexJustification } from '@cvecatcher/contracts';

export const TIER_RANK: Record<PriorityTier, number> = { critical: 0, high: 1, medium: 2, low: 3 };

const CLOSED: ReadonlySet<FindingState> = new Set(['NOT_AFFECTED', 'FIXED']);
export const isOpen = (f: Finding): boolean => !CLOSED.has(f.state);
export const isKev = (f: Finding): boolean => f.priority.factors.kev === true;
/** Routed to the default team: nobody's CODEOWNERS/catalog/ownership.yaml rule matched. */
export const isOwnershipGap = (f: Finding): boolean => f.owner.resolvedBy === 'default';

const cmp = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0);

/** KEV first, then tier, then score (desc), then advisory id and finding id. */
export function compareFindings(a: Finding, b: Finding): number {
  return (
    Number(isKev(b)) - Number(isKev(a)) ||
    TIER_RANK[a.priority.tier] - TIER_RANK[b.priority.tier] ||
    b.priority.score - a.priority.score ||
    cmp(a.advisoryId, b.advisoryId) ||
    cmp(a.id, b.id)
  );
}

export function sortFindings(findings: readonly Finding[]): Finding[] {
  return [...findings].sort(compareFindings);
}

export type VexStatus = 'not_affected' | 'affected' | 'fixed' | 'under_investigation';

/** OpenVEX status derived from the lifecycle state (the signed VEX document itself is a Comply export). */
export function vexStatusOf(f: Finding): { status: VexStatus; justification?: VexJustification } {
  switch (f.state) {
    case 'NOT_AFFECTED':
      return f.verdict?.justification ? { status: 'not_affected', justification: f.verdict.justification } : { status: 'not_affected' };
    case 'FIXED':
      return { status: 'fixed' };
    case 'NEW':
    case 'NEEDS_HUMAN':
      return { status: 'under_investigation' };
    default:
      return { status: 'affected' };
  }
}

/** EU AI Act transparency: true when any part of what we show for this finding came from AI. */
export function aiAssistedParts(f: Finding): string[] {
  const parts: string[] = [];
  if (f.verdict?.source === 'ai') parts.push('verdict');
  if (f.fix?.risk?.source === 'ai') parts.push('upgrade risk');
  if (f.remediation?.aiAuthored) parts.push('code change');
  return parts;
}

/** Only http(s) links are rendered; anything else (javascript:, data:) is dropped. */
export function safeHttpUrl(url: string | undefined): string | undefined {
  if (!url) return undefined;
  try {
    const u = new URL(url);
    return u.protocol === 'https:' || u.protocol === 'http:' ? u.href : undefined;
  } catch {
    return undefined;
  }
}

export const STATE_LABEL: Record<FindingState, string> = {
  NEW: 'New',
  NEEDS_HUMAN: 'Needs a human',
  AFFECTED: 'Affected',
  FIX_AVAILABLE: 'Fix available',
  PR_OPEN: 'PR open',
  AWAITING_REVIEW: 'Awaiting review',
  AUTO_MERGED: 'Auto-merged',
  FIXED: 'Fixed',
  NOT_AFFECTED: 'Not affected',
};

export const TIER_LABEL: Record<PriorityTier, string> = { critical: 'Critical', high: 'High', medium: 'Medium', low: 'Low' };

export const PRODUCT_LABEL: Record<Product, string> = { detect: 'Detect', watch: 'Watch', fix: 'Fix', comply: 'Comply', vendor: 'Vendor' };

export const VEX_LABEL: Record<VexStatus, string> = {
  not_affected: 'Not affected',
  affected: 'Affected',
  fixed: 'Fixed',
  under_investigation: 'Under investigation',
};

export const JUSTIFICATION_LABEL: Record<VexJustification, string> = {
  component_not_present: 'Component not present',
  vulnerable_code_not_present: 'Vulnerable code not present',
  vulnerable_code_not_in_execute_path: 'Vulnerable code not in execute path',
  vulnerable_code_cannot_be_controlled_by_adversary: 'Vulnerable code cannot be controlled by an adversary',
  inline_mitigations_already_exist: 'Inline mitigations already exist',
};

export const plural = (n: number, one: string, many: string): string => `${n} ${n === 1 ? one : many}`;

// ---------------------------------------------------------------- Wave 14: labels, dates, the customer report


export const ROLE_LABEL: Record<WorkspaceRole, string> = { owner: 'Owner', admin: 'Admin', member: 'Member', viewer: 'Viewer' };
export const ROLE_HINT: Record<WorkspaceRole, string> = {
  owner: 'everything, including members and deleting the workspace',
  admin: 'connects code, manages members and settings',
  member: 'sees findings and acts on them',
  viewer: 'sees findings only',
};
export const PROVIDER_LABEL: Record<GitProviderKey, string> = {
  github: 'GitHub',
  gitlab: 'GitLab',
  bitbucket: 'Bitbucket',
  'azure-devops': 'Azure DevOps',
  gitea: 'Gitea',
  generic: 'Other Git server',
};
export const SIGN_IN_LABEL: Record<string, string> = { github: 'GitHub', gitlab: 'GitLab', bitbucket: 'Bitbucket', microsoft: 'Microsoft', google: 'Google' };

export const SUPPRESSION_KIND_LABEL: Record<SuppressionView['kind'], string> = { snooze: 'Snoozed', 'accepted-risk': 'Risk accepted', 'not-affected': 'Not affected' };

const MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
/** "3 Mar 2027" in UTC: deterministic across time zones (tests, screenshots). */
export function formatDate(iso: string | null | undefined): string {
  if (!iso) return '—';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return '—';
  return `${d.getUTCDate()} ${MONTHS[d.getUTCMonth()]} ${d.getUTCFullYear()}`;
}

/** Whole days from `now` until `iso` (rounded up; 0 when past). */
export function daysUntil(iso: string, now: number): number {
  return Math.max(0, Math.ceil((Date.parse(iso) - now) / 86_400_000));
}

/** "Snoozed until 3 Mar 2027" / "Not affected: Vulnerable code not in execute path". */
export function suppressionText(s: SuppressionView): string {
  if (s.kind === 'not-affected') return s.justification ? `Not affected: ${JUSTIFICATION_LABEL[s.justification]}` : 'Not affected';
  return `${SUPPRESSION_KIND_LABEL[s.kind]} until ${formatDate(s.until)}`;
}

export const percent = (ratio: number): string => `${Math.round(ratio * 1000) / 10}%`;

export const isActionable = (f: FindingItem): boolean => isOpen(f) && !f.suppression;

/**
 * One Findings row per advisory + package version + repository (contracts findingGroupKey). Finding
 * identity includes the manifest path, so yaml@2.9.1 in three manifests is three findings and one row.
 */
export interface FindingRow {
  key: string;
  /** What the row shows: open before closed, then highest priority score, then id (api reports.ts groupFindings). */
  lead: FindingItem;
  /** Every finding of the row (the row's actions act on all of them), lead first. */
  findings: FindingItem[];
  /** Manifest paths, sorted, without duplicates. */
  files: string[];
  /** Added: first seen (the earliest createdAt). */
  createdAt: string;
  /** Updated: last changed (the latest updatedAt). */
  updatedAt: string;
}

const leadOrder = (a: FindingItem, b: FindingItem): number => Number(isOpen(b)) - Number(isOpen(a)) || b.priority.score - a.priority.score || cmp(a.id, b.id);

/** Rows in compareFindings order of their leads. */
export function groupRows(findings: readonly FindingItem[]): FindingRow[] {
  const byKey = new Map<string, FindingItem[]>();
  for (const f of findings) {
    const k = findingGroupKey(f);
    const list = byKey.get(k);
    if (list) list.push(f);
    else byKey.set(k, [f]);
  }
  const rows = [...byKey].map(([key, list]): FindingRow => {
    const sorted = [...list].sort(leadOrder);
    return {
      key,
      lead: sorted[0]!,
      findings: sorted,
      files: [...new Set(list.map((f) => f.asset.location.manifestPath ?? '').filter(Boolean))].sort(),
      createdAt: list.map((f) => f.createdAt).sort()[0]!,
      updatedAt: list.map((f) => f.updatedAt).sort().at(-1)!,
    };
  });
  return rows.sort((a, b) => compareFindings(a.lead, b.lead) || cmp(a.key, b.key));
}

/** One finding per row (its lead, first seen when the row was): what every count on the Report and Findings pages counts. */
export function rowLeads(findings: readonly FindingItem[]): FindingItem[] {
  return groupRows(findings).map((r) => ({ ...r.lead, createdAt: r.createdAt }));
}

/** How many Findings rows these findings make. */
export const countRows = (findings: readonly FindingItem[]): number => new Set(findings.map((f) => findingGroupKey(f))).size;

/** One upgrade that fixes one or more findings: the unit of "what to do". */
export interface UpgradeGroup {
  key: string;
  packageName: string;
  ecosystem: string;
  from: string[];
  to: string;
  bump: 'patch' | 'minor' | 'major';
  /** Every finding's manifest range already allows the new version (lockfile-only change). */
  withinConstraint: boolean;
  findings: FindingItem[];
  repos: string[];
  kev: boolean;
  topTier: PriorityTier;
  /** A PR already open for this upgrade (Fix). */
  prUrl?: string;
}

const BUMP_RANK = { patch: 0, minor: 1, major: 2 } as const;

/**
 * "What to do, easiest first": actionable findings with a fix, grouped by the upgrade that removes them.
 * Easiest = fewest manifest edits, smallest version jump; among equals, the most urgent and the most findings first.
 */
export function upgradeGroups(findings: readonly FindingItem[]): UpgradeGroup[] {
  const groups = new Map<string, UpgradeGroup>();
  for (const f of findings) {
    if (!isActionable(f) || !f.fix) continue;
    const eco = String(f.asset.ecosystem ?? '');
    const key = `${eco}\u0000${f.asset.name}\u0000${f.fix.targetVersion}`;
    let g: UpgradeGroup | undefined = groups.get(key);
    if (!g) {
      g = { key, packageName: f.asset.name, ecosystem: eco, from: [], to: f.fix.targetVersion, bump: f.fix.bump, withinConstraint: true, findings: [], repos: [], kev: false, topTier: f.priority.tier };
      groups.set(key, g);
    }
    g.findings.push(f);
    if (!g.from.includes(f.asset.version)) g.from.push(f.asset.version);
    if (!g.repos.includes(f.targetRef)) g.repos.push(f.targetRef);
    if (BUMP_RANK[f.fix.bump] > BUMP_RANK[g.bump]) g.bump = f.fix.bump;
    g.withinConstraint &&= f.fix.withinConstraint;
    g.kev ||= isKev(f);
    if (TIER_RANK[f.priority.tier] < TIER_RANK[g.topTier]) g.topTier = f.priority.tier;
    const pr = safeHttpUrl(f.remediation?.url);
    if (pr && !g.prUrl) g.prUrl = pr;
  }
  const out = [...groups.values()];
  for (const g of out) {
    g.from.sort();
    g.repos.sort();
    g.findings.sort(compareFindings);
  }
  return out.sort(
    (a, b) =>
      Number(b.withinConstraint) - Number(a.withinConstraint) ||
      BUMP_RANK[a.bump] - BUMP_RANK[b.bump] ||
      Number(b.kev) - Number(a.kev) ||
      TIER_RANK[a.topTier] - TIER_RANK[b.topTier] ||
      countRows(b.findings) - countRows(a.findings) ||
      cmp(a.key, b.key),
  );
}

export interface ReportVerdict {
  level: 'act-now' | 'this-week' | 'plan' | 'clear';
  headline: string;
  detail: string;
}

/** The first thing the report says: how urgent is this, in one sentence. */
export function reportVerdict(findings: readonly FindingItem[]): ReportVerdict {
  const open = findings.filter(isActionable);
  const kev = open.filter(isKev).length;
  const critical = open.filter((f) => f.priority.tier === 'critical').length;
  const high = open.filter((f) => f.priority.tier === 'high').length;
  const suppressed = findings.filter((f) => isOpen(f) && f.suppression).length;
  const tail = suppressed ? ` ${plural(suppressed, 'finding is', 'findings are')} snoozed or accepted and not counted.` : '';
  if (kev) return { level: 'act-now', headline: `Act now: ${plural(kev, 'vulnerability is', 'vulnerabilities are')} being exploited in the wild.`, detail: `Fix ${kev === 1 ? 'it' : 'them'} first. ${plural(open.length, 'open finding', 'open findings')} in total.${tail}` };
  if (critical) return { level: 'this-week', headline: `Fix this week: ${plural(critical, 'critical finding', 'critical findings')}.`, detail: `Nothing known to be exploited. ${plural(open.length, 'open finding', 'open findings')} in total.${tail}` };
  if (open.length) return { level: 'plan', headline: `No emergencies: ${plural(open.length, 'open finding', 'open findings')} to plan in.`, detail: `${high ? `${high} of them high priority. ` : ''}Nothing critical or known to be exploited.${tail}` };
  return { level: 'clear', headline: 'You are clear: no open vulnerabilities in what we checked.', detail: `See below for what we could not check.${tail}` };
}
