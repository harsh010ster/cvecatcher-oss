/**
 * WP-123 filters, all in the URL so a filtered view can be shared or
 * bookmarked: repository, urgency, status, has fix, direct vs indirect, runtime vs dev, ecosystem, owning team, text
 * search (package or CVE id). Default view: open, runtime, sorted by urgency; defaults are left out of the URL.
 * Pure: parse, serialise, apply, and the count on every chip (the other filters applied, this one set to the value).
 */
import type { FindingItem } from '../../api/types.js';
import { CARD_URGENCIES, findingUrgency, type CardFinding, type CardUrgency } from './actions.js';
import type { ReportStatus } from './changes.js';

export type StatusFilter = ReportStatus | 'all';
export type ScopeFilter = 'runtime' | 'dev' | 'all';

export interface ReportFilters {
  repo?: string;
  urgency?: CardUrgency;
  /** Default 'open' (includes new). */
  status: StatusFilter;
  fix?: 'yes' | 'no';
  dep?: 'direct' | 'indirect';
  /** Default 'runtime'. */
  scope: ScopeFilter;
  eco?: string;
  team?: string;
  q?: string;
}

export const DEFAULT_FILTERS: Readonly<ReportFilters> = Object.freeze({ status: 'open', scope: 'runtime' });
export const STATUSES: readonly StatusFilter[] = ['open', 'new', 'fixed', 'snoozed', 'accepted', 'all'];
export const SCOPES: readonly ScopeFilter[] = ['runtime', 'dev', 'all'];
export const FILTER_KEYS = ['repo', 'urgency', 'status', 'fix', 'dep', 'scope', 'eco', 'team', 'q'] as const;
export type FilterKey = (typeof FILTER_KEYS)[number];

const MAX_Q = 100;

/** Unknown or malformed values fall back to the default: a hand-edited link never breaks the page. */
export function parseFilters(search: string | URLSearchParams): ReportFilters {
  const p = typeof search === 'string' ? new URLSearchParams(search.startsWith('?') ? search.slice(1) : search) : search;
  const get = (k: string) => {
    const v = p.get(k)?.trim();
    return v ? v : undefined;
  };
  const f: ReportFilters = { ...DEFAULT_FILTERS };
  const repo = get('repo');
  if (repo) f.repo = repo.slice(0, 200);
  const urgency = get('urgency');
  if (urgency && (CARD_URGENCIES as readonly string[]).includes(urgency)) f.urgency = urgency as CardUrgency;
  const status = get('status');
  if (status && (STATUSES as readonly string[]).includes(status)) f.status = status as StatusFilter;
  const fix = get('fix');
  if (fix === 'yes' || fix === 'no') f.fix = fix;
  const dep = get('dep');
  if (dep === 'direct' || dep === 'indirect') f.dep = dep;
  const scope = get('scope');
  if (scope && (SCOPES as readonly string[]).includes(scope)) f.scope = scope as ScopeFilter;
  const eco = get('eco');
  if (eco && /^[a-z0-9-]{1,30}$/.test(eco)) f.eco = eco;
  const team = get('team');
  if (team) f.team = team.slice(0, 200);
  const q = get('q');
  if (q) f.q = q.slice(0, MAX_Q);
  return f;
}

/** "?urgency=fix-now&q=lodash" (fixed key order, defaults omitted, "" when nothing is set). */
export function filtersToQuery(f: ReportFilters, extra: Record<string, string | undefined> = {}): string {
  const p = new URLSearchParams();
  for (const k of FILTER_KEYS) {
    const v = f[k];
    if (v === undefined || v === '' || (k in DEFAULT_FILTERS && DEFAULT_FILTERS[k as keyof typeof DEFAULT_FILTERS] === v)) continue;
    p.set(k, String(v));
  }
  for (const [k, v] of Object.entries(extra)) if (v) p.set(k, v);
  const s = p.toString();
  return s ? `?${s}` : '';
}

export const sameFilters = (a: ReportFilters, b: ReportFilters): boolean => filtersToQuery(a) === filtersToQuery(b);

/** One finding with everything a filter looks at. */
export interface FilterRow {
  finding: FindingItem;
  card: CardFinding;
  status: ReportStatus;
  urgency: CardUrgency;
  /** Owning team, and the assigned team when different. */
  teams: string[];
  repo: string;
}

export function filterRow(finding: FindingItem, card: CardFinding, status: ReportStatus, repo: string): FilterRow {
  const teams = [...new Set([finding.owner.teamId, ...(finding.assignment?.teamId ? [finding.assignment.teamId] : [])])];
  return { finding, card, status, urgency: findingUrgency(card), teams, repo };
}

function matches(r: FilterRow, f: ReportFilters, skip?: FilterKey): boolean {
  if (skip !== 'repo' && f.repo && r.repo !== f.repo && r.finding.targetRef !== f.repo) return false;
  if (skip !== 'urgency' && f.urgency && r.urgency !== f.urgency) return false;
  if (skip !== 'status' && f.status !== 'all') {
    if (f.status === 'open' ? r.status !== 'open' && r.status !== 'new' : r.status !== f.status) return false;
  }
  if (skip !== 'fix' && f.fix && (f.fix === 'yes') !== !!r.card.fix) return false;
  if (skip !== 'dep' && f.dep && (f.dep === 'direct') !== r.card.direct) return false;
  if (skip !== 'scope' && f.scope !== 'all' && (f.scope === 'dev') !== r.card.devOnly) return false;
  if (skip !== 'eco' && f.eco && r.card.ecosystem !== f.eco) return false;
  if (skip !== 'team' && f.team && !r.teams.includes(f.team)) return false;
  if (skip !== 'q' && f.q) {
    const q = f.q.toLowerCase();
    const hay = [r.card.packageName, `${r.card.packageName}@${r.card.version}`, r.card.advisoryId, ...r.card.aliases].map((s) => s.toLowerCase());
    if (!hay.some((s) => s.includes(q))) return false;
  }
  return true;
}

export function applyReportFilters(rows: readonly FilterRow[], f: ReportFilters): FilterRow[] {
  return rows.filter((r) => matches(r, f));
}

/** The values a chip group offers, and how many findings each would show with the other filters kept. */
export function chipCounts(rows: readonly FilterRow[], f: ReportFilters, key: Exclude<FilterKey, 'q'>, values: readonly string[]): { value: string; count: number }[] {
  const base = rows.filter((r) => matches(r, f, key));
  return values.map((value) => ({ value, count: base.filter((r) => matches(r, { ...f, [key]: value } as ReportFilters)).length }));
}

/** Distinct values present in the data, sorted (ecosystems, teams, repos). */
export function valuesOf(rows: readonly FilterRow[], pick: (r: FilterRow) => readonly string[]): string[] {
  return [...new Set(rows.flatMap(pick))].filter(Boolean).sort();
}
