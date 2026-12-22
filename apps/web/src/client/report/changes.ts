/**
 * WP-123 "what changed": every check compared with the previous one of
 * the same repository. Pure; the change strip (components/changeStrip.ts) renders it.
 *
 *   New since <date>      open findings first seen after the previous check
 *   Fixed since <date>    findings fixed after the previous check (shown once, then folded)
 *   Got more urgent       open findings that became exploited (KEV now, not at match time, or added to KEV after the
 *                         previous check) or whose EPSS rose by more than 0.1 since match time
 *   Still open            everything else that is open, with its age and its due date
 *
 * A finding keeps its first-seen date across checks (`createdAt`: the finding id is stable while the advisory, package
 * and manifest stay the same). A re-opened finding (open again but carrying a `fixedAt`) is "back again".
 */
import type { FindingItem } from '../../api/types.js';
import { formatDate, plural } from '../model.js';
import { DAY_MS, dueText, urgencyOf, type DuePolicy, type ExploitationMap, type Urgency } from '../urgency.js';

export const EPSS_JUMP = 0.1;

export type ReportStatus = 'new' | 'open' | 'fixed' | 'snoozed' | 'accepted';

export interface ChangeRow {
  finding: FindingItem;
  firstSeenAt: string;
  /** Whole days since first seen. */
  ageDays: number;
  urgency: Urgency;
  /** "Due in 3 days" / "Overdue by 2 days" / null. */
  due: string | null;
  /** Got more urgent: why. */
  escalation?: 'kev' | 'epss';
  /** Re-opened: when it was fixed before. */
  backAgain?: { fixedAt: string };
}

export interface ChangeSet {
  /** The previous check the comparison is against; null on a first check. */
  since: string | null;
  lastCheckAt: string | null;
  newRows: ChangeRow[];
  fixedRows: ChangeRow[];
  urgentRows: ChangeRow[];
  stillOpen: ChangeRow[];
  verdict: string;
}

const CLOSED = new Set(['FIXED', 'NOT_AFFECTED']);
const isOpen = (f: FindingItem) => !CLOSED.has(f.state);

export function isBackAgain(f: FindingItem): boolean {
  return isOpen(f) && !!f.fixedAt && Date.parse(f.fixedAt) >= Date.parse(f.createdAt);
}

/** Status for the status filter. Not affected counts as accepted; a suppression wins over open. */
export function statusOf(f: FindingItem, since: string | null): ReportStatus {
  if (f.state === 'FIXED') return 'fixed';
  if (f.state === 'NOT_AFFECTED' || f.suppression?.kind === 'not-affected' || f.suppression?.kind === 'accepted-risk') return 'accepted';
  if (f.suppression?.kind === 'snooze') return 'snoozed';
  if (since && Date.parse(f.createdAt) > Date.parse(since)) return 'new';
  return 'open';
}

function escalationOf(f: FindingItem, exploitation: ExploitationMap, since: string | null): ChangeRow['escalation'] {
  const now = exploitation.get(f.advisoryId);
  if (!now) return undefined;
  const storedKev = f.priority.factors.kev === true;
  if (now.kev && (!storedKev || (since && now.kevSince && Date.parse(now.kevSince) > Date.parse(since)))) return 'kev';
  const stored = f.priority.factors.epss;
  if (typeof now.epss === 'number' && typeof stored === 'number' && now.epss - stored > EPSS_JUMP) return 'epss';
  if (typeof now.epss === 'number' && stored === undefined && now.epss > EPSS_JUMP && !storedKev) return 'epss';
  return undefined;
}

export interface ChangeInput {
  findings: readonly FindingItem[];
  /** Last and previous check of the repository (or the oldest previous check across a workspace). */
  lastCheckAt: string | null;
  previousCheckAt: string | null;
  nowMs: number;
  exploitation?: ExploitationMap;
  /** The workspace's due dates (report summary `duePolicy`); default DEFAULT_DUE_DAYS. */
  policy?: DuePolicy;
}

export function changeSet(i: ChangeInput): ChangeSet {
  const exploitation = i.exploitation ?? new Map();
  const since = i.previousCheckAt;
  const sinceMs = since ? Date.parse(since) : NaN;
  const row = (f: FindingItem): ChangeRow => {
    const urgency = urgencyOf(f, i.nowMs, exploitation.get(f.advisoryId), i.policy);
    const r: ChangeRow = { finding: f, firstSeenAt: f.createdAt, ageDays: Math.max(0, Math.floor((i.nowMs - Date.parse(f.createdAt)) / DAY_MS)), urgency, due: dueText(urgency) };
    if (isBackAgain(f)) r.backAgain = { fixedAt: f.fixedAt! };
    return r;
  };
  const byUrgency = (a: ChangeRow, b: ChangeRow) => b.urgency.score - a.urgency.score || (a.finding.id < b.finding.id ? -1 : 1);
  const active = i.findings.filter((f) => isOpen(f) && !f.suppression);
  const newRows: ChangeRow[] = [];
  const urgentRows: ChangeRow[] = [];
  const stillOpen: ChangeRow[] = [];
  for (const f of active) {
    const r = row(f);
    const isNew = Number.isFinite(sinceMs) && (Date.parse(f.createdAt) > sinceMs || (r.backAgain !== undefined && Date.parse(r.backAgain.fixedAt) <= sinceMs && Date.parse(f.updatedAt) > sinceMs));
    if (isNew) {
      newRows.push(r);
      continue;
    }
    const esc = escalationOf(f, exploitation, since);
    if (esc) urgentRows.push({ ...r, escalation: esc });
    else stillOpen.push(r);
  }
  const fixedRows = Number.isFinite(sinceMs)
    ? i.findings.filter((f) => f.state === 'FIXED' && Date.parse(f.fixedAt ?? f.updatedAt) > sinceMs).map(row).sort((a, b) => (a.finding.fixedAt ?? '') < (b.finding.fixedAt ?? '') ? 1 : -1)
    : [];
  newRows.sort(byUrgency);
  urgentRows.sort(byUrgency);
  stillOpen.sort(byUrgency);
  return { since, lastCheckAt: i.lastCheckAt, newRows, fixedRows, urgentRows, stillOpen, verdict: verdictOf(since, i.lastCheckAt, newRows.length, fixedRows.length, urgentRows.length, active.length) };
}

function verdictOf(since: string | null, last: string | null, n: number, fixed: number, urgent: number, open: number): string {
  const openText = open ? `${plural(open, 'finding is', 'findings are')} open.` : 'Nothing is open.';
  if (!last) return 'Not checked yet. The first check lists what to fix here.';
  if (!since) return `First check on ${formatDate(last)}. ${openText}`;
  const parts: string[] = [];
  if (n) parts.push(`${n} new`);
  if (fixed) parts.push(`${fixed} fixed`);
  if (urgent) parts.push(`${urgent} got more urgent`);
  if (!parts.length) return `Nothing new since ${formatDate(since)}. ${openText}`;
  return `Since ${formatDate(since)}: ${parts.join(', ')}. ${openText}`;
}

/** "open 12 days" / "open since today". */
export const ageText = (days: number): string => (days === 0 ? 'open since today' : `open ${plural(days, 'day', 'days')}`);

/** Workspace rollup: each repository compared with its own previous check, merged. */
export function mergeChangeSets(sets: readonly ChangeSet[]): ChangeSet {
  const byScore = (a: ChangeRow, b: ChangeRow) => b.urgency.score - a.urgency.score || (a.finding.id < b.finding.id ? -1 : 1);
  const compared = sets.filter((s) => s.since);
  const since = compared.map((s) => s.since!).sort()[0] ?? null;
  const last = sets.map((s) => s.lastCheckAt).filter((x): x is string => !!x).sort().at(-1) ?? null;
  const newRows = sets.flatMap((s) => s.newRows).sort(byScore);
  const fixedRows = sets.flatMap((s) => s.fixedRows);
  const urgentRows = sets.flatMap((s) => s.urgentRows).sort(byScore);
  const stillOpen = sets.flatMap((s) => s.stillOpen).sort(byScore);
  const open = newRows.length + urgentRows.length + stillOpen.length;
  const openText = open ? `${plural(open, 'finding is', 'findings are')} open.` : 'Nothing is open.';
  const parts = [newRows.length ? `${newRows.length} new` : '', fixedRows.length ? `${fixedRows.length} fixed` : '', urgentRows.length ? `${urgentRows.length} got more urgent` : ''].filter(Boolean);
  const verdict = !last ? 'Not checked yet.' : !since ? `First checks done. ${openText}` : parts.length ? `Since the previous checks: ${parts.join(', ')}. ${openText}` : `Nothing new since the previous checks. ${openText}`;
  return { since, lastCheckAt: last, newRows, fixedRows, urgentRows, stillOpen, verdict };
}
