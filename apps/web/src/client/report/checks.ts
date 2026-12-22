/**
 * WP-123 timeline and daily checks. Pure.
 *
 * - `buildCheckTimeline`: one entry per check from the check times and the findings (first seen, fixed at). The API
 *   (apps/api/src/routes/timeline.ts) computes the same thing server-side; the mock uses this one.
 * - `collapseQuiet`: runs of quiet checks become one line ("6 quiet checks").
 * - `snapshotAt`: the findings that were open at one check, for the read-only view of an older check.
 * - `checkStamp`: "Checked today 06:10 UTC, nothing new".
 */
import type { CheckEntry, FindingItem } from '../../api/types.js';
import { formatDate, plural } from '../model.js';
import { DAY_MS } from '../urgency.js';

/** Daily checks: the next one is a day after the last (no schedule endpoint yet; see the PR). */
export const CHECK_INTERVAL_MS = DAY_MS;
export const MAX_IDS_PER_ENTRY = 100;

const closedAtMs = (f: Pick<FindingItem, 'state' | 'fixedAt' | 'updatedAt'>): number | null =>
  f.state === 'FIXED' ? Date.parse(f.fixedAt ?? f.updatedAt) : f.state === 'NOT_AFFECTED' ? Date.parse(f.updatedAt) : null;

/** Open at `atMs`: first seen by then and not closed by then. */
export function openAt(f: Pick<FindingItem, 'state' | 'fixedAt' | 'updatedAt' | 'createdAt'>, atMs: number): boolean {
  if (Date.parse(f.createdAt) > atMs) return false;
  const c = closedAtMs(f);
  return c === null || c > atMs;
}

export function snapshotAt<F extends Pick<FindingItem, 'state' | 'fixedAt' | 'updatedAt' | 'createdAt'>>(findings: readonly F[], at: string): F[] {
  const ms = Date.parse(at);
  return findings.filter((f) => openAt(f, ms));
}

type TimelineFinding = Pick<FindingItem, 'id' | 'state' | 'fixedAt' | 'updatedAt' | 'createdAt' | 'priority'>;

/** Entries newest first. `checks`: one per check (id, time, revision when known). */
export function buildCheckTimeline(findings: readonly TimelineFinding[], checks: readonly { checkId: string; checkedAt: string; revision?: string | null }[]): CheckEntry[] {
  const sorted = [...checks].sort((a, b) => (a.checkedAt < b.checkedAt ? -1 : a.checkedAt > b.checkedAt ? 1 : 0));
  const out: CheckEntry[] = [];
  let prevMs = -Infinity;
  for (const c of sorted) {
    const at = Date.parse(c.checkedAt);
    const opened = findings.filter((f) => {
      const t = Date.parse(f.createdAt);
      return t > prevMs && t <= at;
    });
    const fixed = findings.filter((f) => {
      const t = f.state === 'FIXED' ? closedAtMs(f) : null;
      return t !== null && t > prevMs && t <= at;
    });
    const open = findings.filter((f) => openAt(f, at));
    const ids = (xs: readonly TimelineFinding[]) => xs.map((f) => f.id).sort().slice(0, MAX_IDS_PER_ENTRY);
    out.push({
      checkId: c.checkId,
      checkedAt: c.checkedAt,
      revision: c.revision ?? null,
      first: prevMs === -Infinity,
      counts: { open: open.length, exploited: open.filter((f) => f.priority.factors.kev).length },
      newCount: prevMs === -Infinity ? 0 : opened.length,
      fixedCount: fixed.length,
      newFindingIds: prevMs === -Infinity ? [] : ids(opened),
      fixedFindingIds: ids(fixed),
      quiet: prevMs !== -Infinity && opened.length === 0 && fixed.length === 0,
    });
    prevMs = at;
  }
  return out.reverse();
}

export type TimelineItem = { kind: 'check'; entry: CheckEntry } | { kind: 'quiet'; entries: CheckEntry[]; from: string; to: string };

/** Runs of two or more quiet checks become one item. Input and output newest first. */
export function collapseQuiet(entries: readonly CheckEntry[]): TimelineItem[] {
  const out: TimelineItem[] = [];
  let run: CheckEntry[] = [];
  const flush = () => {
    if (run.length >= 2) out.push({ kind: 'quiet', entries: run, from: run.at(-1)!.checkedAt, to: run[0]!.checkedAt });
    else for (const e of run) out.push({ kind: 'check', entry: e });
    run = [];
  };
  for (const e of entries) {
    if (e.quiet) run.push(e);
    else {
      flush();
      out.push({ kind: 'check', entry: e });
    }
  }
  flush();
  return out;
}

export const hhmm = (iso: string): string => new Date(iso).toISOString().slice(11, 16);
const dayOf = (ms: number) => new Date(ms).toISOString().slice(0, 10);

/** "today 06:10 UTC" / "yesterday 06:10 UTC" / "3 Mar 2027 06:10 UTC". */
export function whenText(iso: string, nowMs: number): string {
  const ms = Date.parse(iso);
  const d = dayOf(ms);
  const day = d === dayOf(nowMs) ? 'today' : d === dayOf(nowMs - DAY_MS) ? 'yesterday' : d === dayOf(nowMs + DAY_MS) ? 'tomorrow' : formatDate(iso);
  return `${day} ${hhmm(iso)} UTC`;
}

/** "Checked today 06:10 UTC, nothing new" / "Checked today 06:10 UTC: 2 new, 1 fixed". */
export function checkStamp(last: Pick<CheckEntry, 'checkedAt' | 'quiet' | 'newCount' | 'fixedCount' | 'first'> | null, nowMs: number): string {
  if (!last) return 'Not checked yet';
  const when = `Checked ${whenText(last.checkedAt, nowMs)}`;
  if (last.first) return `${when}, first check`;
  if (last.quiet) return `${when}, nothing new`;
  const parts = [last.newCount ? `${last.newCount} new` : '', last.fixedCount ? `${last.fixedCount} fixed` : ''].filter(Boolean);
  return `${when}: ${parts.join(', ')}`;
}

export function nextCheckAt(lastCheckAt: string | null, nowMs: number): string | null {
  if (!lastCheckAt) return null;
  let next = Date.parse(lastCheckAt) + CHECK_INTERVAL_MS;
  while (next < nowMs) next += CHECK_INTERVAL_MS;
  return new Date(next).toISOString();
}

export function entryText(e: CheckEntry): string {
  if (e.first) return `First check: ${plural(e.counts.open, 'open finding', 'open findings')}`;
  if (e.quiet) return 'Nothing new';
  const parts = [e.newCount ? `${e.newCount} new` : '', e.fixedCount ? `${e.fixedCount} fixed` : ''].filter(Boolean);
  return `${parts.join(', ')}; ${e.counts.open} open`;
}
