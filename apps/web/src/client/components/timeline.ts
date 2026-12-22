/**
 * WP-115 finding timeline ("finding timeline" contract): what happened to one finding, oldest first, from data the
 * finding already carries (first seen, fix found, PR, fixed or closed, last update), today's exploitation data from
 * the report summary (exploited since), and the due date from dynamic urgency (due, or overdue by N days) with the
 * rule it came from (the workspace's due dates, from the report summary's duePolicy).
 * Triage actions keep their own history list below it. No people are named.
 */
import type { Product } from '@cvecatcher/contracts';
import type { FindingItem } from '../../api/types.js';
import { h } from '../dom.js';
import { formatDate, safeHttpUrl } from '../model.js';
import { DEFAULT_DUE_DAYS, dueRuleText, dueText, noveltyOf, urgencyOf, type DuePolicy, type ExploitationNow, type ScanIndex } from '../urgency.js';

export type TimelineKind = 'seen' | 'new' | 'exploited' | 'fix' | 'pr' | 'due' | 'overdue' | 'closed' | 'fixed';

export interface TimelineEntry {
  at: string;
  kind: TimelineKind;
  text: string;
  /** In the future (a due date not reached yet). */
  upcoming?: boolean;
  href?: string;
}

export interface TimelineInput {
  finding: FindingItem;
  nowMs: number;
  entitled: ReadonlySet<Product>;
  exploitation?: ExploitationNow;
  scans?: ScanIndex;
  /** The workspace's due dates (report summary `duePolicy`); default DEFAULT_DUE_DAYS. */
  policy?: DuePolicy;
}

/** Pure: the entries, oldest first (ties keep the order below). */
export function findingTimeline(i: TimelineInput): TimelineEntry[] {
  const f = i.finding;
  const out: TimelineEntry[] = [];
  const novelty = noveltyOf(f, i.scans);
  out.push({ at: f.createdAt, kind: novelty.kind === 'new' ? 'new' : 'seen', text: novelty.kind === 'new' ? 'First seen in the latest scan (new since the previous scan).' : `First seen in ${f.targetRef}.` });
  const open = f.state !== 'FIXED' && f.state !== 'NOT_AFFECTED';
  const policy = i.policy ?? DEFAULT_DUE_DAYS;
  const u = urgencyOf(f, i.nowMs, i.exploitation, policy);
  if (u.exploited) {
    out.push({ at: u.since, kind: 'exploited', text: i.exploitation?.kevSince && u.since !== f.createdAt ? 'Added to the CISA list of exploited vulnerabilities.' : 'On the CISA list of exploited vulnerabilities.' });
  }
  // A fix known before the finding (an older advisory) is shown when the finding was first seen.
  const notBefore = (at: string) => (at < f.createdAt ? f.createdAt : at);
  if (f.fix) out.push({ at: notBefore(f.fix.foundAt), kind: 'fix', text: `Fix found: upgrade to ${f.fix.targetVersion} (${f.fix.bump}).` });
  if (f.remediation?.kind === 'pr') {
    const href = safeHttpUrl(f.remediation.url);
    out.push({ at: notBefore(f.fix?.foundAt ?? f.updatedAt), kind: 'pr', text: 'PR opened: a fix pull request is ready to review.', ...(href ? { href } : {}) });
  }
  if (open && u.dueAt) {
    const late = u.overdueDays > 0;
    // Say which rule the date came from, and where it is set.
    const rule = `${dueRuleText(f, u, policy)}; set in Settings`;
    out.push({ at: u.dueAt, kind: late ? 'overdue' : 'due', text: late ? `${dueText(u)} (${rule}).` : `Due ${formatDate(u.dueAt)} (${rule}).`, ...(late ? {} : { upcoming: true }) });
  }
  if (f.state === 'FIXED') out.push({ at: f.fixedAt ?? f.updatedAt, kind: 'fixed', text: 'Fixed: no longer found in the repository.' });
  else if (f.state === 'NOT_AFFECTED') out.push({ at: f.updatedAt, kind: 'closed', text: 'Closed as not affected.' });
  const order: Record<TimelineKind, number> = { seen: 0, new: 0, exploited: 1, fix: 2, pr: 3, due: 4, overdue: 4, fixed: 5, closed: 5 };
  return out.sort((a, b) => (a.at < b.at ? -1 : a.at > b.at ? 1 : order[a.kind] - order[b.kind]));
}

export function renderTimeline(i: TimelineInput): HTMLElement {
  const entries = findingTimeline(i);
  return h(
    'section',
    { class: 'timeline-section', 'aria-labelledby': 'd-timeline' },
    h('h2', { id: 'd-timeline' }, 'Timeline'),
    h(
      'ol',
      { class: 'timeline' },
      entries.map((e) =>
        h(
          'li',
          { class: `tl-${e.kind}${e.upcoming ? ' upcoming' : ''}`, 'data-kind': e.kind },
          h('time', { datetime: e.at }, formatDate(e.at)),
          ' ',
          h('span', null, e.text),
          e.href ? [' ', h('a', { href: e.href, target: '_blank', rel: 'noopener noreferrer' }, 'Open it', h('span', { class: 'visually-hidden' }, ' (opens in a new tab)'))] : null,
        ),
      ),
    ),
  );
}
