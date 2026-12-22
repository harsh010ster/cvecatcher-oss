/**
 * WP-123 timeline of one repository: one entry per check (date, revision, counts, what changed), newest first; runs of
 * quiet checks collapse into one line ("6 quiet checks"). Each entry opens that check read-only.
 */
import type { CheckEntry, RepoTimeline } from '../../api/types.js';
import { h } from '../dom.js';
import { formatDate, plural } from '../model.js';
import { collapseQuiet, entryText, hhmm } from '../report/checks.js';

export const checkPath = (repoId: string, checkId?: string): string => `/repos/${encodeURIComponent(repoId)}${checkId ? `?check=${encodeURIComponent(checkId)}` : ''}`;

function entry(t: RepoTimeline, e: CheckEntry, current: string | undefined, latestId: string | undefined): HTMLElement {
  const isCurrent = current ? e.checkId === current : e.checkId === latestId;
  return h(
    'li',
    { class: `check${e.quiet ? ' quiet' : ''}${isCurrent ? ' current' : ''}`, 'data-check-id': e.checkId },
    h(
      'a',
      { href: checkPath(t.repo.targetId, e.checkId === latestId ? undefined : e.checkId), ...(isCurrent ? { 'aria-current': 'page' } : {}) },
      h('time', { datetime: e.checkedAt }, `${formatDate(e.checkedAt)} ${hhmm(e.checkedAt)} UTC`),
    ),
    e.revision ? h('span', { class: 'mono muted' }, ` · ${e.revision.slice(0, 7)}`) : null,
    ` · ${entryText(e)}`,
    e.counts.exploited ? h('span', { class: 'muted' }, ` (${e.counts.exploited} exploited)`) : null,
    isCurrent ? h('span', { class: 'badge' }, current ? 'Viewing' : 'Latest') : null,
  );
}

export function renderCheckTimeline(t: RepoTimeline | null, current?: string): HTMLElement {
  const latestId = t?.entries[0]?.checkId;
  return h(
    'section',
    { class: 'card full-card check-timeline-card', 'aria-labelledby': 'checks-title' },
    h('h2', { id: 'checks-title' }, 'Checks'),
    !t
      ? h('p', { class: 'muted' }, 'The check history could not be loaded.')
      : !t.entries.length
        ? h('p', { class: 'empty' }, 'No checks yet. The first check shows up here when it is done.')
        : [
            h(
              'ol',
              { class: 'check-timeline' },
              collapseQuiet(t.entries).map((item) =>
                item.kind === 'check'
                  ? entry(t, item.entry, current, latestId)
                  : h(
                      'li',
                      { class: 'quiet-run' },
                      h(
                        'details',
                        item.entries.some((e) => e.checkId === current) ? { open: true } : null,
                        h('summary', null, `${plural(item.entries.length, 'quiet check', 'quiet checks')}, ${formatDate(item.from)} to ${formatDate(item.to)}`),
                        h('ol', null, item.entries.map((e) => entry(t, e, current, latestId))),
                      ),
                    ),
              ),
            ),
            t.exact ? null : h('p', { class: 'small muted' }, 'Rebuilt from the check times and the dates each finding was first seen and fixed.'),
          ],
  );
}
