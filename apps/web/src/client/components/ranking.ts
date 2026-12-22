/**
 * "How we rank": where the order and the priority labels come from, in plain words. Shown wherever findings are
 * ranked (Report: "Fix first"; Findings). The due dates are the workspace's (report summary duePolicy; DEFAULT_DUE_DAYS
 * until it is loaded) and the scorer's inputs
 * (severity, CISA KEV, EPSS, environment and exposure).
 */
import { h } from '../dom.js';
import { DEFAULT_DUE_DAYS, type DuePolicy } from '../urgency.js';

export const RANKING_SUMMARY = 'Most urgent first: problems attackers are using today, then the most severe, then the ones closest to their due date.';

const days = (n: number | null, last = false): string => (n === null ? 'none' : last || n === 1 ? `${n} ${n === 1 ? 'day' : 'days'}` : String(n));

export function rankingNote(policy: DuePolicy = DEFAULT_DUE_DAYS): HTMLElement {
  const d = policy;
  return h(
    'div',
    { class: 'ranking-note' },
    h('p', { class: 'ranking-summary' }, RANKING_SUMMARY),
    h(
      'details',
      { class: 'ranking-details' },
      h('summary', null, 'How we rank'),
      h(
        'dl',
        { class: 'ranking-list' },
        h('div', null, h('dt', null, 'How severe it is'), h('dd', null, 'The severity the public advisory gives the problem. This sets the label: critical, high, medium or low.')),
        h('div', null, h('dt', null, 'Used in attacks today'), h('dd', null, 'The problem is on the US cyber agency’s list of known exploited vulnerabilities (CISA KEV). Marked “Exploited” and ranked far higher.')),
        h('div', null, h('dt', null, 'How likely an attack is'), h('dd', null, 'A public estimate of the chance of an attack in the next 30 days (EPSS), refreshed every day.')),
        h('div', null, h('dt', null, 'Where it runs'), h('dd', null, 'Production and repositories reachable from the internet rank higher. You set this per repository under Details.')),
        h('div', null, h('dt', null, 'How long it has been open'), h('dd', null, `Each problem gets a due date: exploited ${days(d.exploited, true)}, critical ${days(d.critical)}, high ${days(d.high)}, medium ${days(d.medium)}, low ${days(d.low)}. It moves up as that date gets closer, and more once it has passed. Owners and admins set these days in Settings.`)),
      ),
    ),
  );
}
