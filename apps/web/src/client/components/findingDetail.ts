/**
 * The parts of a finding's page: facts, VEX status, triage verdict with evidence, fix and PR.
 * Fix advice and the fix PR link are shown to every workspace; only the automatic PR is a Fix feature. (Was: even if the API
 * returned it. The lifecycle's "Take it" assignee is only "assigned", never a name or handle. A finding
 * assigned to a person (Assign dialog) names them by their workspace display name, as the Members page does.
 */
import type { Product, Team } from '@cvecatcher/contracts';
import type { FindingItem } from '../../api/types.js';
import { h, icon, type Child } from '../dom.js';
import { JUSTIFICATION_LABEL, STATE_LABEL, TIER_LABEL, VEX_LABEL, isOwnershipGap, safeHttpUrl, suppressionText, vexStatusOf } from '../model.js';
import { assigneeLabel } from './assign.js';
import { packageLabel, teamName } from './findingsTable.js';

export const dl = (pairs: [string, Child][]): HTMLDListElement =>
  h('dl', { class: 'facts' }, pairs.filter(([, v]) => v !== undefined && v !== null && v !== '').map(([k, v]) => [h('dt', null, k), h('dd', null, v)]));

const pct = (n: number): string => `${Math.round(n * 1000) / 10}%`;

export function renderFacts(f: FindingItem, teams: readonly Team[], people: { names: ReadonlyMap<string, string>; me?: string } = { names: new Map() }): HTMLElement {
  const factors = f.priority.factors;
  const assigned = assigneeLabel(f.assignment, { teams, people: people.names, ...(people.me ? { me: people.me } : {}) });
  return dl([
    ['Aliases', f.aliases.length ? f.aliases.join(', ') : undefined],
    ['Package', packageLabel(f.asset.name, f.asset.version)],
    ['Package URL', f.asset.purl ? h('span', { class: 'mono' }, f.asset.purl) : undefined],
    ['Repo', f.targetRef],
    ['Manifest', f.asset.location.manifestPath ? h('span', { class: 'mono' }, f.asset.location.manifestPath) : undefined],
    ['Dependency', f.asset.location.direct ? 'Direct' : 'Transitive (pulled in by another package)'],
    ['Owning team', [teamName(teams, f.owner.teamId), isOwnershipGap(f) ? h('span', { class: 'badge gap' }, 'default: no ownership rule matched') : null]],
    ['Assigned to', assigned ?? undefined],
    ['Routed by', `${f.owner.resolvedBy}: ${f.owner.matchedRule}`],
    ['State', [STATE_LABEL[f.state], f.suppression ? h('span', { class: `badge suppressed kind-${f.suppression.kind}` }, suppressionText(f.suppression)) : null, f.suppression?.reason ? h('span', { class: 'decision-reason' }, ` · ${f.suppression.reason}`) : null]],
    ['Assignee', f.assigneeRef ? 'Assigned' : 'Unassigned'],
    ['Priority', `${TIER_LABEL[f.priority.tier]} (${f.priority.score}/100)`],
    [
      'Why this priority',
      [
        factors.cvss !== undefined ? `CVSS ${factors.cvss}` : null,
        factors.epss !== undefined ? `EPSS ${pct(factors.epss)}` : null,
        factors.kev ? 'known exploited' : null,
        factors.internetFacing ? 'internet-facing' : 'internal',
        factors.environment,
        factors.malicious ? 'malicious package' : null,
      ]
        .filter(Boolean)
        .join(' · '),
    ],
  ]);
}

export function renderVex(f: FindingItem): HTMLElement {
  const vex = vexStatusOf(f);
  return h(
    'section',
    { 'aria-labelledby': 'd-vex' },
    h('h2', { id: 'd-vex' }, 'Does it affect you?'),
    h('p', null, h('span', { class: `vex vex-${vex.status}` }, VEX_LABEL[vex.status]), vex.justification ? ` · ${JUSTIFICATION_LABEL[vex.justification]}` : ''),
  );
}

export function renderVerdict(f: FindingItem): HTMLElement {
  const v = f.verdict;
  if (!v) return h('section', { 'aria-labelledby': 'd-verdict' }, h('h2', { id: 'd-verdict' }, 'Triage verdict'), h('p', null, 'Triage has not produced a verdict yet.'));
  const source = v.source === 'ai' ? 'AI-assisted' : v.source === 'human' ? 'Human' : 'Deterministic analysis';
  return h(
    'section',
    { 'aria-labelledby': 'd-verdict' },
    h('h2', { id: 'd-verdict' }, 'Triage verdict'),
    dl([
      ['Verdict', v.verdict === 'not_affected' ? 'Not affected' : v.verdict === 'affected' ? 'Affected' : 'Needs a human'],
      ['Source', v.source === 'ai' ? h('span', { class: 'badge ai' }, source) : source],
      ['Analyzer', v.analyzer],
      ['Confidence', pct(v.confidence)],
      ['Model', v.source === 'ai' ? v.modelId : undefined],
    ]),
    h('h3', null, 'Evidence'),
    v.evidence.length
      ? h(
          'ul',
          { class: 'evidence' },
          v.evidence.map((e) =>
            h('li', null, h('span', { class: 'badge' }, e.kind.replace('_', ' ')), e.file ? h('span', { class: 'mono' }, ` ${e.file}${e.line !== undefined ? `:${e.line}` : ''} `) : ' ', h('span', null, e.detail)),
          ),
        )
      : h('p', null, 'No evidence recorded.'),
  );
}

export function renderFix(raw: FindingItem, entitled: ReadonlySet<Product>): HTMLElement | null {
  const f = raw;
  const title = h('h2', { id: 'd-fix' }, 'Fix');
  const fix = f.fix;
  const parts: Child[] = [title];
  if (!fix) parts.push(h('p', null, raw.fixStatus === 'not-released' ? 'No fixed version yet. We check again every day and tell you when one ships.' : 'No fixed version yet. We check again every day and tell you when one ships.'));
  else
    parts.push(
      dl([
        ['Upgrade', h('span', { class: 'mono' }, `${fix.currentVersion} → ${fix.targetVersion}`)],
        ['Size of the change', fix.bump],
        ['Within your version range', fix.withinConstraint ? 'Yes: only the lockfile changes' : 'No: the manifest version range must change too'],
        ['Still affected by', fix.remainingAdvisories.length ? fix.remainingAdvisories.join(', ') : 'Nothing known'],
        [
          'Upgrade risk',
          fix.risk
            ? [fix.risk.breaking ? 'Likely breaking' : 'Not expected to break', ` (${pct(fix.risk.confidence)} confidence)`, fix.risk.source === 'ai' ? h('span', { class: 'badge ai' }, 'AI-assisted') : null]
            : 'Not assessed',
        ],
      ]),
    );
  const r = f.remediation;
  const url = safeHttpUrl(r?.url);
  if (r && url) {
    parts.push(
      h(
        'p',
        { class: 'pr' },
        h('a', { class: 'button', href: url, target: '_blank', rel: 'noopener noreferrer' }, `Open the fix ${r.kind === 'pr' ? 'PR' : 'ticket'} (${r.id})`, ' ', icon('external'), h('span', { class: 'visually-hidden' }, ' (opens in a new tab)')),
        r.aiAuthored ? h('span', { class: 'badge ai' }, 'AI-authored, needs human review') : null,
      ),
    );
  } else if (fix) {
    if (entitled.has('fix')) parts.push(h('p', { class: 'muted' }, 'No fix PR yet: Fix opens one on its next run.'));
  }
  return h('section', { 'aria-labelledby': 'd-fix' }, parts);
}
