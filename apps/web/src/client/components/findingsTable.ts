/**
 * The findings table of the report: filters (priority, repo, team, fix available, suppressed), a checkbox per row
 * for bulk actions, a link to each finding's page and a "Manage" button per row. Rows are sorted KEV first
 * (model.compareFindings). One row per advisory + package version + repository (model.groupRows):
 * its files under "in N files", Added = first seen, Updated = last changed; a row's checkbox and Manage act on all
 * its findings. Keyboard: native controls only; the select-all box selects the rows shown.
 * An "Assigned" column and filter, and an "Assign" button next to "Manage" (assigning is separate
 * from the decision).
 */
import type { PriorityTier, Product, Team } from '@cvecatcher/contracts';
import { PRIORITY_TIERS, type AssignedFilter, type FindingItem, type FixFilter, type SuppressedFilter } from '../../api/types.js';
import { assigneeLabel } from './assign.js';
import { h } from '../dom.js';
import { STATE_LABEL, TIER_LABEL, aiAssistedParts, formatDate, groupRows, isKev, isOwnershipGap, suppressionText, type FindingRow } from '../model.js';
import { noveltyOf, type ScanIndex } from '../urgency.js';

export interface FindingFilters {
  priority?: PriorityTier;
  repo?: string;
  team?: string;
  fix?: FixFilter;
  /** Default 'hide'. */
  suppressed?: SuppressedFilter;
  assigned?: AssignedFilter;
}

/** Who "me" is for the Assigned filter: the person's ref and the teams they are in. */
export interface Viewer {
  me?: string;
  myTeams?: readonly string[];
}

export interface FindingsTableProps {
  findings: readonly FindingItem[];
  teams: readonly Team[];
  /** Repos offered in the repo filter. */
  repos: readonly string[];
  filters: FindingFilters;
  onFilterChange?: (next: FindingFilters) => void;
  entitled?: ReadonlySet<Product>;
  /** Selection for bulk actions; absent = no checkboxes (viewers). */
  selected?: ReadonlySet<string>;
  onSelect?: (ids: readonly string[], selected: boolean) => void;
  /** Row action ("Manage"): every finding of the row (one advisory + package version + repo, all its files). */
  onAct?: (findings: readonly FindingItem[], trigger: HTMLElement) => void;
  showFilters?: boolean;
  caption?: string;
  loading?: boolean;
  /** Shown instead of the default empty sentence. */
  emptyText?: string;
  /** Scan times per repo; marks "New since last scan" / "Known since <date>" on every row. */
  scans?: ScanIndex;
  /** Row action "Assign" (team or person), next to Manage. */
  onAssign?: (findings: readonly FindingItem[], trigger: HTMLElement) => void;
  /** Names of the workspace's people by personal ref (Assigned column and filter). */
  people?: ReadonlyMap<string, string>;
  viewer?: Viewer;
}

/** "New since last scan" badge, or "Known since 3 Mar 2026" (first seen). */
export function noveltyMark(f: Pick<FindingItem, 'createdAt' | 'targetRef'>, scans: ScanIndex | undefined): HTMLElement {
  const n = noveltyOf(f, scans);
  return n.kind === 'new'
    ? h('span', { class: 'badge new', title: 'First seen after the previous scan of this repository' }, 'New since last scan')
    : h('span', { class: 'known' }, 'Known since ', h('time', { datetime: n.since }, formatDate(n.since)));
}

/**
 * The Team column and the Team filter only mean something with two or more teams; a workspace with
 * one team (or none) shows neither.
 */
export const showTeams = (teams: readonly Team[]): boolean => teams.length > 1;

export function teamName(teams: readonly Team[], id: string): string {
  return teams.find((t) => t.id === id)?.name ?? id;
}

/** Does the finding's assignment match the "Assigned to" filter (same meaning as the api's ?assigned=). */
export function matchesAssigned(x: Pick<FindingItem, 'assignment'>, q: AssignedFilter | undefined, v: Viewer = {}): boolean {
  if (!q) return true;
  const a = x.assignment ?? null;
  if (q === 'none') return !a || (!a.teamId && !a.userId);
  if (!a) return false;
  if (q === 'me') return !!v.me && a.userId === v.me;
  if (q === 'mine') return (!!v.me && a.userId === v.me) || (!!a.teamId && (v.myTeams ?? []).includes(a.teamId));
  if (q.startsWith('team:')) return a.teamId === q.slice(5);
  return a.userId === q.slice(5);
}

/** Client-side filter: the report holds every finding and filters instantly. */
export function applyFilters(findings: readonly FindingItem[], f: FindingFilters, viewer: Viewer = {}): FindingItem[] {
  const mode = f.suppressed ?? 'hide';
  return findings.filter(
    (x) =>
      matchesAssigned(x, f.assigned, viewer) &&
      (!f.priority || x.priority.tier === f.priority) &&
      (!f.repo || x.targetRef === f.repo) &&
      (!f.team || x.owner.teamId === f.team || x.assignment?.teamId === f.team) &&
      (!f.fix || (f.fix === 'yes' ? !!x.fix : !x.fix)) &&
      (mode === 'include' || (mode === 'only' ? !!x.suppression : !x.suppression)),
  );
}

export const hasActiveFilters = (f: FindingFilters): boolean => !!(f.priority || f.repo || f.team || f.fix || f.assigned || (f.suppressed && f.suppressed !== 'hide'));

export function filterSelect(key: string, label: string, value: string | undefined, options: readonly (readonly [string, string])[], onChange: (v: string) => void, allLabel = 'All'): HTMLElement {
  // Stable ids so the app can restore focus to the same filter after re-rendering.
  const id = `filter-${key}`;
  const el = h(
    'select',
    { id, name: key, onchange: (e: Event) => onChange((e.target as HTMLSelectElement).value) },
    allLabel ? h('option', { value: '' }, allLabel) : null,
    options.map(([v, text]) => h('option', { value: v }, text)),
  );
  el.value = value ?? (allLabel ? '' : options[0]?.[0] ?? '');
  return h('div', { class: 'field' }, h('label', { for: id }, label), el);
}

function renderFilters(props: FindingsTableProps): HTMLElement {
  const f = props.filters;
  const change = (patch: Partial<Record<keyof FindingFilters, string>>) => {
    const next: FindingFilters = { ...f };
    for (const [k, v] of Object.entries(patch) as [keyof FindingFilters, string][]) {
      if (v) (next as Record<string, string>)[k] = v;
      else delete next[k];
    }
    if (next.suppressed === 'hide') delete next.suppressed;
    props.onFilterChange?.(next);
  };
  const key = (t: Team) => `${t.name.toLowerCase()}\u0000${t.id}`;
  const teams = [...props.teams].sort((a, b) => (key(a) < key(b) ? -1 : key(a) > key(b) ? 1 : 0));
  return h(
    'form',
    { class: 'filters', role: 'search', 'aria-label': 'Filter findings', onsubmit: (e: Event) => e.preventDefault() },
    filterSelect('priority', 'Priority', f.priority, PRIORITY_TIERS.map((t) => [t, TIER_LABEL[t]] as const), (v) => change({ priority: v })),
    filterSelect('repo', 'Repo', f.repo, props.repos.map((r) => [r, r] as const), (v) => change({ repo: v })),
    showTeams(teams) ? filterSelect('team', 'Team', f.team, teams.map((t) => [t.id, t.name] as const), (v) => change({ team: v })) : null,
    filterSelect(
      'assigned',
      'Assigned to',
      f.assigned,
      [
        ...(props.viewer?.me ? ([['mine', 'Me and my teams'], ['me', 'Me']] as const) : []),
        ['none', 'Nobody'],
        ...teams.map((t) => [`team:${t.id}`, t.name] as const),
        ...[...(props.people ?? new Map<string, string>())].filter(([ref]) => ref !== props.viewer?.me).sort((a, b) => a[1].localeCompare(b[1])).map(([ref, name]) => [`user:${ref}`, name] as const),
      ],
      (v) => change({ assigned: v }),
      'Anyone',
    ),
    filterSelect('fix', 'Fix available', f.fix, [['yes', 'Yes'], ['no', 'No fix yet']], (v) => change({ fix: v })),
    filterSelect(
      'suppressed',
      'Snoozed and accepted',
      f.suppressed ?? 'hide',
      [
        ['hide', 'Hide'],
        ['only', 'Show only these'],
        ['include', 'Show all'],
      ],
      (v) => change({ suppressed: v }),
      '',
    ),
    hasActiveFilters(f) ? h('button', { type: 'button', class: 'button subtle', onclick: () => props.onFilterChange?.({}) }, 'Clear filters') : null,
  );
}

function statusCell(row: FindingRow, ai: string[]): HTMLElement {
  const f = row.lead;
  const states = new Set(row.findings.map((x) => x.state));
  return h(
    'td',
    null,
    h('span', { class: `state state-${f.state.toLowerCase()}` }, STATE_LABEL[f.state]),
    states.size > 1 ? h('span', { class: 'muted', title: row.findings.map((x) => `${x.asset.location.manifestPath ?? '?'}: ${STATE_LABEL[x.state]}`).join('\n') }, ' (differs by file)') : null,
    f.suppression ? h('span', { class: `badge suppressed kind-${f.suppression.kind}` }, suppressionText(f.suppression)) : null,
    // The decision's reason next to it ("Snoozed until 18 Dec 2026 · <reason>").
    f.suppression?.reason ? h('span', { class: 'decision-reason', title: f.suppression.reason }, ` · ${f.suppression.reason}`) : null,
    ai.length ? h('span', { class: 'badge ai', title: `AI-assisted: ${ai.join(', ')}` }, 'AI-assisted') : null,
  );
}

/**
 * "webpack@5.113.0" must never break inside the version. The name may wrap (long scoped names), the
 * line breaks only between name and version, and the version never breaks. Text content stays "name@version".
 */
export function packageLabel(name: string, version: string): HTMLElement {
  return h('span', { class: 'pkg mono' }, h('span', { class: 'pkg-name' }, name), h('wbr'), h('span', { class: 'pkg-version' }, `@${version}`));
}

/** "in 3 files", expandable to the list of files (native details/summary: keyboard and screen-reader friendly). */
export function filesNote(files: readonly string[]): HTMLElement | null {
  if (files.length < 2) return null;
  return h('details', { class: 'files-note' }, h('summary', { class: 'muted' }, `in ${files.length} files`), h('ul', { class: 'files' }, files.map((p) => h('li', { class: 'mono' }, p))));
}

const dateCell = (iso: string) => h('td', { class: 'nowrap' }, h('time', { datetime: iso }, formatDate(iso)));

function rowEl(r: FindingRow, props: FindingsTableProps): HTMLTableRowElement {
  const f = r.lead;
  const ids = r.findings.map((x) => x.id);
  const ai = aiAssistedParts(f);
  const label = `${f.advisoryId} in ${f.asset.name}@${f.asset.version} (${f.targetRef})`;
  const assigned = f.assignment?.teamId && f.assignment.teamId !== f.owner.teamId ? f.assignment.teamId : undefined;
  const assignedTo = assigneeLabel(f.assignment, { teams: props.teams, people: props.people ?? new Map(), ...(props.viewer?.me ? { me: props.viewer.me } : {}) });
  const teamIds = [...new Set(r.findings.map((x) => x.owner.teamId))];
  const sel = props.selected;
  const picked = sel ? ids.filter((id) => sel.has(id)).length : 0;
  const box = sel
    ? (h('input', {
        type: 'checkbox',
        class: 'row-select',
        // Stable id: the report re-renders on every toggle and puts focus back here.
        id: `select-${f.id.replace(/\s/g, '_')}`,
        'aria-label': `Select ${label}`,
        checked: picked === ids.length,
        onchange: (e: Event) => props.onSelect?.(ids, (e.target as HTMLInputElement).checked),
      }) as HTMLInputElement)
    : null;
  if (box && picked > 0 && picked < ids.length) box.indeterminate = true;
  return h(
    'tr',
    { 'data-finding-id': f.id, 'data-row-key': r.key, class: f.suppression ? 'is-suppressed' : null },
    box ? h('td', { class: 'select-cell' }, box) : null,
    h(
      'th',
      { scope: 'row' },
      h('a', { href: `/findings/${encodeURIComponent(f.id)}`, target: '_blank', rel: 'noopener', title: 'Opens in a new tab' }, f.advisoryId),
      isKev(f) ? h('span', { class: 'badge kev', title: 'On the CISA Known Exploited Vulnerabilities list' }, 'KEV') : null,
      props.scans ? noveltyMark({ createdAt: r.createdAt, targetRef: f.targetRef }, props.scans) : null,
    ),
    h('td', { class: 'pkg-cell' }, packageLabel(f.asset.name, f.asset.version), filesNote(r.files)),
    h('td', null, f.targetRef),
    showTeams(props.teams)
      ? h(
          'td',
          null,
          teamIds.map((t) => teamName(props.teams, t)).join(', '),
          isOwnershipGap(f) ? h('span', { class: 'badge gap', title: 'Routed to the default team: no ownership rule matched' }, 'default') : null,
          assigned ? h('span', { class: 'muted' }, ` → ${teamName(props.teams, assigned)}`) : null,
        )
      : null,
    statusCell(r, ai),
    h('td', { class: 'num' }, h('span', { class: `tier tier-${f.priority.tier}` }, TIER_LABEL[f.priority.tier]), ' ', h('span', { class: 'score' }, String(f.priority.score))),
    h('td', null, f.fix ? h('span', { class: 'mono nowrap' }, `→ ${f.fix.targetVersion}`) : h('span', { class: 'muted' }, 'none yet')),
    h('td', { class: 'assigned-cell' }, assignedTo ? h('span', { class: 'badge assigned' }, assignedTo) : h('span', { class: 'muted' }, 'Nobody')),
    dateCell(r.createdAt),
    dateCell(r.updatedAt),
    props.onAct || props.onAssign
      ? h(
          'td',
          { class: 'action-cell' },
          props.onAct ? h('button', { type: 'button', class: 'button small row-action', 'aria-haspopup': 'dialog', 'aria-label': `Manage ${label}`, onclick: (e: Event) => props.onAct?.(r.findings, e.currentTarget as HTMLElement) }, 'Manage') : null,
          props.onAssign ? h('button', { type: 'button', class: 'button small subtle row-assign', 'aria-haspopup': 'dialog', 'aria-label': `Assign ${label}`, onclick: (e: Event) => props.onAssign?.(r.findings, e.currentTarget as HTMLElement) }, 'Assign') : null,
        )
      : null,
  );
}

export function renderFindingsTable(props: FindingsTableProps): HTMLElement {
  // One row per advisory + package version + repository; its files are listed under "in N files".
  const rows = groupRows(props.findings);
  const status = props.loading
    ? 'Loading findings…'
    : rows.length === 0
      ? (props.emptyText ?? 'No findings match these filters.')
      : `Showing ${rows.length} finding${rows.length === 1 ? '' : 's'}.`;
  const sel = props.selected;
  const allIds = rows.flatMap((r) => r.findings.map((f) => f.id));
  const allSelected = !!sel && allIds.length > 0 && allIds.every((id) => sel.has(id));
  const selectAll = sel
    ? h('input', {
        type: 'checkbox',
        id: 'select-all',
        'aria-label': 'Select all findings shown',
        checked: allSelected,
        onchange: (e: Event) => props.onSelect?.(allIds, (e.target as HTMLInputElement).checked),
      })
    : null;
  if (selectAll && !allSelected && allIds.some((id) => sel!.has(id))) (selectAll as HTMLInputElement).indeterminate = true;
  const cols = ['Advisory', 'Package', 'Repo', ...(showTeams(props.teams) ? ['Team'] : []), 'Status', 'Priority', 'Fix', 'Assigned', 'Added', 'Updated'];
  const titles: Record<string, string> = { Added: 'First seen', Updated: 'Last seen or changed' };
  return h(
    'div',
    { class: 'findings' },
    props.showFilters === false ? null : renderFilters(props),
    h('p', { class: 'status', role: 'status', 'aria-live': 'polite' }, status),
    rows.length
      ? h(
          'div',
          { class: 'table-wrap', tabindex: '0', role: 'region', 'aria-label': props.caption ?? 'Findings' },
          h(
            'table',
            { class: 'findings-table' },
            h('caption', { class: 'visually-hidden' }, `${props.caption ?? 'Findings'}, known-exploited first, then by priority`),
            h(
              'thead',
              null,
              h(
                'tr',
                null,
                sel ? h('th', { scope: 'col', class: 'select-cell' }, selectAll) : null,
                cols.map((c) => h('th', { scope: 'col', class: c === 'Priority' ? 'num' : null, title: titles[c] ?? null }, c)),
                props.onAct || props.onAssign ? h('th', { scope: 'col', class: 'action-cell' }, h('span', { class: 'visually-hidden' }, 'Actions')) : null,
              ),
            ),
            h('tbody', null, rows.map((r) => rowEl(r, props))),
          ),
        )
      : null,
  );
}
