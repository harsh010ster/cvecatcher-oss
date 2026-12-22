/**
 * "Findings is the working list; everything else is information. Just show what we found."
 *
 *   /reports?repo=<targetId>   the saved report of every scan, newest first: repository, date, found N, M open
 *   /reports/<id>              one report, plain: header (repository, date, revision), one summary sentence, counts,
 *                              the findings as they were at that scan, "Not checked" grouped by kind, Download PDF
 *                              (the browser's print dialog; the print stylesheet drops the app around the page)
 *
 * No ranking, no "fix first", no checklist. Data: GET /v1/reports/scans, /v1/reports/scans/:id, /v1/repos (filter).
 */
import type { PriorityTier } from '@cvecatcher/contracts';
import { PRIORITY_TIERS, type FixFilter, type Repo, type ScanReport, type ScanReportCounts, type ScanReportHead, type ScanReportRow, type ScanReportStatus } from '../../api/types.js';
import { filterSelect } from '../components/findingsTable.js';
import { fill, h } from '../dom.js';
import { TIER_LABEL, formatDate, percent, plural } from '../model.js';
import { hhmm } from '../report/checks.js';
import { errorPage, loading, pageHeader, select, type AppContext } from '../ui.js';
import { findingsForRepo } from './findings.js';
import { auditExportLink } from './reports.js';

export const scanReportsPath = (repo?: string): string => (repo ? `/reports?repo=${encodeURIComponent(repo)}` : '/reports');
export const scanReportPath = (id: string): string => `/reports/${encodeURIComponent(id)}`;

export const STATUS_LABEL: Record<ScanReportStatus, string> = {
  open: 'Open',
  snoozed: 'Snoozed',
  accepted: 'Risk accepted',
  'not-affected': 'Not affected',
  fixed: 'Fixed',
};

/** Plain names for the kinds of coverage gaps (contracts CoverageGap['kind']). */
const GAP_LABEL: Record<string, string> = {
  'unread-manifest': 'Dependency files we could not read',
  'unsupported-ecosystem': 'Package types we have no advisory data for',
  'parse-error': 'Files we could not parse',
  'unresolved-version': 'Packages without an exact version',
  'resolution-failed': 'Builds we could not resolve',
  'no-version-scheme': 'Package types whose versions we cannot compare',
  'uncertain-match': 'Matches we could not confirm exactly',
  'advisory-source-unavailable': 'Advisory data that was not available',
  'not-inventoried': 'Build types we do not read',
};
export const gapLabel = (kind: string): string => GAP_LABEL[kind.replace(/_/g, '-')] ?? kind.replace(/[_-]/g, ' ').replace(/^./, (c) => c.toUpperCase());

/** "4 Dec 2026 06:10 UTC" */
export const scanTime = (iso: string): string => `${formatDate(iso)} ${hhmm(iso)} UTC`;

/** "found 12, 8 open" */
export const foundLine = (c: Pick<ScanReportCounts, 'found' | 'open'>): string => (c.found ? `found ${c.found}, ${c.open} open` : 'found nothing');

/** The coverage line: "We checked 96 of 120 components (80%)." */
export function coverageLine(r: Pick<ScanReportHead, 'coverage'>): string {
  const c = r.coverage;
  if (!c) return 'This scan recorded no coverage.';
  if (!c.total) return 'We found no components to check.';
  return `We checked ${c.checked.toLocaleString('en')} of ${c.total.toLocaleString('en')} components (${percent(c.checked / c.total)}).`;
}

/** One summary sentence, no advice. */
export function summarySentence(r: ScanReportHead): string {
  const c = r.counts;
  const notChecked = c.notChecked ? ` ${plural(c.notChecked, 'component', 'components')} could not be checked.` : '';
  if (!c.found) {
    const checked = r.coverage?.checked;
    return `We found no known vulnerabilities${checked ? ` in the ${plural(checked, 'component', 'components')} we checked` : ''}.${notChecked}`;
  }
  const parts = [`${c.open} open`, c.notAffected ? `${c.notAffected} not affected` : '', c.snoozed ? `${c.snoozed} snoozed` : '', c.accepted ? `${c.accepted} with the risk accepted` : '', c.fixed ? `${c.fixed} fixed` : ''].filter(Boolean);
  return `We found ${plural(c.found, 'finding', 'findings')} in ${r.targetRef}: ${parts.join(', ')}.${notChecked}`;
}

function countsTable(c: ScanReportCounts): HTMLElement {
  const cells: [string, number][] = [['Found', c.found], ['Open', c.open], ['Not affected', c.notAffected], ['Snoozed', c.snoozed], ['Risk accepted', c.accepted], ['Fixed', c.fixed]];
  return h(
    'table',
    { class: 'audit-t audit-sum scan-report-counts' },
    h('caption', { class: 'visually-hidden' }, 'Counts'),
    h('thead', null, h('tr', null, cells.map(([t]) => h('th', { scope: 'col' }, t)))),
    h('tbody', null, h('tr', null, cells.map(([, n]) => h('td', null, String(n))))),
  );
}

function openByTier(c: ScanReportCounts): HTMLElement | null {
  if (!c.open) return null;
  const parts = (['critical', 'high', 'medium', 'low'] as const).filter((t) => c.openByTier[t]).map((t) => `${c.openByTier[t]} ${TIER_LABEL[t].toLowerCase()}`);
  return h('p', null, `Open by priority: ${parts.join(', ')}${c.exploitedOpen ? `; ${c.exploitedOpen} known exploited` : ''}.`);
}

/** Dropdown filters above a report's findings table (as on the Findings page). */
export interface ScanReportFilters {
  priority?: PriorityTier;
  status?: ScanReportStatus;
  fix?: FixFilter;
}

export function filterScanRows(rows: readonly ScanReportRow[], f: ScanReportFilters): ScanReportRow[] {
  return rows.filter((x) => (!f.priority || x.tier === f.priority) && (!f.status || x.status === f.status) && (!f.fix || (f.fix === 'yes' ? !!x.fixVersion : !x.fixVersion)));
}

const hasScanFilters = (f: ScanReportFilters): boolean => !!(f.priority || f.status || f.fix);

/** The filter form (not printed); `onChange` gets the whole new filter set. */
export function renderScanReportFilters(r: ScanReport, f: ScanReportFilters, onChange: (next: ScanReportFilters) => void): HTMLElement {
  const set = (k: keyof ScanReportFilters, v: string) => {
    const next: Record<string, string> = { ...f };
    if (v) next[k] = v;
    else delete next[k];
    onChange(next as ScanReportFilters);
  };
  const statuses = (Object.keys(STATUS_LABEL) as ScanReportStatus[]).filter((st) => r.findings.some((x) => x.status === st) || f.status === st);
  return h(
    'form',
    { class: 'filters no-print', role: 'search', 'aria-label': 'Filter the findings of this report', onsubmit: (e: Event) => e.preventDefault() },
    filterSelect('priority', 'Priority', f.priority, PRIORITY_TIERS.map((t) => [t, TIER_LABEL[t]] as const), (v) => set('priority', v)),
    filterSelect('status', 'Status', f.status, statuses.map((st) => [st, STATUS_LABEL[st]] as const), (v) => set('status', v)),
    filterSelect('fix', 'Fix available', f.fix, [['yes', 'Yes'], ['no', 'No fix yet']], (v) => set('fix', v)),
    hasScanFilters(f) ? h('button', { type: 'button', class: 'button subtle', onclick: () => onChange({}) }, 'Clear filters') : null,
  );
}

/**
 * One clean table, readable with 100+ rows: Advisory, Package, Version (never breaks), Priority,
 * Status, Fix, Files (one per line). The same table prints.
 */
function findingsTable(r: ScanReport, filters: ScanReportFilters = {}): HTMLElement {
  if (!r.findings.length) return h('p', null, 'No findings in this scan.');
  const rows = filterScanRows(r.findings, filters);
  const shown = hasScanFilters(filters) ? h('p', { class: 'small scan-report-shown', role: 'status' }, `Showing ${rows.length} of ${plural(r.findings.length, 'finding', 'findings')} (filtered).`) : null;
  if (!rows.length) return h('div', null, shown, h('p', null, 'No findings match these filters.'));
  return h(
    'div',
    null,
    shown,
    h(
      'div',
      { class: 'table-wrap audit-scroll', tabindex: '0', role: 'region', 'aria-label': 'Findings in this scan' },
      h(
        'table',
        { class: 'audit-t audit-findings scan-report-findings' },
        h('caption', { class: 'visually-hidden' }, 'Findings in this scan, as they were then'),
        h('thead', null, h('tr', null, ['Advisory', 'Package', 'Version', 'Priority', 'Status', 'Fix', 'Files'].map((t) => h('th', { scope: 'col' }, t)))),
        h(
          'tbody',
          null,
          rows.map((f) =>
            h(
              'tr',
              { 'data-status': f.status },
              h('th', { scope: 'row', class: 'nowrap' }, f.findingIds[0] ? h('a', { href: `/findings/${encodeURIComponent(f.findingIds[0])}`, target: '_blank', rel: 'noopener', title: 'Opens in a new tab' }, f.advisoryId) : f.advisoryId, f.exploited ? h('span', { class: 'kevb small-kev' }, 'KEV') : null),
              h('td', { class: 'mono pkg-name' }, f.packageName),
              h('td', { class: 'mono nowrap' }, f.version),
              h('td', { class: 'nowrap' }, TIER_LABEL[f.tier]),
              h('td', { class: 'nowrap' }, STATUS_LABEL[f.status]),
              h('td', { class: 'mono nowrap' }, f.fixVersion ?? 'No fix yet'),
              h('td', { class: 'mono small' }, f.files.length ? h('ul', { class: 'cell-list' }, f.files.map((x) => h('li', null, x))) : '—'),
            ),
          ),
        ),
      ),
    ),
  );
}

function notChecked(r: ScanReport): HTMLElement {
  return h(
    'section',
    { class: 'scan-report-gaps', 'aria-labelledby': 'gaps-title' },
    h('h2', { id: 'gaps-title' }, 'Not checked'),
    r.gaps.length
      ? h(
          'ul',
          { class: 'audit-ol' },
          r.gaps.map((g) =>
            h(
              'li',
              null,
              h('strong', null, gapLabel(g.kind)),
              `: ${plural(g.components, 'component', 'components')}`,
              g.ecosystems.length ? ` (${g.ecosystems.join(', ')})` : '',
              g.files.length ? ` in ${g.files.join(', ')}` : '',
              '.',
            ),
          ),
        )
      : r.coverage
        ? h('p', null, 'Nothing was skipped: every component we found was checked against the advisory data.')
        : h('p', null, 'This scan recorded no coverage details.'),
    h('p', { class: 'small' }, 'No finding does not mean safe: we only see the components we could read and match.'),
  );
}

/** The printable report document (also used by tests). */
export function renderScanReport(r: ScanReport, filters: ScanReportFilters = {}): HTMLElement {
  return h(
    'article',
    { class: 'audit-doc scan-report', 'aria-labelledby': 'scan-report-title' },
    h(
      'div',
      { class: 'audit-lh' },
      h('div', null, h('b', { class: 'audit-logo' }, 'cvecatcher'), h('span', { class: 'small' }, 'Scan report')),
      h(
        'table',
        { class: 'audit-ref' },
        h(
          'tbody',
          null,
          h('tr', null, h('th', { scope: 'row' }, 'Scanned'), h('td', null, scanTime(r.scannedAt))),
          h('tr', null, h('th', { scope: 'row' }, 'Revision'), h('td', { class: 'mono' }, r.revision ? r.revision.slice(0, 12) : 'not known')),
        ),
      ),
    ),
    h('h1', { id: 'scan-report-title', class: 'audit-title' }, r.targetRef),
    h('p', { class: 'scan-report-summary' }, summarySentence(r)),
    h('p', null, coverageLine(r)),
    countsTable(r.counts),
    openByTier(r.counts),
    h('h2', null, 'Findings'),
    r.missing ? h('p', { class: 'small' }, `${plural(r.missing, 'finding was', 'findings were')} still being saved when this report was made and ${r.missing === 1 ? 'is' : 'are'} not listed.`) : null,
    findingsTable(r, filters),
    notChecked(r),
    h('footer', { class: 'audit-foot' }, h('span', null, `Scan of ${r.targetRef}, ${scanTime(r.scannedAt)}. Statuses as they were at that time.`), h('span', null, r.id)),
  );
}

/** The report with its filters above it: the filters redraw the report below them (focus stays on the dropdown). */
export function renderFilterableScanReport(r: ScanReport): HTMLElement[] {
  let filters: ScanReportFilters = {};
  const paper = h('div', { class: 'audit-paper' });
  const bar = h('div', { class: 'scan-report-filters' });
  const draw = () => {
    const active = document.activeElement instanceof HTMLElement && bar.contains(document.activeElement) ? document.activeElement.id : '';
    fill(bar, r.findings.length ? renderScanReportFilters(r, filters, (next) => ((filters = next), draw())) : null);
    fill(paper, renderScanReport(r, filters));
    if (active) document.getElementById(active)?.focus();
  };
  draw();
  return [bar, paper];
}

export async function showScanReport(ctx: AppContext, el: HTMLElement, id: string): Promise<void> {
  fill(el, pageHeader('Scan report'), loading('Loading the report…'));
  let r: ScanReport;
  try {
    r = await ctx.api.getScanReport(id);
  } catch (e) {
    if (ctx.alive()) fill(el, errorPage('Could not load this report', e));
    return;
  }
  if (!ctx.alive()) return;
  const print = h('button', { type: 'button', class: 'button primary' }, 'Download PDF');
  print.addEventListener('click', () => window.print());
  fill(
    el,
    h(
      'div',
      { class: 'audit-tools no-print' },
      h('a', { href: scanReportsPath(r.targetId) }, '← All reports for this repository'),
      h('div', { class: 'audit-buttons', role: 'group', 'aria-label': 'Report' }, print, h('a', { class: 'button', href: findingsForRepo(r.targetRef) }, 'Findings of this repository now')),
      h('p', { class: 'small muted' }, 'Download PDF opens your browser’s print dialog: choose “Save as PDF”.'),
    ),
    ...renderFilterableScanReport(r),
  );
}

/** One line of the list. */
export function reportListItem(r: ScanReportHead): HTMLElement {
  return h(
    'li',
    { class: 'scan-report-item', 'data-report-id': r.id },
    h('a', { href: scanReportPath(r.id) }, h('strong', null, r.targetRef)),
    h('span', { class: 'muted' }, ` · ${scanTime(r.scannedAt)} · ${foundLine(r.counts)}`),
  );
}

export async function showScanReports(ctx: AppContext, el: HTMLElement, repo?: string): Promise<void> {
  fill(el, pageHeader('Reports'), loading('Loading reports…'));
  const items: ScanReportHead[] = [];
  let next: string | null = null;
  let repos: Repo[] = [];
  try {
    const [page, list] = await Promise.all([ctx.api.listScanReports(repo ? { repo } : {}), ctx.api.listRepos().then((p) => p.items, () => [] as Repo[])]);
    items.push(...page.items);
    next = page.nextBefore;
    repos = list;
  } catch (e) {
    if (ctx.alive()) fill(el, errorPage('Could not load reports', e));
    return;
  }
  if (!ctx.alive()) return;
  const refs = new Map<string, string>([...repos.map((r) => [r.id, r.ref] as const), ...items.map((r) => [r.targetId, r.targetRef] as const)]);
  const options: [string, string][] = [['', 'All repositories'], ...[...refs].sort(([, a], [, b]) => (a < b ? -1 : a > b ? 1 : 0))];
  const picker = select('repo', options, repo ?? '');
  picker.id = 'reports-repo';
  picker.addEventListener('change', () => ctx.navigate(scanReportsPath(picker.value || undefined)));
  const list = h('ol', { class: 'scan-report-list' });
  const more = h('button', { type: 'button', class: 'button subtle' }, 'Show older reports');
  const draw = () => {
    fill(list, items.map(reportListItem));
    more.hidden = next === null;
  };
  more.addEventListener('click', async () => {
    if (!next) return;
    more.disabled = true;
    try {
      const page = await ctx.api.listScanReports({ ...(repo ? { repo } : {}), before: next });
      items.push(...page.items);
      next = page.nextBefore;
      draw();
    } catch {
      ctx.announce('Older reports could not be loaded. Try again.');
    } finally {
      more.disabled = false;
    }
  });
  draw();
  fill(
    el,
    pageHeader('Reports', 'Every scan of a repository saves a report: what we found then, and what we could not check.', auditExportLink(ctx, repo)),
    h('p', { class: 'filter-row' }, h('label', { for: 'reports-repo' }, 'Repository '), picker),
    items.length ? [list, more] : h('p', { class: 'empty' }, repo ? 'No report for this repository yet. One is saved when its next scan finishes.' : 'No reports yet. One is saved every time a scan of a repository finishes.'),
  );
}
