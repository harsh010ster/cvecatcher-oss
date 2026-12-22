/**
 * /reports/audit?repo=<targetId>: the audit export (report sample 8). A formal, printable assessment of the workspace
 * or one repository with ALL findings (open, fixed, not affected, snoozed): scope, limitations, method and data
 * sources, results, every finding, recommendations, definitions. "Save as PDF" prints it (print CSS drops the app
 * chrome); "Download JSON" / "Download CSV" save the same rows (GET /v1/reports/export, audited by the api).
 */
import { type AuditExport, type AuditRow, type ReportSummary } from '../../api/types.js';
import { EXPORT_COLUMNS, PRIORITY_TIERS } from '../../api/types.js';
import { fill, h } from '../dom.js';
import { packageLabel } from '../components/findingsTable.js';
import { STATE_LABEL, SUPPRESSION_KIND_LABEL, TIER_LABEL, formatDate, isActionable, percent, plural } from '../model.js';
import { errorPage, loading, type AppContext } from '../ui.js';
import { buildActionCards, cardFindingOf, cardTextLines, type ActionCard } from '../report/actions.js';
import { exploitationOf, loadAllFindings } from './repoReport.js';
import { reportsPath } from './reports.js';
import type { FindingState, PriorityTier } from '@cvecatcher/contracts';

/** RFC 4180 CSV; cells a spreadsheet would run as a formula (= + - @, tab, CR) get a leading '. Same as the api. */
export function auditCsv(rows: readonly AuditRow[]): string {
  const cell = (v: string | number | boolean | null) => {
    let s = v === null ? '' : String(v);
    if (typeof v === 'string' && /^[=+\-@\t\r]/.test(s)) s = `'${s}`;
    return /[",\r\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
  };
  return [EXPORT_COLUMNS.join(','), ...rows.map((r) => EXPORT_COLUMNS.map((c) => cell(r[c])).join(','))].join('\r\n') + '\r\n';
}

/** File name: cvecatcher-audit-<repo or workspace>-<date>.<ext> */
export function auditFileName(x: Pick<AuditExport, 'scope' | 'generatedAt'>, ext: 'json' | 'csv'): string {
  const who = x.scope.kind === 'repo' ? x.scope.ref.replace(/[^A-Za-z0-9._-]+/g, '-') : 'workspace';
  return `cvecatcher-audit-${who}-${x.generatedAt.slice(0, 10)}.${ext}`;
}

/** A short, stable reference for the document: VC- and 6 hex digits of a hash of scope and date. */
export function auditRef(x: Pick<AuditExport, 'scope' | 'generatedAt'>, tenantId: string): string {
  const seed = `${tenantId}|${x.scope.kind === 'repo' ? x.scope.targetId : '*'}|${x.generatedAt.slice(0, 10)}`;
  let hash = 0x811c9dc5;
  for (let i = 0; i < seed.length; i++) hash = Math.imul(hash ^ seed.charCodeAt(i), 0x01000193) >>> 0;
  return `VC-${hash.toString(16).toUpperCase().padStart(8, '0').slice(0, 6)}`;
}

export interface Downloader {
  (name: string, type: string, content: string | Uint8Array): void;
}

/** Saves a file via a same-origin blob URL (allowed by the CSP: no inline script, no data: navigation). */
export const browserDownload: Downloader = (name, type, content) => {
  const url = URL.createObjectURL(new Blob([content as BlobPart], { type }));
  const a = h('a', { href: url, download: name, hidden: true });
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 0);
};

const DEFINITIONS: [string, string][] = [
  ['Priority', 'combines severity (CVSS), active exploitation (CISA KEV), exploit likelihood (EPSS), whether the service is internet-facing and its environment. Critical, high, medium, low.'],
  ['Exploited (KEV)', 'the vulnerability is on the CISA Known Exploited Vulnerabilities list: attackers are using it now.'],
  ['EPSS', 'the estimated chance the vulnerability is exploited in the next 30 days.'],
  ['Due date', 'when a finding should be fixed, counted from when it was first seen: exploited 2 days, critical 7, high 30, medium 90, low none.'],
  ['Coverage', 'the share of components vulnerabilities could be looked up for (known package type with an exact version).'],
  ['Gap', 'a part of the project that was not read or not checked. It may contain vulnerabilities this report does not show.'],
  ['Fix', 'the smallest upgrade that removes the vulnerability: patch, minor or major.'],
];

const isOpenRow = (r: AuditRow) => r.state !== 'FIXED' && r.state !== 'NOT_AFFECTED';

function stateText(r: AuditRow): string {
  const st = STATE_LABEL[r.state as FindingState] ?? String(r.state);
  return r.suppression ? `${st} (${SUPPRESSION_KIND_LABEL[r.suppression as keyof typeof SUPPRESSION_KIND_LABEL] ?? r.suppression})` : st;
}

export function renderAuditDocument(x: AuditExport, s: ReportSummary | undefined, ctx: Pick<AppContext, 'session' | 'entitled'>): HTMLElement {
  const rows = [...x.rows].sort((a, b) => Number(isOpenRow(b)) - Number(isOpenRow(a)) || PRIORITY_TIERS.indexOf(a.priority as PriorityTier) - PRIORITY_TIERS.indexOf(b.priority as PriorityTier) || Number(b.overdueDays) - Number(a.overdueDays) || String(a.findingId).localeCompare(String(b.findingId)));
  const open = rows.filter((r) => isOpenRow(r) && !r.suppression);
  const scopeName = x.scope.kind === 'repo' ? x.scope.ref : `${ctx.session.tenantName || 'workspace'} (all repositories)`;
  const count = (t: PriorityTier) => open.filter((r) => r.priority === t).length;
  const exploited = open.filter((r) => r.exploited === true).length;
  const withFix = ctx.entitled.has('watch') ? String(open.filter((r) => r.fixVersion).length) : '–';
  const overdue = open.filter((r) => Number(r.overdueDays) > 0).length;
  const gaps = s?.gaps ?? [];
  const bad = exploited > 0 || count('critical') > 0;
  const lastScan = s?.repos.map((r) => r.lastScanAt).filter((v): v is string => !!v).sort().at(-1);
  const result = open.length
    ? `${plural(open.length, 'open finding', 'open findings')}${exploited ? `, ${exploited} known to be exploited` : ''}${overdue ? `, ${overdue} overdue` : ''}. ${plural(gaps.length, 'area', 'areas')} outside the assessment.`
    : `No open vulnerabilities in the assessed components. ${plural(gaps.length, 'area', 'areas')} outside the assessment.`;
  return h(
    'article',
    { class: 'audit-doc', 'aria-labelledby': 'audit-title' },
    h(
      'header',
      { class: 'audit-lh' },
      h('div', null, h('b', { class: 'audit-logo' }, 'cvecatcher'), h('span', { class: 'small' }, 'Dependency vulnerability assessment')),
      h('table', { class: 'audit-ref' }, h('tbody', null, h('tr', null, h('th', { scope: 'row' }, 'Ref.'), h('td', null, auditRef(x, ctx.session.tenantId))), h('tr', null, h('th', { scope: 'row' }, 'Date'), h('td', null, formatDate(x.generatedAt))))),
    ),
    h('h1', { id: 'audit-title', class: 'audit-title' }, `Assessment of ${scopeName}`),
    h('p', { class: `audit-result ${bad ? 'bad' : ''}` }, h('b', null, 'Result: '), result),
    h('h2', null, '1. Scope'),
    h(
      'table',
      { class: 'audit-t' },
      h(
        'tbody',
        null,
        h('tr', null, h('th', { scope: 'row' }, x.scope.kind === 'repo' ? 'Repository' : 'Repositories'), h('td', null, x.scope.kind === 'repo' ? x.scope.ref : (s?.repos.map((r) => r.ref).join(', ') || 'none'))),
        h('tr', null, h('th', { scope: 'row' }, 'Last scan'), h('td', null, lastScan ? formatDate(lastScan) : 'not recorded')),
        h('tr', null, h('th', { scope: 'row' }, 'Components'), h('td', null, s?.coverage ? `${s.coverage.checked.toLocaleString('en')} of ${s.coverage.total.toLocaleString('en')} checked (${percent(s.coverage.ratio)})${s.coverage.byEcosystem.length ? ` · ${s.coverage.byEcosystem.map((e) => `${e.key} ${e.checked}/${e.total}`).join(' · ')}` : ''}` : 'not available')),
        h('tr', null, h('th', { scope: 'row' }, 'Findings listed'), h('td', null, `${rows.length} (open, fixed, not affected, snoozed and accepted)`)),
      ),
    ),
    h('h2', null, '2. Limitations'),
    h('p', null, 'No finding does not mean safe: cvecatcher could not see or check the parts listed here, so they may contain vulnerabilities this report does not show.', gaps.length ? ' The following were outside the assessment:' : ''),
    gaps.length
      ? h('ol', { class: 'audit-ol' }, gaps.map((g) => h('li', null, `${g.ref}: ${plural(g.components, 'component', 'components')} not checked (${g.kind.replace(/[_-]/g, ' ')}${g.basename ? ` in ${g.basename}` : ''}${g.ecosystem ? `, ${g.ecosystem}` : ''}).`)))
      : h('p', null, s?.coverage ? 'No gaps were recorded in the last scan.' : 'Coverage data was not available for this assessment.'),
    h('h2', null, '3. Method and data sources'),
    h('p', null, 'Components were inventoried from dependency files (manifests, lockfiles and build files) and matched against public advisory data, then prioritised by severity, known exploitation and exploit likelihood. Urgency and due dates were computed on the date of this document.'),
    s?.freshness.length
      ? h('table', { class: 'audit-t' }, h('thead', null, h('tr', null, h('th', { scope: 'col' }, 'Source'), h('th', { scope: 'col' }, 'Retrieved'), h('th', { scope: 'col' }, 'Age'))), h('tbody', null, s.freshness.map((f) => h('tr', null, h('td', null, f.source), h('td', null, formatDate(f.fetchedAt)), h('td', null, `${f.ageHours} h${f.stale ? ' (stale)' : ''}`)))))
      : null,
    h('h2', null, '4. Results'),
    h(
      'table',
      { class: 'audit-t audit-sum' },
      h('thead', null, h('tr', null, [...PRIORITY_TIERS.map((t) => TIER_LABEL[t]), 'Exploited', 'Overdue', 'Fix available'].map((c) => h('th', { scope: 'col' }, c)))),
      h('tbody', null, h('tr', null, [...PRIORITY_TIERS.map((t) => String(count(t))), String(exploited), String(overdue), withFix].map((c) => h('td', null, c)))),
    ),
    h('h2', null, '5. All findings'),
    rows.length
      ? h(
          'div',
          { class: 'table-wrap audit-scroll', tabindex: '0', role: 'region', 'aria-label': 'All findings' },
          h(
            'table',
            { class: 'audit-t audit-findings' },
            h('caption', { class: 'visually-hidden' }, 'All findings, open first, then by priority'),
            h('thead', null, h('tr', null, ['Advisory', 'Package', 'Repository', 'Priority', 'State', 'First seen', 'Fixed', 'Due'].map((c) => h('th', { scope: 'col' }, c)))),
            h(
              'tbody',
              null,
              rows.map((r) =>
                h(
                  'tr',
                  { 'data-finding-id': String(r.findingId), class: Number(r.overdueDays) > 0 ? 'overdue' : null },
                  h('th', { scope: 'row' }, String(r.advisoryId), r.exploited === true ? h('span', { class: 'kevb small-kev' }, 'KEV') : null),
                  h('td', null, packageLabel(String(r.package), String(r.version)), r.fixVersion ? h('span', { class: 'mono nowrap' }, ` → ${r.fixVersion}`) : ''),
                  h('td', null, String(r.repository)),
                  h('td', null, TIER_LABEL[r.priority as PriorityTier] ?? String(r.priority)),
                  h('td', null, stateText(r)),
                  h('td', null, formatDate(r.firstSeenAt as string)),
                  h('td', null, r.fixedAt ? formatDate(r.fixedAt as string) : '—'),
                  h('td', null, Number(r.overdueDays) > 0 ? `Overdue by ${r.overdueDays} d` : r.dueAt ? formatDate(r.dueAt as string) : '—'),
                ),
              ),
            ),
          ),
        )
      : h('p', null, 'No findings were recorded.'),
    h('h2', null, '6. Recommendations'),
    s && (s.topUpgrades.length || s.fixFirst.length)
      ? h(
          'ol',
          { class: 'audit-ol' },
          s.topUpgrades.length
            ? s.topUpgrades.map((u) => h('li', null, `Upgrade ${u.packageName} ${u.from.join(', ')} to ${u.to} (${u.bump}); fixes ${plural(u.fixes, 'finding', 'findings')}${u.kev ? ', one of them exploited' : ''}.`))
            : s.fixFirst.slice(0, 5).map((f) => h('li', null, `Fix ${f.advisoryId} in ${f.packageName}@${f.version} (${f.targetRef})${f.urgency.overdueDays ? `, overdue by ${f.urgency.overdueDays} days` : ''}.`)),
          gaps.length ? h('li', null, 'Close the gaps listed under Limitations so the next assessment can check them.') : null,
        )
      : h('p', null, gaps.length ? 'Close the gaps listed under Limitations so the next assessment can check them.' : 'No action needed for known vulnerabilities.'),
    h('h2', null, '7. Definitions'),
    h('dl', { class: 'audit-dl' }, DEFINITIONS.map(([t, d]) => [h('dt', null, t), h('dd', null, d)])),
    h('footer', { class: 'audit-foot' }, h('span', null, `Generated ${formatDate(x.generatedAt)} for ${ctx.session.tenantName || 'this workspace'}. Workspace-internal.`), h('span', null, auditRef(x, ctx.session.tenantId))),
  );
}

export async function showAudit(ctx: AppContext, el: HTMLElement, repo?: string, download: Downloader = browserDownload): Promise<void> {
  fill(el, loading('Preparing the audit export…'));
  let x: AuditExport;
  let s: ReportSummary | undefined;
  let cards: ActionCard[] = [];
  try {
    const [ex, sum] = await Promise.all([ctx.api.getAuditExport(repo), ctx.api.getReportSummary(repo).catch(() => undefined)]);
    x = ex;
    s = sum;
    // The action cards as text (design section 5); optional, the export stands without them.
    const ref = sum?.scope.kind === 'repo' ? sum.scope.ref : undefined;
    if (!repo || ref) {
      const found = await loadAllFindings(ctx, ref).catch(() => undefined);
      if (found && sum) {
        const exp = exploitationOf(sum);
        cards = buildActionCards(found.items.filter((f) => isActionable(f)).map((f) => cardFindingOf(f, exp.get(f.advisoryId)?.kev)));
      }
    }
  } catch (e) {
    if (!ctx.alive()) return;
    fill(el, h('p', null, h('a', { href: reportsPath(repo) }, '← Back to reports')), errorPage('Could not prepare the audit export', e));
    return;
  }
  if (!ctx.alive()) return;
  const print = h('button', { type: 'button', class: 'button primary' }, 'Save as PDF');
  print.addEventListener('click', () => window.print());
  const json = h('button', { type: 'button', class: 'button' }, 'Download JSON');
  json.addEventListener('click', () => {
    download(auditFileName(x, 'json'), 'application/json', JSON.stringify({ generatedAt: x.generatedAt, scope: x.scope, columns: EXPORT_COLUMNS, rows: x.rows }, null, 2));
    ctx.announce('Downloaded the JSON export.');
  });
  const csv = h('button', { type: 'button', class: 'button' }, 'Download CSV');
  csv.addEventListener('click', () => {
    download(auditFileName(x, 'csv'), 'text/csv', auditCsv(x.rows));
    ctx.announce('Downloaded the CSV export.');
  });
  fill(
    el,
    h('div', { class: 'audit-tools no-print' }, h('a', { href: reportsPath(repo) }, '← Back to reports'), h('div', { class: 'audit-buttons', role: 'group', 'aria-label': 'Export' }, print, json, csv), h('p', { class: 'small muted' }, 'Save as PDF uses your browser’s print dialog; the page prints without the app around it.')),
    h('div', { class: 'audit-paper' }, renderAuditDocument(x, s, ctx), cards.length ? auditActions(cards, !repo) : null),
  );
}

/** What to do, as plain text cards (same wording and order as the report). */
export function auditActions(cards: readonly ActionCard[], withRepo: boolean): HTMLElement {
  return h(
    'section',
    { class: 'audit-actions', 'aria-labelledby': 'audit-actions-title' },
    h('h2', { id: 'audit-actions-title' }, 'What to do'),
    h('pre', { class: 'audit-cards', tabindex: '0', 'aria-label': 'Audit cards as text' }, cards.map((c) => cardTextLines(c, withRepo).join('\n')).join('\n\n')),
  );
}
