/**
 * `/findings`: every finding in one table (filters, bulk actions, a page per finding). The Report page is the
 * overview and links here; "Select them" on one of its upgrades opens this page with that upgrade's findings ticked
 * (`?upgrade=<ecosystem>|<package>|<version>`).
 *
 * This is THE working list. One row per advisory + package version + repository (the files it was
 * found in are listed under "in N files"); the numbers in the header count rows. "Download" saves exactly the rows the
 * filters show as a spreadsheet (GET /v1/reports/export?view=groups with the same filters).
 *
 * "Assign" (team or person) sits next to "Manage" on every row and in the bulk bar; the Assigned
 * column and filter show who has it. `/assigned` ("Assigned to me" in the menu) is this page with the filter set to
 * "Me and my teams"; `?assigned=` presets the filter too.
 */
import type { AssignedFilter, FindingItem, FindingsDownloadFilter, Member, Repo, ReportSummary } from '../../api/types.js';
import { assignablePeople, openAssignDialog } from '../components/assign.js';
import { applyFilters, renderFindingsTable, type FindingFilters, type Viewer } from '../components/findingsTable.js';
import { upgradeKey } from '../components/plan.js';
import { rankingNote } from '../components/ranking.js';
import { openTriageDialog, renderBulkBar } from '../components/triage.js';
import { fill, h } from '../dom.js';
import { countRows, isActionable, plural, upgradeGroups } from '../model.js';
import { scanIndex } from '../urgency.js';
import { busy, errorPage, errorSlot, loading, pageHeader, type AppContext } from '../ui.js';
import { browserDownload, type Downloader } from './audit.js';
import { loadAllFindings } from './report.js';

/** The page's filters as the Download sends them (the repo filter holds the repo ref). */
export function downloadFilter(f: FindingFilters): FindingsDownloadFilter {
  return {
    ...(f.priority ? { priority: f.priority } : {}),
    ...(f.repo ? { ref: f.repo } : {}),
    ...(f.team ? { team: f.team } : {}),
    ...(f.fix ? { fix: f.fix } : {}),
    ...(f.suppressed && f.suppressed !== 'hide' ? { suppressed: f.suppressed } : {}),
    ...(f.assigned ? { assigned: f.assigned } : {}),
  };
}

export const ASSIGNED_PATH = '/assigned';
const ASSIGNED_VALUE = /^(mine|me|none|team:.+|user:.+)$/;

export const FINDINGS_PATH = '/findings';
/** The Findings page with one upgrade's findings ticked. */
/** The Findings list filtered to one repository (its ref, owner/name). */
export const findingsForRepo = (ref: string): string => `${FINDINGS_PATH}?repo=${encodeURIComponent(ref)}`;
export const findingsForUpgrade = (u: { ecosystem: string; packageName: string; to: string }): string => `${FINDINGS_PATH}?upgrade=${encodeURIComponent(upgradeKey(u))}`;

export async function showFindings(ctx: AppContext, el: HTMLElement, query = '', download: Downloader = browserDownload, opts: { assignedToMe?: boolean } = {}): Promise<void> {
  const title = opts.assignedToMe ? 'Assigned to me' : 'Findings';
  fill(el, pageHeader(title), loading('Loading the findings…'));
  let findings: FindingItem[];
  let capped: boolean;
  let repos: Repo[] | undefined;
  let summary: ReportSummary | undefined;
  let members: Member[] = [];
  let teamMembers: Record<string, string[]> | null = null;
  try {
    const [all, r, s, m, tm] = await Promise.all([
      loadAllFindings(ctx),
      ctx.api.listRepos().then((p) => p.items, () => undefined),
      ctx.api.getReportSummary().catch(() => undefined),
      ctx.session.user ? ctx.api.listMembers(ctx.session.tenantId).catch(() => [] as Member[]) : Promise.resolve([] as Member[]),
      ctx.session.personRef ? ctx.api.listTeamMembers().catch(() => null) : Promise.resolve(null),
    ]);
    findings = all.findings;
    capped = all.capped;
    repos = r;
    summary = s;
    members = m;
    teamMembers = tm;
  } catch (e) {
    if (ctx.alive()) fill(el, errorPage('Could not load the findings', e));
    return;
  }
  if (!ctx.alive()) return;
  const people = new Map(assignablePeople(members).map((p) => [p.ref, p.name]));
  const me = ctx.session.personRef;
  const viewer: Viewer = me ? { me, myTeams: Object.entries(teamMembers ?? {}).filter(([, refs]) => refs.includes(me)).map(([t]) => t) } : {};
  const params = new URLSearchParams(query);
  const preset = opts.assignedToMe ? 'mine' : params.get('assigned');
  // The Overview and saved reports link here with ?repo=<owner/name> (the repository filter).
  const repoRef = params.get('repo');
  let filters: FindingFilters = {
    ...(preset && ASSIGNED_VALUE.test(preset) && (me || !/^(mine|me)$/.test(preset)) ? { assigned: preset as AssignedFilter } : {}),
    ...(repoRef ? { repo: repoRef } : {}),
  };
  const selected = new Set<string>();
  // "Select them" on the Report: tick the findings one upgrade removes.
  const wanted = new URLSearchParams(query).get('upgrade');
  const group = wanted ? upgradeGroups(findings).find((g) => upgradeKey({ ecosystem: g.ecosystem, packageName: g.packageName, to: g.to }) === wanted) : undefined;
  if (group && ctx.canAct) for (const f of group.findings) selected.add(f.id);

  const reload = async () => {
    try {
      const all = await loadAllFindings(ctx);
      findings = all.findings;
      capped = all.capped;
    } catch {
      ctx.announce('The findings could not be refreshed; reload the page.');
    }
    if (ctx.alive()) draw();
  };
  const onDone = () => {
    selected.clear();
    void reload();
  };
  // Download: kept across redraws so a failure message stays under the button.
  const downloadErr = errorSlot();
  const downloadBtn = h('button', { type: 'button', class: 'button', id: 'findings-download' }, 'Download');
  downloadBtn.addEventListener('click', () => {
    downloadErr.clear();
    void busy(downloadBtn, 'Preparing…', async () => {
      try {
        const f = await ctx.api.downloadExport({ kind: 'findings', filter: downloadFilter(filters) });
        download(f.name, f.type, f.data);
        ctx.announce('Downloaded the findings shown as a spreadsheet.');
      } catch (e) {
        downloadErr.show(e);
      }
    });
  });
  const draw = () => {
    if (!ctx.alive()) return;
    const active = document.activeElement instanceof HTMLElement && el.contains(document.activeElement) ? document.activeElement.id : '';
    const shown = applyFilters(findings, filters, viewer);
    // Selection only ever holds findings that are visible, so bulk actions never touch hidden rows.
    for (const id of [...selected]) if (!shown.some((f) => f.id === id)) selected.delete(id);
    // Counts are rows (advisory + package version + repo), like the table.
    const open = countRows(findings.filter(isActionable));
    const total = countRows(findings);
    const repoRefs = [...new Set([...(repos ?? []).map((r) => r.ref), ...findings.map((f) => f.targetRef)])].sort();
    const scans = summary ? scanIndex(summary.repos) : undefined;
    fill(
      el,
      pageHeader(
        title,
        opts.assignedToMe
          ? 'Findings assigned to you or to a team you are in. Decide on them with Manage: not affected, snooze or accept the risk.'
          : findings.length ? `${plural(open, 'open problem', 'open problems')}, ${total} in total with the fixed, snoozed and accepted ones.` : undefined,
        [findings.length ? h('span', { title: 'A spreadsheet (CSV) of the findings these filters show' }, downloadBtn) : null, h('a', { class: 'button subtle', href: '/' }, 'Back to the overview')],
      ),
      downloadErr.el,
      rankingNote(summary?.duePolicy),
      capped ? h('p', { class: 'note' }, `Showing the first ${findings.length} findings. Use the filters to narrow down.`) : null,
      group && selected.size ? h('p', { class: 'note', role: 'status' }, `Ticked: the ${plural(countRows(group.findings), 'finding', 'findings')} that upgrading ${group.packageName} to ${group.to} removes.`) : null,
      h(
        'section',
        { class: 'all-findings', 'aria-labelledby': 'findings-title' },
        h('h2', { id: 'findings-title', class: 'visually-hidden' }, 'All findings'),
        ctx.canAct
          ? renderBulkBar({
              ctx,
              selected: findings.filter((f) => selected.has(f.id)),
              onClear: () => (selected.clear(), draw()),
              onDone,
              onAssign: (trigger) => openAssignDialog({ ctx, findings: findings.filter((f) => selected.has(f.id)), members, trigger, onDone }),
            })
          : null,
        renderFindingsTable({
          findings: shown,
          teams: ctx.teams,
          people,
          viewer,
          repos: repoRefs,
          filters,
          entitled: ctx.entitled,
          ...(scans ? { scans } : {}),
          caption: 'All findings',
          emptyText: filters.assigned === 'mine' ? 'Nothing is assigned to you or your teams.' : findings.length ? 'No findings match these filters.' : 'No findings yet. They appear here when a scan finishes.',
          onFilterChange: (next) => {
            filters = next;
            draw();
          },
          ...(ctx.canAct
            ? {
                selected,
                onSelect: (ids: readonly string[], on: boolean) => {
                  for (const id of ids) {
                    if (on) selected.add(id);
                    else selected.delete(id);
                  }
                  draw();
                },
                // The row's action acts on every finding of the row (all its files).
                onAct: (row: readonly FindingItem[], trigger: HTMLElement) => openTriageDialog({ ctx, findings: row, trigger, onDone }),
                onAssign: (row: readonly FindingItem[], trigger: HTMLElement) => openAssignDialog({ ctx, findings: row, members, trigger, onDone }),
              }
            : {}),
        }),
      ),
    );
    if (active) document.getElementById(active)?.focus();
  };
  draw();
  if (selected.size) el.querySelector<HTMLElement>('.bulk-bar button')?.focus();
}
