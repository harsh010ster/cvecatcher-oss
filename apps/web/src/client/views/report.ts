/**
 * The Overview (home page). "Findings is the working list; everything else is information. Just show
 * what we found." No ranking, no "fix first", no to-do list:
 *   1. what we found across the workspace: counts, as the Findings list counts them (one row per advisory + package
 *      version + repository);
 *   2. the latest saved report of each repository, with links (all reports on /reports);
 *   3. a link to the Findings list.
 */
import type { FindingItem, Repo, ScanReportHead } from '../../api/types.js';
import { PRIORITY_TIERS } from '../../api/types.js';
import { emptyArt, fill, h } from '../dom.js';
import { hostEnabled } from '../flags.js';
import { PROVIDER_LABEL, TIER_LABEL, isActionable, isKev, isOpen, plural, rowLeads } from '../model.js';
import { errorPage, loading, pageHeader, type AppContext } from '../ui.js';
import { FINDINGS_PATH } from './findings.js';
import { reportListItem, scanReportsPath } from './scanReports.js';

const PAGE = 200;
const MAX_PAGES = 10;

interface OverviewData {
  findings: FindingItem[];
  capped: boolean;
  repos?: Repo[];
  /** The newest saved report of each repository; undefined when the reports could not be loaded. */
  latest?: ScanReportHead[];
  /** Repositories with a finished scan (coverage); undefined when unknown. */
  scanned?: number;
}

/** Every finding (snoozed and accepted included: the filters decide), up to MAX_PAGES pages. */
export async function loadAllFindings(ctx: AppContext): Promise<{ findings: FindingItem[]; capped: boolean }> {
  const out: FindingItem[] = [];
  let cursor: string | undefined;
  for (let i = 0; i < MAX_PAGES; i++) {
    const page = await ctx.api.listFindings({ suppressed: 'include', limit: PAGE, ...(cursor ? { cursor } : {}) });
    out.push(...page.items);
    if (!page.nextCursor) return { findings: out, capped: false };
    cursor = page.nextCursor;
  }
  return { findings: out, capped: true };
}

async function load(ctx: AppContext): Promise<OverviewData> {
  const [all, repos, latest, scanned] = await Promise.all([
    loadAllFindings(ctx),
    ctx.api.listRepos().then((p) => p.items, () => undefined),
    ctx.api.latestScanReports().catch(() => undefined),
    ctx.api.getCoverage().then((c) => c.targets.length, () => undefined),
  ]);
  return { findings: all.findings, capped: all.capped, ...(repos ? { repos } : {}), ...(latest ? { latest } : {}), ...(scanned !== undefined ? { scanned } : {}) };
}

function tile(label: string, value: number, kind: string): HTMLElement {
  return h('li', { class: `tile ${kind}` }, h('span', { class: 'tile-label' }, label), h('span', { class: 'tile-value' }, String(value)));
}

/** What we found: the counts of the Findings list (rows), open ones by priority. */
function foundSection(rows: readonly FindingItem[], repoCount: number | undefined): HTMLElement {
  const open = rows.filter(isActionable);
  const snoozedOrAccepted = rows.filter((f) => isOpen(f) && !!f.suppression).length;
  const notAffected = rows.filter((f) => f.state === 'NOT_AFFECTED').length;
  const fixed = rows.filter((f) => f.state === 'FIXED').length;
  const where = repoCount === undefined ? '' : ` across ${plural(repoCount, 'repository', 'repositories')}`;
  const extra = [snoozedOrAccepted ? `${snoozedOrAccepted} snoozed or accepted` : '', notAffected ? `${notAffected} not affected` : '', fixed ? `${fixed} fixed` : ''].filter(Boolean);
  return h(
    'section',
    { class: 'found', 'aria-labelledby': 'found-title' },
    h('h2', { id: 'found-title' }, 'What we found'),
    h('p', null, rows.length ? `${plural(rows.length, 'finding', 'findings')}${where}: ${open.length} open${extra.length ? `, ${extra.join(', ')}` : ''}.` : `No findings${where}.`),
    h(
      'ul',
      { class: 'tiles', 'aria-label': 'Open findings by priority' },
      tile('Known exploited', open.filter(isKev).length, 'kev'),
      PRIORITY_TIERS.map((t) => tile(TIER_LABEL[t], open.filter((f) => f.priority.tier === t).length, `tier-${t}`)),
    ),
    h('p', null, h('a', { class: 'button', href: FINDINGS_PATH }, 'See all findings')),
  );
}

/** The newest report of each repository. */
function latestSection(latest: readonly ScanReportHead[] | undefined): HTMLElement {
  return h(
    'section',
    { class: 'latest-reports', 'aria-labelledby': 'latest-title' },
    h('h2', { id: 'latest-title' }, 'Latest report per repository'),
    latest === undefined
      ? h('p', { class: 'muted' }, 'The reports could not be loaded.')
      : latest.length
        ? h('ol', { class: 'scan-report-list' }, latest.map(reportListItem))
        : h('p', { class: 'muted' }, 'No report yet. One is saved every time a scan of a repository finishes.'),
    h('p', null, h('a', { href: scanReportsPath() }, 'All reports')),
  );
}

/** The hosts the empty state names: only those switched on (WP-105 launch scope: GitHub). */
function connectWhat(ctx: AppContext): string {
  const others = (['gitlab', 'bitbucket', 'azure-devops', 'gitea'] as const).filter((p) => hostEnabled(ctx.flags, p)).map((p) => PROVIDER_LABEL[p]);
  if (ctx.flags['host-generic']) return ['GitHub', ...others].join(', ') + ' or another Git host';
  return others.length ? `${['GitHub', ...others.slice(0, -1)].join(', ')} or ${others[others.length - 1]}` : 'GitHub';
}

/** The empty Overview points to the one add-repo screen with one button (QA N6: no wall of zeros). */
function emptyWorkspace(ctx: AppContext): HTMLElement {
  return h(
    'section',
    { class: 'empty-state' },
    emptyArt(),
    h('h1', null, 'Add a repository to get your first report'),
    h('p', null, `Add a repository from ${connectWhat(ctx)} or paste a public link. Your first report is ready in a few minutes.`),
    ctx.canManage ? h('p', null, h('a', { class: 'button primary big', href: '/repos/add' }, 'Add repositories')) : h('p', null, 'Ask a workspace owner or admin to add your repositories.'),
  );
}

/** Repositories are added but none has finished its first scan yet. */
function firstScanRunning(): HTMLElement {
  return h(
    'section',
    { class: 'empty-state' },
    emptyArt(),
    h('h1', null, 'Your first report is on its way'),
    h('p', null, 'Your repositories are being scanned. This usually takes a minute or two.'),
    h('p', null, h('a', { class: 'button primary big', href: '/repos' }, 'See the scan progress')),
  );
}

export async function showReport(ctx: AppContext, el: HTMLElement): Promise<void> {
  el.replaceChildren(pageHeader('Overview'), loading('Loading the overview…'));
  let data: OverviewData;
  try {
    data = await load(ctx);
  } catch (e) {
    if (ctx.alive()) el.replaceChildren(errorPage('Could not load the overview', e));
    return;
  }
  if (!ctx.alive()) return;
  if (!data.findings.length && data.repos !== undefined && data.repos.length === 0) {
    el.replaceChildren(emptyWorkspace(ctx));
    return;
  }
  if (!data.findings.length && data.repos?.length && data.scanned === 0 && !data.latest?.length) {
    el.replaceChildren(firstScanRunning());
    return;
  }
  // Every number counts Findings rows (advisory + package version + repo), as the Findings table.
  const rows = rowLeads(data.findings);
  fill(
    el,
    pageHeader('Overview', [ctx.session.tenantName ? `${ctx.session.tenantName}: ` : '', data.repos ? plural(data.repos.length, 'repository', 'repositories') : 'all repositories'], ctx.canManage ? h('a', { class: 'button', href: '/repos/add' }, 'Add repositories') : null),
    data.capped ? h('p', { class: 'note' }, `These numbers cover the first ${data.findings.length} findings.`) : null,
    foundSection(rows, data.repos?.length),
    latestSection(data.latest),
  );
}
