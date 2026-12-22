/**
 * WP-106 admin insights page (platform admins): renders GET /v1/admin/insights. Every number is an aggregate over at
 * least 3 workspaces; withheld cells (null) show as "<3" with an explanation, never as 0.
 * The integrator mounts `renderInsightsPage` on an operator-only route (e.g. /admin/insights).
 */
import { CSRF_HEADER, type FetchLike } from '../../api/client.js';
import { fill, h, type Child } from '../dom.js';

export type Cell = number | null;

/** The parts of the report this page shows (mirrors @cvecatcher/telemetry's InsightsReport). */
export interface InsightsView {
  generatedAt: string;
  window: { from: string; to: string; weeks: number };
  minWorkspaces: number;
  suppressedCells: number;
  funnel: { cohort: Cell; steps: { step: string; workspaces: Cell; rate: Cell }[]; timeToFirstReport: { workspaces: Cell; p50Hours: Cell; p90Hours: Cell } };
  activity: { weeks: { week: string; activeWorkspaces: Cell }[] };
  retention: { cohorts: { week: string; size: Cell; retained: Cell[] }[] };
  scanHealth: {
    scans: Cell; failed: Cell; failureRate: Cell;
    failureReasons: { reason: string; scans: Cell }[];
    byEcosystem: { ecosystem: string; scans: Cell; failureRate: Cell; p50Ms: Cell; p95Ms: Cell; components: Cell; gapRate: Cell }[];
    coverageGaps: { kind: string; ecosystem: string | null; basename: string | null; workspaces: number; components: number }[];
  };
  quality: {
    falsePositiveCandidates: { advisoryId: string; ecosystem: string | null; reports: number; workspaces: number; notAffected: number; reasons: Record<string, number> }[];
    fixPrs: { ecosystem: string; opened: Cell; merged: Cell; failedCi: Cell; mergeRate: Cell; ciFailureRate: Cell }[];
  };
  feedback: { thumbsUp: Cell; thumbsDown: Cell; reasons: { reason: string; reports: Cell }[]; comments: Cell; themes: { theme: string; mentions: number; workspaces: number }[] };
  cost: null | {
    currency: string; days: number; activeWorkspaces: Cell; scans: Cell; repos: Cell;
    totals: { computeSeconds: number; registryCalls: number; advisoryCalls: number; emailsSent: number | null; storageGb: number | null };
    perScan: { computeSeconds: Cell; registryCalls: Cell; advisoryCalls: Cell };
    monthly: { total: number; server: number; metered: number; perActiveWorkspace: Cell; perRepo: Cell };
    perWorkspaceMetered: { p50: Cell; p95: Cell };
  };
}

const isObj = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v);
const arr = <T>(v: unknown): T[] => (Array.isArray(v) ? (v as T[]) : []);

/** Shallow shape check: fills absent sections with empty ones so a partial report still renders. */
export function parseInsights(json: unknown): InsightsView {
  if (!isObj(json) || typeof json.minWorkspaces !== 'number' || !isObj(json.window)) throw new Error('not an insights report');
  if (json.minWorkspaces < 3) throw new Error('insights report below the workspace minimum');
  const o = json as Record<string, any>;
  return {
    generatedAt: String(o.generatedAt ?? ''),
    window: { from: String(o.window.from ?? ''), to: String(o.window.to ?? ''), weeks: Number(o.window.weeks ?? 0) },
    minWorkspaces: o.minWorkspaces,
    suppressedCells: Number(o.suppressedCells ?? 0),
    funnel: { cohort: o.funnel?.cohort ?? null, steps: arr(o.funnel?.steps), timeToFirstReport: o.funnel?.timeToFirstReport ?? { workspaces: null, p50Hours: null, p90Hours: null } },
    activity: { weeks: arr(o.activity?.weeks) },
    retention: { cohorts: arr(o.retention?.cohorts) },
    scanHealth: {
      scans: o.scanHealth?.scans ?? null, failed: o.scanHealth?.failed ?? null, failureRate: o.scanHealth?.failureRate ?? null,
      failureReasons: arr(o.scanHealth?.failureReasons), byEcosystem: arr(o.scanHealth?.byEcosystem), coverageGaps: arr(o.scanHealth?.coverageGaps),
    },
    quality: { falsePositiveCandidates: arr(o.quality?.falsePositiveCandidates), fixPrs: arr(o.quality?.fixPrs) },
    feedback: {
      thumbsUp: o.feedback?.thumbsUp ?? null, thumbsDown: o.feedback?.thumbsDown ?? null, reasons: arr(o.feedback?.reasons),
      comments: o.feedback?.comments ?? null, themes: arr(o.feedback?.themes),
    },
    cost: isObj(o.cost) ? (o.cost as InsightsView['cost']) : null,
  };
}

const HIDDEN_TITLE = 'Fewer than 3 workspaces: hidden to protect privacy';
const STEP_LABEL: Record<string, string> = {
  workspace_created: 'Workspace created', host_connected: 'Git host connected', repo_added: 'Repo added',
  first_scan_completed: 'First scan done', report_viewed: 'Report viewed', finding_triaged: 'Finding triaged',
};

/** A table cell value: withheld cells read "<3" with a tooltip, never 0. */
export function cellText(v: Cell, fmt: (n: number) => string = (n) => n.toLocaleString('en')): string {
  return v === null || v === undefined ? '<3' : fmt(v);
}
const pct = (n: number) => `${(n * 100).toFixed(n < 0.1 && n > 0 ? 1 : 0)}%`;
const ms = (n: number) => (n >= 60_000 ? `${(n / 60_000).toFixed(1)} min` : `${(n / 1000).toFixed(1)} s`);
const hours = (n: number) => (n >= 48 ? `${(n / 24).toFixed(1)} days` : `${n.toFixed(1)} h`);

function td(v: Cell | string, fmt?: (n: number) => string): HTMLTableCellElement {
  if (typeof v === 'string') return h('td', null, v);
  const el = h('td', { class: v === null ? 'suppressed num' : 'num' }, cellText(v, fmt));
  if (v === null) el.title = HIDDEN_TITLE;
  return el;
}

function table(caption: string, head: string[], rows: HTMLTableCellElement[][], empty = 'Not enough data yet.'): HTMLElement {
  if (!rows.length) return h('div', { class: 'insights-block' }, h('h3', null, caption), h('p', { class: 'hint' }, empty));
  return h(
    'div',
    { class: 'insights-block table-wrap' },
    h('table', { class: 'data-table' }, h('caption', null, caption), h('thead', null, h('tr', null, head.map((x) => h('th', { scope: 'col' }, x)))), h('tbody', null, rows.map((r) => h('tr', null, r)))),
  );
}

function section(id: string, title: string, ...children: Child[]): HTMLElement {
  return h('section', { class: 'insights-section', 'data-section': id, 'aria-labelledby': `insights-${id}` }, h('h2', { id: `insights-${id}` }, title), ...children);
}

export function renderInsights(v: InsightsView): HTMLElement {
  const money = (n: number) => `${n.toFixed(2)} ${v.cost?.currency ?? ''}`.trim();
  const c = v.cost;
  return h(
    'div',
    { class: 'insights' },
    h('p', { class: 'lede' }, `Last ${v.window.weeks} weeks, across all workspaces. Cells with fewer than ${v.minWorkspaces} workspaces are hidden (${v.suppressedCells} hidden).`),
    section(
      'funnel',
      'Activation',
      table('Funnel (workspaces created in the window)', ['Step', 'Workspaces', 'Of created'], v.funnel.steps.map((s) => [td(STEP_LABEL[s.step] ?? s.step), td(s.workspaces), td(s.rate, pct)])),
      h('p', null, 'Time to first report: median ', h('strong', null, cellText(v.funnel.timeToFirstReport.p50Hours, hours)), ', 90th percentile ', h('strong', null, cellText(v.funnel.timeToFirstReport.p90Hours, hours)), '.'),
    ),
    section(
      'activity',
      'Weekly active workspaces and retention',
      table('Weekly active workspaces', ['Week', 'Active'], v.activity.weeks.map((w) => [td(w.week), td(w.activeWorkspaces)])),
      table(
        'Retention by sign-up week (share active N weeks later)',
        ['Cohort', 'Size', ...Array.from({ length: Math.max(0, ...v.retention.cohorts.map((x) => x.retained.length)) }, (_, i) => `W+${i}`)],
        v.retention.cohorts.map((x) => [td(x.week), td(x.size), ...x.retained.map((r) => td(r, pct))]),
      ),
    ),
    section(
      'scans',
      'Scan health',
      h('p', null, 'Scans: ', h('strong', null, cellText(v.scanHealth.scans)), ', failure rate ', h('strong', null, cellText(v.scanHealth.failureRate, pct)), '.'),
      table('By ecosystem', ['Ecosystem', 'Scans', 'Failure rate', 'p50', 'p95', 'Components', 'Gap rate'], v.scanHealth.byEcosystem.map((e) => [td(e.ecosystem), td(e.scans), td(e.failureRate, pct), td(e.p50Ms, ms), td(e.p95Ms, ms), td(e.components), td(e.gapRate, pct)])),
      table('Failure reasons', ['Reason', 'Scans'], v.scanHealth.failureReasons.map((r) => [td(r.reason), td(r.scans)])),
      table('Top coverage gaps (formats we do not read yet)', ['Kind', 'File or ecosystem', 'Workspaces', 'Components'], v.scanHealth.coverageGaps.map((g) => [td(g.kind), td(g.basename ?? g.ecosystem ?? '—'), td(g.workspaces), td(g.components)])),
    ),
    section(
      'quality',
      'Quality',
      table('False-positive candidates (marked wrong or not affected)', ['Advisory', 'Ecosystem', 'Workspaces', 'Wrong reports', 'Not affected', 'Top reason'], v.quality.falsePositiveCandidates.map((f) => {
        const top = Object.entries(f.reasons).sort((a, b) => b[1] - a[1])[0]?.[0] ?? '—';
        return [td(f.advisoryId), td(f.ecosystem ?? '—'), td(f.workspaces), td(f.reports), td(f.notAffected), td(top)];
      })),
      table('Fix PRs by ecosystem', ['Ecosystem', 'Opened', 'Merged', 'Merge rate', 'CI failed', 'CI failure rate'], v.quality.fixPrs.map((p) => [td(p.ecosystem), td(p.opened), td(p.merged), td(p.mergeRate, pct), td(p.failedCi), td(p.ciFailureRate, pct)])),
    ),
    section(
      'feedback',
      'Feedback',
      h('p', null, 'Report useful: ', h('strong', null, cellText(v.feedback.thumbsUp)), ' yes, ', h('strong', null, cellText(v.feedback.thumbsDown)), ' no. Comments: ', h('strong', null, cellText(v.feedback.comments)), '.'),
      table('Why findings were marked wrong', ['Reason', 'Reports'], v.feedback.reasons.map((r) => [td(r.reason), td(r.reports)])),
      table('Comment themes', ['Theme', 'Mentions', 'Workspaces'], v.feedback.themes.map((t) => [td(t.theme), td(t.mentions), td(t.workspaces)])),
    ),
    section(
      'cost',
      'Cost',
      c
        ? [
          h('p', null, `Last ${c.days} days, scaled to a month. Monthly total `, h('strong', null, money(c.monthly.total)), ` (server ${money(c.monthly.server)}, metered ${money(c.monthly.metered)}).`),
          table('Per unit', ['Measure', 'Value'], [
            [td('Per active workspace / month'), td(c.monthly.perActiveWorkspace, money)],
            [td('Per repo / month'), td(c.monthly.perRepo, money)],
            [td('Metered per workspace / month, median'), td(c.perWorkspaceMetered.p50, money)],
            [td('Metered per workspace / month, p95'), td(c.perWorkspaceMetered.p95, money)],
            [td('Compute seconds per scan'), td(c.perScan.computeSeconds)],
            [td('Registry calls per scan'), td(c.perScan.registryCalls)],
            [td('Advisory calls per scan'), td(c.perScan.advisoryCalls)],
            [td('Active workspaces'), td(c.activeWorkspaces)],
            [td('Scans'), td(c.scans)],
          ]),
        ]
        : h('p', { class: 'hint' }, 'Cost is off: set the server price in the API configuration to see it.'),
    ),
  );
}

export interface InsightsPageOptions {
  fetch: FetchLike;
  baseUrl?: string;
  getAccessToken?: () => string | undefined;
  csrf?: () => string | undefined;
  weeks?: number;
}

/** Loads and renders the page into `root`; a week picker reloads it. */
export async function renderInsightsPage(root: HTMLElement, opts: InsightsPageOptions): Promise<void> {
  const body = h('div', { class: 'insights-body', 'aria-live': 'polite' });
  const weeks = h('select', { name: 'weeks', 'aria-label': 'Window' }, [4, 8, 12, 26].map((w) => h('option', { value: w }, `${w} weeks`))) as HTMLSelectElement;
  weeks.value = String(opts.weeks ?? 12);
  fill(root, h('header', { class: 'page-head' }, h('div', null, h('h1', null, 'Insights'), h('p', { class: 'lede' }, 'Is the product working? Aggregates only, never one workspace.')), h('div', { class: 'page-actions' }, weeks)), body);
  const load = async () => {
    fill(body, h('p', { class: 'loading' }, 'Loading…'));
    const headers: Record<string, string> = { accept: 'application/json' };
    const token = opts.getAccessToken?.();
    if (token) headers.authorization = `Bearer ${token}`;
    const csrf = opts.csrf?.();
    if (csrf) headers[CSRF_HEADER] = csrf;
    try {
      const res = await opts.fetch(`${opts.baseUrl ?? ''}/v1/admin/insights?weeks=${encodeURIComponent(weeks.value)}`, { method: 'GET', headers, credentials: 'same-origin' });
      if (res.status === 403 || res.status === 401) {
        fill(body, h('div', { class: 'alert error', role: 'alert' }, 'Insights are for cvecatcher operators only.'));
        return;
      }
      if (!res.ok) throw new Error(String(res.status));
      fill(body, renderInsights(parseInsights(await res.json())));
    } catch {
      fill(body, h('div', { class: 'alert error', role: 'alert' }, 'Insights could not be loaded. Try again in a minute.'));
    }
  };
  weeks.addEventListener('change', () => void load());
  await load();
}
