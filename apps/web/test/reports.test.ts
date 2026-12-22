// @vitest-environment happy-dom
/**
 * WP-115 views against the mock api with a history: the dashboard (/reports), the audit export (/reports/audit),
 * new / known / fixed marks and "Fix first" on the report, the finding timeline, the scan tracker on /repos, ticking
 * upgrades, the suggestion form, and the http client for the new endpoints (over the mock's HTTP routes).
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { HttpApiClient } from '../src/api/client.js';
import { MockApiClient, createMockUpstream, type MockApiOptions } from '../src/api/mock.js';
import type { ApiClient } from '../src/api/types.js';
import { mountApp, type MountedApp } from '../src/client/app.js';

let root: HTMLElement;
let app: MountedApp | undefined;
let clock: number;
let timers: (() => void)[];

const T0 = Date.parse('2026-11-28T12:00:00.000Z');

beforeEach(() => {
  root = document.createElement('div');
  document.body.appendChild(root);
  clock = T0;
  timers = [];
  try {
    window.localStorage.clear();
  } catch {
    /* ignore */
  }
});
afterEach(() => {
  app?.destroy();
  app = undefined;
  document.body.replaceChildren();
  vi.restoreAllMocks();
});

const mock = (o: MockApiOptions = {}) => new MockApiClient({ products: ['detect', 'watch', 'fix'], now: () => clock, history: true, ...o });

async function settle(): Promise<void> {
  for (let i = 0; i < 30; i++) await new Promise((r) => setTimeout(r, 0));
}
async function start(api: ApiClient, path = '/'): Promise<MountedApp> {
  app = mountApp(root, api, { path, history: false, listen: false, now: () => clock, pollMs: 3000, setTimeout: (fn) => timers.push(fn), redirect: () => undefined });
  await app.ready;
  await settle();
  return app;
}
async function runTimers(): Promise<void> {
  const due = timers.splice(0);
  for (const t of due) t();
  await settle();
}
const all = (sel: string) => [...document.querySelectorAll<HTMLElement>(sel)];
const text = (sel = 'main') => document.querySelector(sel)?.textContent ?? '';
function button(name: string): HTMLButtonElement {
  const b = all('button').find((x) => (x.getAttribute('aria-label') ?? x.textContent!.trim()) === name);
  if (!b) throw new Error(`no button ${name}: ${all('button').map((x) => x.textContent).join(' | ')}`);
  return b as HTMLButtonElement;
}
const check = (el: HTMLInputElement, on = true) => {
  el.checked = on;
  el.dispatchEvent(new Event('change', { bubbles: true }));
};

describe('saved scan reports (/reports)', () => {
  it('lists every scan report newest first, filters by repository, and keeps each report as it was', async () => {
    const api = mock();
    const a = await start(api, '/reports');
    expect(a.path).toBe('/reports');
    expect(document.title).toBe('Reports · cvecatcher');
    expect(api.calls).toContain('listScanReports');
    // History: the last scan and the one before it, for each of the 6 repositories.
    expect(all('.scan-report-list li')).toHaveLength(12);
    const times = all('.scan-report-list li').map((li) => li.textContent!.split(' · ')[1]!);
    expect(times.slice(0, 6).every((t) => t === times[0])).toBe(true);
    await a.navigate('/reports?repo=repo-github-acme-orders');
    await settle();
    const items = all('.scan-report-list li a').map((x) => x.getAttribute('href'));
    expect(items).toEqual(['/reports/rpt_repo-github-acme-orders_last', '/reports/rpt_repo-github-acme-orders_prev']);
    await a.navigate(items[1]!);
    await settle();
    expect(document.title).toBe('Scan report · cvecatcher');
    expect(text('.audit-title')).toBe('acme/orders');
    expect(text('.audit-ref')).toContain('9f8e7d6');
  });
});

describe('audit export (/reports/audit)', () => {
  it('Free (no Watch): the audit export button is shown, with no "available on Team" text', async () => {
    await start(mock({ products: ['detect'] }), '/reports');
    expect(all('a').some((x) => x.textContent === 'Audit export')).toBe(true);
    expect(document.body.textContent).not.toContain('available on Team');
    expect(document.querySelector('.audit-locked')).toBeNull();
  });

  it('Detect only: the audit export is open, no "available on Team" text', async () => {
    await start(mock({ products: ['detect'] }), '/reports/audit');
    expect(document.querySelector('.plan-locked')).toBeNull();
    expect(all('.audit-buttons button')).toHaveLength(3);
  });

  it('renders the printable document with ALL findings and downloads JSON and CSV', async () => {
    const blobs: Blob[] = [];
    vi.spyOn(URL, 'createObjectURL').mockImplementation((b: Blob | MediaSource) => (blobs.push(b as Blob), 'blob:mock'));
    vi.spyOn(URL, 'revokeObjectURL').mockImplementation(() => undefined);
    const print = vi.spyOn(window, 'print').mockImplementation(() => undefined);
    const api = mock();
    await start(api, '/reports/audit');
    expect(document.title).toBe('Audit export · cvecatcher');
    expect(all('.audit-doc h2').map((x) => x.textContent)).toEqual(['1. Scope', '2. Limitations', '3. Method and data sources', '4. Results', '5. All findings', '6. Recommendations', '7. Definitions']);
    expect(text('.audit-doc')).toContain('No finding does not mean safe');
    // Open, fixed and not-affected findings are all listed (7 demo findings + 7 historic fixes).
    expect(all('.audit-findings tbody tr')).toHaveLength(14);
    expect(text('.audit-findings')).toContain('Not affected');
    expect(text('.audit-findings')).toContain('Fixed');
    expect(text('.audit-result')).toMatch(/^Result: 5 open findings, 2 known to be exploited/);
    button('Save as PDF').click();
    expect(print).toHaveBeenCalled();
    button('Download JSON').click();
    button('Download CSV').click();
    await settle();
    expect(blobs).toHaveLength(2);
    const json = JSON.parse(await blobs[0]!.text()) as { rows: unknown[]; columns: string[] };
    expect(json.rows).toHaveLength(14);
    expect(json.columns[0]).toBe('findingId');
    const csv = await blobs[1]!.text();
    expect(csv.trim().split('\r\n')).toHaveLength(15);
    expect(csv).not.toMatch(/assignee|you@acme/);
  });
});

describe('overview (/) with history', () => {
  it('shows what we found and the latest report per repository; the Findings table marks new vs known', async () => {
    await start(mock(), '/');
    expect(all('main h2').map((x) => x.textContent).slice(0, 2)).toEqual(['What we found', 'Latest report per repository']);
    expect(document.querySelector('.fix-first, .urgent-list, .fixed-since')).toBeNull();
    expect(all('.latest-reports li a').map((x) => x.getAttribute('href'))).toHaveLength(6);
    expect(all('.latest-reports li a').every((x) => x.getAttribute('href')!.endsWith('_last'))).toBe(true);
    expect(all('.page-head a').map((x) => x.textContent)).toEqual(['Add repositories']);
    await app!.navigate('/findings');
    await settle();
    const rows = all('.findings-table tbody tr');
    const minimist = rows.find((r) => r.textContent!.includes('CVE-2021-44906'))!;
    expect(minimist.textContent).toContain('New since last scan');
    const log4j = rows.find((r) => r.textContent!.includes('log4j-core@2.14.1'))!;
    expect(log4j.textContent).toMatch(/Known since \d+ \w+ 2026/);
  });
});

describe('finding timeline', () => {
  it('shows first seen, exploited, fix, PR and the due date, above the triage history', async () => {
    const api = mock();
    const page = await api.listFindings({ suppressed: 'include', limit: 100 });
    const log4j = page.items.find((f) => f.asset.version === '2.14.1')!;
    await start(api, `/findings/${encodeURIComponent(log4j.id)}`);
    const kinds = all('.timeline li').map((li) => li.dataset['kind']);
    expect(kinds[0]).toBe('seen');
    expect(kinds).toContain('exploited');
    expect(kinds).toContain('fix');
    expect(kinds).toContain('overdue');
    expect(text('.timeline')).toMatch(/Overdue by \d+ days \(\d+ days for (exploited problems|\w+ priority); set in Settings\)\./);
    expect(all('main h2').map((x) => x.textContent).indexOf('Timeline')).toBeLessThan(all('main h2').map((x) => x.textContent).indexOf('History'));
  });

  it('uses the workspace due dates from the summary, not the defaults', async () => {
    const api = mock();
    // Exploited problems get 3650 days: the log4j finding is no longer overdue.
    api.duePolicy = { exploited: 3650, critical: 3650, high: 3650, medium: 3650, low: 3650 };
    const page = await api.listFindings({ suppressed: 'include', limit: 100 });
    const log4j = page.items.find((f) => f.asset.version === '2.14.1')!;
    await start(api, `/findings/${encodeURIComponent(log4j.id)}`);
    const kinds = all('.timeline li').map((li) => li.dataset['kind']);
    expect(kinds).toContain('due');
    expect(kinds).not.toContain('overdue');
    expect(text('.timeline')).toMatch(/Due \d+ \w+ \d{4} \(3650 days for (exploited problems|\w+ priority); set in Settings\)\./);
  });
});

describe('scan progress (/repos, WP-140)', () => {
  it('follows a running scan through the steps with real numbers, then the final line with a link to the report', async () => {
    const api = mock({ scanMs: 100_000 });
    await api.addRepos([{ connectionId: 'conn-github-acme', fullName: 'acme/docs', environment: 'prod', internetFacing: true }]);
    await start(api, '/repos');
    const card = () => document.querySelector<HTMLElement>('[data-scan-target="repo-github-acme-docs"]')!;
    const steps = () => all('[data-scan-target="repo-github-acme-docs"] .scan-step').map((li) => `${li.className.replace('scan-step ', '')}:${li.querySelector('.scan-step-note')?.textContent ?? ''}`);
    expect(card().dataset['stage']).toBe('queued');
    expect(steps()[0]).toBe('now:Waiting for a free scanner');
    clock += 30_000;
    await runTimers();
    expect(card().dataset['stage']).toBe('fetching');
    expect(steps().slice(0, 3)).toEqual(['done:Started', 'done:Found 14 files', expect.stringMatching(/^now:Read \d+ of 14$/)]);
    clock += 30_000;
    await runTimers();
    expect(card().dataset['stage']).toBe('matching');
    expect(steps().slice(2, 5)).toEqual(['done:Read all 14', 'done:Found 312 packages', 'now:Checking 312 packages']);
    expect(card().textContent).toMatch(/Running for 1 min/);
    clock += 60_000;
    await runTimers();
    expect(card().dataset['stage']).toBe('done');
    expect(card().querySelector('details.scan-steps-done summary')!.textContent).toBe('Show the steps');
    expect(card().querySelector('.scan-final-line')!.textContent).toBe('Done in 1 min 40 s: no known problems.');
    expect(card().querySelector<HTMLAnchorElement>('.scan-final a')!.getAttribute('href')).toBe('/repos/repo-github-acme-docs');
    expect(text('.toast')).toContain('The scan of acme/docs finished.');
    expect(timers).toHaveLength(0);
  });
});

describe('suggest a feature / report a problem', () => {
  it('sends from the footer dialog and thanks the person', async () => {
    const api = mock();
    await start(api, '/');
    button('Suggest a feature or report a problem').click();
    await settle();
    const dialog = document.querySelector('.dialog')!;
    const problem = [...dialog.querySelectorAll('input[type="radio"]')].find((r) => (r as HTMLInputElement).value === 'problem') as HTMLInputElement;
    problem.checked = true;
    const form = dialog.querySelector('form')!;
    form.dispatchEvent(new Event('submit', { cancelable: true, bubbles: true }));
    await settle();
    expect(dialog.textContent).toContain('Write a few words first.');
    const area = dialog.querySelector('textarea')!;
    area.value = '  The trend   chart is empty on Mondays ';
    form.dispatchEvent(new Event('submit', { cancelable: true, bubbles: true }));
    await settle();
    expect(api.suggestions).toEqual([{ topic: 'problem', text: 'The trend chart is empty on Mondays' }]);
    expect(dialog.textContent).toContain('We look at every problem report.');
  });
});

describe('HttpApiClient for the report endpoints', () => {
  function overMock(api: MockApiClient): { client: HttpApiClient; urls: string[] } {
    const upstream = createMockUpstream(api);
    const urls: string[] = [];
    const client = new HttpApiClient({
      fetch: async (url, init) => {
        urls.push(`${init.method} ${url}`);
        const res = await upstream({ method: init.method as 'GET', path: url, headers: init.headers, ...(init.body ? { body: new TextEncoder().encode(init.body) } : {}) });
        const t = new TextDecoder().decode(res.body);
        return { status: res.status, ok: res.status < 400, json: async () => JSON.parse(t) };
      },
    });
    return { client, urls };
  }

  it('parses summary, trend and export, with the repo filter', async () => {
    const { client, urls } = overMock(mock());
    const s = await client.getReportSummary('repo-github-acme-orders');
    expect(s.scope).toEqual({ kind: 'repo', targetId: 'repo-github-acme-orders', ref: 'acme/orders' });
    expect(s.fixFirst[0]!.urgency.exploited).toBe(true);
    const t = await client.getReportTrend(undefined, 6);
    expect(t.weeks).toHaveLength(6);
    const x = await client.getAuditExport();
    expect(x.rows).toHaveLength(14);
    expect(urls).toEqual(['GET /v1/reports/summary?repo=repo-github-acme-orders', 'GET /v1/reports/trend?weeks=6', 'GET /v1/reports/export?format=json']);
  });

  it('reads saved scan reports: the list, the latest per repository, one report', async () => {
    const { client, urls } = overMock(mock());
    const page = await client.listScanReports({ repo: 'repo-github-acme-orders', limit: 1 });
    expect(page.items.map((r) => r.id)).toEqual(['rpt_repo-github-acme-orders_last']);
    expect(page.nextBefore).toBe(page.items[0]!.scannedAt);
    expect((await client.latestScanReports())).toHaveLength(6);
    const one = await client.getScanReport('rpt_repo-github-acme-orders_last');
    expect(one).toMatchObject({ targetRef: 'acme/orders', revision: 'a1b2c3d', counts: { found: one.findings.length } });
    expect(urls).toEqual(['GET /v1/reports/scans?repo=repo-github-acme-orders&limit=1', 'GET /v1/reports/scans?view=latest', 'GET /v1/reports/scans/rpt_repo-github-acme-orders_last']);
  });

  it('reads scan progress with real counts from the mock api\'s GET /v1/scan-progress', async () => {
    const api = mock();
    await api.addRepos([{ connectionId: 'conn-github-acme', fullName: 'acme/docs', environment: 'prod', internetFacing: true }]);
    const { client } = overMock(api);
    const [orders, docs] = await client.getScanProgress(['repo-github-acme-orders', 'repo-github-acme-docs']);
    expect(orders).toMatchObject({ targetId: 'repo-github-acme-orders', stage: 'done', packages: 312 });
    expect(docs).toMatchObject({ targetId: 'repo-github-acme-docs', stage: 'queued', detail: 'Waiting for a free scanner' });
  });

  it('sends kind "suggestion", and falls back to a tagged comment while the api rejects that kind', async () => {
    const api = mock();
    const { client, urls } = overMock(api);
    await client.getSession();
    await client.sendSuggestion({ topic: 'suggestion', text: 'Weekly PDF' });
    expect(api.suggestions).toEqual([{ topic: 'suggestion', text: 'Weekly PDF' }]);
    api.rejectSuggestionKind = true;
    await client.sendSuggestion({ topic: 'problem', text: 'Broken chart' });
    expect(api.feedback).toEqual([{ kind: 'comment', text: '[problem] Broken chart', surface: 'report' }]);
    expect(urls.filter((u) => u === 'POST /v1/feedback')).toHaveLength(3);
  });
});
