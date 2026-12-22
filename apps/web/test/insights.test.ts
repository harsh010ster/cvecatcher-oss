// @vitest-environment happy-dom
import { afterEach, describe, expect, it } from 'vitest';
import { cellText, parseInsights, renderInsights, renderInsightsPage } from '../src/client/admin/insights.js';

afterEach(() => document.body.replaceChildren());
const tick = () => new Promise((r) => setTimeout(r, 0));

const FREE = {
  since: '2026-11-23',
  weeks: [
    { weekStart: '2026-11-23', started: 40, completed: 31, failed: 9, failuresByReason: { timeout: 6, not_public: 3 } },
    { weekStart: '2026-11-30', started: 0, completed: 0, failed: 0, failuresByReason: {} },
  ],
  totals: { started: 40, completed: 31, failed: 9, failuresByReason: [{ reason: 'timeout', scans: 6 }, { reason: 'not_public', scans: 3 }] },
  signInClicks: 7,
};

const REPORT = {
  generatedAt: '2026-11-30T12:00:00.000Z', window: { from: '2026-09-07T00:00:00.000Z', to: '2026-11-30T12:00:00.000Z', weeks: 12 }, minWorkspaces: 3, suppressedCells: 5,
  funnel: { cohort: 9, steps: [{ step: 'workspace_created', workspaces: 9, rate: 1 }, { step: 'finding_triaged', workspaces: null, rate: null }], timeToFirstReport: { workspaces: 6, p50Hours: 4.8, p90Hours: 60 } },
  activity: { weeks: [{ week: '2026-W48', activeWorkspaces: 3 }, { week: '2026-W49', activeWorkspaces: null }] },
  retention: { cohorts: [{ week: '2026-W47', size: 4, retained: [1, 0.75, null] }] },
  scanHealth: { scans: 8, failed: 3, failureRate: 0.375, failureReasons: [{ reason: 'timeout', scans: null }], byEcosystem: [{ ecosystem: 'npm', scans: 4, failureRate: 0, p50Ms: 2000, p95Ms: 90_000, components: 400, gapRate: 0.0375 }], coverageGaps: [{ kind: 'unread-manifest', ecosystem: null, basename: 'conanfile.txt', workspaces: 5, components: 0 }] },
  quality: { falsePositiveCandidates: [{ advisoryId: 'GHSA-aaaa-aaaa-aaaa', ecosystem: 'npm', reports: 4, workspaces: 3, notAffected: 0, reasons: { 'not-used': 3, 'wrong-version': 1 } }], fixPrs: [{ ecosystem: 'npm', opened: 6, merged: 3, failedCi: 3, mergeRate: 0.5, ciFailureRate: 0.5 }] },
  feedback: { thumbsUp: 3, thumbsDown: 0, reasons: [{ reason: 'not-used', reports: 5 }], comments: 4, themes: [{ theme: 'speed', mentions: 3, workspaces: 3 }] },
  cost: { currency: 'EUR', days: 30, activeWorkspaces: 4, scans: 8, repos: 10, totals: { computeSeconds: 2000, registryCalls: 160, advisoryCalls: 20, emailsSent: 1000, storageGb: 5 }, perScan: { computeSeconds: 250, registryCalls: 20, advisoryCalls: 2.5 }, monthly: { total: 61.3, server: 60, metered: 1.3, perActiveWorkspace: 15.33, perRepo: 6.13 }, perWorkspaceMetered: { p50: null, p95: null } },
};

describe('admin insights page', () => {
  it('renders every section from the report', () => {
    const el = renderInsights(parseInsights(REPORT));
    document.body.appendChild(el);
    expect([...el.querySelectorAll('section')].map((s) => s.getAttribute('data-section'))).toEqual(['funnel', 'activity', 'scans', 'quality', 'feedback', 'cost']);
    expect(el.textContent).toContain('Time to first report: median 4.8 h, 90th percentile 2.5 days.');
    expect(el.textContent).toContain('GHSA-aaaa-aaaa-aaaa');
    expect(el.textContent).toContain('conanfile.txt');
    expect(el.textContent).toContain('15.33 EUR');
    expect(el.textContent).toContain('(5 hidden)');
  });

  it('shows withheld cells as "<3" with an explanation, never as 0', () => {
    const el = renderInsights(parseInsights(REPORT));
    const hidden = [...el.querySelectorAll('td.suppressed')];
    expect(hidden.length).toBeGreaterThan(3);
    for (const td of hidden) {
      expect(td.textContent).toBe('<3');
      expect(td.getAttribute('title')).toMatch(/Fewer than 3 workspaces/);
    }
    expect(cellText(0)).toBe('0');
    expect(cellText(null)).toBe('<3');
  });

  it('refuses a report below the 3-workspace minimum and tolerates missing sections', () => {
    expect(() => parseInsights({ ...REPORT, minWorkspaces: 1 })).toThrow(/minimum/);
    expect(() => parseInsights({ hello: 1 })).toThrow();
    const partial = parseInsights({ generatedAt: 'x', window: { from: 'a', to: 'b', weeks: 4 }, minWorkspaces: 3, suppressedCells: 0 });
    const el = renderInsights(partial);
    expect(el.textContent).toContain('Not enough data yet.');
    expect(el.textContent).toContain('Cost is off');
  });

  it('loads from the API, reloads on a new window, and explains a 403', async () => {
    const urls: string[] = [];
    let status = 200;
    const root = document.createElement('div');
    document.body.appendChild(root);
    await renderInsightsPage(root, { fetch: async (url) => { urls.push(url); return { status, ok: status === 200, json: async () => REPORT }; } });
    expect(urls).toEqual(['/v1/admin/insights?weeks=12']);
    expect(root.querySelector('[data-section="funnel"]')).not.toBeNull();
    status = 403;
    const sel = root.querySelector('select')!;
    sel.value = '4';
    sel.dispatchEvent(new Event('change'));
    await tick();
    expect(urls.at(-1)).toBe('/v1/admin/insights?weeks=4');
    expect(root.querySelector('[role=alert]')!.textContent).toMatch(/operators only/);
  });
});
