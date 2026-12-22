import { describe, expect, it } from 'vitest';
import type { FeedbackEntry, ProductEvent } from '@cvecatcher/contracts';
import { InMemoryTelemetryStore, InsightsService, MIN_WORKSPACES_PER_CELL, computeInsights, isoWeek, type CostConfig } from '../src/index.js';
import { NOW, ago, ev, hash } from './helpers.js';

const ws = (n: number, prefix = 'ws') => Array.from({ length: n }, (_, i) => `${prefix}-${i + 1}`);

/** n workspaces walking the funnel up to `upTo` steps, created `daysAgo`. */
function funnel(tenants: string[], daysAgo: number, upTo: number): ProductEvent[] {
  const steps = ['workspace_created', 'host_connected', 'repo_added', 'first_scan_completed', 'report_viewed', 'finding_triaged'] as const;
  return tenants.flatMap((t) => steps.slice(0, upTo).map((s, i) => ev(s, t, ago(daysAgo - i * 0.05), undefined, `${t}-owner`)));
}
const scan = (t: string, d: number, eco: Record<string, [number, number]>, durationMs: number) =>
  ev('scan_completed', t, ago(d), { durationMs, ...Object.fromEntries(Object.entries(eco).flatMap(([k, [c, g]]) => [[`components.${k}`, c], [`gaps.${k}`, g]])) });
const wrong = (t: string, advisoryId: string, reason: FeedbackEntry['reason'] = 'not-used'): FeedbackEntry =>
  ({ tenantId: t, actor: hash(`${t}-u`), kind: 'finding-wrong', advisoryId, ecosystem: 'npm', reason, at: ago(2) });

describe('computeInsights', () => {
  it('never goes below 3 workspaces per cell, even when asked to', () => {
    expect(computeInsights({ events: [], feedback: [] }, { now: NOW, minWorkspaces: 1 }).minWorkspaces).toBe(MIN_WORKSPACES_PER_CELL);
  });

  it('builds the activation funnel and time to first report, suppressing steps fewer than 3 workspaces reached', () => {
    const events = [...funnel(ws(4, 'a'), 20, 6), ...funnel(ws(3, 'b'), 20, 3), ...funnel(['c-1', 'c-2'], 20, 5)];
    const r = computeInsights({ events, feedback: [] }, { now: NOW });
    expect(r.funnel.cohort).toBe(9);
    const step = Object.fromEntries(r.funnel.steps.map((s) => [s.step, s.workspaces]));
    expect(step).toEqual({ workspace_created: 9, host_connected: 9, repo_added: 9, first_scan_completed: 6, report_viewed: 6, finding_triaged: 4 });
    expect(r.funnel.steps.find((s) => s.step === 'report_viewed')!.rate).toBe(0.6667);
    expect(r.funnel.timeToFirstReport.workspaces).toBe(6);
    expect(r.funnel.timeToFirstReport.p50Hours).toBeCloseTo(4.8, 1);

    const small = computeInsights({ events: funnel(['x-1', 'x-2'], 5, 6), feedback: [] }, { now: NOW });
    expect(small.funnel.cohort).toBeNull();
    expect(small.funnel.steps.every((s) => s.workspaces === null && s.rate === null)).toBe(true);
    expect(small.funnel.timeToFirstReport.p50Hours).toBeNull();
    expect(small.suppressedCells).toBeGreaterThan(0);
  });

  it('counts weekly active workspaces from human events only and suppresses small weeks', () => {
    const thisWeek = [...ws(3).map((t) => ev('report_viewed', t, ago(0.1))), ev('scan_completed', 'sys-1', ago(0.1))];
    const lastWeek = ['ws-1', 'ws-2'].map((t) => ev('report_viewed', t, ago(7)));
    const r = computeInsights({ events: [...thisWeek, ...lastWeek], feedback: [] }, { now: NOW, weeks: 3 });
    expect(r.activity.weeks).toEqual([
      { week: isoWeek(ago(14)), activeWorkspaces: 0 },
      { week: isoWeek(ago(7)), activeWorkspaces: null },
      { week: isoWeek(NOW), activeWorkspaces: 3 },
    ]);
  });

  it('builds retention cohorts; cohorts under 3 workspaces are withheld entirely', () => {
    const cohort = ws(4);
    const events = [
      ...cohort.map((t) => ev('workspace_created', t, ago(14))),
      ...cohort.slice(0, 3).map((t) => ev('report_viewed', t, ago(7))),
      ...cohort.slice(0, 1).map((t) => ev('report_viewed', t, ago(0.1))),
      ev('workspace_created', 'solo', ago(7)),
    ];
    const r = computeInsights({ events, feedback: [] }, { now: NOW, weeks: 3 });
    expect(r.retention.cohorts).toEqual([
      { week: isoWeek(ago(14)), size: 4, retained: [1, 0.75, null] },
      { week: isoWeek(ago(7)), size: null, retained: [null, null] },
    ]);
  });

  it('reports scan health per ecosystem with p50/p95 and gap rate', () => {
    const events = [
      ...ws(3).map((t, i) => scan(t, 1, { npm: [100, 5], pypi: [10, 5] }, 1000 * (i + 1))),
      scan('ws-1', 2, { npm: [100, 0] }, 9000),
      scan('lonely', 1, { cargo: [50, 1] }, 500),
      ev('scan_failed', 'ws-1', ago(1), { reason: 'timeout' }),
      ev('scan_failed', 'ws-2', ago(1), { reason: 'timeout' }),
      ev('scan_failed', 'ws-3', ago(1), { reason: 'clone-failed' }),
    ];
    const r = computeInsights({ events, feedback: [] }, { now: NOW });
    expect(r.scanHealth.scans).toBe(8);
    expect(r.scanHealth.failureRate).toBe(0.375);
    expect(r.scanHealth.failureReasons).toEqual([{ reason: 'timeout', scans: null }, { reason: 'clone-failed', scans: null }]);
    const npm = r.scanHealth.byEcosystem.find((e) => e.ecosystem === 'npm')!;
    expect(npm).toEqual({ ecosystem: 'npm', scans: 4, failureRate: 0, p50Ms: 2000, p95Ms: 9000, components: 400, gapRate: 0.0375 });
    expect(r.scanHealth.byEcosystem.find((e) => e.ecosystem === 'pypi')!.gapRate).toBe(0.5);
    expect(r.scanHealth.byEcosystem.find((e) => e.ecosystem === 'cargo')).toMatchObject({ scans: null, p50Ms: null, gapRate: null });
  });

  it('keeps only coverage-gap rows seen in 3+ workspaces', () => {
    const r = computeInsights({
      events: [], feedback: [],
      coverageGaps: [
        { kind: 'unread-manifest', ecosystem: null, basename: 'conanfile.txt', tenants: 5, targets: 9, entries: 9, components: 0 },
        { kind: 'parse-error', ecosystem: 'npm', basename: 'acme-secret.lock', tenants: 1, targets: 1, entries: 1, components: 4 },
      ],
    }, { now: NOW });
    expect(r.scanHealth.coverageGaps).toEqual([{ kind: 'unread-manifest', ecosystem: null, basename: 'conanfile.txt', workspaces: 5, components: 0 }]);
  });

  it('lists false-positive candidates reported by 3+ workspaces, merged with not-affected triage', () => {
    const feedback = [...ws(3).map((t) => wrong(t, 'GHSA-aaaa-aaaa-aaaa', 'not-used')), wrong('ws-1', 'GHSA-aaaa-aaaa-aaaa', 'wrong-version'), ...['ws-1', 'ws-2'].map((t) => wrong(t, 'GHSA-bbbb-bbbb-bbbb'))];
    const r = computeInsights({ events: [], feedback, notAffected: [{ advisoryId: 'GHSA-cccc-cccc-cccc', ecosystem: 'pypi', workspaces: 4, findings: 11 }, { advisoryId: 'GHSA-dddd-dddd-dddd', ecosystem: 'pypi', workspaces: 2, findings: 30 }] }, { now: NOW });
    expect(r.quality.falsePositiveCandidates).toEqual([
      { advisoryId: 'GHSA-cccc-cccc-cccc', ecosystem: 'pypi', reports: 0, workspaces: 4, notAffected: 11, reasons: {} },
      { advisoryId: 'GHSA-aaaa-aaaa-aaaa', ecosystem: 'npm', reports: 4, workspaces: 3, notAffected: 0, reasons: { 'not-used': 3, 'wrong-version': 1 } },
    ]);
    expect(r.feedback.reasons).toEqual([{ reason: 'not-used', reports: 5 }, { reason: 'wrong-version', reports: null }]);
  });

  it('reports fix PR merge and CI-failure rates by ecosystem', () => {
    const events = ws(3).flatMap((t) => [
      ev('fix_pr_opened', t, ago(3), { ecosystem: 'npm' }), ev('fix_pr_opened', t, ago(3), { ecosystem: 'npm' }),
      ev('fix_pr_merged', t, ago(2), { ecosystem: 'npm' }), ev('fix_pr_failed_ci', t, ago(2), { ecosystem: 'npm' }),
    ]);
    const r = computeInsights({ events: [...events, ev('fix_pr_opened', 'ws-1', ago(1), { ecosystem: 'maven' })], feedback: [] }, { now: NOW });
    expect(r.quality.fixPrs).toEqual([
      { ecosystem: 'npm', opened: 6, merged: 3, failedCi: 3, mergeRate: 0.5, ciFailureRate: 0.5 },
      { ecosystem: 'maven', opened: null, merged: 0, failedCi: 0, mergeRate: null, ciFailureRate: null },
    ]);
  });

  it('turns comments into theme counts and never returns comment text', () => {
    const feedback: FeedbackEntry[] = [
      ...ws(3).map((t) => ({ tenantId: t, actor: hash(t), kind: 'comment' as const, text: `scan is so slow for ${t}-secret-project`, at: ago(1) })),
      { tenantId: 'ws-1', actor: hash('x'), kind: 'comment', text: 'pricing unclear', at: ago(1) },
      ...ws(3).map((t) => ({ tenantId: t, actor: hash(t), kind: 'thumbs' as const, rating: 1 as const, at: ago(1) })),
    ];
    const r = computeInsights({ events: [], feedback }, { now: NOW });
    expect(r.feedback.themes).toEqual([{ theme: 'speed', mentions: 3, workspaces: 3 }]);
    expect(r.feedback.thumbsUp).toBe(3);
    expect(r.feedback.thumbsDown).toBe(0);
    expect(JSON.stringify(r)).not.toMatch(/secret-project|pricing unclear/);
  });

  it('computes cost per active workspace, per scan and per repo from Meter usage and the server price', () => {
    const cost: CostConfig = { serverMonthlyPrice: 60, currency: 'EUR', unitPrices: { perCpuSecond: 0.0001, perEmail: 0.001, perGbMonthStored: 0.02 } };
    const usage = {
      range: { from: '2026-11-01', to: '2026-11-30' },
      tenants: [
        ...ws(4).map((t, i) => ({ tenantId: t, kind: 'cpu_ms' as const, amount: 100_000 * (i + 1), events: 1 })),
        ...ws(4).map((t) => ({ tenantId: t, kind: 'http_request' as const, amount: 50, events: 50 })),
        { tenantId: 'platform' as const, kind: 'cpu_ms' as const, amount: 1_000_000, events: 1 },
      ],
      topLabels: [
        { kind: 'http_request' as const, label: 'registry.npm', amount: 120, events: 120 },
        { kind: 'http_request' as const, label: 'depsdev.api', amount: 40, events: 40 },
        { kind: 'http_request' as const, label: 'osv.api', amount: 20, events: 20 },
        { kind: 'http_request' as const, label: 'github.api', amount: 20, events: 20 },
      ],
    };
    const events = ws(4).flatMap((t) => [scan(t, 3, { npm: [1, 0] }, 1000), scan(t, 2, { npm: [1, 0] }, 1000)]);
    const r = computeInsights({ events, feedback: [], usage, repos: 10, emailsSent: 1000, storageBytes: 5e9 }, { now: NOW, cost });
    expect(r.cost).toMatchObject({
      currency: 'EUR', days: 30, activeWorkspaces: 4, scans: 8, repos: 10,
      totals: { computeSeconds: 2000, httpRequests: 200, registryCalls: 160, advisoryCalls: 20, emailsSent: 1000, storageGb: 5 },
      perScan: { computeSeconds: 250, registryCalls: 20, advisoryCalls: 2.5 },
      monthly: { server: 60, metered: 1.3, total: 61.3, perActiveWorkspace: 15.33, perRepo: 6.13 },
      perWorkspaceMetered: { p50: 0.02, p95: 0.04 },
    });
  });

  it('withholds per-workspace cost when fewer than 3 workspaces are active', () => {
    const usage = { range: { from: '2026-11-01', to: '2026-11-30' }, tenants: [{ tenantId: 'only', kind: 'cpu_ms' as const, amount: 5000, events: 1 }], topLabels: [] };
    const r = computeInsights({ events: [], feedback: [], usage }, { now: NOW, cost: { serverMonthlyPrice: 60 } });
    expect(r.cost!.activeWorkspaces).toBeNull();
    expect(r.cost!.monthly.perActiveWorkspace).toBeNull();
    expect(r.cost!.perWorkspaceMetered.p50).toBeNull();
  });

  it('never puts a workspace id or actor into the report', () => {
    const tenants = ws(5, 'tenant-zz');
    const events = [...funnel(tenants, 10, 6), ...tenants.map((t) => scan(t, 1, { npm: [3, 1] }, 100))];
    const feedback = tenants.map((t) => wrong(t, 'GHSA-aaaa-aaaa-aaaa'));
    const out = JSON.stringify(computeInsights({ events, feedback }, { now: NOW, cost: { serverMonthlyPrice: 10 } }));
    expect(out).not.toMatch(/tenant-zz/);
    for (const t of tenants) expect(out).not.toContain(hash(`${t}-owner`));
  });
});

describe('InsightsService', () => {
  it('loads from the store and tolerates failing optional sources', async () => {
    const store = new InMemoryTelemetryStore();
    store.events.push(...funnel(ws(3), 3, 6));
    const svc = new InsightsService({
      store,
      coverage: { platformGaps: async () => { throw new Error('detect down'); } },
      usage: { platformUsage: async () => { throw new Error('down'); } },
      repos: async () => 7,
      cost: { serverMonthlyPrice: 30 },
    });
    const r = await svc.report({ now: NOW, weeks: 4 });
    expect(r.funnel.cohort).toBe(3);
    expect(r.scanHealth.coverageGaps).toEqual([]);
    expect(r.cost!.repos).toBe(7);
  });
});
