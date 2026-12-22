/**
 * WP-115 report routes: summary, trend and audit export through the real router/RBAC pipeline, with detect's
 * in-memory coverage store as the scan history; plus the pure urgency ranking with KEV, EPSS changes and ages.
 */
import type { AddressInfo } from 'node:net';
import type { Server } from 'node:http';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import type { Finding } from '@cvecatcher/contracts';
import { findingId } from '@cvecatcher/contracts';
import { ADV_LODASH, sampleAsset, sampleFinding, tenantContext, T } from '@cvecatcher/contracts/fakes';
import { InMemoryCoverageStatsStore } from '@cvecatcher/detect';
import { Router } from '../src/router.js';
import {
  DEFAULT_DUE_DAYS,
  overdueStreak,
  rankByUrgency,
  reportRoutes,
  toCsv,
  urgencyOf,
  weeklyTrend,
  type ExploitationNow,
  type ExploitationSource,
  type ReportRouteOptions,
} from '../src/routes/reports.js';
import { createApiServer, ROUTES } from '../src/server.js';
import { asRole, NOW, startWorld, tokenFor, type World } from './helpers.js';

const DAY = 86_400_000;
const nowMs = Date.parse(NOW); // Saturday 2026-11-28 12:00 UTC
const ago = (ms: number) => new Date(nowMs - ms).toISOString();

function shop(key: string, over: Partial<Finding> & { name?: string; tier?: Finding['priority']['tier']; score?: number; kev?: boolean; epss?: number } = {}): Finding {
  const { name, tier, score, kev, epss, ...rest } = over;
  const asset = sampleAsset(name ?? `pkg-${key}`, '1.0.0', 'npm', { location: { targetId: 'tgt-shop', manifestPath: 'package-lock.json', direct: true } });
  const base = sampleFinding(asset, { ...ADV_LODASH, id: `CVE-2026-${key}` });
  return {
    ...base,
    id: findingId(T, `CVE-2026-${key}`, asset.id, 'payments'),
    advisoryId: `CVE-2026-${key}`,
    targetRef: 'acme/shop',
    priority: { score: score ?? 50, tier: tier ?? 'medium', factors: { ...base.priority.factors, kev: kev ?? false, ...(epss !== undefined ? { epss } : {}) } },
    ...rest,
  };
}

const fix = (to: string) => ({ currentVersion: '1.0.0', targetVersion: to, bump: 'patch' as const, fixedVersions: [to], remainingAdvisories: [], withinConstraint: true, foundAt: NOW });

/** Fixtures: KEV added after first seen, EPSS that jumped today, an overdue critical, an old low, a fix, a new one. */
const F = {
  kevToday: shop('0001', { tier: 'high', score: 60, epss: 0.01, createdAt: ago(3 * DAY), fix: fix('1.0.1') }),
  overdueCritical: shop('0002', { tier: 'critical', score: 90, createdAt: ago(10 * DAY), fix: fix('1.0.1'), remediation: { kind: 'pr', url: 'https://github.com/acme/shop/pull/7', remediator: 'renovate', aiAuthored: false } as Finding['remediation'] }),
  epssJump: shop('0003', { tier: 'medium', score: 40, epss: 0.02, createdAt: ago(1 * DAY) }),
  oldLow: shop('0004', { tier: 'low', score: 10, createdAt: ago(400 * DAY), name: '=HYPERLINK("http://x")' }),
  fixedSince: shop('0005', { tier: 'high', score: 60, state: 'FIXED', createdAt: ago(20 * DAY), fixedAt: ago(1 * DAY), updatedAt: ago(1 * DAY), assigneeRef: 'pref-person-1' }),
  brandNew: shop('0006', { tier: 'medium', score: 40, createdAt: ago(2 * 3_600_000) }),
};

const EXPLOITATION: Record<string, ExploitationNow> = {
  'CVE-2026-0001': { kev: true, kevSince: ago(1 * DAY) },
  'CVE-2026-0003': { kev: false, epss: 0.9 },
};
const exploitation: ExploitationSource = { current: async (ids) => new Map(ids.filter((i) => EXPLOITATION[i]).map((i) => [i, EXPLOITATION[i]!])) };

describe('dynamic urgency (pure)', () => {
  const open = [F.kevToday, F.overdueCritical, F.epssJump, F.oldLow, F.brandNew];
  const order = (m?: Map<string, ExploitationNow>) => rankByUrgency(open, nowMs, m).map((r) => r.finding.advisoryId);

  it('ranks by stored priority, age and due date without today\'s exploitation data', () => {
    expect(order()).toEqual(['CVE-2026-0002', 'CVE-2026-0001', 'CVE-2026-0003', 'CVE-2026-0006', 'CVE-2026-0004']);
  });

  it('moves a finding added to KEV today to the top and an EPSS jump above older findings', () => {
    const m = new Map(Object.entries(EXPLOITATION));
    expect(order(m)).toEqual(['CVE-2026-0001', 'CVE-2026-0002', 'CVE-2026-0003', 'CVE-2026-0006', 'CVE-2026-0004']);
  });

  it('starts the exploited clock at the KEV date, never before first seen, and counts overdue days', () => {
    const kev = urgencyOf(F.kevToday, nowMs, EXPLOITATION['CVE-2026-0001']);
    expect(kev).toMatchObject({ exploited: true, dueAt: new Date(nowMs + DAY).toISOString(), overdueDays: 0, daysLeft: 1 });
    expect(kev.score).toBe(60 + 100 + 1 + 10);
    const crit = urgencyOf(F.overdueCritical, nowMs);
    expect(crit).toMatchObject({ exploited: false, overdueDays: 3, daysLeft: null });
    expect(crit.score).toBe(90 + 20 + 9);
    // A KEV date before first seen does not make an old finding instantly overdue from its KEV date.
    const early = urgencyOf(F.epssJump, nowMs, { kev: true, kevSince: ago(300 * DAY) });
    expect(early.since).toBe(F.epssJump.createdAt);
    expect(early.dueAt).toBe(new Date(nowMs + DAY).toISOString());
    // Low priority has no due date; the policy is configurable.
    expect(urgencyOf(F.oldLow, nowMs)).toMatchObject({ dueAt: null, overdueDays: 0 });
    expect(urgencyOf(F.oldLow, nowMs, undefined, { ...DEFAULT_DUE_DAYS, low: 365 }).overdueDays).toBe(35);
  });

  it('recomputes on every call: the same finding becomes overdue as time passes', () => {
    expect(urgencyOf(F.brandNew, nowMs).overdueDays).toBe(0);
    expect(urgencyOf(F.brandNew, nowMs + 95 * DAY).overdueDays).toBe(6);
  });

  it('counts opened and fixed per week and the streak of weeks without a new overdue finding', () => {
    const weeks = weeklyTrend(Object.values(F), nowMs, 12);
    expect(weeks).toHaveLength(12);
    expect(weeks.at(-1)).toEqual({ weekStart: '2026-11-23T00:00:00.000Z', opened: 3, fixed: 1 });
    expect(weeks.at(-2)).toMatchObject({ opened: 1, fixed: 0 });
    // The critical went overdue this week (25 Nov): no streak.
    expect(overdueStreak(Object.values(F), nowMs, 12, new Map(), DEFAULT_DUE_DAYS)).toBe(0);
    // Fixed in time: four clean weeks (first seen Sunday 8 Nov, in the week of 2 Nov).
    const inTime = shop('0009', { tier: 'critical', score: 90, state: 'FIXED', createdAt: ago(20 * DAY), fixedAt: ago(16 * DAY), updatedAt: ago(16 * DAY) });
    expect(overdueStreak([inTime], nowMs, 12, new Map(), DEFAULT_DUE_DAYS)).toBe(4);
    expect(overdueStreak([], nowMs, 12, new Map(), DEFAULT_DUE_DAYS)).toBe(0);
  });

  it('escapes CSV cells and formula injection', () => {
    const csv = toCsv([{ findingId: 'f,1', advisoryId: '=cmd', aliases: 'a "b"', repository: '-x', package: '@p', version: '1', ecosystem: null, manifestPath: null, priority: 'low', score: 1, exploited: false, epss: null, state: 'NEW', suppression: null, fixVersion: null, firstSeenAt: '', fixedAt: null, updatedAt: '', team: 't', dueAt: null, overdueDays: 0 }]);
    const row = csv.split('\r\n')[1]!;
    expect(row.startsWith(`"f,1",'=cmd,"a ""b""",'-x,'@p,1,`)).toBe(true);
  });
});

describe('report routes', () => {
  let world: World;
  let coverage: InMemoryCoverageStatsStore;
  const servers: Server[] = [];
  const ctx = tenantContext(T);

  async function serve(opts: ReportRouteOptions, w: World = world) {
    const server = createApiServer(w.deps, new Router([...ROUTES, ...reportRoutes(opts)]));
    await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
    servers.push(server);
    const base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
    return async (path: string, token: string | null = tokenFor()) => {
      const res = await fetch(base + path, { headers: token === null ? {} : { authorization: `Bearer ${token}` } });
      const text = await res.text();
      let json: any = null;
      try {
        json = JSON.parse(text);
      } catch {
        /* csv */
      }
      return { status: res.status, json, text, headers: res.headers };
    };
  }

  const full = (): ReportRouteOptions => ({
    coverage,
    exploitation,
    targets: { list: async () => [{ id: 'tgt-shop', tenantId: T, kind: 'repo', ref: 'acme/shop', environment: 'prod', internetFacing: true, active: true } as never] },
    freshness: { freshness: async () => [{ source: 'kev', fetchedAt: ago(3 * 3_600_000) }, { source: 'epss', fetchedAt: ago(50 * 3_600_000) }] },
  });

  beforeAll(async () => {
    world = await startWorld({ entitlements: ['detect', 'watch', 'fix'] });
    for (const f of Object.values(F)) await world.findings.upsert(ctx, f);
    coverage = new InMemoryCoverageStatsStore();
    const scan = (i: number, at: string) => ({
      targetId: 'tgt-shop', scanId: `sbom-shop-${i}`, recordedAt: at, total: 20, checked: 18,
      byEcosystem: [{ key: 'npm', total: 18, checked: 18 }, { key: 'nuget', total: 2, checked: 0 }],
      gaps: [{ kind: 'unsupported-ecosystem' as const, ecosystem: 'nuget', basename: null, entries: 1, components: 2 }],
    });
    await coverage.record(ctx, scan(1, ago(2 * DAY)));
    await coverage.record(ctx, scan(2, ago(3_600_000)));
  });
  afterAll(async () => {
    for (const s of servers) await new Promise<void>((r) => s.close(() => r()));
    await world.close();
  });

  it('summarises one repo: tiles, priorities, coverage, freshness, new and fixed since the last scan, fix first', async () => {
    const call = await serve(full());
    const { status, json } = await call('/v1/reports/summary?repo=tgt-shop');
    expect(status).toBe(200);
    expect(json.scope).toEqual({ kind: 'repo', targetId: 'tgt-shop', ref: 'acme/shop' });
    expect(json.tiles).toEqual({ open: 5, exploited: 1, withFix: 2, coverage: 0.9, notChecked: 2 });
    expect(json.byPriority).toEqual({ critical: 1, high: 1, medium: 2, low: 1 });
    expect(json.coverage.byEcosystem).toEqual([{ key: 'npm', total: 18, checked: 18, ratio: 1 }, { key: 'nuget', total: 2, checked: 0, ratio: 0 }]);
    expect(json.gaps).toEqual([{ targetId: 'tgt-shop', ref: 'acme/shop', kind: 'unsupported-ecosystem', ecosystem: 'nuget', basename: null, entries: 1, components: 2 }]);
    expect(json.freshness).toEqual([
      { source: 'epss', fetchedAt: ago(50 * 3_600_000), ageHours: 50, stale: true },
      { source: 'kev', fetchedAt: ago(3 * 3_600_000), ageHours: 3, stale: false },
    ]);
    expect(json.repos).toEqual([{ targetId: 'tgt-shop', ref: 'acme/shop', lastScanAt: ago(3_600_000), previousScanAt: ago(2 * DAY) }]);
    // First seen after the previous scan (2 days ago): the EPSS jump (1 day) and the brand new one (2 h).
    expect(json.changes.newSinceLastScan).toBe(2);
    expect(json.changes.fixedSinceLastScan).toBe(1);
    expect(json.changes.fixed[0]).toMatchObject({ advisoryId: 'CVE-2026-0005', fixedAt: ago(DAY) });
    expect(json.fixFirst.map((x: any) => x.advisoryId)).toEqual(['CVE-2026-0001', 'CVE-2026-0002', 'CVE-2026-0003', 'CVE-2026-0006', 'CVE-2026-0004']);
    expect(json.fixFirst[1]).toMatchObject({ isNew: false, fixVersion: '1.0.1', urgency: { overdueDays: 3 } });
    expect(json.fixFirst[3]).toMatchObject({ isNew: true });
    expect(json.goals).toEqual({ exploitedOpen: 1, exploitedTotal: 1, fixedThisWeek: 1, overdue: 1 });
    // Two packages, one upgrade each; the exploited one first among equally easy patches.
    expect(json.topUpgrades.map((u: any) => [u.packageName, u.to, u.fixes, u.kev])).toEqual([['pkg-0001', '1.0.1', 1, true], ['pkg-0002', '1.0.1', 1, false]]);
    expect(json.locked).toEqual([]);
    expect(json.exploitation).toEqual(EXPLOITATION);
    expect(JSON.stringify(json)).not.toContain('pref-person-1');
  });

  it('covers the whole workspace by default and ranks the seeded KEV finding first', async () => {
    const call = await serve(full());
    const { status, json } = await call('/v1/reports/summary');
    expect(status).toBe(200);
    expect(json.scope).toEqual({ kind: 'workspace' });
    expect(json.repos.map((r: any) => r.ref)).toEqual(['acme/payments', 'acme/shop']);
    // helpers' payAffected: critical, KEV, first seen 2026-01-01 -> far overdue.
    expect(json.fixFirst[0]).toMatchObject({ targetRef: 'acme/payments', urgency: { exploited: true } });
    expect(json.fixFirst[0].urgency.overdueDays).toBeGreaterThan(300);
  });

  it('returns fix data and upgrade PR links to a detect-only workspace', async () => {
    const w = await startWorld({ entitlements: ['detect'] });
    for (const f of Object.values(F)) await w.findings.upsert(ctx, f);
    try {
      const call = await serve(full(), w);
      const { json } = await call('/v1/reports/summary?repo=tgt-shop');
      expect(json.tiles.withFix).toBeGreaterThan(0);
      expect(json.topUpgrades.length).toBeGreaterThan(0);
      expect(json.topUpgrades.some((u: any) => u.prUrl)).toBe(true);
      expect(json.locked).toEqual([]);
      expect(json.fixFirst.some((x: any) => 'fixVersion' in x)).toBe(true);
      const csv = await call('/v1/reports/export?repo=tgt-shop&format=csv');
      expect(csv.text).toContain('1.0.1');
    } finally {
      await w.close();
    }
    const call = await serve(full());
    const { json } = await call('/v1/reports/summary?repo=tgt-shop');
    // Watch + Fix: the critical's upgrade links its PR.
    const withPr = json.topUpgrades.find((u: any) => u.prUrl);
    expect(withPr?.prUrl).toBe('https://github.com/acme/shop/pull/7');
  });

  it('works without any optional port: stored factors, no scan history, no coverage', async () => {
    const call = await serve({});
    const { status, json } = await call('/v1/reports/summary?repo=tgt-shop');
    expect(status).toBe(200);
    expect(json.coverage).toBeNull();
    expect(json.freshness).toEqual([]);
    expect(json.changes).toMatchObject({ newSinceLastScan: 0, fixedSinceLastScan: 0 });
    expect(json.fixFirst[0].advisoryId).toBe('CVE-2026-0002');
  });

  it('falls back to stored factors when the exploitation source fails', async () => {
    const call = await serve({ ...full(), exploitation: { current: async () => Promise.reject(new Error('down')) } });
    const { status, json } = await call('/v1/reports/summary?repo=tgt-shop');
    expect(status).toBe(200);
    expect(json.fixFirst[0].advisoryId).toBe('CVE-2026-0002');
  });

  it('returns 12 weeks of opened vs fixed and the overdue streak', async () => {
    const call = await serve(full());
    const { status, json } = await call('/v1/reports/trend?repo=tgt-shop');
    expect(status).toBe(200);
    expect(json.weeks).toHaveLength(12);
    expect(json.weeks.at(-1)).toEqual({ weekStart: '2026-11-23T00:00:00.000Z', opened: 3, fixed: 1 });
    expect(json.streakWeeks).toBe(0);
    expect((await call('/v1/reports/trend?weeks=4')).json.weeks).toHaveLength(4);
    expect((await call('/v1/reports/trend?weeks=99')).status).toBe(400);
  });

  it('exports every finding as JSON or CSV, audited, without people', async () => {
    const call = await serve(full());
    const json = await call('/v1/reports/export?repo=tgt-shop');
    expect(json.status).toBe(200);
    expect(json.headers.get('content-disposition')).toBe('attachment; filename="cvecatcher-audit-acme-shop-2026-11-28.json"');
    expect(json.json.rows).toHaveLength(6);
    const fixed = json.json.rows.find((r: any) => r.advisoryId === 'CVE-2026-0005');
    expect(fixed).toMatchObject({ state: 'FIXED', fixedAt: ago(DAY), dueAt: null, overdueDays: 0 });
    expect(json.text).not.toContain('pref-person-1');
    const csv = await call('/v1/reports/export?repo=tgt-shop&format=csv');
    expect(csv.headers.get('content-type')).toBe('text/csv; charset=utf-8');
    const lines = csv.text.trim().split('\r\n');
    expect(lines).toHaveLength(7);
    expect(lines[0]!.startsWith('findingId,advisoryId,aliases,repository,package')).toBe(true);
    expect(csv.text).toContain(`'=HYPERLINK(""http://x"")`);
    const exported = (world.audit.events.get(T) ?? []).filter((e) => e.action === 'report.exported');
    expect(exported.map((e) => e.data)).toMatchObject([{ format: 'json', rows: 6 }, { format: 'csv', rows: 6 }]);
    expect(exported[0]!.subject).toEqual({ type: 'target', id: 'tgt-shop' });
    expect((await call('/v1/reports/export?format=xml')).status).toBe(400);
  });

  it('validates the repo, hides unknown repos and requires a token', async () => {
    const call = await serve(full());
    expect((await call('/v1/reports/summary?repo=../etc')).status).toBe(400);
    expect((await call('/v1/reports/summary?repo=tgt-nope')).status).toBe(404);
    expect((await call('/v1/reports/summary', null)).status).toBe(401);
  });

  it('gives team-scoped principals their teams\' findings and no tenant-wide coverage or scan history', async () => {
    const call = await serve(full());
    const { status, json } = await call('/v1/reports/summary', asRole('team-owner', ['platform']));
    expect(status).toBe(200);
    expect(json.coverage).toBeNull();
    expect(json.gaps).toEqual([]);
    expect(json.fixFirst.every((x: any) => x.targetRef === 'acme/payments')).toBe(true);
    expect(json.tiles.open).toBe(1);
  });
});
