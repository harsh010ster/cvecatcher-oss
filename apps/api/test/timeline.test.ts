/**
 * WP-123 GET /v1/repos/:repo/timeline through the real router/RBAC pipeline, with detect's in-memory coverage store as
 * the scan history; plus the pure reconstruction (the same fixture as apps/web test/checks.test.ts).
 */
import type { AddressInfo } from 'node:net';
import type { Server } from 'node:http';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import type { CheckRecord, Finding } from '@cvecatcher/contracts';
import { findingId } from '@cvecatcher/contracts';
import { ADV_LODASH, sampleAsset, sampleFinding, tenantContext, T } from '@cvecatcher/contracts/fakes';
import { InMemoryCoverageStatsStore } from '@cvecatcher/detect';
import { Router } from '../src/router.js';
import { buildCheckTimeline, entriesFromRecords, timelineRoutes, type TimelineRouteOptions } from '../src/routes/timeline.js';
import { createApiServer, ROUTES } from '../src/server.js';
import { asRole, NOW, startWorld, tokenFor, type World } from './helpers.js';

const DAY = 86_400_000;
const nowMs = Date.parse(NOW);
const ago = (ms: number) => new Date(nowMs - ms).toISOString();

function shop(key: string, over: Partial<Finding> & { kev?: boolean } = {}): Finding {
  const { kev, ...rest } = over;
  const asset = sampleAsset(`pkg-${key}`, '1.0.0', 'npm', { location: { targetId: 'tgt-shop', manifestPath: 'package-lock.json', direct: true } });
  const base = sampleFinding(asset, { ...ADV_LODASH, id: `CVE-2026-${key}` });
  return {
    ...base,
    id: findingId(T, `CVE-2026-${key}`, asset.id, 'payments'),
    advisoryId: `CVE-2026-${key}`,
    targetRef: 'acme/shop',
    priority: { ...base.priority, factors: { ...base.priority.factors, kev: kev ?? false } },
    ...rest,
  };
}

/** Checks 4, 3, 2 days and 1 hour ago. */
const CHECKS = [4 * DAY, 3 * DAY, 2 * DAY, 3_600_000].map((ms, i) => ({ checkId: `scan-${i + 1}`, checkedAt: ago(ms) }));
const F = {
  old: shop('0001', { createdAt: ago(10 * DAY), kev: true }),
  fixedDay3: shop('0002', { createdAt: ago(10 * DAY), state: 'FIXED', fixedAt: ago(3.2 * DAY), updatedAt: ago(3.2 * DAY) }),
  newLast: shop('0003', { createdAt: ago(6 * 3_600_000) }),
  newDay2: shop('0004', { createdAt: ago(3.5 * DAY) }),
};

describe('buildCheckTimeline (pure)', () => {
  it('gives one entry per check, newest first: new, fixed, open counts and quiet checks', () => {
    const t = buildCheckTimeline(Object.values(F), CHECKS);
    expect(t.map((e) => [e.checkId, e.newCount, e.fixedCount, e.counts.open, e.quiet, e.first])).toEqual([
      ['scan-4', 1, 0, 3, false, false],
      ['scan-3', 0, 0, 2, true, false],
      ['scan-2', 1, 1, 2, false, false],
      ['scan-1', 0, 0, 2, false, true],
    ]);
    expect(t[0]!.newFindingIds).toEqual([F.newLast.id]);
    expect(t[2]!.fixedFindingIds).toEqual([F.fixedDay3.id]);
    expect(t[0]!.counts.exploited).toBe(1);
    expect(buildCheckTimeline([], [])).toEqual([]);
  });
});

describe('GET /v1/repos/:repo/timeline', () => {
  let world: World;
  let coverage: InMemoryCoverageStatsStore;
  const servers: Server[] = [];
  const ctx = tenantContext(T);

  async function serve(opts: TimelineRouteOptions) {
    const server = createApiServer(world.deps, new Router([...ROUTES, ...timelineRoutes(opts)]));
    await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
    servers.push(server);
    const base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
    return async (path: string, token: string | null = tokenFor()) => {
      const res = await fetch(base + path, { headers: token === null ? {} : { authorization: `Bearer ${token}` } });
      return { status: res.status, json: (await res.json()) as any };
    };
  }
  const full = (): TimelineRouteOptions => ({
    coverage,
    targets: { list: async () => [{ id: 'tgt-shop', tenantId: T, kind: 'repo', ref: 'acme/shop', environment: 'prod', internetFacing: true, active: true } as never] },
  });

  beforeAll(async () => {
    world = await startWorld({ entitlements: ['detect', 'watch'] });
    for (const f of Object.values(F)) await world.findings.upsert(ctx, f);
    coverage = new InMemoryCoverageStatsStore();
    for (const c of CHECKS) {
      await coverage.record(ctx, { targetId: 'tgt-shop', scanId: c.checkId, recordedAt: c.checkedAt, total: 10, checked: 10, byEcosystem: [{ key: 'npm', total: 10, checked: 10 }], gaps: [] });
    }
  });
  afterAll(async () => {
    for (const s of servers) await new Promise<void>((r) => s.close(() => r()));
    await world.close();
  });

  it('returns the checks of one repository, newest first, with the next daily check', async () => {
    const call = await serve(full());
    const { status, json } = await call('/v1/repos/tgt-shop/timeline');
    expect(status).toBe(200);
    expect(json.repo).toEqual({ targetId: 'tgt-shop', ref: 'acme/shop' });
    expect(json.exact).toBe(false);
    expect(json.entries.map((e: any) => [e.checkId, e.newCount, e.fixedCount, e.quiet])).toEqual([
      ['scan-4', 1, 0, false],
      ['scan-3', 0, 0, true],
      ['scan-2', 1, 1, false],
      ['scan-1', 0, 0, false],
    ]);
    expect(json.entries[0]).toMatchObject({ checkedAt: ago(3_600_000), revision: null, counts: { open: 3, exploited: 1 } });
    expect(json.nextCheckAt).toBe(new Date(nowMs - 3_600_000 + DAY).toISOString());
  });

  it('cuts the history at the limit but still compares the oldest entry with the check before it', async () => {
    const call = await serve(full());
    const { json } = await call('/v1/repos/tgt-shop/timeline?limit=2');
    expect(json.entries.map((e: any) => [e.checkId, e.first, e.quiet])).toEqual([['scan-4', false, false], ['scan-3', false, true]]);
  });

  it('answers 404 for an unknown repository, 400 for a malformed one, 401 without a token', async () => {
    const call = await serve(full());
    expect((await call('/v1/repos/tgt-nope/timeline')).status).toBe(404);
    expect((await call('/v1/repos/..%2Fx/timeline')).status).toBe(400);
    expect((await call('/v1/repos/tgt-shop/timeline', null)).status).toBe(401);
  });

  it('works without a scan history (no entries) and gives team-scoped principals no tenant-wide history', async () => {
    const bare = await serve({});
    const r = await bare('/v1/repos/tgt-shop/timeline');
    expect(r.status).toBe(200);
    expect(r.json).toMatchObject({ repo: { targetId: 'tgt-shop', ref: 'acme/shop' }, entries: [], nextCheckAt: null });
    const call = await serve(full());
    const team = await call('/v1/repos/tgt-shop/timeline', asRole('team-owner', ['payments']));
    expect(team.status).toBe(200);
    expect(team.json.entries).toEqual([]);
    const other = await call('/v1/repos/tgt-shop/timeline', asRole('team-owner', ['platform']));
    expect(other.status).toBe(404);
  });
});

// ------------------------------------------------------------------------------------------ WP-124 exact mode

function rec(checkId: string, checkedAt: string, over: Partial<CheckRecord> = {}): CheckRecord {
  return {
    tenantId: T, targetId: 'tgt-shop', checkId, checkedAt, kind: 'daily-match', counts: { open: 2, exploited: 0 },
    newFindingIds: [], fixedFindingIds: [], escalatedFindingIds: [], ...over,
  };
}

/** scan, quiet, fixed, back again + escalated, quiet: oldest first. */
const RECORDS: CheckRecord[] = [
  rec('c1', ago(5 * DAY), { kind: 'scan', revision: 'aaa111', newFindingIds: [] }),
  rec('c2', ago(4 * DAY)),
  rec('c3', ago(3 * DAY), { fixedFindingIds: [F.fixedDay3.id], counts: { open: 1, exploited: 0 } }),
  rec('c4', ago(2 * DAY), { kind: 'scan', revision: 'bbb222', newFindingIds: [F.fixedDay3.id, F.newLast.id], escalatedFindingIds: [F.old.id], counts: { open: 3, exploited: 1 } }),
  rec('c5', ago(1 * DAY)),
];

function historyOf(records: readonly CheckRecord[], next: string | null = null): NonNullable<TimelineRouteOptions['checks']> & { asked: number[] } {
  const asked: number[] = [];
  return {
    asked,
    async list(ctx, targetId, opts) {
      asked.push(opts?.limit ?? 30);
      return records.filter((r) => r.tenantId === ctx.tenantId && r.targetId === targetId)
        .sort((a, b) => (a.checkedAt < b.checkedAt ? 1 : -1)).slice(0, opts?.limit ?? 30);
    },
    async nextCheckAt() { return next; },
  };
}

describe('entriesFromRecords (pure, exact mode)', () => {
  it('quiet checks, revisions, fixed, back again and escalations, newest first', () => {
    const e = entriesFromRecords(RECORDS, { limit: 30, complete: true });
    expect(e.map((x) => [x.checkId, x.kind, x.first, x.quiet, x.newCount, x.fixedCount, x.escalatedCount, x.backAgainCount])).toEqual([
      ['c5', 'daily-match', false, true, 0, 0, 0, 0],
      ['c4', 'scan', false, false, 2, 0, 1, 1],
      ['c3', 'daily-match', false, false, 0, 1, 0, 0],
      ['c2', 'daily-match', false, true, 0, 0, 0, 0],
      ['c1', 'scan', true, false, 0, 0, 0, 0],
    ]);
    expect(e[1]).toMatchObject({ revision: 'bbb222', backAgainFindingIds: [F.fixedDay3.id], escalatedFindingIds: [F.old.id], counts: { open: 3, exploited: 1 } });
    expect(e[1]!.newFindingIds).toEqual([F.fixedDay3.id, F.newLast.id].sort());
  });

  it('a cut history has no first entry; limit keeps the newest', () => {
    const e = entriesFromRecords(RECORDS.slice(2), { limit: 2, complete: false });
    expect(e.map((x) => [x.checkId, x.first])).toEqual([['c5', false], ['c4', false]]);
    expect(entriesFromRecords([], { limit: 5, complete: true })).toEqual([]);
  });
});

describe('GET /v1/repos/:repo/timeline with the check history', () => {
  let world: World;
  const servers: Server[] = [];
  const ctx = tenantContext(T);
  const targets = { list: async () => [{ id: 'tgt-shop', tenantId: T, kind: 'repo', ref: 'acme/shop', environment: 'prod', internetFacing: true, active: true } as never] };

  async function serve(opts: TimelineRouteOptions) {
    const server = createApiServer(world.deps, new Router([...ROUTES, ...timelineRoutes(opts)]));
    await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
    servers.push(server);
    const base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
    return async (path: string, token: string | null = tokenFor()) => {
      const res = await fetch(base + path, { headers: token === null ? {} : { authorization: `Bearer ${token}` } });
      return { status: res.status, json: (await res.json()) as any };
    };
  }

  beforeAll(async () => {
    world = await startWorld({ entitlements: ['detect'] });
    for (const f of Object.values(F)) await world.findings.upsert(ctx, f);
  });
  afterAll(async () => {
    for (const s of servers) await new Promise<void>((r) => s.close(() => r()));
    await world.close();
  });

  it('is exact when records exist: revision, kind, quiet checks, back again, escalations, scheduled next check', async () => {
    const next = new Date(nowMs + 5 * 3_600_000).toISOString();
    const history = historyOf(RECORDS, next);
    const call = await serve({ targets, checks: history });
    const { status, json } = await call('/v1/repos/tgt-shop/timeline');
    expect(status).toBe(200);
    expect(json.exact).toBe(true);
    expect(json.nextCheckAt).toBe(next);
    expect(json.entries.map((e: any) => [e.checkId, e.quiet, e.first])).toEqual([['c5', true, false], ['c4', false, false], ['c3', false, false], ['c2', true, false], ['c1', false, true]]);
    expect(json.entries[1]).toMatchObject({ kind: 'scan', revision: 'bbb222', backAgainCount: 1, escalatedCount: 1, newCount: 2 });
    // Reads beyond the limit to recognise "back again".
    expect(history.asked[0]).toBe(30 + 200);
  });

  it('guesses the next check from the last one when the schedule is unknown, and honours limit', async () => {
    const call = await serve({ targets, checks: historyOf(RECORDS, null) });
    const { json } = await call('/v1/repos/tgt-shop/timeline?limit=2');
    expect(json.exact).toBe(true);
    expect(json.entries.map((e: any) => e.checkId)).toEqual(['c5', 'c4']);
    expect(json.nextCheckAt).toBe(new Date(nowMs - DAY + DAY).toISOString());
  });

  it('falls back to the reconstruction when the repository has no record yet', async () => {
    const coverage = new InMemoryCoverageStatsStore();
    for (const c of CHECKS) {
      await coverage.record(ctx, { targetId: 'tgt-shop', scanId: c.checkId, recordedAt: c.checkedAt, total: 10, checked: 10, byEcosystem: [{ key: 'npm', total: 10, checked: 10 }], gaps: [] });
    }
    const call = await serve({ targets, coverage, checks: historyOf([]) });
    const { json } = await call('/v1/repos/tgt-shop/timeline');
    expect(json.exact).toBe(false);
    expect(json.entries.map((e: any) => e.checkId)).toEqual(['scan-4', 'scan-3', 'scan-2', 'scan-1']);
  });

  it('ignores records of another repository or workspace, and gives team-scoped principals no history', async () => {
    const foreign = [rec('x1', ago(DAY), { targetId: 'tgt-other' }), rec('x2', ago(DAY), { tenantId: 't-other' })];
    const call = await serve({ targets, checks: historyOf([...RECORDS, ...foreign]) });
    const all = await call('/v1/repos/tgt-shop/timeline');
    expect(all.json.entries.map((e: any) => e.checkId)).not.toContain('x1');
    const team = await call('/v1/repos/tgt-shop/timeline', asRole('team-owner', ['payments']));
    expect(team.status).toBe(200);
    expect(team.json).toMatchObject({ entries: [], exact: false });
  });
});
