/** WP-106 GET /v1/admin/insights: platform admins only, audited, aggregates only. */
import type { AddressInfo } from 'node:net';
import type { Server } from 'node:http';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { T } from '@cvecatcher/contracts/fakes';
import type { HttpClient } from '@cvecatcher/contracts';
import { Router } from '../src/router.js';
import { insightsRoutes, type InsightsReportView, type InsightsRouteOptions } from '../src/routes/insights.js';
import { createApiServer, ROUTES } from '../src/server.js';
import { asRole, startWorld, tokenFor, type World } from './helpers.js';

const report = (over: Partial<InsightsReportView> = {}): InsightsReportView => ({
  generatedAt: '2026-11-28T12:00:00.000Z', window: { from: '2026-09-07T00:00:00.000Z', to: '2026-11-28T12:00:00.000Z', weeks: 12 },
  minWorkspaces: 3, suppressedCells: 4, funnel: { cohort: 12 }, ...over,
});

let world: World;
const servers: Server[] = [];
beforeAll(async () => { world = await startWorld(); });
afterAll(async () => {
  for (const s of servers) await new Promise<void>((r) => s.close(() => r()));
  await world.close();
});

async function serve(opts: Partial<InsightsRouteOptions> = {}) {
  const calls: { now: string; weeks?: number }[] = [];
  const insights = opts.insights ?? { report: async (q: { now: string; weeks?: number }) => { calls.push(q); return report({ window: { from: 'x', to: q.now, weeks: q.weeks ?? 12 } }); } };
  const router = new Router([...ROUTES, ...insightsRoutes({ ...opts, insights })]);
  const server = createApiServer(world.deps, router);
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
  servers.push(server);
  const base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  const get = async (path: string, token: string | null) => {
    const res = await fetch(base + path, { headers: token ? { authorization: `Bearer ${token}` } : {} });
    return { status: res.status, json: (await res.json()) as Record<string, any>, headers: res.headers };
  };
  return { get, calls };
}
const platformAdmin = () => tokenFor({ roles: ['platform-admin'], email: 'ops@cvecatcher.example' });

describe('GET /v1/admin/insights', () => {
  it('returns the aggregate report to platform admins, audited, not cached', async () => {
    const { get, calls } = await serve();
    const before = (await world.audit.list(T)).length;
    const r = await get('/v1/admin/insights?weeks=8', platformAdmin());
    expect(r.status).toBe(200);
    expect(r.json.window.weeks).toBe(8);
    expect(r.headers.get('cache-control')).toBe('no-store');
    expect(calls).toEqual([{ now: '2026-11-28T12:00:00.000Z', weeks: 8 }]);
    const audit = (await world.audit.list(T)).slice(before);
    expect(audit.map((e) => [e.action, e.data.weeks, e.data.suppressedCells])).toEqual([['insights.read', 8, 4]]);
  });

  it('is closed to every customer role, anonymous callers and a failing second check', async () => {
    const { get } = await serve();
    for (const role of ['viewer', 'team-owner', 'security-admin', 'tenant-admin'] as const) expect((await get('/v1/admin/insights', asRole(role))).status, role).toBe(403);
    expect((await get('/v1/admin/insights', null)).status).toBe(401);
    const strict = await serve({ isPlatformAdmin: () => false });
    expect((await strict.get('/v1/admin/insights', platformAdmin())).status).toBe(403);
  });

  it('bounds weeks', async () => {
    const { get } = await serve();
    expect((await get('/v1/admin/insights?weeks=0', platformAdmin())).status).toBe(400);
    expect((await get('/v1/admin/insights?weeks=27', platformAdmin())).status).toBe(400);
  });

  it('refuses a source that would return cells below 3 workspaces', async () => {
    const { get } = await serve({ insights: { report: async () => report({ minWorkspaces: 1 }) } });
    expect((await get('/v1/admin/insights', platformAdmin())).status).toBe(500);
  });
});
