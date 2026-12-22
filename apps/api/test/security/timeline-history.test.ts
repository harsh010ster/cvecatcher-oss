/**
 * WP-124 security: GET /v1/repos/:repo/timeline over the real check history (platform-core PgCheckHistoryRepository on
 * PGlite, RLS). Another workspace's records for the same target id never show; another workspace's repository is a 404
 * like a missing one (the IDOR matrix in idor.test.ts covers the route's :repo parameter).
 */
import type { AddressInfo } from 'node:net';
import type { Server } from 'node:http';
import { fileURLToPath } from 'node:url';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createPgliteDb, migrate, type Db } from '@cvecatcher/platform-core';
import { tenantContext, T } from '@cvecatcher/contracts/fakes';
// The store is not in platform-core's barrel yet (integrator wiring); the test uses its source directly.
import { PgCheckHistoryRepository } from '../../../../packages/platform-core/src/store/check-history.js';
import { Router } from '../../src/router.js';
import { timelineRoutes } from '../../src/routes/timeline.js';
import { createApiServer, ROUTES } from '../../src/server.js';
import { startWorld, tokenFor, type World } from '../helpers.js';

const MIGRATIONS = fileURLToPath(new URL('../../../../packages/platform-core/migrations', import.meta.url));

describe('timeline over the stored check history: workspace isolation', () => {
  let db: Db;
  let world: World;
  let server: Server;
  let base = '';

  beforeAll(async () => {
    db = await createPgliteDb();
    await migrate(db, [MIGRATIONS]);
    const checks = new PgCheckHistoryRepository(db);
    const rec = (tenantId: string, checkId: string, newIds: string[]) => checks.record(tenantContext(tenantId), {
      tenantId, targetId: 'tgt-shop', checkId, checkedAt: '2026-11-30T06:10:00.000Z', kind: 'daily-match', revision: `${tenantId}-rev`,
      counts: { open: newIds.length, exploited: 0 }, newFindingIds: newIds, fixedFindingIds: [], escalatedFindingIds: [],
    });
    await rec(T, 'mine', []);
    await rec('t-other', 'theirs', ['finding:t-other|CVE-1|a|b']);
    world = await startWorld({ entitlements: ['detect'] });
    const targets = {
      list: async () => [
        { id: 'tgt-shop', tenantId: T, kind: 'repo', ref: 'acme/shop', environment: 'prod', internetFacing: true, active: true },
        { id: 'tgt-theirs', tenantId: 't-other', kind: 'repo', ref: 'other/shop', environment: 'prod', internetFacing: true, active: true },
      ] as never,
    };
    server = createApiServer(world.deps, new Router([...ROUTES, ...timelineRoutes({ targets, checks })]));
    await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
    base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  });
  afterAll(async () => {
    await new Promise<void>((r) => server.close(() => r()));
    await world.close();
    await db.close();
  });

  const get = async (path: string) => {
    const res = await fetch(base + path, { headers: { authorization: `Bearer ${tokenFor()}` } });
    return { status: res.status, json: (await res.json()) as any };
  };

  it('shows only the caller workspace records for a target id both workspaces use', async () => {
    const { status, json } = await get('/v1/repos/tgt-shop/timeline');
    expect(status).toBe(200);
    expect(json.exact).toBe(true);
    expect(json.entries.map((e: any) => [e.checkId, e.revision])).toEqual([['mine', `${T}-rev`]]);
    expect(JSON.stringify(json)).not.toContain('t-other');
  });

  it("answers 404 for another workspace's repository", async () => {
    expect((await get('/v1/repos/tgt-theirs/timeline')).status).toBe(404);
  });
});
