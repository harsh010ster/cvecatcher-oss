/** GET /v1/reports/scans (list, latest per repository) and /v1/reports/scans/:id through the router. */
import type { AddressInfo } from 'node:net';
import type { Server } from 'node:http';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import type { TenantContext } from '@cvecatcher/contracts';
import { ADV_LODASH, sampleAsset, sampleFinding, T } from '@cvecatcher/contracts/fakes';
import { buildScanReport, type ScanReport } from '@cvecatcher/platform-core';
import { Router } from '../src/router.js';
import { scanReportRoutes, type ScanReportReader } from '../src/routes/scan-reports.js';
import { createApiServer, ROUTES } from '../src/server.js';
import { asRole, startWorld, tokenFor, type World } from './helpers.js';

function finding(name: string, team: string, over: { state?: 'AFFECTED' | 'NOT_AFFECTED' } = {}) {
  const asset = sampleAsset(name, '1.0.0', 'npm', { location: { targetId: 'tgt-shop', manifestPath: 'package-lock.json', direct: true } });
  const f = sampleFinding(asset, ADV_LODASH, { state: over.state ?? 'AFFECTED' });
  return { ...f, id: `f-${name}`, owner: { ...f.owner, teamId: team } };
}

const report = (checkId: string, scannedAt: string, targetId = 'tgt-shop', targetRef = 'acme/shop'): ScanReport => buildScanReport({
  tenantId: T, targetId, targetRef, checkId, scannedAt, revision: 'abc123',
  findings: [finding('lodash', 'payments'), finding('yaml', 'web', { state: 'NOT_AFFECTED' })],
  coverage: { checked: 9, total: 10 }, gaps: [{ kind: 'parse-error', ecosystem: null, basename: 'pom.xml', entries: 1, components: 1 }],
});

class MemReports implements ScanReportReader {
  constructor(private readonly all: ScanReport[]) {}
  private mine(ctx: TenantContext) { return this.all.filter((r) => r.tenantId === ctx.tenantId).sort((a, b) => (a.scannedAt < b.scannedAt ? 1 : -1)); }
  async list(ctx: TenantContext, q: { targetId?: string; limit?: number; before?: string } = {}) {
    return this.mine(ctx).filter((r) => (!q.targetId || r.targetId === q.targetId) && (!q.before || r.scannedAt < q.before)).slice(0, q.limit ?? 50);
  }
  async latestPerTarget(ctx: TenantContext) {
    const seen = new Set<string>();
    return this.mine(ctx).filter((r) => (seen.has(r.targetId) ? false : (seen.add(r.targetId), true)));
  }
  async get(ctx: TenantContext, id: string) { return this.mine(ctx).find((r) => r.id === id) ?? null; }
}

describe('GET /v1/reports/scans', () => {
  let world: World;
  const servers: Server[] = [];
  const r1 = report('c1', '2026-12-01T06:00:00.000Z');
  const r2 = report('c2', '2026-12-02T06:00:00.000Z');
  const r3 = report('c3', '2026-12-01T07:00:00.000Z', 'tgt-web', 'acme/web');

  async function serve(reports?: ScanReportReader) {
    const server = createApiServer(world.deps, new Router([...ROUTES, ...scanReportRoutes(reports ? { reports } : {})]));
    await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
    servers.push(server);
    const base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
    return async (path: string, token: string | null = tokenFor()) => {
      const res = await fetch(base + path, { headers: token === null ? {} : { authorization: `Bearer ${token}` } });
      return { status: res.status, json: (await res.json()) as any };
    };
  }

  beforeAll(async () => { world = await startWorld({ entitlements: ['detect'] }); });
  afterAll(async () => {
    for (const s of servers) await new Promise<void>((r) => s.close(() => r()));
    await world.close();
  });

  it('lists reports newest first without finding rows, filters by repository, pages with before', async () => {
    const call = await serve(new MemReports([r1, r2, r3]));
    const all = await call('/v1/reports/scans');
    expect(all.status).toBe(200);
    expect(all.json.items.map((i: any) => i.id)).toEqual([r2.id, r3.id, r1.id]);
    expect(all.json.items[0]).toMatchObject({ targetRef: 'acme/shop', revision: 'abc123', counts: { found: 2, open: 1, notAffected: 1 }, coverage: { checked: 9, total: 10 } });
    expect(all.json.items[0].findings).toBeUndefined();
    expect((await call('/v1/reports/scans?repo=tgt-web')).json.items.map((i: any) => i.id)).toEqual([r3.id]);
    const page = await call('/v1/reports/scans?limit=1');
    expect(page.json).toMatchObject({ items: [{ id: r2.id }], nextBefore: r2.scannedAt });
    expect((await call('/v1/reports/scans?view=latest')).json.items.map((i: any) => i.id)).toEqual([r2.id, r3.id]);
  });

  it('returns one report with its findings as they were and the gaps; 404 for an unknown id', async () => {
    const call = await serve(new MemReports([r1]));
    const one = await call(`/v1/reports/scans/${r1.id}`);
    expect(one.status).toBe(200);
    expect(one.json.findings.map((f: any) => [f.packageName, f.status])).toEqual([['lodash', 'open'], ['yaml', 'not-affected']]);
    expect(one.json.gaps).toEqual([{ kind: 'parse-error', entries: 1, components: 1, files: ['pom.xml'], ecosystems: [] }]);
    expect((await call('/v1/reports/scans/rpt_000000000000000000000000')).status).toBe(404);
    expect((await call('/v1/reports/scans/not-an-id')).status).toBe(404);
  });

  it('a team-scoped principal sees only its rows, recounted, and no coverage or gaps', async () => {
    const call = await serve(new MemReports([r1]));
    const one = await call(`/v1/reports/scans/${r1.id}`, asRole('team-owner', ['web']));
    expect(one.status).toBe(200);
    expect(one.json.findings.map((f: any) => f.packageName)).toEqual(['yaml']);
    expect(one.json).toMatchObject({ counts: { found: 1, open: 0, notAffected: 1 }, coverage: null, gaps: [] });
    expect((await call(`/v1/reports/scans/${r1.id}`, asRole('team-owner', ['nobody']))).status).toBe(404);
  });

  it('validates parameters, needs a token, and answers 503 without a store', async () => {
    const call = await serve(new MemReports([]));
    expect((await call('/v1/reports/scans?repo=..%2Fx')).status).toBe(400);
    expect((await call('/v1/reports/scans?view=nope')).status).toBe(400);
    expect((await call('/v1/reports/scans?before=yesterday')).status).toBe(400);
    expect((await call('/v1/reports/scans', null)).status).toBe(401);
    expect((await (await serve())('/v1/reports/scans')).status).toBe(503);
  });
});
