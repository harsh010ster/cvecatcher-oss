/**
 * The Findings list is one row per advisory + package version + repository. Finding identity keeps
 * the manifest path, so the api groups: the finding page lists the row's files, counts and report numbers count rows,
 * and the Findings page's Download (GET /v1/reports/export?view=groups) exports exactly the filtered rows.
 */
import type { AddressInfo } from 'node:net';
import type { Server } from 'node:http';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { findingId, type Finding } from '@cvecatcher/contracts';
import { ADV_LODASH, sampleAsset, sampleFinding, tenantContext, T } from '@cvecatcher/contracts/fakes';
import { Router } from '../src/router.js';
import { groupFindings, reportRoutes, rowsOf } from '../src/routes/reports.js';
import { createApiServer, ROUTES } from '../src/server.js';
import { NOW, startWorld, tokenFor, type World } from './helpers.js';

const ctx = tenantContext(T);

function yaml(manifest: string, over: Partial<Finding> & { version?: string; advisory?: string; tier?: Finding['priority']['tier']; score?: number } = {}): Finding {
  const { version, advisory, tier, score, ...rest } = over;
  const adv = advisory ?? 'CVE-2026-1000';
  const asset = sampleAsset('yaml', version ?? '2.9.1', 'npm', { location: { targetId: 'tgt-shop', manifestPath: manifest, direct: true } });
  const base = sampleFinding(asset, { ...ADV_LODASH, id: adv });
  return {
    ...base,
    id: findingId(T, adv, asset.id, 'payments'),
    advisoryId: adv,
    targetRef: 'acme/shop',
    priority: { ...base.priority, score: score ?? 70, tier: tier ?? 'high' },
    ...rest,
  };
}

const fix = (to: string) => ({ currentVersion: '2.9.1', targetVersion: to, bump: 'patch' as const, fixedVersions: [to], remainingAdvisories: [], withinConstraint: true, foundAt: NOW });

const G = {
  root: yaml('package.json', { createdAt: '2026-11-01T00:00:00.000Z', updatedAt: '2026-11-20T00:00:00.000Z', fix: fix('2.9.2') }),
  web: yaml('web/package.json', { createdAt: '2026-11-05T00:00:00.000Z', updatedAt: '2026-11-27T00:00:00.000Z', fix: fix('2.9.2') }),
  lock: yaml('package-lock.json', { createdAt: '2026-11-03T00:00:00.000Z', updatedAt: '2026-11-10T00:00:00.000Z', fix: fix('2.9.2') }),
  // Same advisory, other version: its own row.
  older: yaml('legacy/package.json', { version: '1.10.0', createdAt: '2026-10-01T00:00:00.000Z', updatedAt: '2026-10-02T00:00:00.000Z' }),
  // Another advisory, low priority, no fix.
  low: yaml('package.json', { advisory: 'CVE-2026-2000', tier: 'low', score: 10, createdAt: '2026-11-02T00:00:00.000Z', updatedAt: '2026-11-02T00:00:00.000Z' }),
};

describe('Findings rows: one per advisory + package version + repository', () => {
  let world: World;
  let server: Server;
  let base: string;
  const get = async (path: string) => {
    const res = await fetch(base + path, { headers: { authorization: `Bearer ${tokenFor()}` } });
    const text = await res.text();
    let json: any = null;
    try {
      json = JSON.parse(text);
    } catch {
      /* csv */
    }
    return { status: res.status, json, text, headers: res.headers };
  };

  beforeAll(async () => {
    world = await startWorld({ entitlements: ['detect', 'watch', 'fix'] });
    // The seeded fixtures live in other repos: only this file's findings are in acme/shop.
    for (const f of Object.values(G)) await world.findings.upsert(ctx, f);
    server = createApiServer(world.deps, new Router([...ROUTES.filter((r) => !r.path.startsWith('/v1/reports/')), ...reportRoutes({})]));
    await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
    base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  });
  afterAll(async () => {
    await new Promise<void>((r) => server.close(() => r()));
    await world.close();
  });

  it('groups three manifests of yaml@2.9.1 into one row; first seen = earliest, updated = latest', () => {
    const groups = groupFindings(Object.values(G));
    expect(groups).toHaveLength(3);
    const g = groups.find((x) => x.findings.length === 3)!;
    expect(g.files).toEqual(['package-lock.json', 'package.json', 'web/package.json']);
    expect(g.createdAt).toBe('2026-11-01T00:00:00.000Z');
    expect(g.updatedAt).toBe('2026-11-27T00:00:00.000Z');
    expect(rowsOf(Object.values(G))).toHaveLength(3);
  });

  it('the finding page lists every file of its row', async () => {
    const r = await get(`/v1/findings/${encodeURIComponent(G.web.id)}`);
    expect(r.status).toBe(200);
    expect(r.json.files.map((f: any) => f.manifestPath)).toEqual(['package-lock.json', 'package.json', 'web/package.json']);
    expect(r.json.files.map((f: any) => f.findingId).sort()).toEqual([G.root.id, G.web.id, G.lock.id].sort());
    const other = await get(`/v1/findings/${encodeURIComponent(G.older.id)}`);
    expect(other.json.files).toEqual([{ findingId: G.older.id, manifestPath: 'legacy/package.json', state: G.older.state }]);
  });

  it('counts and the report count rows, not files', async () => {
    const before = await get('/v1/findings/counts');
    const findingsInShop = Object.values(G).length;
    // Seeded findings elsewhere count once each; ours count as three rows instead of five.
    expect(before.json.total).toBe(rowsOf(await allVisible(world)).length);
    expect(before.json.total).toBe((await allVisible(world)).length - findingsInShop + 3);
    const summary = await get('/v1/reports/summary?repo=tgt-shop');
    expect(summary.json.tiles.open).toBe(3);
    expect(summary.json.tiles.withFix).toBe(1);
    expect(summary.json.topUpgrades[0]).toMatchObject({ packageName: 'yaml', to: '2.9.2', fixes: 1 });
    expect(summary.json.topUpgrades[0].findingIds).toHaveLength(3);
    expect(summary.json.fixFirst.filter((x: any) => x.advisoryId === 'CVE-2026-1000' && x.version === '2.9.1')).toHaveLength(1);
  });

  it('Download exports exactly the filtered rows, one line per row with the files joined', async () => {
    const all = await get('/v1/reports/export?view=groups&format=csv&ref=acme%2Fshop');
    expect(all.status).toBe(200);
    expect(all.headers.get('content-type')).toBe('text/csv; charset=utf-8');
    expect(all.headers.get('content-disposition')).toMatch(/filename="cvecatcher-findings-\d{4}-\d{2}-\d{2}\.csv"/);
    const lines = all.text.trim().split('\r\n');
    expect(lines[0]).toBe('advisoryId,aliases,repository,package,version,ecosystem,files,fileCount,status,suppression,priority,score,exploited,epss,fixVersion,added,updated,teams,assignedTeam,assignedPerson,dueAt,overdueDays,findingIds');
    expect(lines).toHaveLength(4);
    const row = lines.find((l) => l.includes(',2.9.1,'))!;
    expect(row).toContain(',package-lock.json; package.json; web/package.json,3,');
    expect(row).toContain(',2026-11-01T00:00:00.000Z,2026-11-27T00:00:00.000Z,');
    const low = await get('/v1/reports/export?view=groups&format=json&ref=acme%2Fshop&priority=low');
    expect(low.json.rows.map((r: any) => r.advisoryId)).toEqual(['CVE-2026-2000']);
    const withFix = await get('/v1/reports/export?view=groups&format=json&ref=acme%2Fshop&fix=yes');
    expect(withFix.json.rows).toHaveLength(1);
    expect(withFix.json.rows[0]).toMatchObject({ version: '2.9.1', fileCount: 3, status: 'NEW', fixVersion: '2.9.2', suppression: null });
    expect((await get('/v1/reports/export?view=groups&format=json&ref=acme%2Fshop&suppressed=only')).json.rows).toEqual([]);
    expect((await get('/v1/reports/export?view=groups&priority=urgent')).status).toBe(400);
    expect((await get('/v1/reports/export?view=other')).status).toBe(400);
    const audited = (world.audit.events.get(T) ?? []).filter((e) => e.action === 'report.exported');
    expect(audited[0]?.data).toMatchObject({ format: 'csv', rows: 3, view: 'groups' });
  });
});

async function allVisible(world: World): Promise<Finding[]> {
  const page = await world.findings.listByState(ctx, ['NEW', 'NEEDS_HUMAN', 'AFFECTED', 'FIX_AVAILABLE', 'PR_OPEN', 'AWAITING_REVIEW', 'AUTO_MERGED', 'NOT_AFFECTED', 'FIXED'], { limit: 10_000 });
  return page.items;
}
