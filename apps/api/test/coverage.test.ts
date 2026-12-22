/**
 * WP-71 coverage routes on PGlite: detect's real PgCoverageStatsStore + migration, the real router/RBAC pipeline.
 */
import type { AddressInfo } from 'node:net';
import type { Server } from 'node:http';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { tenantContext, T } from '@cvecatcher/contracts/fakes';
import { createPgliteDb, type Db } from '@cvecatcher/platform-core';
// TODO(integration): import from '@cvecatcher/detect' once apps/api depends on it (package.json is not WP-71's).
import { migrateDetect, PgCoverageStatsStore } from '@cvecatcher/detect';
import type { CoverageScanStats } from '@cvecatcher/detect';
import type { Role } from '../src/rbac.js';
import { Router } from '../src/router.js';
import { coverageRoutes, type CoverageRouteOptions } from '../src/routes/coverage.js';
import { createApiServer, ROUTES } from '../src/server.js';
import { asRole, startWorld, tokenFor, type World } from './helpers.js';

const OTHER = tenantContext('t-other');
const at = (i: number) => new Date(Date.UTC(2026, 10, 1) + i * 3_600_000).toISOString();
const gap = (kind: CoverageScanStats['gaps'][number]['kind'], ecosystem: string | null, basename: string | null, components = 1) =>
  ({ kind, ecosystem, basename, entries: 1, components });
function scan(targetId: string, i: number, over: Partial<CoverageScanStats> = {}): CoverageScanStats {
  return {
    targetId, scanId: `sbom-${targetId}-${i}`, recordedAt: at(i), total: 10, checked: 5 + i,
    byEcosystem: [{ key: 'npm', total: 6, checked: 5 + Math.min(i, 1) }, { key: 'nuget', total: 4, checked: Math.max(0, i - 1) }],
    gaps: [gap('unsupported-ecosystem', 'nuget', null, 4 - Math.max(0, i - 1))],
    ...over,
  };
}

/** Platform admins: the platform-admin role (rbac.ts), mapped from an operator IdP group in production. */
const isPlatformAdmin: CoverageRouteOptions['isPlatformAdmin'] = (p) => p.roles.includes('platform-admin');
const platformAdminToken = () => tokenFor({ roles: ['platform-admin'], email: 'ops@cvecatcher.example' });

let db: Db;
let world: World;
const servers: Server[] = [];

async function serve(opts: Partial<CoverageRouteOptions> & { tenant?: string } = {}) {
  const store = new PgCoverageStatsStore(db);
  const router = new Router([...ROUTES, ...coverageRoutes({ stats: store, isPlatformAdmin, ...opts })]);
  // The tenant comes from the principal (Wave 13): a deployment for another tenant authenticates principals of that tenant.
  const authenticator = opts.tenant
    ? { authenticate: async (req: Parameters<typeof world.deps.authenticator.authenticate>[0]) => {
      const p = await world.deps.authenticator.authenticate(req);
      return Object.assign(Object.create(Object.getPrototypeOf(p)), p, { tenantId: opts.tenant });
    } }
    : world.deps.authenticator;
  const server = createApiServer({ ...world.deps, authenticator, ...(opts.tenant ? { tenantId: opts.tenant } : {}) }, router);
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
  servers.push(server);
  const base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  return async (path: string, token: string | null = tokenFor()) => {
    const res = await fetch(base + path, { headers: token === null ? {} : { authorization: `Bearer ${token}` } });
    return { status: res.status, json: (await res.json()) as any };
  };
}

beforeAll(async () => {
  world = await startWorld();
  db = await createPgliteDb();
  await migrateDetect(db);
  const store = new PgCoverageStatsStore(db);
  const ctx = tenantContext(T);
  for (let i = 1; i <= 3; i++) await store.record(ctx, scan('tgt-web', i, i === 3 ? { gaps: [gap('unread-manifest', null, 'conanfile.txt'), gap('unsupported-ecosystem', 'nuget', null, 2)] } : {}));
  await store.record(ctx, scan('tgt-api', 1, { gaps: [gap('parse-error', 'npm', 'acme-secret-project.lock')] }));
  await store.record(OTHER, scan('tgt-other-repo', 1, { gaps: [gap('unread-manifest', null, 'conanfile.txt'), gap('parse-error', 'npm', 'other-private.lock')] }));
});
afterAll(async () => {
  for (const s of servers) await new Promise<void>((r) => s.close(() => r()));
  await world.close();
  await db.close();
});

describe('GET /v1/coverage', () => {
  it('returns current coverage per target and ecosystem with the trend over the last scans', async () => {
    const call = await serve();
    const { status, json } = await call('/v1/coverage');
    expect(status).toBe(200);
    expect(json.summary).toEqual({ targets: 2, total: 20, checked: 14, ratio: 0.7 });
    expect(json.trendLimit).toBe(30);
    expect(json.targets.map((t: { targetId: string }) => t.targetId)).toEqual(['tgt-api', 'tgt-web']);
    const web = json.targets[1];
    expect(web).toMatchObject({
      scanId: 'sbom-tgt-web-3', total: 10, checked: 8, ratio: 0.8,
      byEcosystem: [{ key: 'npm', total: 6, checked: 6, ratio: 1 }, { key: 'nuget', total: 4, checked: 2, ratio: 0.5 }],
      gaps: [
        { kind: 'unread-manifest', ecosystem: null, basename: 'conanfile.txt', entries: 1, components: 1 },
        { kind: 'unsupported-ecosystem', ecosystem: 'nuget', basename: null, entries: 1, components: 2 },
      ],
    });
    expect(web.trend).toEqual([1, 2, 3].map((i) => ({
      scanId: `sbom-tgt-web-${i}`, recordedAt: at(i), total: 10, checked: 5 + i, ratio: (5 + i) / 10, gapEntries: i === 3 ? 2 : 1,
    })));

    const one = await call('/v1/coverage?targetId=tgt-web&limit=2');
    expect(one.json.targets.map((t: { targetId: string }) => t.targetId)).toEqual(['tgt-web']);
    expect(one.json.targets[0].trend.map((p: { scanId: string }) => p.scanId)).toEqual(['sbom-tgt-web-2', 'sbom-tgt-web-3']);
    expect((await call('/v1/coverage?limit=0')).status).toBe(400);
    expect((await call('/v1/coverage?targetId=../x')).status).toBe(400);
  });

  it('RLS: a tenant sees only its own targets, in the same database', async () => {
    const mine = await (await serve())('/v1/coverage');
    expect(JSON.stringify(mine.json)).not.toMatch(/tgt-other-repo|other-private/);
    const theirs = await (await serve({ tenant: OTHER.tenantId }))('/v1/coverage', tokenFor({ roles: ['viewer'] }));
    expect(theirs.json.targets.map((t: { targetId: string }) => t.targetId)).toEqual(['tgt-other-repo']);
    expect(JSON.stringify(theirs.json)).not.toMatch(/tgt-web|tgt-api|acme-secret/);
  });

  it('RBAC: tenant-wide readers only', async () => {
    const call = await serve();
    const expected: Record<Role, number> = { viewer: 200, 'security-admin': 200, 'tenant-admin': 200, 'team-owner': 403, 'platform-admin': 403 };
    for (const [role, status] of Object.entries(expected)) expect((await call('/v1/coverage', asRole(role as Role, ['payments']))).status, role).toBe(status);
    expect((await call('/v1/coverage', null)).status).toBe(401);
  });
});

describe('GET /v1/admin/coverage-gaps', () => {
  it('aggregates gap kinds and basenames across tenants with tenant counts, never tenant ids', async () => {
    const before = (await world.audit.list(T)).length;
    const { status, json } = await (await serve())('/v1/admin/coverage-gaps', platformAdminToken());
    expect(status).toBe(200);
    expect(json.minTenants).toBe(2);
    expect(json.gaps).toEqual([
      // Basenames seen in a single tenant are collapsed: no customer file name leaks.
      { kind: 'parse-error', ecosystem: 'npm', basename: '*', tenants: 2, targets: 2, entries: 2, components: 2 },
      { kind: 'unread-manifest', ecosystem: null, basename: 'conanfile.txt', tenants: 2, targets: 2, entries: 2, components: 2 },
      // Only the latest scan of each target counts (tgt-web had 4 nuget components unchecked earlier, 2 now).
      { kind: 'unsupported-ecosystem', ecosystem: 'nuget', basename: null, tenants: 1, targets: 1, entries: 1, components: 2 },
    ]);
    expect(json.byKind).toEqual([
      { kind: 'parse-error', entries: 2, components: 2 }, { kind: 'unread-manifest', entries: 2, components: 2 }, { kind: 'unsupported-ecosystem', entries: 1, components: 2 },
    ]);
    expect(JSON.stringify(json)).not.toMatch(new RegExp(`${T}|t-other|tgt-|sbom-|acme-secret|other-private`));
    // The cross-tenant read is audited in the caller's tenant.
    const events = (await world.audit.list(T)).slice(before);
    expect(events.map((e) => e.action)).toEqual(['coverage.platform_gaps_read']);
    // A caller can raise the privacy floor, never lower it.
    expect((await (await serve())('/v1/admin/coverage-gaps?minTenants=1', platformAdminToken())).json.minTenants).toBe(2);
    expect((await (await serve())('/v1/admin/coverage-gaps?minTenants=5', platformAdminToken())).json.gaps.every((g: { basename: string | null }) => g.basename !== 'conanfile.txt')).toBe(true);
  });

  it('RBAC: platform admins only; tenant roles, even admins, are refused; fails closed when not configured', async () => {
    const call = await serve();
    for (const role of ['viewer', 'team-owner', 'security-admin', 'tenant-admin'] as Role[]) {
      expect((await call('/v1/admin/coverage-gaps', asRole(role, ['payments']))).status, role).toBe(403);
    }
    // A security-admin in an operator-looking group is still a tenant role: refused.
    expect((await call('/v1/admin/coverage-gaps', tokenFor({ roles: ['security-admin'], teams: ['platform-ops'] }))).status).toBe(403);
    expect((await call('/v1/admin/coverage-gaps', null)).status).toBe(401);
    expect((await call('/v1/admin/coverage-gaps', platformAdminToken())).status).toBe(200);
    // The independent operator check fails closed: a deployment can veto even a platform-admin token.
    const vetoed = await serve({ isPlatformAdmin: () => false });
    expect((await vetoed('/v1/admin/coverage-gaps', platformAdminToken())).status).toBe(403);
  });
});
