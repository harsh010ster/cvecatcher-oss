import type { AddressInfo } from 'node:net';
import type { Server } from 'node:http';
import { fileURLToPath } from 'node:url';
import { afterEach, describe, expect, it } from 'vitest';
import type { UsageRecord } from '@cvecatcher/contracts';
import { fixedClock, T } from '@cvecatcher/contracts/fakes';
import { createPgliteDb, migrate, type Db } from '@cvecatcher/platform-core';
// TODO(WP-78): import from '@cvecatcher/platform-core' once the barrel exports './metering/index.js'.
import { BatchingMeter, PgUsageRepository } from '../../../packages/platform-core/src/metering/index.js';
import type { Role } from '../src/rbac.js';
import { Router } from '../src/router.js';
import { createApiServer, ROUTES } from '../src/server.js';
import { platformAdminsOf, usageRoutes, USAGE_PERMISSION } from '../src/routes/usage.js';
import { asRole, NOW, startWorld, type World } from './helpers.js';

const MIGRATIONS = fileURLToPath(new URL('../../../packages/platform-core/migrations', import.meta.url));

let w: World | undefined;
let db: Db | undefined;
let server: Server | undefined;
afterEach(async () => {
  if (server) await new Promise<void>((r) => server!.close(() => r()));
  await w?.close();
  await db?.close();
  server = undefined;
  w = undefined;
  db = undefined;
});

async function setup(opts: { platformAdmin?: boolean } = {}) {
  db = await createPgliteDb();
  await migrate(db, [MIGRATIONS]);
  const meter = new BatchingMeter({ db, clock: fixedClock(NOW) });
  const recs: UsageRecord[] = [
    { tenantId: T, product: 'detect', kind: 'temporal_action', label: 'triageFinding', amount: 12 },
    { tenantId: T, product: 'detect', kind: 'ai_tokens', label: 'anthropic.claude-sonnet', amount: 4000 },
    { tenantId: T, product: 'watch', kind: 'http_request', label: 'registry.npm', amount: 30 },
    { tenantId: 't-other', product: 'fix', kind: 'ai_tokens', label: 'anthropic.claude-haiku', amount: 9000 },
    { tenantId: 'platform', product: 'platform', kind: 'http_request', label: 'registry.npm', amount: 100 },
  ];
  for (const r of recs) meter.record(r);
  await meter.flush();

  w = await startWorld();
  // The integration gates /v1/admin/usage with the platform-admin role (coverage.admin permission) as well.
  const routes = usageRoutes({ usage: new PgUsageRepository(db), ...(opts.platformAdmin ? { isPlatformAdmin: (p) => p.roles.includes('platform-admin') } : {}) });
  server = createApiServer(w.deps, new Router([...ROUTES, ...routes]));
  await new Promise<void>((r) => server!.listen(0, '127.0.0.1', r));
  const base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  return async (path: string, token: string | null) => {
    const res = await fetch(base + path, { headers: token === null ? {} : { authorization: `Bearer ${token}` } });
    return { status: res.status, json: (await res.json()) as any };
  };
}

describe('GET /v1/usage', () => {
  it('tenant admin sees its own usage per product and kind for the last 30 days', async () => {
    const call = await setup();
    const r = await call('/v1/usage', asRole('tenant-admin'));
    expect(r.status).toBe(200);
    expect(r.json.tenantId).toBe(T);
    expect(r.json.range).toEqual({ from: '2026-10-30', to: '2026-11-28' });
    expect(r.json.totals).toEqual([
      { product: 'detect', kind: 'ai_tokens', amount: 4000, events: 1 },
      { product: 'detect', kind: 'temporal_action', amount: 12, events: 1 },
      { product: 'watch', kind: 'http_request', amount: 30, events: 1 },
    ]);
    expect(r.json.daily).toHaveLength(3);
    expect(JSON.stringify(r.json)).not.toMatch(/t-other|platform/);
  });

  it('validates ?days', async () => {
    const call = await setup();
    expect((await call('/v1/usage?days=7', asRole('tenant-admin'))).json.range).toEqual({ from: '2026-11-22', to: '2026-11-28' });
    expect((await call('/v1/usage?days=0', asRole('tenant-admin'))).status).toBe(400);
    expect((await call('/v1/usage?days=91', asRole('tenant-admin'))).status).toBe(400);
  });

  it.each<Role>(['viewer', 'team-owner', 'security-admin'])('denies %s (403) and anonymous callers (401)', async (role) => {
    const call = await setup({ platformAdmin: true });
    expect((await call('/v1/usage', asRole(role))).status).toBe(403);
    expect((await call('/v1/admin/usage', asRole(role))).status).toBe(403);
    expect((await call('/v1/usage', null)).status).toBe(401);
  });
});

describe('GET /v1/admin/usage', () => {
  it('is closed by default, even for tenant admins', async () => {
    const call = await setup();
    expect((await call('/v1/admin/usage', asRole('tenant-admin'))).status).toBe(403);
  });

  it('platform admin sees per-tenant totals and top labels', async () => {
    const call = await setup({ platformAdmin: true });
    expect((await call('/v1/admin/usage?top=1', asRole('tenant-admin'))).status).toBe(403); // a tenant role, even admin
    const r = await call('/v1/admin/usage?top=1', asRole('platform-admin'));
    expect(r.status).toBe(200);
    expect(r.json.tenants).toEqual([
      { tenantId: 'platform', totals: { http_request: 100 } },
      { tenantId: T, totals: { ai_tokens: 4000, http_request: 30, temporal_action: 12 } },
      { tenantId: 't-other', totals: { ai_tokens: 9000 } },
    ]);
    expect(r.json.topLabels).toEqual([
      { kind: 'ai_tokens', label: 'anthropic.claude-haiku', amount: 9000, events: 1 },
      { kind: 'http_request', label: 'registry.npm', amount: 130, events: 2 },
      { kind: 'temporal_action', label: 'triageFinding', amount: 12, events: 1 },
    ]);
    expect((await call('/v1/admin/usage?top=0', asRole('platform-admin'))).status).toBe(400);
  });

  it('platformAdminsOf needs the operator tenant and the role', () => {
    const isAdmin = platformAdminsOf(['t-operator']);
    const p = (tenantId: string, roles: Role[]) => ({ tenantId, roles }) as unknown as Parameters<typeof isAdmin>[0];
    expect(isAdmin(p('t-operator', ['tenant-admin']))).toBe(true);
    expect(isAdmin(p('t-operator', ['security-admin']))).toBe(false);
    expect(isAdmin(p('t-acme', ['tenant-admin']))).toBe(false);
    expect(USAGE_PERMISSION).toBe('entitlements.read');
  });
});
