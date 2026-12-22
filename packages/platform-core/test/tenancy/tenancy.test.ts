import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { DEFAULT_RETENTION } from '@cvecatcher/contracts';
import { sampleTenant } from '@cvecatcher/contracts/fakes';
import { PgEntitlementService, PgTenantRepository, TenantRegionChangeError } from '../../src/tenancy/index.js';
import type { Db } from '../../src/runtime/db.js';
import { freshDb } from './db-fixture.js';

let db: Db;
beforeEach(async () => { db = await freshDb(); });
afterEach(async () => { await db.close(); });

describe('PgTenantRepository', () => {
  it('round-trips a tenant including entitlements', async () => {
    const repo = new PgTenantRepository(db);
    const t = sampleTenant({ entitlements: [{ product: 'watch', expiresAt: '2026-02-01T00:00:00.000Z', trial: true }, { product: 'detect' }] });
    await repo.upsert(t);
    expect(await repo.get(t.id)).toEqual({ ...t, entitlements: [{ product: 'detect' }, { product: 'watch', expiresAt: '2026-02-01T00:00:00.000Z', trial: true }] });
    expect(await repo.get('t-missing')).toBeNull();
  });

  it('upsert replaces mutable fields and the entitlement set, keeps createdAt', async () => {
    const repo = new PgTenantRepository(db);
    await repo.upsert(sampleTenant({ entitlements: [{ product: 'detect' }, { product: 'fix' }] }));
    await repo.upsert(sampleTenant({ name: 'Acme GmbH', aiTokenBudget: 5000, aiProvider: 'bedrock-eu', retention: { ...DEFAULT_RETENTION, findingsDays: 365 }, entitlements: [{ product: 'comply' }], createdAt: '2030-01-01T00:00:00.000Z' }));
    const t = await repo.get('t-acme');
    expect(t).toMatchObject({ name: 'Acme GmbH', aiTokenBudget: 5000, aiProvider: 'bedrock-eu', entitlements: [{ product: 'comply' }], createdAt: '2026-01-01T00:00:00.000Z' });
    expect(t?.retention.findingsDays).toBe(365);
  });

  it('refuses to change a tenant region pin', async () => {
    const repo = new PgTenantRepository(db);
    await repo.upsert(sampleTenant());
    await expect(repo.upsert(sampleTenant({ region: 'us' }))).rejects.toBeInstanceOf(TenantRegionChangeError);
    expect((await repo.get('t-acme'))?.region).toBe('eu');
  });

  it('lists tenants sorted by id, each with only its own entitlements', async () => {
    const repo = new PgTenantRepository(db);
    await repo.upsert(sampleTenant({ id: 't-b', entitlements: [{ product: 'fix' }] }));
    await repo.upsert(sampleTenant({ id: 't-a', entitlements: [{ product: 'detect' }] }));
    const list = await repo.list();
    expect(list.map((t) => [t.id, t.entitlements.map((e) => e.product)])).toEqual([['t-a', ['detect']], ['t-b', ['fix']]]);
  });

  it('keeps tenants away from the app role', async () => {
    await new PgTenantRepository(db).upsert(sampleTenant());
    await expect(db.withTenant('t-acme', (sql) => sql.query(`SELECT * FROM tenants`))).rejects.toThrow(/permission denied/);
  });
});

describe('PgEntitlementService', () => {
  beforeEach(async () => {
    const repo = new PgTenantRepository(db);
    await repo.upsert(sampleTenant({ entitlements: [] }));
    await repo.upsert(sampleTenant({ id: 't-other', entitlements: [] }));
  });

  it('compares expiry against `at`, never the wall clock', async () => {
    const svc = new PgEntitlementService(db);
    await svc.grant('t-acme', { product: 'watch', expiresAt: '2026-03-01T00:00:00Z', trial: true });
    await svc.grant('t-acme', { product: 'detect' });
    expect(await svc.has('t-acme', 'watch', '2026-02-28T23:59:59.999Z')).toBe(true);
    expect(await svc.has('t-acme', 'watch', '2026-03-01T00:00:00.000Z')).toBe(false); // expiry is exclusive
    expect(await svc.has('t-acme', 'watch', '2099-01-01T00:00:00Z')).toBe(false);
    expect(await svc.has('t-acme', 'watch', '2001-01-01T00:00:00Z')).toBe(true); // far past `at` still valid: no wall clock
    expect(await svc.has('t-acme', 'detect', '2999-01-01T00:00:00Z')).toBe(true); // perpetual
    expect(await svc.has('t-acme', 'fix', '2026-01-01T00:00:00Z')).toBe(false);
    await expect(svc.has('t-acme', 'watch', 'not-a-date')).rejects.toThrow(RangeError);
  });

  it('grants (upsert), lists sorted, and revokes', async () => {
    const svc = new PgEntitlementService(db);
    await svc.grant('t-acme', { product: 'watch', expiresAt: '2026-03-01T00:00:00Z', trial: true });
    await svc.grant('t-acme', { product: 'detect' });
    await svc.grant('t-acme', { product: 'watch' }); // trial converted to perpetual
    expect(await svc.list('t-acme')).toEqual([{ product: 'detect' }, { product: 'watch' }]);
    await svc.revoke('t-acme', 'detect');
    expect(await svc.list('t-acme')).toEqual([{ product: 'watch' }]);
    expect(await svc.has('t-acme', 'detect', '2026-01-01T00:00:00Z')).toBe(false);
  });

  it('isolates tenants', async () => {
    const svc = new PgEntitlementService(db);
    await svc.grant('t-acme', { product: 'fix' });
    expect(await svc.has('t-other', 'fix', '2026-01-01T00:00:00Z')).toBe(false);
    expect(await svc.list('t-other')).toEqual([]);
    await svc.revoke('t-other', 'fix');
    expect(await svc.has('t-acme', 'fix', '2026-01-01T00:00:00Z')).toBe(true);
  });

  it('requires an existing tenant to grant', async () => {
    await expect(new PgEntitlementService(db).grant('t-ghost', { product: 'detect' })).rejects.toThrow();
  });
});
