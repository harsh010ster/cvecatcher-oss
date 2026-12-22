import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { sampleFinding, sampleTenant, tenantContext } from '@cvecatcher/contracts/fakes';
import { PgFindingRepository, PgNotificationRefRepository } from '../../src/store/index.js';
import { PgEntitlementService, PgTenantRepository } from '../../src/tenancy/index.js';
import type { Db } from '../../src/runtime/db.js';
import { freshDb } from '../tenancy/db-fixture.js';

const A = 't-acme';
const B = 't-other';
let db: Db;

beforeEach(async () => {
  db = await freshDb();
  const tenants = new PgTenantRepository(db);
  await tenants.upsert(sampleTenant({ id: A, entitlements: [{ product: 'detect' }] }));
  await tenants.upsert(sampleTenant({ id: B, entitlements: [] }));
  await new PgFindingRepository(db).upsert(tenantContext(A), sampleFinding());
  await new PgNotificationRefRepository(db).put(tenantContext(A), 'f-1', { provider: 'slack', channel: 'C1', id: '1.1' });
});
afterEach(async () => { await db.close(); });

describe('cross-tenant isolation (RLS)', () => {
  it('every tenant table has RLS enabled and FORCED', async () => {
    const { rows } = await db.admin((sql) => sql.query<{ relname: string; relrowsecurity: boolean; relforcerowsecurity: boolean }>(
      `SELECT relname, relrowsecurity, relforcerowsecurity FROM pg_class WHERE relname IN ('entitlements','findings','notification_refs','tenants') ORDER BY relname`));
    expect(rows).toEqual([
      { relname: 'entitlements', relrowsecurity: true, relforcerowsecurity: true },
      { relname: 'findings', relrowsecurity: true, relforcerowsecurity: true },
      { relname: 'notification_refs', relrowsecurity: true, relforcerowsecurity: true },
      { relname: 'tenants', relrowsecurity: false, relforcerowsecurity: false },
    ]);
  });

  it('blocks reads of another tenant\'s rows, even with an explicit WHERE tenant_id', async () => {
    for (const table of ['entitlements', 'findings', 'notification_refs']) {
      const { rows } = await db.withTenant(B, (sql) => sql.query(`SELECT * FROM ${table} WHERE tenant_id = $1`, [A]));
      expect(rows, table).toEqual([]);
      const own = await db.withTenant(A, (sql) => sql.query(`SELECT * FROM ${table}`));
      expect(own.rows.length, table).toBe(1);
    }
  });

  it('blocks inserts of rows for another tenant', async () => {
    await expect(db.withTenant(B, (sql) => sql.query(`INSERT INTO entitlements (tenant_id, product) VALUES ($1, 'fix')`, [A]))).rejects.toThrow(/row-level security/);
    await expect(db.withTenant(B, (sql) => sql.query(`INSERT INTO notification_refs (tenant_id, finding_id, provider, ref) VALUES ($1, 'f-2', 'slack', '{}')`, [A]))).rejects.toThrow(/row-level security/);
    await expect(db.withTenant(B, (sql) => sql.query(
      `INSERT INTO findings (tenant_id, id, advisory_id, asset_id, target_id, team_id, state, priority_score, priority_tier, body, created_at, updated_at)
       VALUES ($1, 'x', 'a', 'a', 't', 't', 'NEW', 1, 'low', '{}', now(), now())`, [A]))).rejects.toThrow(/row-level security/);
  });

  it('blocks updates and deletes of another tenant\'s rows (0 rows affected) and re-homing own rows', async () => {
    for (const table of ['entitlements', 'findings', 'notification_refs']) {
      const upd = await db.withTenant(B, (sql) => sql.query(`UPDATE ${table} SET tenant_id = tenant_id WHERE tenant_id = $1 RETURNING 1`, [A]));
      expect(upd.rows, table).toEqual([]);
      const del = await db.withTenant(B, (sql) => sql.query(`DELETE FROM ${table} WHERE tenant_id = $1 RETURNING 1`, [A]));
      expect(del.rows, table).toEqual([]);
    }
    await expect(db.withTenant(A, (sql) => sql.query(`UPDATE findings SET tenant_id = $1`, [B]))).rejects.toThrow(/row-level security/);
    const after = await db.withTenant(A, (sql) => sql.query(`SELECT 1 FROM findings`));
    expect(after.rows).toHaveLength(1);
  });

  it('repositories cannot see or mutate across tenants', async () => {
    const findings = new PgFindingRepository(db);
    const f = sampleFinding();
    expect(await findings.get(tenantContext(B), f.id)).toBeNull();
    await expect(findings.transition(tenantContext(B), f.id, 'AFFECTED')).rejects.toThrow(/not found/);
    expect((await findings.listByState(tenantContext(B), ['NEW'])).items).toEqual([]);
    expect((await findings.countByState(tenantContext(B))).NEW).toBe(0);
    expect(await new PgNotificationRefRepository(db).get(tenantContext(B), 'f-1', 'slack')).toBeNull();
    const ents = new PgEntitlementService(db);
    expect(await ents.has(B, 'detect', '2026-01-01T00:00:00Z')).toBe(false);
    expect((await findings.get(tenantContext(A), f.id))?.state).toBe('NEW');
  });

  it('a transaction with no tenant set sees nothing', async () => {
    const { rows } = await db.withPublic((sql) => sql.query(`SELECT * FROM findings`));
    expect(rows).toEqual([]);
  });
});
