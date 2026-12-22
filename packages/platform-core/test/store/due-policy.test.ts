import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { tenantContext } from '@cvecatcher/contracts/fakes';
import { assertDuePolicy, PgDuePolicyRepository, type DuePolicy } from '../../src/store/due-policy.js';
import type { Db } from '../../src/runtime/db.js';
import { freshDb } from '../tenancy/db-fixture.js';

let db: Db;
beforeEach(async () => { db = await freshDb(); });
afterEach(async () => { await db.close(); });

const A = tenantContext('t-acme');
const B = tenantContext('t-beta');
const POLICY: DuePolicy = { exploited: 3, critical: 10, high: 45, medium: null, low: 365 };

describe('PgDuePolicyRepository', () => {
  it('null until set; set replaces; NULL means no due date', async () => {
    const repo = new PgDuePolicyRepository(db);
    expect(await repo.get(A)).toBeNull();
    await repo.set(A, POLICY);
    expect(await repo.get(A)).toEqual(POLICY);
    await repo.set(A, { exploited: 1, critical: null, high: null, medium: null, low: null });
    expect(await repo.get(A)).toEqual({ exploited: 1, critical: null, high: null, medium: null, low: null });
  });

  it('is tenant-scoped (RLS): one workspace never reads another one\'s policy', async () => {
    const repo = new PgDuePolicyRepository(db);
    await repo.set(A, POLICY);
    expect(await repo.get(B)).toBeNull();
    const { rows } = await db.withTenant(B.tenantId, (sql) => sql.query(`SELECT * FROM due_policies`));
    expect(rows).toEqual([]);
  });

  it('rejects days outside 1..3650, fractions and a missing exploited value', async () => {
    const repo = new PgDuePolicyRepository(db);
    for (const bad of [
      { ...POLICY, exploited: 0 },
      { ...POLICY, exploited: null as unknown as number },
      { ...POLICY, high: 3651 },
      { ...POLICY, medium: 1.5 },
      { ...POLICY, low: -1 },
    ]) {
      expect(() => assertDuePolicy(bad)).toThrow(RangeError);
      await expect(repo.set(A, bad)).rejects.toThrow(RangeError);
    }
    expect(await repo.get(A)).toBeNull();
  });

  it('the table enforces the same bounds', async () => {
    await expect(db.admin((sql) => sql.query(`INSERT INTO due_policies (tenant_id, exploited_days) VALUES ('t-x', 0)`))).rejects.toThrow();
    await expect(db.admin((sql) => sql.query(`INSERT INTO due_policies (tenant_id, exploited_days, high_days) VALUES ('t-x', 2, 4000)`))).rejects.toThrow();
  });
});
