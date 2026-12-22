/**
 * Guard: every table that can hold workspace data has a deletion step (or is explicitly retained). Adding a table with a
 * tenant_id column, or a TABLE_OWNERS entry, without classifying it in WORKSPACE_ERASURE_PLAN fails here.
 */
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { TABLE_OWNERS } from '@cvecatcher/contracts';
import type { Db } from '../../src/runtime/db.js';
import { WORKSPACE_ERASURE_PLAN, unclassifiedOwnedTables } from '../../src/erasure/index.js';
import { fullDb } from './world.js';

let db: Db;
beforeAll(async () => { db = await fullDb(); });
afterAll(async () => { await db.close(); });

const byTable = new Map(WORKSPACE_ERASURE_PLAN.map((t) => [t.table, t]));

describe('erasure plan coverage', () => {
  it('classifies every table in contracts TABLE_OWNERS', () => {
    expect(unclassifiedOwnedTables()).toEqual([]);
    for (const t of Object.keys(TABLE_OWNERS)) expect(byTable.has(t), t).toBe(true);
  });

  it('owner in the plan matches TABLE_OWNERS', () => {
    for (const [t, owner] of Object.entries(TABLE_OWNERS)) expect(byTable.get(t)?.owner, t).toBe(owner);
  });

  it('every table with a tenant_id column (all migrations applied) is deleted or retained', async () => {
    const { rows } = await db.admin((sql) =>
      sql.query<{ s: string; t: string }>(
        `SELECT DISTINCT table_schema s, table_name t FROM information_schema.columns
         WHERE column_name = 'tenant_id' AND table_schema NOT IN ('pg_catalog', 'information_schema') ORDER BY 1, 2`,
      ),
    );
    expect(rows.length).toBeGreaterThan(20);
    const missing: string[] = [];
    for (const { s, t } of rows) {
      const name = s === 'public' ? t : `${s}.${t}`;
      if (name === 'erasure_requests') continue; // the request itself; ids cleared on completion (tested in erasure.test.ts)
      const step = byTable.get(name);
      if (!step || step.action === 'none') missing.push(name);
    }
    expect(missing, `tables with tenant data but no deletion step: ${missing.join(', ')}`).toEqual([]);
  });

  it('every table in the database is classified (no silent new store)', async () => {
    const { rows } = await db.admin((sql) =>
      sql.query<{ s: string; t: string }>(
        `SELECT table_schema s, table_name t FROM information_schema.tables
         WHERE table_type = 'BASE TABLE' AND table_schema IN ('public', 'advisory', 'registry') ORDER BY 1, 2`,
      ),
    );
    const unknown = rows.map(({ s, t }) => (s === 'public' ? t : `${s}.${t}`)).filter((n) => !byTable.has(n));
    expect(unknown).toEqual([]);
  });

  it('deletes tenant_keys last and keeps secrets before it', () => {
    const del = WORKSPACE_ERASURE_PLAN.filter((t) => t.action === 'delete').map((t) => t.table);
    expect(del.at(-1)).toBe('tenant_keys');
    expect(del.indexOf('tenant_secrets')).toBeLessThan(del.indexOf('tenant_keys'));
    expect(del.indexOf('entitlements')).toBeLessThan(del.indexOf('tenants'));
  });

  it('retained tables state why and for how long', () => {
    for (const t of WORKSPACE_ERASURE_PLAN.filter((x) => x.action === 'retain')) {
      expect(t.retainedBecause, t.table).toBeTruthy();
      expect(t.retainedFor, t.table).toBeTruthy();
    }
  });

  it('never exports secrets or key material', () => {
    for (const t of ['tenant_secrets', 'tenant_keys', 'personal_refs', 'sessions']) expect(byTable.get(t)?.exported, t).toBe(false);
  });
});
