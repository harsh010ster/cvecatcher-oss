/**
 * Least-privilege logins of deploy/prod (deploy/prod/migrate/roles.mjs), on PGlite: the owner migrates and creates
 * the roles; then each app's real start-up and admin() queries run as its login role (a session-level SET ROLE, which
 * is what logging in as that role gives: the per-transaction SET LOCAL ROLE vc_app of withTenant() returns to it).
 * Run: node --test deploy/docker/tests/prod-roles.test.mjs
 */
import assert from 'node:assert/strict';
import { after, before, describe, it } from 'node:test';
import type { TenantId } from '../../../../packages/contracts/src/index.ts';
import { RecordingLogger, sampleTarget } from '../../../../packages/contracts/src/fakes/index.ts';
import { PgTargetRepository } from '../../../../packages/inventory/src/index.ts';
import { createPgliteDb, migrate, PgTenantRepository, PgUsageRepository, type Db } from '../../../../packages/platform-core/src/index.ts';
import { migrationDirs } from '../../../../apps/worker/src/compose.ts';
import { pendingMigrations } from '../../../../apps/worker/src/main.ts';
// @ts-expect-error plain JavaScript module without types (it runs in the worker image as is)
import { CROSS_TENANT_POLICY, ensureServiceRoles, passwordsFromEnv, SERVICE_ROLES } from '../../../prod/migrate/roles.mjs';

const A: TenantId = 't-alpha';
const B: TenantId = 't-beta';
const PASSWORDS = { vc_api: 'api-password-0123456789', vc_worker: 'worker-password-0123456789', vc_bridge: 'bridge-password-0123456789' };
const tenant = (id: TenantId) => ({ id, name: id, region: 'eu' as const, entitlements: [], aiProvider: 'disabled' as const, aiTokenBudget: 0, retention: { findingsDays: 365, auditDays: 365, sbomDays: 365 } as never, createdAt: '2026-01-01T00:00:00.000Z' });

describe('deploy/prod least-privilege database roles', () => {
  let db: Db;
  /** Runs fn with the session logged in as `role` (PGlite has one connection: strictly sequential). */
  const as = async <T>(role: string, fn: () => Promise<T>): Promise<T> => {
    await db.admin((sql) => sql.query(`SET ROLE ${role}`));
    try {
      return await fn();
    } finally {
      await db.admin((sql) => sql.query('RESET ROLE'));
    }
  };
  const denied = async (role: string, fn: () => Promise<unknown>, what: string) => {
    await assert.rejects(as(role, fn), /permission denied|must be|not allowed/i, `${role} could ${what}`);
  };

  before(async () => {
    db = await createPgliteDb();
    await migrate(db, migrationDirs());
    await db.admin((sql) => ensureServiceRoles(sql, { passwords: PASSWORDS }));
    await db.admin((sql) => ensureServiceRoles(sql, { passwords: PASSWORDS })); // idempotent
    const tenants = new PgTenantRepository(db);
    await tenants.upsert(tenant(A));
    await tenants.upsert(tenant(B));
    await db.admin(async (sql) => {
      // Owner seeds rows of two tenants in RLS-forced tables (no tenant GUC: admin bypasses nothing, it owns them).
      await sql.query(`ALTER TABLE usage_daily NO FORCE ROW LEVEL SECURITY`);
      await sql.query(`INSERT INTO usage_daily (tenant_id, day, product, kind, label, amount, events) VALUES ($1, '2026-01-01', 'detect', 'cpu_ms', 'scan', 5, 1), ($2, '2026-01-01', 'detect', 'cpu_ms', 'scan', 7, 1)`, [A, B]);
      await sql.query(`ALTER TABLE usage_daily FORCE ROW LEVEL SECURITY`);
    });
    await new PgTargetRepository(db).upsert({ tenantId: A, region: 'eu', logger: new RecordingLogger() }, sampleTarget({ id: 'tgt-a', tenantId: A }));
  });

  after(async () => {
    await db?.close();
  });

  it('no login role is a superuser, bypasses RLS, or can create roles or databases', async () => {
    const { rows } = await db.admin((sql) => sql.query<{ rolname: string; rolsuper: boolean; rolbypassrls: boolean; rolcreaterole: boolean; rolcreatedb: boolean; rolcanlogin: boolean }>(
      `SELECT rolname, rolsuper, rolbypassrls, rolcreaterole, rolcreatedb, rolcanlogin FROM pg_roles WHERE rolname = ANY($1) ORDER BY rolname`, [Object.keys(PASSWORDS)]));
    assert.deepEqual(rows.map((r) => r.rolname), ['vc_api', 'vc_bridge', 'vc_worker']);
    for (const r of rows) assert.deepEqual([r.rolsuper, r.rolbypassrls, r.rolcreaterole, r.rolcreatedb, r.rolcanlogin], [false, false, false, false, true], r.rolname);
    await denied('vc_api', () => db.admin((sql) => sql.query(`CREATE ROLE intruder`)), 'create a role');
    await denied('vc_api', () => db.admin((sql) => sql.query(`ALTER ROLE vc_api BYPASSRLS`)), 'give itself BYPASSRLS');
  });

  it('worker (VC_MIGRATIONS=external): reads that nothing is pending, cannot run DDL, bootstrapTenant upserts the tenant', async () => {
    assert.deepEqual(await as('vc_worker', () => pendingMigrations(db, migrationDirs())), []);
    // No CREATE, so migrate() itself is refused, as it should be for an app login.
    await denied('vc_worker', () => migrate(db, migrationDirs()), 'run migrate()');
    await denied('vc_worker', () => db.admin((sql) => sql.query(`CREATE TABLE public.worker_made (x int)`)), 'create a table in public');
    await as('vc_worker', () => new PgTenantRepository(db).upsert({ ...tenant(A), name: 'Alpha renamed' }));
    assert.equal((await new PgTenantRepository(db).get(A))?.name, 'Alpha renamed');
  });

  it('api: creates workspace tenants, reads platform usage', async () => {
    await as('vc_api', () => new PgTenantRepository(db).upsert(tenant('t-gamma')));
    const usage = await as('vc_api', () => new PgUsageRepository(db).platformUsage({ from: '2026-01-01', to: '2026-01-01' }));
    assert.deepEqual(usage.tenants.map((t) => t.tenantId).sort(), [A, B]);
  });

  it('bridge: reads tenants, cannot write them, has no cross-tenant reads', async () => {
    assert.ok((await as('vc_bridge', () => new PgTenantRepository(db).list())).length >= 2);
    await denied('vc_bridge', () => new PgTenantRepository(db).upsert(tenant('t-delta')), 'write tenants');
    const n = await as('vc_bridge', () => db.admin((sql) => sql.query<{ n: number }>(`SELECT count(*)::int AS n FROM usage_daily`))).then((r) => r.rows[0]!.n, () => 0);
    assert.equal(n, 0, 'the bridge reads usage across tenants');
  });

  it('row-level security still holds: tenant transactions see their own rows only, and admin() reads nothing else', async () => {
    assert.equal((await db.withTenant(A, (sql) => sql.query(`SELECT 1 FROM targets`))).rows.length, 1); // the row exists
    const own = await as('vc_api', () => db.withTenant(A, (sql) => sql.query<{ tenant_id: string }>(`SELECT tenant_id FROM usage_daily`)));
    assert.deepEqual(own.rows.map((r) => r.tenant_id), [A]); // the cross-tenant policy does not apply to vc_app
    for (const role of Object.keys(PASSWORDS)) {
      // Either no privilege at all or RLS hides every row; never a row of tenant A.
      const n = await as(role, () => db.admin((sql) => sql.query<{ n: number }>(`SELECT count(*)::int AS n FROM targets`))).then((r) => r.rows[0]!.n, () => 0);
      assert.equal(n, 0, `${role} reads targets outside a tenant`);
    }
    const { rows } = await db.admin((sql) => sql.query<{ roles: string[] }>(`SELECT roles FROM pg_policies WHERE policyname = $1 ORDER BY tablename`, [CROSS_TENANT_POLICY]));
    assert.equal(rows.length, 3); // usage_daily, and the insights reads product_events, product_feedback
    for (const r of rows) assert.ok(!String(r.roles).includes('vc_app') && !String(r.roles).includes('public'), String(r.roles));
  });

  it('passwords come from the environment; missing ones are named', () => {
    assert.throws(() => passwordsFromEnv({ VC_DB_API_PASSWORD: 'x'.repeat(20) }), /VC_DB_WORKER_PASSWORD, VC_DB_BRIDGE_PASSWORD/);
    assert.deepEqual(Object.values(SERVICE_ROLES).map((r) => (r as { role: string }).role), ['vc_api', 'vc_worker', 'vc_bridge']);
  });
});
