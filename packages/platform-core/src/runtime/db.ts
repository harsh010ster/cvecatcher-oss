/**
 * Shared Postgres access (integrator-owned, Wave 0). Every package uses this; nobody opens raw pools.
 * - withTenant(): transaction as role vc_app with app.tenant_id set -> RLS enforced.
 * - withPublic(): transaction as vc_app for advisory.* (public data, no tenant).
 * - PGlite in tests (in-process, real Postgres, RLS works), pg Pool in production.
 */
import { readdir, readFile } from 'node:fs/promises';
import { join } from 'node:path';
import { MIGRATION_PREFIX, TENANT_GUC, type TenantId } from '@cvecatcher/contracts';

export interface Sql {
  query<R = Record<string, unknown>>(text: string, params?: unknown[]): Promise<{ rows: R[] }>;
}

export interface Db {
  /** Superuser/owner access: migrations and admin tasks only. */
  admin<T>(fn: (sql: Sql) => Promise<T>): Promise<T>;
  /** Tenant-scoped transaction; RLS enforced. */
  withTenant<T>(tenantId: TenantId, fn: (sql: Sql) => Promise<T>): Promise<T>;
  /** Public (advisory plane) transaction as the app role. */
  withPublic<T>(fn: (sql: Sql) => Promise<T>): Promise<T>;
  close(): Promise<void>;
}

export const APP_ROLE = 'vc_app';

async function scoped<T>(sql: Sql, tenantId: TenantId | null, fn: (sql: Sql) => Promise<T>): Promise<T> {
  await sql.query(`SET LOCAL ROLE ${APP_ROLE}`);
  if (tenantId !== null) {
    if (!tenantId) throw new Error('tenantId required');
    await sql.query(`SELECT set_config($1, $2, true)`, [TENANT_GUC, tenantId]);
  }
  return fn(sql);
}

/** In-memory by default; pass `dataDir` to persist (e.g. the CLI's local advisory database). */
export async function createPgliteDb(dataDir?: string): Promise<Db> {
  const { PGlite } = await import('@electric-sql/pglite');
  const db = dataDir ? new PGlite(dataDir) : new PGlite();
  const wrap = (q: { query: (t: string, p?: unknown[]) => Promise<{ rows: unknown[] }> }): Sql => ({
    query: async <R,>(t: string, p?: unknown[]) => ({ rows: (await q.query(t, p)).rows as R[] }),
  });
  // PGlite serializes access internally; transactions are exclusive.
  return {
    admin: (fn) => fn(wrap(db)),
    withTenant: (tenantId, fn) => db.transaction((tx) => scoped(wrap(tx), tenantId, fn)),
    withPublic: (fn) => db.transaction((tx) => scoped(wrap(tx), null, fn)),
    close: () => db.close(),
  };
}

export async function createPgDb(connectionString: string): Promise<Db> {
  const pg = await import('pg');
  const pool = new pg.default.Pool({ connectionString, max: 10 });
  const tx = async <T,>(tenantId: TenantId | null, fn: (sql: Sql) => Promise<T>): Promise<T> => {
    const client = await pool.connect();
    const sql: Sql = { query: async <R,>(t: string, p?: unknown[]) => ({ rows: (await client.query(t, p)).rows as R[] }) };
    try {
      await client.query('BEGIN');
      const out = await scoped(sql, tenantId, fn);
      await client.query('COMMIT');
      return out;
    } catch (e) {
      await client.query('ROLLBACK').catch(() => {});
      throw e;
    } finally {
      client.release();
    }
  };
  return {
    admin: async (fn) => { const c = await pool.connect(); try { return await fn({ query: async <R,>(t: string, p?: unknown[]) => ({ rows: (await c.query(t, p)).rows as R[] }) }); } finally { c.release(); } },
    withTenant: (t, fn) => tx(t, fn),
    withPublic: (fn) => tx(null, fn),
    close: () => pool.end(),
  };
}

/**
 * Runs migrations from each package dir in MIGRATION_PREFIX order, then by file name.
 * Files: <prefix>_<NNNN>_<desc>.sql. Each package migration must GRANT its tables to vc_app.
 */
export async function migrate(db: Db, dirs: string[]): Promise<string[]> {
  const order = Object.values(MIGRATION_PREFIX) as string[];
  const files: { prefix: string; name: string; path: string }[] = [];
  for (const dir of dirs) {
    let names: string[] = [];
    try { names = await readdir(dir); } catch { continue; }
    for (const name of names.filter((n) => n.endsWith('.sql'))) {
      const prefix = order.find((p) => name.startsWith(`${p}_`));
      if (!prefix) throw new Error(`migration ${name} has no known package prefix (${order.join(', ')})`);
      files.push({ prefix, name, path: join(dir, name) });
    }
  }
  files.sort((a, b) => order.indexOf(a.prefix) - order.indexOf(b.prefix) || a.name.localeCompare(b.name));
  return db.admin(async (sql) => {
    await sql.query(`DO $$ BEGIN IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '${APP_ROLE}') THEN CREATE ROLE ${APP_ROLE} NOLOGIN; END IF; END $$`);
    await sql.query(`CREATE SCHEMA IF NOT EXISTS advisory`);
    await sql.query(`GRANT USAGE ON SCHEMA public, advisory TO ${APP_ROLE}`);
    await sql.query(`CREATE TABLE IF NOT EXISTS schema_migrations (name TEXT PRIMARY KEY, applied_at TIMESTAMPTZ NOT NULL DEFAULT now())`);
    const done = new Set((await sql.query<{ name: string }>(`SELECT name FROM schema_migrations`)).rows.map((r) => r.name));
    const applied: string[] = [];
    for (const f of files) {
      if (done.has(f.name)) continue;
      const text = await readFile(f.path, 'utf8');
      for (const stmt of splitSql(text)) await sql.query(stmt);
      await sql.query(`INSERT INTO schema_migrations (name) VALUES ($1)`, [f.name]);
      applied.push(f.name);
    }
    return applied;
  });
}

/** Splits on semicolons outside of $$-quoted blocks and single quotes. */
export function splitSql(text: string): string[] {
  const out: string[] = [];
  let cur = '', inDollar = false, inQuote = false;
  const lines = text.split('\n').filter((l) => !l.trim().startsWith('--')).join('\n');
  for (let i = 0; i < lines.length; i++) {
    const ch = lines[i]!;
    if (!inQuote && lines.startsWith('$$', i)) { inDollar = !inDollar; cur += '$$'; i++; continue; }
    if (!inDollar && ch === "'") inQuote = !inQuote;
    if (ch === ';' && !inDollar && !inQuote) { if (cur.trim()) out.push(cur.trim()); cur = ''; continue; }
    cur += ch;
  }
  if (cur.trim()) out.push(cur.trim());
  return out;
}

/** Standard RLS boilerplate for a tenant table; use in migrations via copy, or call from tests. */
export function rlsSql(table: string): string[] {
  return [
    `ALTER TABLE ${table} ENABLE ROW LEVEL SECURITY`,
    `ALTER TABLE ${table} FORCE ROW LEVEL SECURITY`,
    `CREATE POLICY tenant_isolation ON ${table} USING (tenant_id = current_setting('${TENANT_GUC}', true)) WITH CHECK (tenant_id = current_setting('${TENANT_GUC}', true))`,
  ];
}
