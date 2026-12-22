// Least-privilege database logins for deploy/prod. Run by the one-shot `migrate` service as the owner (the
// bootstrap superuser `cvecatcher`), after the migrations, on every `docker compose up`. Idempotent.
//
// Each app logs in as its own role: no SUPERUSER, no BYPASSRLS, no CREATEROLE/CREATEDB. Member of vc_app, so the
// per-transaction `SET LOCAL ROLE vc_app` of platform-core's db.withTenant()/withPublic() works exactly as before.
// What the apps do OUTSIDE those transactions (db.admin(): the tenants table, two cross-tenant reads) needs the
// grants below; everything else is reachable only through vc_app and its row-level security.
//
// No imports: the same file runs inside the worker image (migrate.mjs) and in deploy/docker/tests/ts/prod-roles.ts.

/** Login role per app, and the .env variable holding its password. */
export const SERVICE_ROLES = Object.freeze({
  api: { role: 'vc_api', passwordEnv: 'VC_DB_API_PASSWORD' },
  worker: { role: 'vc_worker', passwordEnv: 'VC_DB_WORKER_PASSWORD' },
  'webhook-bridge': { role: 'vc_bridge', passwordEnv: 'VC_DB_BRIDGE_PASSWORD' },
});

/**
 * Grants beyond vc_app, per role, with the code that needs them (`db.admin()` call sites).
 * - tenants: not granted to vc_app (platform-core tenancy). Worker: bootstrapTenant upserts the deployment tenant.
 *   Api (hosted): a new workspace is a new tenant row (PgAccountsStore). Bridge: reads regions (DbTenantRouting).
 * - schema_migrations: apps/worker runs with VC_MIGRATIONS=external and reads the list to refuse starting while a
 *   migration is pending (this service applies them first).
 */
const TABLE_GRANTS = [
  ['SELECT, INSERT, UPDATE', 'tenants', ['vc_api', 'vc_worker']],
  ['SELECT', 'tenants', ['vc_bridge']],
  ['SELECT', 'schema_migrations', ['vc_worker']],
];

/**
 * Cross-tenant reads that run through db.admin() on RLS-forced tables. As a non-BYPASSRLS login they would see no
 * row at all, so each gets a SELECT-only policy for exactly the roles that run it. The policies name the login
 * roles, not vc_app: inside withTenant() (role vc_app) they do not apply, so tenant isolation is unchanged.
 * - usage_daily: the operator's platform usage report (api), PgUsageRepository.platformUsage.
 * - product_events, product_feedback: the operator's insights dashboard (api), packages/telemetry
 *   PgTelemetryStore.eventsSince / feedbackSince (small cells are withheld in insights.ts).
 */
const CROSS_TENANT_READS = [
  ['usage_daily', ['vc_api']],
  ['product_events', ['vc_api']],
  ['product_feedback', ['vc_api']],
];
export const CROSS_TENANT_POLICY = 'deploy_cross_tenant_read';

const ident = (s) => {
  if (!/^[a-z_][a-z0-9_]*$/.test(s)) throw new Error(`not a plain identifier: ${s}`);
  return s;
};

/**
 * Creates or updates the login roles and their grants. `sql.query(text, params)` as platform-core's Sql; `passwords`
 * maps role name -> password (from the environment). Passwords go through format(%L), never into the SQL text.
 * Database grants are on the database `sql` is connected to (the product database, cvecatcher).
 */
export async function ensureServiceRoles(sql, { passwords }) {
  const db = ident((await sql.query(`SELECT current_database() AS name`)).rows[0].name);
  for (const { role } of Object.values(SERVICE_ROLES)) {
    const r = ident(role);
    const password = passwords[r];
    if (!password || password.length < 16) throw new Error(`password for ${r} missing or shorter than 16 characters`);
    await sql.query(`DO $$ BEGIN IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '${r}') THEN CREATE ROLE ${r} LOGIN; END IF; END $$`);
    // Re-asserted on every run: a role someone widened by hand is narrowed again.
    await sql.query(`ALTER ROLE ${r} WITH LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE NOREPLICATION INHERIT CONNECTION LIMIT 40`);
    const { rows } = await sql.query(`SELECT format('ALTER ROLE %I PASSWORD %L', $1::text, $2::text) AS stmt`, [r, password]);
    await sql.query(rows[0].stmt);
    await sql.query(`GRANT vc_app TO ${r}`);
    await sql.query(`GRANT CONNECT ON DATABASE ${db} TO ${r}`);
    await sql.query(`GRANT USAGE ON SCHEMA public, advisory TO ${r}`);
  }
  for (const [privileges, table, roles] of TABLE_GRANTS) {
    await sql.query(`GRANT ${privileges} ON ${ident(table)} TO ${roles.map(ident).join(', ')}`);
  }
  for (const [table, roles] of CROSS_TENANT_READS) {
    const t = ident(table);
    const { rows } = await sql.query(`SELECT to_regclass($1) IS NOT NULL AS present`, [`public.${t}`]);
    if (!rows[0].present) continue; // the package that owns it is not migrated in this deployment
    const to = roles.map(ident).join(', ');
    const exists = (await sql.query(`SELECT 1 FROM pg_policies WHERE schemaname = 'public' AND tablename = $1 AND policyname = $2`, [t, CROSS_TENANT_POLICY])).rows.length > 0;
    // ALTER when present: apps may be running during an upgrade, so never leave a moment without the policy.
    if (exists) await sql.query(`ALTER POLICY ${CROSS_TENANT_POLICY} ON ${t} TO ${to} USING (true)`);
    else await sql.query(`CREATE POLICY ${CROSS_TENANT_POLICY} ON ${t} FOR SELECT TO ${to} USING (true)`);
    await sql.query(`GRANT SELECT ON ${t} TO ${to}`);
  }
  // The worker runs with VC_MIGRATIONS=external: no CREATE anywhere, even if someone granted it by hand.
  await sql.query(`REVOKE CREATE ON DATABASE ${db} FROM vc_worker`);
  await sql.query(`REVOKE CREATE ON SCHEMA public FROM vc_worker`);
}

/** Reads the three passwords from the environment (names in SERVICE_ROLES). */
export function passwordsFromEnv(env) {
  const out = {};
  const missing = [];
  for (const { role, passwordEnv } of Object.values(SERVICE_ROLES)) {
    const v = env[passwordEnv]?.trim();
    if (v) out[role] = v;
    else missing.push(passwordEnv);
  }
  if (missing.length) throw new Error(`missing: ${missing.join(', ')}`);
  return out;
}
