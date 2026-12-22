// One-shot `migrate` service of deploy/prod. Runs in the worker image (mounted at /app/vc-migrate.mjs, so
// it resolves the image's packages and apps/worker's migration list), logged in as the database owner:
//   1. every package migration, the list apps/worker uses (migrationDirs in apps/worker/src/compose.ts);
//   2. the least-privilege login roles of api, worker and webhook-bridge, their grants and passwords (roles.mjs).
// The apps start only after it exits 0 (depends_on: service_completed_successfully). Idempotent: every
// `docker compose up` runs it again; with nothing pending it takes a second.
import { createPgDb, JsonLogger, migrate } from '@cvecatcher/platform-core';
import { migrationDirs } from './src/compose.ts';
import { ensureServiceRoles, passwordsFromEnv } from './vc-roles.mjs';

const logger = new JsonLogger({ service: 'migrate' });
const url = process.env.DATABASE_URL;
if (!url) throw new Error('DATABASE_URL is required');
const db = await createPgDb(url);
let passwords = {};
try {
  passwords = passwordsFromEnv(process.env); // before migrating: a missing password fails fast
  const t0 = Date.now();
  const applied = await migrate(db, migrationDirs());
  logger.info('migrations applied', { count: applied.length, ms: Date.now() - t0 });
  await db.admin((sql) => ensureServiceRoles(sql, { passwords }));
  logger.info('service roles ready', { roles: Object.keys(passwords) });
} catch (e) {
  // First line of the Postgres message (which object, which privilege), with the role passwords masked.
  let message = e instanceof Error ? e.message.split('\n')[0].slice(0, 200) : 'unknown';
  for (const pw of Object.values(passwords)) message = message.split(pw).join('***');
  logger.error('migrate failed', { error: e instanceof Error ? e.name : 'unknown', code: e?.code, message });
  process.exitCode = 1;
} finally {
  await db.close();
}
