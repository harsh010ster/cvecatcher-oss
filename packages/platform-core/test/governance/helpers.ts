import { fileURLToPath } from 'node:url';
import { createPgliteDb, migrate, type Db } from '../../src/runtime/db.js';

export const MIGRATIONS_DIR = fileURLToPath(new URL('../../migrations', import.meta.url));
export const PEPPER = 'test-pepper-0123456789abcdef';

/** Fresh in-process Postgres with all platform-core migrations applied. */
export async function freshDb(): Promise<Db> {
  const db = await createPgliteDb();
  await migrate(db, [MIGRATIONS_DIR]);
  return db;
}
