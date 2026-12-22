import { createPgliteDb, migrate, type Db } from '@cvecatcher/platform-core';
import { AI_MIGRATIONS_DIR } from '../../src/cache/index.js';

let shared: Promise<Db> | null = null;

/** One migrated PGlite per test file (cold start is slow). Tests use distinct tenant ids to stay independent. */
export function sharedDb(): Promise<Db> {
  shared ??= (async () => {
    const db = await createPgliteDb();
    await migrate(db, [AI_MIGRATIONS_DIR]);
    return db;
  })();
  return shared;
}
