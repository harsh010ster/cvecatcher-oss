/** Test world for WP-109: a PGlite database with EVERY package's migrations. */
import { readdirSync, existsSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createPgliteDb, migrate, type Db } from '../../src/runtime/db.js';

const ROOT = fileURLToPath(new URL('../../../../', import.meta.url));

/** Every migrations directory in the repository (packages/*, products/*, apps/*). */
export function allMigrationDirs(): string[] {
  const out: string[] = [];
  for (const group of ['packages', 'products', 'apps']) {
    const base = join(ROOT, group);
    if (!existsSync(base)) continue;
    for (const name of readdirSync(base)) {
      const dir = join(base, name, 'migrations');
      if (existsSync(dir)) out.push(dir);
    }
  }
  return out.sort();
}

export async function fullDb(): Promise<Db> {
  const db = await createPgliteDb();
  await migrate(db, allMigrationDirs());
  return db;
}
