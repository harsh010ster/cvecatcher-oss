import { copyFile, mkdtemp, readdir, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createPgliteDb, migrate, type Db } from '@cvecatcher/platform-core';
import { INVENTORY_MIGRATIONS_DIR } from '../src/store.js';

// inventory_1100_target_private.sql: rows written before it are backfilled from what the row already tells.
let db: Db;
let dir: string;
beforeAll(async () => {
  db = await createPgliteDb();
  dir = await mkdtemp(join(tmpdir(), 'vc-inv-mig-'));
  for (const f of (await readdir(INVENTORY_MIGRATIONS_DIR)).filter((n) => n.endsWith('.sql') && n < 'inventory_1100')) await copyFile(join(INVENTORY_MIGRATIONS_DIR, f), join(dir, f));
  await migrate(db, [dir]);
  await db.admin(async (sql) => {
    const row = (id: string, provider: string | null, host: string | null, conn: string | null) =>
      sql.query(`INSERT INTO targets (tenant_id, id, kind, ref, internet_facing, environment, provider, host, connection_id) VALUES ('t1', $1, 'repo', $1, false, 'prod', $2, $3, $4)`, [id, provider, host, conn]);
    await row('url-public', 'generic', 'https://gitlab.com/acme/a.git', null);
    await row('url-deploy-key', 'generic', 'git@example.com:acme/b.git', 'conn-key');
    await row('upload', 'generic', null, null);
    await row('github-app', 'github', null, 'conn-gh');
    await row('legacy', null, null, null);
  });
  expect(await migrate(db, [INVENTORY_MIGRATIONS_DIR])).toEqual(['inventory_1100_target_private.sql']);
});
afterAll(async () => { await db.close(); await rm(dir, { recursive: true, force: true }); });

describe('inventory_1100_target_private backfill', () => {
  it('public URL -> public; deploy key and upload -> private; connection repos -> unknown (looked up later)', async () => {
    const { rows } = await db.admin((sql) => sql.query<{ id: string; private: boolean | null }>(`SELECT id, private FROM targets ORDER BY id`));
    expect(Object.fromEntries(rows.map((r) => [r.id, r.private]))).toEqual({
      'github-app': null, legacy: null, upload: true, 'url-deploy-key': true, 'url-public': false,
    });
  });
});
