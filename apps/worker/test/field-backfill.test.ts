// the worker encrypts rows written before WP-119 at start-up, for every workspace.
import { afterEach, expect, it } from 'vitest';
import { RecordingLogger, sampleFinding, tenantContext } from '@cvecatcher/contracts/fakes';
import type { TenantId } from '@cvecatcher/contracts';
import { LocalKms, PgFindingRepository, createPgliteDb, migrate, type Db } from '@cvecatcher/platform-core';
import { migrationDirs } from '../src/compose.js';
import { backfillEncryptedFields } from '../src/main.js';

let db: Db | undefined;
afterEach(async () => { await db?.close(); db = undefined; });

it('encrypts plaintext findings of every workspace and logs counts only', async () => {
  db = await createPgliteDb();
  await migrate(db, migrationDirs());
  const A = 't-alpha' as TenantId;
  const B = 't-beta' as TenantId;
  // Written before a KMS existed: plaintext.
  const plain = new PgFindingRepository(db); // no KMS on this Db yet
  for (const t of [A, B]) await plain.upsert(tenantContext(t), { ...sampleFinding(), id: `f-${t}`, tenantId: t });
  new LocalKms(db, new Uint8Array(32).fill(7));
  const logger = new RecordingLogger();
  await backfillEncryptedFields(db, { list: async () => [{ id: A }, { id: B }] }, logger);
  const rows = (await db.admin((sql) => sql.query<{ id: string; body: unknown; enc: boolean }>(
    `SELECT id, body, body_enc IS NOT NULL AS enc FROM findings ORDER BY id`))).rows;
  expect(rows).toEqual([{ id: `f-${A}`, body: null, enc: true }, { id: `f-${B}`, body: null, enc: true }]);
  expect(logger.lines.some((l) => l.msg === 'field encryption backfill done')).toBe(true);
  expect(JSON.stringify(logger.lines)).not.toContain('acme/payments');
  // Still readable through the store.
  expect((await new PgFindingRepository(db).get(tenantContext(A), `f-${A}`))?.id).toBe(`f-${A}`);
});
