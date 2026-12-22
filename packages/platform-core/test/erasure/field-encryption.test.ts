/**
 * WP-119 x WP-109: workspace deletion crypto-shreds field-encrypted data. The erasure plan deletes the rows and then,
 * LAST, the workspace's tenant_keys; any copy of the ciphertext that survived elsewhere (a backup, a replica, a stolen
 * disk) can then no longer be decrypted, not even by the running service.
 */
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import type { TenantId } from '@cvecatcher/contracts';
import { RecordingLogger, fixedClock, sampleFinding, tenantContext } from '@cvecatcher/contracts/fakes';
import type { Db } from '../../src/runtime/db.js';
import { FieldCipher, KmsDecryptError, LocalKms } from '../../src/kms/index.js';
import { PgFindingRepository } from '../../src/store/index.js';
import { PgTriageStore } from '../../src/triage/index.js';
import { ErasureEngine, WORKSPACE_ERASURE_PLAN } from '../../src/erasure/index.js';
import { fullDb } from './world.js';
import { AT, seedWorkspace } from './seed.js';

const A = 't-alpha' as TenantId;
const B = 't-beta' as TenantId;

/** Tables with WP-119 ciphertext columns. */
const ENCRYPTED_TABLES = ['findings', 'finding_suppressions', 'scan_reports', 'targets', 'sboms', 'inventory_deltas'];

let db: Db;
let kms: LocalKms;
beforeEach(async () => {
  db = await fullDb();
  kms = new LocalKms(db, new Uint8Array(32).fill(11));
  for (const t of [A, B]) await seedWorkspace(db, { tenantId: t, userId: `u-${t}`, email: `${t}@example.com` });
});
afterEach(async () => { await db.close(); });

describe('crypto-shredding of field-encrypted data', () => {
  it('the plan deletes every table holding field ciphertext, and the workspace key after all of them', () => {
    const del = WORKSPACE_ERASURE_PLAN.filter((t) => t.action === 'delete').map((t) => t.table);
    for (const t of ENCRYPTED_TABLES) {
      expect(del, t).toContain(t);
      expect(del.indexOf(t), t).toBeLessThan(del.indexOf('tenant_keys'));
    }
    expect(del.at(-1)).toBe('tenant_keys');
  });

  it('after workspace deletion a surviving copy of the ciphertext cannot be decrypted; other workspaces are untouched', async () => {
    const findings = new PgFindingRepository(db, fixedClock(AT));
    const triage = new PgTriageStore(db, findings);
    for (const t of [A, B]) {
      const ctx = tenantContext(t);
      const f = { ...sampleFinding(undefined, undefined, { state: 'AFFECTED' }), tenantId: t, id: `${t}-enc-finding` };
      await findings.upsert(ctx, f);
      await triage.suppress(ctx, f.id, { kind: 'snooze', until: '2027-01-01T00:00:00.000Z', reason: 'acme/payments is internal', by: 'u-1', at: AT });
    }
    // "Backup": a copy of A's ciphertext taken before deletion.
    const backup = (await db.admin((sql) => sql.query<{ id: string; body_enc: Uint8Array }>(
      `SELECT id, body_enc FROM findings WHERE tenant_id = $1 AND body_enc IS NOT NULL`, [A]))).rows;
    expect(backup).toHaveLength(1);

    const engine = new ErasureEngine({ db, logger: new RecordingLogger(), clock: fixedClock(AT), keyCaches: [kms] });
    await engine.eraseWorkspace(A);

    const keysLeft = await db.admin((sql) => sql.query(`SELECT 1 FROM tenant_keys WHERE tenant_id = $1`, [A]));
    expect(keysLeft.rows).toEqual([]);
    const fc = FieldCipher.of(kms);
    expect(await fc.forTenant(A, { create: false })).toBeNull(); // no key, nothing cached
    // Even a key newly created for the same workspace id cannot open the old ciphertext.
    const fresh = (await fc.forTenant(A, { create: true }))!;
    for (const r of backup) expect(() => fresh.open({ table: 'findings', column: 'body', rowId: r.id }, r.body_enc)).toThrow(KmsDecryptError);

    const ctxB = tenantContext(B);
    expect((await findings.get(ctxB, `${B}-enc-finding`))?.targetRef).toBe('acme/payments');
    expect((await triage.history(ctxB, `${B}-enc-finding`, AT)).find((e) => e.type === 'suppressed')).toMatchObject({ suppression: { reason: 'acme/payments is internal' } });
  });
});

describe('workspace export decrypts the customer\'s own data (integrator, WP-119 out-of-scope finding 1)', () => {
  it('findings come back readable; no ciphertext leaves', async () => {
    const f = { ...sampleFinding(), id: 'f-export', tenantId: A };
    await new PgFindingRepository(db).upsert(tenantContext(A), f);
    const out = await new ErasureEngine({ db, logger: new RecordingLogger(), clock: fixedClock(AT) }).exportWorkspace(A);
    const findings = out.tables['findings'] ?? [];
    const row = findings.find((r) => r['id'] === 'f-export')!;
    expect(row['body']).toMatchObject({ id: 'f-export', targetRef: f.targetRef });
    expect(row['_undecryptable']).toBeUndefined();
    expect(JSON.stringify(out)).not.toMatch(/_enc"/);
    // Encryption really happened: the stored row has no plaintext body.
    const raw = await db.admin((sql) => sql.query<{ body: unknown; has_enc: boolean }>(`SELECT body, body_enc IS NOT NULL AS has_enc FROM findings WHERE id = 'f-export'`));
    expect(raw.rows[0]).toEqual({ body: null, has_enc: true });
  });
});
