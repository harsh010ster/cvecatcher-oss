/** Finding_suppressions.reason (free text written by a person) is stored encrypted with the workspace key. */
import { readFile } from 'node:fs/promises';
import { join } from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import type { Suppression } from '@cvecatcher/contracts';
import { fixedClock, sampleFinding, tenantContext } from '@cvecatcher/contracts/fakes';
import { splitSql, type Db } from '../../src/runtime/db.js';
import { FieldCipher, KmsDecryptError, LocalKms, clearColumnCache } from '../../src/kms/index.js';
import { PgFindingRepository, backfillPlatformCoreFields, platformCorePlaintextRemaining } from '../../src/store/index.js';
import { PgTriageStore } from '../../src/triage/index.js';
import { MIGRATIONS_DIR, freshDb } from '../tenancy/db-fixture.js';

const ctx = tenantContext('t-acme');
const AT = '2026-11-29T10:00:00.000Z';
const REASON = 'acme/payments never calls lodash.template, see ticket SEC-7';
const notAffected = (reason = REASON): Suppression => ({ kind: 'not-affected', justification: 'vulnerable_code_not_in_execute_path', reason, by: 'user-1', at: AT });

let db: Db;
let kms: LocalKms;
beforeEach(async () => { db = await freshDb(); kms = new LocalKms(db, new Uint8Array(32).fill(5)); });
afterEach(async () => { await db.close(); });

const rawReasons = async () => (await db.admin((sql) => sql.query<{ t: string }>(`SELECT s::text AS t FROM finding_suppressions s`))).rows.map((r) => r.t).join('\n');

describe('PgTriageStore with field encryption', () => {
  it('stores the reason sealed, reads it back in suppressions and history', async () => {
    const findings = new PgFindingRepository(db, fixedClock(AT));
    const store = new PgTriageStore(db, findings);
    const f = sampleFinding(undefined, undefined, { state: 'AFFECTED' });
    await findings.upsert(ctx, f);
    await store.suppress(ctx, f.id, notAffected());
    const raw = await rawReasons();
    expect(raw).not.toContain('never calls');
    expect(raw).not.toContain('SEC-7');
    expect((await store.suppressionsFor(ctx, [f], AT)).get(f.id)?.reason).toBe(REASON);
    expect((await store.history(ctx, f.id, AT)).find((e) => e.type === 'suppressed')).toMatchObject({ suppression: { reason: REASON } });
    // Swapping the reason ciphertext onto another decision fails.
    await store.unsuppress(ctx, f.id, 'user-1', AT);
    await store.suppress(ctx, f.id, notAffected('second decision'));
    await db.admin((sql) => sql.query(`UPDATE finding_suppressions SET reason_enc = (SELECT reason_enc FROM finding_suppressions ORDER BY seq LIMIT 1) WHERE ended_at IS NULL`));
    await expect(store.suppressionsFor(ctx, [f], AT)).rejects.toThrow(KmsDecryptError);
  });

  it('reads plaintext reasons from before the KMS, backfills them, and works after the drop migration', async () => {
    const findings = new PgFindingRepository(db, fixedClock(AT));
    const f = sampleFinding(undefined, undefined, { state: 'AFFECTED' });
    await findings.upsert(ctx, f);
    await new PgTriageStore(db, findings, { fieldCipher: null }).suppress(ctx, f.id, notAffected());
    expect(await rawReasons()).toContain('never calls');
    const store = new PgTriageStore(db, findings);
    expect((await store.suppressionsFor(ctx, [f], AT)).get(f.id)?.reason).toBe(REASON);

    await backfillPlatformCoreFields(db, FieldCipher.of(kms), ctx.tenantId);
    expect(await platformCorePlaintextRemaining(db, ctx.tenantId)).toEqual({ findings: 0, finding_suppressions: 0, scan_reports: 0 });
    expect(await rawReasons()).not.toContain('never calls');
    expect((await store.suppressionsFor(ctx, [f], AT)).get(f.id)?.reason).toBe(REASON);

    const drop = await readFile(join(MIGRATIONS_DIR, 'platform_core_0990_drop_plaintext.sql.pending'), 'utf8');
    await db.admin(async (sql) => { for (const s of splitSql(drop)) await sql.query(s); });
    clearColumnCache(db);
    const afterFindings = new PgFindingRepository(db, fixedClock(AT));
    const after = new PgTriageStore(db, afterFindings);
    expect((await after.history(ctx, f.id, AT)).find((e) => e.type === 'suppressed')).toMatchObject({ suppression: { reason: REASON } });
    await after.unsuppress(ctx, f.id, 'user-2', AT);
    await after.suppress(ctx, f.id, { kind: 'snooze', until: '2027-01-01T00:00:00.000Z', reason: 'after the drop', by: 'user-2', at: AT });
    expect((await after.suppressionsFor(ctx, [(await afterFindings.get(ctx, f.id))!], AT)).get(f.id)?.reason).toBe('after the drop');
  });
});
