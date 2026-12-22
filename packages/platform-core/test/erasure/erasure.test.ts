import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import type { TenantId } from '@cvecatcher/contracts';
import { RecordingLogger, fixedClock } from '@cvecatcher/contracts/fakes';
import { createPgliteDb, migrate, type Db } from '../../src/runtime/db.js';
import { LocalKms } from '../../src/kms/index.js';
import { PgPersonalRefStore } from '../../src/governance/index.js';
import {
  DataRightsService, Ed25519ReceiptSigner, ErasureConflictError, ErasureEngine, FileDeletionLedger, PgDeletionLedger, PgErasureRequestStore,
  PgReceiptStore, SubjectHasher, TeeDeletionLedger, WORKSPACE_ERASURE_PLAN, verifyReceipt,
  type ErasureNotifier, type WorkflowEraser,
} from '../../src/erasure/index.js';
import { fullDb } from './world.js';
import { AT, emailHash, rowsForTenant, seedWorkspace } from './seed.js';

const A = 't-alpha' as TenantId;
const B = 't-beta' as TenantId;
const RETAINED = WORKSPACE_ERASURE_PLAN.filter((t) => t.action === 'retain').map((t) => t.table).sort();
const DAY = 86_400_000;

let db: Db;
let clock: ReturnType<typeof fixedClock>;
let calls: string[];
let mails: { kind: string; to: unknown; receiptId?: string; receiptToken?: string }[];
let keys: { privateKeyPem: string; publicKeyPem: string };
let fileLedger: FileDeletionLedger;
let pgLedger: PgDeletionLedger;
let svc: DataRightsService;
let engine: ErasureEngine;
let kms: LocalKms;

function at(days: number): string {
  return new Date(new Date(AT).getTime() + days * DAY).toISOString();
}

/** SQL stand-in for PgAccountsStore.eraseUser (platform-core cannot import packages/accounts). */
function accountsPort(d: Db) {
  return {
    async getUser(userId: string) {
      const { rows } = await d.admin((sql) => sql.query<{ email: string | null }>(`SELECT email FROM users WHERE id = $1`, [userId]));
      return rows[0]?.email ? { email: rows[0].email } : null;
    },
    async eraseUser(userId: string) {
      await d.admin(async (sql) => {
        await sql.query(`DELETE FROM memberships WHERE user_id = $1`, [userId]);
        await sql.query(`DELETE FROM identities WHERE user_id = $1`, [userId]);
        await sql.query(`UPDATE users SET email = NULL, email_hash = NULL, display_name = 'Erased user', erased_at = now() WHERE id = $1`, [userId]);
      });
    },
  };
}

beforeEach(async () => {
  db = await fullDb();
  await seedWorkspace(db, { tenantId: A, userId: 'u-ada', email: 'ada@example.com' });
  await seedWorkspace(db, { tenantId: B, userId: 'u-bob', email: 'bob@example.com' });
  clock = fixedClock(AT);
  calls = [];
  mails = [];
  keys = Ed25519ReceiptSigner.generatePem();
  fileLedger = new FileDeletionLedger(join(mkdtempSync(join(tmpdir(), 'vc-ledger-')), 'ledger.jsonl'));
  pgLedger = new PgDeletionLedger(db);
  const workflows: WorkflowEraser = {
    async stop(t) { calls.push(`stop:${t}`); return { schedules: 3, terminated: 1 }; },
    async purge(t) { calls.push(`purge:${t}`); return { histories: 7 }; },
  };
  kms = new LocalKms(db, new Uint8Array(32).fill(7));
  for (const t of [A, B]) await kms.encrypt(t, new Uint8Array([1]), 'seed'); // a real tenant key per workspace
  engine = new ErasureEngine({
    db, logger: new RecordingLogger(), clock, workflows,
    keyCaches: [{ clearCache: () => { calls.push('clear-cache'); kms.clearCache(); } }],
    keyDestroyer: { destroy: async (t) => { calls.push(`destroy:${t}`); } },
  });
  const notifier: ErasureNotifier = {
    async scheduled(i) { mails.push({ kind: 'scheduled', to: i.to }); },
    async completed(i) { mails.push({ kind: 'completed', to: i.to, receiptId: i.receiptId, receiptToken: i.receiptToken }); },
  };
  svc = new DataRightsService({
    db, engine, requests: new PgErasureRequestStore(db), receipts: new PgReceiptStore(db), signer: new Ed25519ReceiptSigner(keys.privateKeyPem),
    ledger: new TeeDeletionLedger([pgLedger, fileLedger]), hasher: new SubjectHasher('pepper-for-tests-0123456789'),
    logger: new RecordingLogger(), clock, notifier, accounts: accountsPort(db),
    accountDeps: { personalRefs: new PgPersonalRefStore(db, { kms, pepper: 'personal-ref-pepper-0123456789' }) },
  });
});
afterEach(async () => { await db.close(); });

describe('workspace deletion', () => {
  it('waits for the 7-day undo window, and undo within it keeps everything', async () => {
    const before = await rowsForTenant(db, A);
    const req = await svc.requestWorkspaceDeletion({ tenantId: A, requestedBy: 'pr_1', notifyUserId: 'u-ada' });
    expect(req.executeAfter).toBe(at(7));
    expect(mails).toEqual([{ kind: 'scheduled', to: { userId: 'u-ada' } }]);
    await expect(svc.requestWorkspaceDeletion({ tenantId: A, requestedBy: 'pr_1', notifyUserId: null })).rejects.toBeInstanceOf(ErasureConflictError);

    clock.set(at(6));
    expect(await svc.runDue()).toEqual([]);
    const cancelled = await svc.cancel('workspace', A);
    expect(cancelled.status).toBe('cancelled');

    clock.set(at(30));
    expect(await svc.runDue()).toEqual([]);
    expect(await rowsForTenant(db, A)).toEqual(before);
    expect(calls).toEqual([]);
  });

  it('after the window: deletes every store, keeps only the listed retained tables, signs a receipt', async () => {
    const otherBefore = await rowsForTenant(db, B);
    const req = await svc.requestWorkspaceDeletion({ tenantId: A, requestedBy: 'pr_1', notifyUserId: 'u-ada' });
    clock.set(at(7));
    const [outcome] = await svc.runDue();
    expect(outcome?.status).toBe('completed');

    // nothing of A left except retained, pseudonymous tables
    const left = await rowsForTenant(db, A);
    expect(Object.keys(left).sort()).toEqual(RETAINED);
    // the other workspace is untouched
    expect(await rowsForTenant(db, B)).toEqual(otherBefore);
    // email-store keys of A gone, B's kept
    const { rows: sent } = await db.admin((sql) => sql.query<{ idempotency_key: string }>(`SELECT idempotency_key FROM email_sent ORDER BY 1`));
    expect(sent.map((r) => r.idempotency_key)).toEqual([`finding-alert:${B}:${B}-finding-1:u-bob`]);

    // order: stop work, data, histories, key last
    expect(calls).toEqual([`stop:${A}`, `purge:${A}`, 'clear-cache', `destroy:${A}`]);

    // irreversible: undo no longer possible, request ids cleared
    await expect(svc.cancel('workspace', A)).rejects.toBeInstanceOf(ErasureConflictError);
    const done = await new PgErasureRequestStore(db).get(req.id);
    expect(done).toMatchObject({ status: 'completed', tenantId: null, userId: null, notifyUserId: null });

    // receipt: emailed with a token, downloadable, verifiable with the public key only
    const mail = mails.find((m) => m.kind === 'completed')!;
    expect(mail.to).toEqual({ userId: 'u-ada' });
    const stored = await new PgReceiptStore(db).get(mail.receiptId!, mail.receiptToken!, at(8));
    expect(stored).not.toBeNull();
    const r = stored!.receipt;
    expect(verifyReceipt(r, keys.publicKeyPem)).toBe(true);
    expect(verifyReceipt({ ...r, body: { ...r.body, deleted: [] } }, keys.publicKeyPem)).toBe(false);
    expect(verifyReceipt(r, Ed25519ReceiptSigner.generatePem().publicKeyPem)).toBe(false);
    expect(r.body.subjectId).toBe(A);
    expect(r.body.retained.map((x) => x.table).sort()).toEqual(RETAINED);
    expect(r.body.deleted.find((x) => x.table === 'findings')).toEqual({ table: 'findings', rows: 1, status: 'deleted' });
    expect(r.body.deleted.find((x) => x.table === 'tenant_keys')?.rows).toBe(1);
    expect(r.body.external).toContainEqual({ store: 'temporal.workflow-histories', items: 7, status: 'deleted' });
    expect(r.body.external).toContainEqual({ store: 'kms.tenant-key', items: 1, status: 'destroyed' });
    expect(r.body.statements.join(' ')).toMatch(/30 days/);
    expect(JSON.stringify(r.body)).not.toMatch(/ada@example\.com|acme\/api|Acme/);
    // wrong token: nothing
    expect(await new PgReceiptStore(db).get(mail.receiptId!, 'nope', at(8))).toBeNull();

    // ledger in both places, hash only
    const entries = await fileLedger.list();
    expect(entries).toHaveLength(1);
    expect(entries[0]!.subjectHash).toMatch(/^[0-9a-f]{64}$/);
    expect(JSON.stringify(entries)).not.toContain(A);
    expect(await pgLedger.list()).toEqual(entries);
    // cannot be requested again
    await expect(svc.requestWorkspaceDeletion({ tenantId: A, requestedBy: 'pr_1', notifyUserId: null })).rejects.toBeInstanceOf(ErasureConflictError);
  });

  it('destroys the tenant key: ciphertext made before deletion can no longer be decrypted', async () => {
    const ct = await kms.encrypt(A, new TextEncoder().encode('secret'), 'test');
    expect(new TextDecoder().decode(await kms.decrypt(A, ct, 'test'))).toBe('secret');
    await svc.requestWorkspaceDeletion({ tenantId: A, requestedBy: 'pr_1', notifyUserId: null });
    clock.set(at(7));
    await svc.runDue();
    await expect(kms.decrypt(A, ct, 'test')).rejects.toThrow();
    const { rows } = await db.admin((sql) => sql.query(`SELECT 1 FROM tenant_keys WHERE tenant_id = $1`, [A]));
    expect(rows).toEqual([]);
  });

  it('re-applies the ledger after a simulated backup restore', async () => {
    await svc.requestWorkspaceDeletion({ tenantId: A, requestedBy: 'pr_1', notifyUserId: null });
    clock.set(at(7));
    await svc.runDue();
    // restore of a backup taken before the deletion: the workspace is back, and the database ledger lost the entry
    await db.admin((sql) => sql.query(`DELETE FROM erasure_ledger`));
    await db.admin((sql) => sql.query(`DELETE FROM audit_log WHERE tenant_id = $1`, [A]));
    await seedWorkspace(db, { tenantId: A, userId: 'u-ada', email: 'ada@example.com' });
    expect(Object.keys(await rowsForTenant(db, A)).length).toBeGreaterThan(20);

    const res = await svc.reapplyLedger();
    expect(res.workspaces).toBe(1);
    expect(Object.keys(await rowsForTenant(db, A)).sort()).toEqual(RETAINED);
    expect(Object.keys(await rowsForTenant(db, B)).length).toBeGreaterThan(20);
    // idempotent
    expect((await svc.reapplyLedger()).workspaces).toBe(0);
  });

  it('a failed run is retried and the database part is atomic', async () => {
    const failing = new ErasureEngine({
      db, logger: new RecordingLogger(),
      workflows: { stop: async () => ({ schedules: 0, terminated: 0 }), purge: async () => { throw new Error('temporal down'); } },
    });
    const s2 = new DataRightsService({
      db, engine: failing, requests: new PgErasureRequestStore(db), receipts: new PgReceiptStore(db), signer: new Ed25519ReceiptSigner(keys.privateKeyPem),
      ledger: pgLedger, hasher: new SubjectHasher('pepper-for-tests-0123456789'), logger: new RecordingLogger(), clock,
    });
    await s2.requestWorkspaceDeletion({ tenantId: A, requestedBy: 'pr_1', notifyUserId: null });
    clock.set(at(7));
    expect((await s2.runDue())[0]?.status).toBe('failed');
    expect(await pgLedger.list()).toEqual([]);
    // the next sweep (healthy engine) finishes it
    expect((await svc.runDue())[0]?.status).toBe('completed');
    expect(Object.keys(await rowsForTenant(db, A)).sort()).toEqual(RETAINED);
  });
});

describe('account deletion', () => {
  it('deletes the person and their stores; their workspace stays', async () => {
    await svc.requestAccountDeletion({ userId: 'u-ada', requestedBy: 'pr_1' });
    clock.set(at(7));
    const [o] = await svc.runDue();
    expect(o?.status).toBe('completed');
    const q = async (text: string, p: unknown[]) => (await db.admin((sql) => sql.query(text, p))).rows.length;
    expect(await q(`SELECT 1 FROM users WHERE id = 'u-ada' AND email IS NULL AND display_name = 'Erased user'`, [])).toBe(1);
    expect(await q(`SELECT 1 FROM identities WHERE user_id = 'u-ada'`, [])).toBe(0);
    expect(await q(`SELECT 1 FROM memberships WHERE user_id = 'u-ada'`, [])).toBe(0);
    expect(await q(`SELECT 1 FROM sessions WHERE user_id = 'u-ada'`, [])).toBe(0);
    // Public scans are not in the product database in production; nothing is deleted from it here, and without
    // the free scan's database the receipt says so instead of claiming a deletion.
    expect(await q(`SELECT 1 FROM email_unsubscribes WHERE recipient_key = 'user:u-ada'`, [])).toBe(0);
    expect(await q(`SELECT 1 FROM email_undeliverable WHERE address_hash = $1`, [emailHash('ada@example.com')])).toBe(0);
    expect(await q(`SELECT 1 FROM email_sent WHERE idempotency_key LIKE '%:u-ada'`, [])).toBe(0);
    expect(await q(`SELECT 1 FROM scan_done_requests WHERE user_id = 'u-ada'`, [])).toBe(0);
    // Bob untouched, workspace A data untouched
    expect(await q(`SELECT 1 FROM findings WHERE tenant_id = $1`, [A])).toBe(1);
    // receipt went to the address captured before erasure
    const done = mails.find((m) => m.kind === 'completed');
    expect(done?.to).toEqual({ email: 'ada@example.com' });
    expect(await new PgReceiptStore(db).get(done!.receiptId!, done!.receiptToken!, at(7))).toBeDefined();
  });
});

describe('export', () => {
  it('contains every exported store of the workspace and no secrets', async () => {
    const out = await engine.exportWorkspace(A);
    const expected = WORKSPACE_ERASURE_PLAN.filter((t) => t.exported && t.action !== 'none').map((t) => t.table).sort();
    expect(Object.keys(out.tables).sort()).toEqual(expected);
    // Flags and telemetry (WP-105/106, merged alongside) are exported but not seeded by this test's workspace.
    const unseeded = ['product_events', 'product_feedback', 'feature_flags', 'feature_flag_changes', 'telemetry_settings'];
    for (const t of expected.filter((x) => !unseeded.includes(x))) expect(out.tables[t]!.length, t).toBeGreaterThan(0);
    expect(out.omitted).toEqual(expect.arrayContaining(['tenant_secrets', 'tenant_keys', 'personal_refs', 'sessions']));
    const text = JSON.stringify(out);
    expect(text).not.toContain(B);
    expect(text).not.toContain('git.c1'); // secret_ref omitted
    expect(out.tables['invites']![0]).not.toHaveProperty('token_hash');
  });
});
