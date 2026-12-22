/**
 * The hosted worker runs due deletions on its hourly erasure sweep (vc-erasure-sweep on the vc-hosted queue):
 * the account and its own workspace after the undo window, and a signed receipt that lists what went. Without the shared secrets the sweep is idle and says why.
 */
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import type { TenantId } from '@cvecatcher/contracts';
import { FakeMailer, fixedClock, RecordingLogger } from '@cvecatcher/contracts/fakes';
import { limitsFromEnv } from '@cvecatcher/limits';
import { createPgliteDb, DefaultGitHostRegistry, Ed25519ReceiptSigner, migrate, RecordedHttpClient, ScriptedCommandRunner, verifyReceipt, type Db, type SignedReceipt } from '@cvecatcher/platform-core';
import { bootstrapTenant, composeWorker, migrationDirs, type Composition } from '../../src/compose.js';
import type { HostedActivities } from '../../src/hosted/constants.js';
import type { ErasureActivities } from '../../src/erasure/constants.js';
import { config } from '../helpers.js';

const AT = '2026-12-03T10:00:00.000Z';
const DAY = 86_400_000;
const later = (d: number) => new Date(Date.parse(AT) + d * DAY).toISOString();

let db: Db;
const keys = Ed25519ReceiptSigner.generatePem();
const clock = fixedClock(AT);

function compose(env: Record<string, string>): Composition {
  return composeWorker({
    config: config(), db, logger: new RecordingLogger(), clock, http: new RecordedHttpClient({}), runner: new ScriptedCommandRunner({}),
    extra: { hosted: { appBaseUrl: 'https://app.example.com', limits: limitsFromEnv({}), gitOAuth: {} } },
    hosted: { mailer: new FakeMailer(), registry: new DefaultGitHostRegistry([]), flags: { isEnabled: async () => true } },
    erasure: { env },
  });
}

beforeAll(async () => {
  db = await createPgliteDb();
  await migrate(db, migrationDirs());
});
afterAll(async () => {
  await db.close();
});

describe('hosted erasure sweep', () => {
  it('is scheduled hourly on the hosted queue; idle (with a warning) until the API created the shared secrets', async () => {
    const comp = compose({});
    expect(comp.schedules.find((s) => s.scheduleId === 'vc-erasure-sweep')).toMatchObject({ workflowType: 'erasureSweepWorkflow', taskQueue: 'vc-hosted' });
    expect(await comp.erasure!.service()).toBeNull();
    expect(await (comp.activities.hosted as HostedActivities & ErasureActivities).erasureRunDue()).toEqual({ completed: 0, failed: 0, skipped: 0 });
    expect(comp.warnings.join('\n')).toContain('VC_ERASURE_LEDGER_PATH');
  });

  it('runs a due account deletion: account, own workspace, signed receipt', async () => {
    const comp = compose({ VC_ERASURE_PEPPER: 'erasure-pepper-for-tests-0123456789', VC_RECEIPT_SIGNING_KEY: keys.privateKeyPem });
    await bootstrapTenant(comp.deps.tenants, config(), clock);
    const accounts = comp.hosted!.accounts;
    const { user } = await accounts.signIn({ provider: 'github', subject: '4242', email: 'Ada@Example.com', emailVerified: true, displayName: 'Ada' }, AT);
    const { tenantId } = await accounts.createWorkspace({ name: 'Ada', ownerId: user.id, region: 'eu' }, AT);

    // What the API does on "Delete my account" (same service, same pepper): the account and the person's own workspace.
    const svc = (await comp.erasure!.service())!;
    await svc.requestAccountDeletion({ userId: user.id, requestedBy: 'pr_ada' });
    await svc.requestWorkspaceDeletion({ tenantId: tenantId as TenantId, requestedBy: 'pr_ada', notifyUserId: null });
    const acts = comp.activities.hosted as HostedActivities & ErasureActivities;
    expect(await acts.erasureRunDue()).toEqual({ completed: 0, failed: 0, skipped: 0 }); // undo window still open

    // The Temporal side of the workspace deletion needs the bound client; a fake that lists nothing.
    comp.bindTemporalClient({
      schedule: { list: async function* () {}, getHandle: () => ({ delete: async () => {} }) },
      workflow: { list: async function* () {}, getHandle: () => ({ terminate: async () => {} }) },
      workflowService: { deleteWorkflowExecution: async () => ({}) },
      options: { namespace: 'test' },
    } as never);
    clock.set(later(7));
    expect(await acts.erasureRunDue()).toEqual({ completed: 2, failed: 0, skipped: 0 });

    expect(await accounts.memberships(user.id)).toEqual([]);
    expect(await comp.deps.tenants.get(tenantId as TenantId)).toBeNull();

    const { rows } = await db.admin((sql) => sql.query<{ body: SignedReceipt['body']; signature: string; key_id: string }>(`SELECT body, signature, key_id FROM erasure_receipts`));
    const receipt: SignedReceipt = rows.map((r) => ({ body: r.body, signature: r.signature, keyId: r.key_id, algorithm: 'Ed25519' as const })).find((r) => r.body.kind === 'account')!;
    expect(verifyReceipt(receipt, keys.publicKeyPem)).toBe(true);
    expect(receipt.body.deleted.find((l) => l.table === 'users')?.status).toBe('deleted');
  });
});
