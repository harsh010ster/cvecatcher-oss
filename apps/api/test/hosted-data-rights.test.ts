/**
 * "Download my data" and "Delete my account" in the composed hosted API. The export holds the e-mail choice; deletion
 * waits for the undo window, takes the person's own workspace with it, and removes the e-mail choice and the account.
 * The worker's sweep runs due deletions in production; here the API's service runs them directly (same service).
 */
import { afterEach, describe, expect, it } from 'vitest';
import { verifyReceipt, type SignedReceipt } from '@cvecatcher/platform-core';
import { NOW, startHostedWorld, type HostedWorld } from './hosted-world.js';

let w: HostedWorld | undefined;
afterEach(async () => {
  await w?.close();
  w = undefined;
});

const DAY = 86_400_000;
const later = (days: number) => new Date(Date.parse(NOW) + days * DAY).toISOString();

async function seeded() {
  w = await startHostedWorld();
  const { cookie, csrf, me } = await w.signIn('github');
  const userId = String(me.json.user.id);
  const tenantId = String(me.json.tenantId);
  await w.api.modules.emailConsent.optIn(userId, NOW);
  return { cookie, csrf, userId, tenantId };
}

describe('data rights in the hosted product', () => {
  it('Download my data: the account export holds the e-mail choice; the workspace export is served', async () => {
    const { cookie } = await seeded();
    const acc = await w!.call('GET', '/v1/data/account-export', { cookie });
    expect(acc.status).toBe(200);
    expect(acc.json.emailConsent).toMatchObject({ optedInAt: NOW });
    const ws = await w!.call('GET', '/v1/data/export', { cookie });
    expect(ws.status).toBe(200);
    expect(Object.keys(ws.json.tables).length).toBeGreaterThan(0);
    expect(ws.json.notExported).toContain('tenant_keys');
    expect(ws.headers.get('content-disposition')).toContain('attachment');
  });

  it('Delete my account: undo window, own workspace goes with it, undo brings both back', async () => {
    const { cookie, csrf, userId, tenantId } = await seeded();
    expect((await w!.call('POST', '/v1/data/account-deletion', { cookie, headers: csrf, body: { confirm: 'delete me' } })).status).toBe(400);
    const req = await w!.call('POST', '/v1/data/account-deletion', { cookie, headers: csrf, body: { confirm: 'Delete my account' } });
    expect(req.status).toBe(202);
    expect(req.json.deletion).toMatchObject({ scope: 'account', status: 'pending', executeAfter: later(7), undoable: true });
    expect(req.json.workspaces).toEqual([tenantId]);
    expect((await w!.call('GET', '/v1/data/workspace-deletion', { cookie })).json.deletion).toMatchObject({ status: 'pending' });

    const undo = await w!.call('DELETE', '/v1/data/account-deletion', { cookie, headers: csrf });
    expect(undo.status).toBe(200);
    expect(undo.json.deletion.status).toBe('cancelled');
    expect((await w!.call('GET', '/v1/data/workspace-deletion', { cookie })).json.deletion.status).toBe('cancelled');
    w!.clock.set(later(8));
    expect(await w!.api.modules.dataRights.runDue()).toEqual([]);
    expect(await w!.api.modules.accountsStore.getUser(userId)).toMatchObject({ email: expect.stringContaining('@') });
  });

  it('after the window: the account and its e-mail choice are gone; a signed receipt is kept', async () => {
    const { cookie, csrf, userId } = await seeded();
    expect((await w!.call('POST', '/v1/data/account-deletion', { cookie, headers: csrf, body: { confirm: 'delete my account' } })).status).toBe(202);
    w!.clock.set(later(6));
    expect(await w!.api.modules.dataRights.runDue()).toEqual([]);
    w!.clock.set(later(7));
    const outcomes = await w!.api.modules.dataRights.runDue();
    expect(outcomes.map((o) => o.status).sort()).toEqual(['completed', 'completed']);

    expect(await w!.api.modules.emailConsent.get(userId)).toBeNull();
    expect(await w!.api.modules.accountsStore.memberships(userId)).toEqual([]);
    expect((await w!.api.modules.accountsStore.getUser(userId))?.email).toMatch(/^erased\+/); // the address is gone (placeholder only)

    const { rows } = await w!.db.admin((sql) => sql.query<{ body: SignedReceipt['body']; signature: string; key_id: string }>(`SELECT body, signature, key_id FROM erasure_receipts`));
    const account: SignedReceipt = rows.map((r) => ({ body: r.body, signature: r.signature, keyId: r.key_id, algorithm: 'Ed25519' as const })).find((r) => r.body.kind === 'account')!;
    const key = await w!.call('GET', '/v1/data/receipt-key');
    expect(key.status).toBe(200);
    expect(verifyReceipt(account, key.text)).toBe(true);
  });
});
