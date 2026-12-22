import { fileURLToPath } from 'node:url';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { fixedClock, RecordingLogger } from '@cvecatcher/contracts/fakes';
import { createPgliteDb, migrate, type Db } from '@cvecatcher/platform-core';
import { addressHash, EmailMailer } from '../../../src/email/index.js';
import { NOTIFY_MIGRATIONS, pgEmailStores } from '../../../src/email/pg/index.js';
import { CapturingTransport, config, NOW, recipients } from '../helpers.js';

const PLATFORM = fileURLToPath(new URL('../../../../platform-core/migrations', import.meta.url));

// One database per file, closed in afterAll (lesson 14).
let db: Db;
beforeAll(async () => {
  db = await createPgliteDb();
  const applied = await migrate(db, [PLATFORM, NOTIFY_MIGRATIONS]);
  expect(applied).toContain('notify_0001_email_stores.sql');
});
afterAll(async () => {
  await db.close();
});

describe('Pg email stores', () => {
  it('idempotency: first write wins; purge drops old keys', async () => {
    const { idempotency } = pgEmailStores(db);
    expect(await idempotency.get('k1')).toBeNull();
    await idempotency.put('k1', 'm-1', '2026-11-01T00:00:00Z');
    await idempotency.put('k1', 'm-2', '2026-11-02T00:00:00Z');
    expect(await idempotency.get('k1')).toEqual({ messageId: 'm-1' });
    await idempotency.put('k2', 'm-3', NOW);
    expect(await idempotency.purge('2026-11-15T00:00:00Z')).toBe(1);
    expect(await idempotency.get('k1')).toBeNull();
    expect(await idempotency.get('k2')).toEqual({ messageId: 'm-3' });
  });

  it('unsubscribes: per category, and `all` covers every category', async () => {
    const { unsubscribes } = pgEmailStores(db);
    await unsubscribes.unsubscribe('user:u-1', 'weekly-digest', NOW);
    await unsubscribes.unsubscribe('user:u-1', 'weekly-digest', NOW); // idempotent
    expect(await unsubscribes.isUnsubscribed('user:u-1', 'weekly-digest')).toBe(true);
    expect(await unsubscribes.isUnsubscribed('user:u-1', 'finding-alert')).toBe(false);
    await unsubscribes.unsubscribe(`addr:${addressHash('x@y.example')}`, 'all', NOW);
    expect(await unsubscribes.isUnsubscribed(`addr:${addressHash('x@y.example')}`, 'fix-released')).toBe(true);
  });

  it('refuses clear-text addresses as keys (schema checks)', async () => {
    const { unsubscribes, deliverability } = pgEmailStores(db);
    await expect(unsubscribes.unsubscribe('dana@customer.example', 'all', NOW)).rejects.toThrow();
    await expect(deliverability.markUndeliverable('dana@customer.example', 'hard-bounce', NOW)).rejects.toThrow();
  });

  it('deliverability: first reason wins', async () => {
    const { deliverability } = pgEmailStores(db);
    const h = addressHash('Bounce@Example.com');
    expect(await deliverability.isUndeliverable(h)).toBe(false);
    await deliverability.markUndeliverable(h, 'hard-bounce', NOW);
    await deliverability.markUndeliverable(h, 'complaint', NOW);
    expect(await deliverability.isUndeliverable(h)).toBe(true);
    const { rows } = await db.admin((sql) => sql.query<{ reason: string }>('SELECT reason FROM email_undeliverable WHERE address_hash = $1', [h]));
    expect(rows[0]?.reason).toBe('hard-bounce');
  });

  it('the mailer over the Pg stores sends once per idempotency key', async () => {
    const stores = pgEmailStores(db);
    const transport = new CapturingTransport();
    const mailer = new EmailMailer({ config: config(), transport, recipients: recipients(), ...stores, clock: fixedClock(NOW), logger: new RecordingLogger() });
    const msg = { to: { userId: 'u-dana' }, template: 'magic-link' as const, data: { url: 'https://app.cvecatcher.example/x', expiresInMinutes: 15 }, idempotencyKey: 'pg-mailer-1' };
    const a = await mailer.send(msg);
    const b = await mailer.send(msg);
    expect(b.messageId).toBe(a.messageId);
    expect(transport.sent).toHaveLength(1);
  });
});
