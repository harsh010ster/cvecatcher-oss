import { afterEach, describe, expect, it } from 'vitest';
import { FakeKms } from '@cvecatcher/contracts/fakes';
import { LocalKms, PgSecretStore } from '../../src/kms/index.js';
import type { Db } from '../../src/runtime/index.js';
import { keysDb, masterKey } from './helpers.js';

const dbs: Db[] = [];
async function setup() {
  const db = await keysDb();
  dbs.push(db);
  return { db, store: new PgSecretStore(db, new LocalKms(db, masterKey())) };
}
afterEach(async () => {
  await Promise.all(dbs.splice(0).map((d) => d.close()));
});

describe('PgSecretStore', () => {
  it('round-trips and overwrites', async () => {
    const { store } = await setup();
    expect(await store.get('t-a', 'slack.bot-token')).toBeNull();
    await store.put('t-a', 'slack.bot-token', 'xoxb-first');
    await store.put('t-a', 'slack.bot-token', 'xoxb-second-ünïcode');
    expect(await store.get('t-a', 'slack.bot-token')).toBe('xoxb-second-ünïcode');
  });

  it('stores only ciphertext', async () => {
    const { db, store } = await setup();
    await store.put('t-a', 'github.app-key', 'ghs_supersecretvalue1234567890');
    const rows = await db.admin((sql) => sql.query<{ ciphertext: Uint8Array }>(`SELECT ciphertext FROM tenant_secrets`));
    expect(Buffer.from(rows.rows[0]!.ciphertext).toString('latin1')).not.toContain('supersecret');
  });

  it('isolates tenants (RLS and key)', async () => {
    const { db, store } = await setup();
    await store.put('t-a', 'k', 'a-value');
    expect(await store.get('t-b', 'k')).toBeNull();
    // Even a row copied across tenants by an admin does not decrypt for the other tenant.
    await db.admin((sql) => sql.query(`INSERT INTO tenant_secrets (tenant_id, name, ciphertext) SELECT 't-b', name, ciphertext FROM tenant_secrets WHERE tenant_id = 't-a'`));
    await expect(store.get('t-b', 'k')).rejects.toThrow();
  });

  it('binds the ciphertext to the secret name (aad "secret:<name>")', async () => {
    const { db, store } = await setup();
    await store.put('t-a', 'one', 'v1');
    await store.put('t-a', 'two', 'v2');
    await db.admin((sql) => sql.query(`UPDATE tenant_secrets SET ciphertext = (SELECT ciphertext FROM tenant_secrets WHERE name = 'one') WHERE name = 'two'`));
    await expect(store.get('t-a', 'two')).rejects.toThrow();
  });

  it('uses the Kms with aad secret:<name> (works with any Kms)', async () => {
    const db = await keysDb();
    dbs.push(db);
    const kms = new FakeKms();
    const store = new PgSecretStore(db, kms);
    await store.put('t-a', 'n', 'v');
    const rows = await db.admin((sql) => sql.query<{ ciphertext: Uint8Array }>(`SELECT ciphertext FROM tenant_secrets`));
    expect(new TextDecoder().decode(await kms.decrypt('t-a', new Uint8Array(rows.rows[0]!.ciphertext), 'secret:n'))).toBe('v');
  });

  it('deletes', async () => {
    const { store } = await setup();
    await store.put('t-a', 'k', 'v');
    expect(await store.delete('t-a', 'k')).toBe(true);
    expect(await store.delete('t-a', 'k')).toBe(false);
    expect(await store.get('t-a', 'k')).toBeNull();
  });
});
