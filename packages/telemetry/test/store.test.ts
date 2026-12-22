/** PgTelemetryStore on PGlite: RLS per workspace, opt-out, retention and erasure. One database per file (lesson 14). */
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { createPgliteDb, migrate, type Db } from '@cvecatcher/platform-core';
import { PgTelemetryStore, TELEMETRY_MIGRATIONS_DIR, retentionCutoffs } from '../src/index.js';
import { NOW, ago, ev, hash } from './helpers.js';

let db: Db;
let store: PgTelemetryStore;
beforeAll(async () => {
  db = await createPgliteDb();
  expect(await migrate(db, [TELEMETRY_MIGRATIONS_DIR])).toEqual(['telemetry_0001_product_events.sql', 'telemetry_0002_feedback_suggestions.sql']);
  store = new PgTelemetryStore(db);
});
afterAll(async () => { await db.close(); });
beforeEach(async () => {
  await db.admin(async (sql) => { await sql.query('DELETE FROM product_events'); await sql.query('DELETE FROM product_feedback'); await sql.query('DELETE FROM telemetry_settings'); });
});

describe('PgTelemetryStore', () => {
  it('stores events and reads them back across workspaces (admin read for insights)', async () => {
    await store.insertEvents([ev('repo_added', 't-a', ago(1), { source: 'web' }, 'u1'), ev('scan_completed', 't-b', ago(0.5), { 'components.npm': 3 })]);
    const all = await store.eventsSince(ago(2));
    expect(all).toEqual([
      { name: 'repo_added', tenantId: 't-a', at: ago(1), actor: hash('u1'), props: { source: 'web' } },
      { name: 'scan_completed', tenantId: 't-b', at: ago(0.5), props: { 'components.npm': 3 } },
    ]);
    expect(await store.eventsSince(ago(2), ['scan_completed'])).toHaveLength(1);
  });

  it('enforces RLS: a workspace transaction sees and writes only its own rows', async () => {
    await store.insertEvents([ev('repo_added', 't-a', ago(1)), ev('repo_added', 't-b', ago(1))]);
    const seen = await db.withTenant('t-a', (sql) => sql.query<{ tenant_id: string }>('SELECT tenant_id FROM product_events'));
    expect(seen.rows.map((r) => r.tenant_id)).toEqual(['t-a']);
    await expect(db.withTenant('t-a', (sql) => sql.query(`INSERT INTO product_events (tenant_id, name, at) VALUES ('t-b', 'repo_added', now())`))).rejects.toThrow();
    // The app role cannot delete (retention and erasure are admin tasks).
    await expect(db.withTenant('t-a', (sql) => sql.query('DELETE FROM product_events'))).rejects.toThrow();
  });

  it('rejects a raw user id as actor at the database level too', async () => {
    await expect(db.withTenant('t-a', (sql) => sql.query(`INSERT INTO product_events (tenant_id, name, actor, at) VALUES ('t-a', 'repo_added', 'user-123', now())`))).rejects.toThrow();
  });

  it('keeps the per-workspace opt-out', async () => {
    expect(await store.isOptedOut('t-a')).toBe(false);
    await store.setOptOut('t-a', true, NOW);
    expect(await store.isOptedOut('t-a')).toBe(true);
    expect(await store.isOptedOut('t-b')).toBe(false);
    await store.setOptOut('t-a', false, NOW);
    expect(await store.isOptedOut('t-a')).toBe(false);
  });

  it('stores validated feedback (text redacted) and reads it back', async () => {
    const saved = await store.insertFeedback({ tenantId: 't-a', actor: hash('u1'), kind: 'comment', text: 'slow, mail me: x@y.io', at: ago(1) });
    expect(saved.text).toBe('slow, mail me: [email]');
    await store.insertFeedback({ tenantId: 't-a', actor: hash('u1'), kind: 'finding-wrong', advisoryId: 'GHSA-aaaa-bbbb-cccc', ecosystem: 'npm', reason: 'already-fixed', at: ago(1) });
    await store.insertFeedback({ tenantId: 't-b', actor: hash('u2'), kind: 'thumbs', rating: -1, at: ago(1) });
    const all = await store.feedbackSince(ago(2));
    expect(all.map((f) => f.kind)).toEqual(['comment', 'finding-wrong', 'thumbs']);
    expect(all[2]!.rating).toBe(-1);
  });

  it('prunes events and feedback after 13 months and feedback text after 180 days', async () => {
    const cut = retentionCutoffs(NOW);
    expect(cut.events).toBe('2025-10-30T12:00:00.000Z');
    await store.insertEvents([ev('repo_added', 't-a', '2025-10-01T00:00:00.000Z'), ev('repo_added', 't-a', ago(10))]);
    await store.insertFeedback({ tenantId: 't-a', actor: hash('u1'), kind: 'comment', text: 'old but kept', at: ago(200) });
    await store.insertFeedback({ tenantId: 't-a', actor: hash('u1'), kind: 'comment', text: 'new', at: ago(10) });
    expect(await store.prune(NOW)).toEqual({ events: 1, feedback: 0, texts: 1 });
    const fb = await store.feedbackSince(ago(400));
    expect(fb.map((f) => f.text ?? null)).toEqual([null, 'new']);
    expect(await store.eventsSince(ago(1000))).toHaveLength(1);
  });

  it('erases a person (by actor HMAC) and a workspace', async () => {
    await store.insertEvents([ev('repo_added', 't-a', ago(1), undefined, 'u1'), ev('repo_added', 't-a', ago(1), undefined, 'u2'), ev('repo_added', 't-b', ago(1))]);
    await store.insertFeedback({ tenantId: 't-a', actor: hash('u1'), kind: 'thumbs', rating: 1, at: ago(1) });
    expect(await store.eraseActor(hash('u1'))).toBe(2);
    expect(await store.eraseTenant('t-a')).toBe(1);
    expect((await store.eventsSince(ago(2))).map((e) => e.tenantId)).toEqual(['t-b']);
  });
});
