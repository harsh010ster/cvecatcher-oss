/**
 * GDPR erasure/export against the real Postgres governance stores (PGlite, in-process): PgPersonalRefStore +
 * PgAuditLog. The hash-chained audit log must still verify after a person is erased.
 */
import { afterAll, afterEach, beforeAll, describe, expect, it } from 'vitest';
import { fileURLToPath } from 'node:url';
import { FakeKms, fixedClock, T, tenantContext } from '@cvecatcher/contracts/fakes';
import { createPgliteDb, migrate, PgAuditLog, PgPersonalRefStore, type Db } from '@cvecatcher/platform-core';
import { verifyAuditJsonl } from '@cvecatcher/comply';
import { JwksClient } from '../src/auth/jwt.js';
import { OidcAuthenticator } from '../src/auth/principal.js';
import { RecordedHttpClient } from '@cvecatcher/platform-core';
import { asRole, idpRecordings, ISSUER, NOW, OIDC, startWorld, tokenFor, type World } from './helpers.js';

const PLATFORM_MIGRATIONS = fileURLToPath(new URL('../../../packages/platform-core/migrations', import.meta.url));

let db: Db;
beforeAll(async () => {
  db = await createPgliteDb();
  await migrate(db, [PLATFORM_MIGRATIONS]);
});
afterAll(() => db.close());

let w: World;
afterEach(() => w?.close());

async function pgWorld(): Promise<World> {
  const clock = fixedClock(NOW);
  const personalRefs = new PgPersonalRefStore(db, { kms: new FakeKms(), pepper: 'test-pepper-0123456789abcdef', clock });
  const audit = new PgAuditLog(db, { clock });
  const authenticator = new OidcAuthenticator({ oidc: OIDC, tenantId: T, keys: new JwksClient({ issuer: ISSUER, http: new RecordedHttpClient(idpRecordings()), clock }), personalRefs, clock });
  const world = await startWorld({ entitlements: ['detect', 'comply'], deps: { personalRefs, audit, authenticator } });
  return world;
}

describe('GDPR erasure and access (PGlite)', () => {
  it('erases a person: the ref stops resolving, actions stay attributed to the tombstone, the audit chain verifies', async () => {
    w = await pgWorld();
    const alice = tokenFor({ roles: ['team-owner'], teams: ['payments'], email: 'alice@acme.example', sub: 'alice' });
    const f = w.seeded['payHuman']!;
    const v = await w.call('POST', `/v1/findings/${encodeURIComponent(f.id)}/verdict`, { token: alice, body: { verdict: 'affected' } });
    expect(v.status).toBe(202);
    const aliceRef = (w.workflows.signals[0]!.arg as { actorRef: string }).actorRef;
    expect(aliceRef).toMatch(/^pr_[0-9a-f]{32}$/);
    const audit = w.deps.audit;
    expect(await w.deps.personalRefs.resolve(T, aliceRef)).toBe('alice@acme.example');

    // Access request first (Art. 15).
    const exp = await w.call('GET', `/v1/privacy/export?ref=${aliceRef}`, { token: asRole('tenant-admin') });
    expect(exp.status).toBe(200);
    expect(exp.json.externalId).toBe('alice@acme.example');
    expect(exp.json.ref).toMatchObject({ id: aliceRef, provider: 'email' });
    expect(exp.json.auditEvents.map((e: { action: string; asActor: boolean }) => [e.action, e.asActor])).toEqual([
      ['finding.verdict.requested', true],
      ['privacy.exported', false], // the access itself is recorded (subject = the ref)
    ]);
    expect(exp.headers.get('content-disposition')).toContain('attachment');

    // Erasure (Art. 17).
    const er = await w.call('POST', '/v1/privacy/erase', { token: asRole('tenant-admin'), body: { ref: aliceRef } });
    expect(er.status).toBe(200);
    expect(er.json).toMatchObject({ ref: aliceRef, alreadyErased: false, auditChain: { ok: true } });
    expect(er.json.erasedAt).toBe(NOW);
    expect(await w.deps.personalRefs.resolve(T, aliceRef)).toBeNull();
    expect(await audit.verify(T)).toEqual({ ok: true });

    const events = await audit.list(T);
    expect(events.map((e) => e.action)).toEqual(['finding.verdict.requested', 'privacy.exported', 'privacy.erased']);
    expect(events[0]!.actor.ref).toBe(aliceRef); // tombstone stays in the chain
    expect(events[2]!.subject).toEqual({ type: 'personal_ref', id: aliceRef });
    const dump = JSON.stringify(events);
    expect(dump).not.toContain('alice');

    // A later export shows the tombstone only.
    const after = await w.call('GET', `/v1/privacy/export?ref=${aliceRef}`, { token: asRole('tenant-admin') });
    expect(after.json.externalId).toBeNull();
    expect(after.json.ref.erasedAt).toBe(NOW);

    // The exported audit file still verifies offline.
    const file = await w.call('GET', '/v1/comply/audit-export', { token: asRole('tenant-admin') });
    expect(verifyAuditJsonl(T, file.text).ok).toBe(true);

    // The same person signing in again gets a new, unrelated ref.
    await w.call('POST', `/v1/findings/${encodeURIComponent(w.seeded['payAffected']!.id)}/assign`, { token: alice });
    const newRef = (w.workflows.signals.at(-1)!.arg as { actorRef: string }).actorRef;
    expect(newRef).not.toBe(aliceRef);
    expect(await audit.verify(T)).toEqual({ ok: true });
  });

  it('erasing twice is idempotent and audited; unknown or malformed refs are rejected', async () => {
    w = await pgWorld();
    const ref = await w.deps.personalRefs.ref(T, 'github', 'octocat');
    expect((await w.call('POST', '/v1/privacy/erase', { token: asRole('tenant-admin'), body: { ref } })).json.alreadyErased).toBe(false);
    expect((await w.call('POST', '/v1/privacy/erase', { token: asRole('tenant-admin'), body: { ref } })).json.alreadyErased).toBe(true);
    expect((await w.call('POST', '/v1/privacy/erase', { token: asRole('tenant-admin'), body: { ref: 'pr_00000000000000000000000000000000' } })).status).toBe(404);
    expect((await w.call('POST', '/v1/privacy/erase', { token: asRole('tenant-admin'), body: { ref: 'alice@acme.example' } })).status).toBe(400);
    expect((await w.call('GET', '/v1/privacy/export?ref=octocat', { token: asRole('tenant-admin') })).status).toBe(400);
    expect(await w.deps.audit.verify(T)).toEqual({ ok: true });
  });

  it('exports findings that reference the person', async () => {
    w = await pgWorld();
    const ref = await w.deps.personalRefs.ref(T, 'slack', 'U123');
    const f = { ...w.seeded['payAffected']!, assigneeRef: ref };
    await w.findings.upsert(tenantContext(T), f);
    const r = await w.call('GET', `/v1/privacy/export?ref=${ref}`, { token: asRole('tenant-admin') });
    expect(r.json.findings).toEqual([{ id: f.id, advisoryId: f.advisoryId, state: 'AFFECTED', assignee: true, verdictBy: false }]);
    expect(r.json.externalId).toBe('U123');
  });
});
