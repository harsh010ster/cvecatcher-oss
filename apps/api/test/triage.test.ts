import type { AddressInfo } from 'node:net';
import type { Server } from 'node:http';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { T, tenantContext } from '@cvecatcher/contracts/fakes';
import { OpenVexBuilder } from '@cvecatcher/comply';
import { createPgliteDb, migrate, type Db } from '@cvecatcher/platform-core';
// Not in the platform-core barrel until the integrator adds `export * from './triage/index.js'`.
import { PgTriageStore } from '../../../packages/platform-core/src/triage/index.js';
import type { ApiDeps } from '../src/deps.js';
import { Router } from '../src/router.js';
import { createTriageRoutes, triageRoutes, TRIAGE_BULK_MAX, type TriageDeps } from '../src/routes/triage.js';
import { createApiServer, ROUTES } from '../src/server.js';
import { asRole, finding, NOW, startWorld, tokenFor, type World } from './helpers.js';

const MIGRATIONS = new URL('../../../packages/platform-core/migrations', import.meta.url).pathname;
const LATER = '2026-12-05T00:00:00.000Z';
const tctx = tenantContext(T);

const admin = asRole('security-admin');
const payOwner = asRole('team-owner', ['payments']);
const viewer = asRole('viewer');

let w: World;
let db: Db;
let store: PgTriageStore;
let server: Server;
let base: string;

async function call(method: string, path: string, token: string | null, body?: unknown) {
  const headers: Record<string, string> = {};
  if (token) headers['authorization'] = `Bearer ${token}`;
  if (body !== undefined) headers['content-type'] = 'application/json';
  const res = await fetch(base + path, { method, headers, ...(body !== undefined ? { body: JSON.stringify(body) } : {}) });
  const text = await res.text();
  return { status: res.status, json: text ? JSON.parse(text) : null };
}

const enc = encodeURIComponent;
const p = (id: string, rest: string) => `/v1/findings/${enc(id)}/${rest}`;
const auditOf = (action: string) => (w.audit.events.get(T) ?? []).filter((e) => e.action === action);

async function listen(deps: ApiDeps, routes = triageRoutes): Promise<void> {
  // ROUTES already holds triageRoutes (Wave 13 integration): replace them with the ones under test.
  const keys = new Set(routes.map((r) => `${r.method} ${r.path}`));
  server = createApiServer(deps, new Router([...ROUTES.filter((r) => !keys.has(`${r.method} ${r.path}`)), ...routes]));
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
  base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
}

beforeEach(async () => {
  w = await startWorld();
  db = await createPgliteDb();
  await migrate(db, [MIGRATIONS]);
  store = new PgTriageStore(db, w.findings);
  const deps: ApiDeps & TriageDeps = { ...w.deps, triage: store };
  await listen(deps);
});
afterEach(async () => {
  await new Promise<void>((r) => server.close(() => r()));
  await w.close();
  await db.close();
});

describe('POST /v1/findings/:id/suppress', () => {
  it('snooze: suppressed until `until`, state unchanged, audited without the reason', async () => {
    const f = w.seeded['payAffected']!;
    const r = await call('POST', p(f.id, 'suppress'), payOwner, { kind: 'snooze', until: LATER, reason: 'vendor patch next week, ask jane@acme.example' });
    expect(r.status).toBe(200);
    expect(r.json).toMatchObject({ findingId: f.id, state: 'AFFECTED', suppression: { kind: 'snooze', until: LATER, at: NOW } });
    expect((await store.suppressions(tctx, [f.id], NOW)).get(f.id)?.kind).toBe('snooze');
    const [ev] = auditOf('finding.suppressed');
    expect(ev?.subject).toEqual({ type: 'finding', id: f.id });
    expect(ev?.data).toMatchObject({ kind: 'snooze', until: LATER, hasReason: true, fromState: 'AFFECTED', toState: 'AFFECTED', bulk: false });
    expect(JSON.stringify((w.audit.events.get(T) ?? []))).not.toContain('jane@acme.example');
    expect(JSON.stringify(w.logger.lines)).not.toContain('jane@acme.example');
  });

  it('accepted-risk needs a future review date', async () => {
    const f = w.seeded['payHuman']!;
    expect((await call('POST', p(f.id, 'suppress'), payOwner, { kind: 'accepted-risk', reason: 'internal' })).json.details.code).toBe('invalid_until');
    expect((await call('POST', p(f.id, 'suppress'), payOwner, { kind: 'accepted-risk', until: '2026-01-01T00:00:00Z', reason: 'internal' })).json.details.code).toBe('invalid_until');
    const ok = await call('POST', p(f.id, 'suppress'), payOwner, { kind: 'accepted-risk', until: '2027-06-01T00:00:00+02:00', reason: 'internal' });
    expect(ok.status).toBe(200);
    expect(ok.json.suppression.until).toBe('2027-05-31T22:00:00.000Z');
  });

  it('not-affected moves the finding to NOT_AFFECTED and the justification flows into the OpenVEX builder input', async () => {
    const f = w.seeded['payAffected']!;
    const r = await call('POST', p(f.id, 'suppress'), admin, { kind: 'not-affected', justification: 'vulnerable_code_not_in_execute_path', reason: 'template() is never called' });
    expect(r.status).toBe(200);
    expect(r.json.state).toBe('NOT_AFFECTED');
    const stored = (await w.findings.get(tctx, f.id))!;
    expect(stored.verdict).toMatchObject({ verdict: 'not_affected', justification: 'vulnerable_code_not_in_execute_path', source: 'human' });
    const doc = new OpenVexBuilder().build([stored], { author: 'Acme', timestamp: NOW, docId: 'urn:test' });
    expect(doc.statements).toHaveLength(1);
    expect(doc.statements[0]).toMatchObject({ status: 'not_affected', justification: 'vulnerable_code_not_in_execute_path' });
    // The free-text reason is not published in the VEX document.
    expect(JSON.stringify(doc)).not.toContain('template()');
  });

  it('rejects bad bodies with stable codes', async () => {
    const id = w.seeded['payNew']!.id;
    const cases: [unknown, string][] = [
      [{ kind: 'ignore', reason: 'x' }, 'invalid_kind'],
      [{ kind: 'snooze', until: LATER }, 'invalid_reason'],
      [{ kind: 'snooze', until: LATER, reason: 'x'.repeat(2001) }, 'invalid_reason'],
      [{ kind: 'not-affected', reason: 'x' }, 'invalid_justification'],
      [{ kind: 'not-affected', justification: 'because', reason: 'x' }, 'invalid_justification'],
      [{ kind: 'not-affected', justification: 'component_not_present', until: LATER, reason: 'x' }, 'invalid_until'],
      [{ kind: 'snooze', until: LATER, justification: 'component_not_present', reason: 'x' }, 'invalid_justification'],
      [{ kind: 'snooze', until: 'tomorrow', reason: 'x' }, 'invalid_until'],
      [{ kind: 'snooze', until: LATER, reason: 'x', extra: 1 }, 'invalid_body'],
    ];
    for (const [body, code] of cases) {
      const r = await call('POST', p(id, 'suppress'), admin, body);
      expect([r.status, r.json.details?.code], JSON.stringify(body)).toEqual([400, code]);
    }
    expect(auditOf('finding.suppressed')).toHaveLength(0);
  });

  it('not-affected on a FIXED finding is a 409 invalid_transition and records nothing', async () => {
    const f = w.seeded['platFixed']!;
    const r = await call('POST', p(f.id, 'suppress'), admin, { kind: 'not-affected', justification: 'component_not_present', reason: 'x' });
    expect(r.status).toBe(409);
    expect(r.json.details).toMatchObject({ code: 'invalid_transition', from: 'FIXED', to: 'NOT_AFFECTED' });
    expect((await call('GET', p(f.id, 'history'), admin)).json.items).toEqual([]);
  });
});

describe('scope and permissions', () => {
  it("a team-owner cannot suppress another team's finding", async () => {
    const other = w.seeded['platFix']!;
    const r = await call('POST', p(other.id, 'suppress'), payOwner, { kind: 'snooze', until: LATER, reason: 'x' });
    // Out of scope: reported as missing (no existence oracle), nothing recorded.
    expect(r.status).toBe(404);
    expect(r.json.details.code).toBe('not_found');
    expect(auditOf('finding.suppressed')).toHaveLength(0);
  });

  it('a team-owner who can see but not own the finding gets 403 forbidden_scope', async () => {
    // viewer widens what they can read to the whole tenant; team-owner still only acts on payments.
    const wide = tokenFor({ roles: ['team-owner', 'viewer'], teams: ['payments'], email: 'tv@acme.example' });
    const r = await call('POST', p(w.seeded['platFix']!.id, 'suppress'), wide, { kind: 'snooze', until: LATER, reason: 'x' });
    expect(r.status).toBe(403);
    expect(r.json.details.code).toBe('forbidden_scope');
  });

  it('viewers cannot mutate (findings.write) but can read history', async () => {
    const id = w.seeded['payNew']!.id;
    expect((await call('POST', p(id, 'suppress'), viewer, { kind: 'snooze', until: LATER, reason: 'x' })).status).toBe(403);
    expect((await call('DELETE', p(id, 'suppress'), viewer)).status).toBe(403);
    expect((await call('POST', '/v1/triage/suppress', viewer, { ids: [id], kind: 'snooze', until: LATER, reason: 'x' })).status).toBe(403);
    expect((await call('GET', p(id, 'history'), viewer)).status).toBe(200);
    expect((await call('GET', p(id, 'history'), null)).status).toBe(401);
  });

  it('returns 503 triage_not_configured until deps.triage is wired', async () => {
    await new Promise<void>((r) => server.close(() => r()));
    await listen(w.deps);
    const r = await call('POST', p(w.seeded['payNew']!.id, 'suppress'), admin, { kind: 'snooze', until: LATER, reason: 'x' });
    expect([r.status, r.json.details.code]).toEqual([503, 'triage_not_configured']);
  });

  it('createTriageRoutes(store) works without ApiDeps.triage', async () => {
    await new Promise<void>((r) => server.close(() => r()));
    await listen(w.deps, createTriageRoutes(store));
    expect((await call('POST', p(w.seeded['payNew']!.id, 'suppress'), admin, { kind: 'snooze', until: LATER, reason: 'x' })).status).toBe(200);
  });
});

describe('DELETE /v1/findings/:id/suppress', () => {
  it('un-suppressing not-affected re-opens the finding (NOT_AFFECTED -> NEW) and is audited', async () => {
    const f = w.seeded['payHuman']!;
    await call('POST', p(f.id, 'suppress'), payOwner, { kind: 'not-affected', justification: 'component_not_present', reason: 'x' });
    const r = await call('DELETE', p(f.id, 'suppress'), payOwner);
    expect(r.status).toBe(200);
    expect(r.json).toEqual({ findingId: f.id, unsuppressed: 'not-affected', state: 'NEW' });
    expect(auditOf('finding.unsuppressed')[0]?.data).toMatchObject({ kind: 'not-affected', fromState: 'NOT_AFFECTED', toState: 'NEW' });
    const again = await call('DELETE', p(f.id, 'suppress'), payOwner);
    expect([again.status, again.json.details.code]).toEqual([404, 'not_suppressed']);
  });
});

describe('POST /v1/findings/:id/assignment', () => {
  it('assigns to a team and a person (personal ref id), clears, and is audited', async () => {
    const f = w.seeded['payNew']!;
    const dev = await w.personalRefs.ref(T, 'email', 'dev@acme.example');
    const r = await call('POST', p(f.id, 'assignment'), payOwner, { teamId: 'payments', userId: dev });
    expect(r.status).toBe(200);
    expect(r.json).toEqual({ findingId: f.id, assignee: { teamId: 'payments', userId: dev } });
    expect(auditOf('finding.assigned')[0]?.data).toMatchObject({ teamId: 'payments', userId: dev, cleared: false });
    const h = await call('GET', p(f.id, 'history'), viewer);
    expect(h.json.current.assignment).toMatchObject({ assignee: { teamId: 'payments', userId: dev } });
    expect((await call('POST', p(f.id, 'assignment'), payOwner, {})).status).toBe(200);
    expect((await call('GET', p(f.id, 'history'), viewer)).json.current.assignment).toBeNull();
  });

  it('rejects unknown teams/users, emails, and team-owners handing work to a team they do not own', async () => {
    const id = w.seeded['payNew']!.id;
    expect((await call('POST', p(id, 'assignment'), admin, { teamId: 'nope' })).json.details.code).toBe('unknown_team');
    expect((await call('POST', p(id, 'assignment'), admin, { userId: 'pr_999' })).json.details.code).toBe('unknown_user');
    expect((await call('POST', p(id, 'assignment'), admin, { userId: 'dev@acme.example' })).json.details.code).toBe('invalid_assignee');
    const r = await call('POST', p(id, 'assignment'), payOwner, { teamId: 'platform' });
    expect([r.status, r.json.details.code]).toEqual([403, 'forbidden_team']);
    expect((await call('POST', p(id, 'assignment'), admin, { teamId: 'platform' })).status).toBe(200);
  });
});

describe('GET /v1/findings/:id/history', () => {
  it('lists events oldest first with the current decision, paginated', async () => {
    const f = w.seeded['payAffected']!;
    await call('POST', p(f.id, 'suppress'), admin, { kind: 'snooze', until: LATER, reason: 'a' });
    await call('POST', p(f.id, 'suppress'), admin, { kind: 'accepted-risk', until: '2027-01-01T00:00:00Z', reason: 'b' });
    await call('POST', p(f.id, 'assignment'), admin, { teamId: 'platform' });
    const all = await call('GET', p(f.id, 'history'), admin);
    expect(all.json.items.map((e: { type: string }) => e.type)).toEqual(['suppressed', 'suppressed', 'assigned']);
    expect(all.json.current.suppression).toMatchObject({ kind: 'accepted-risk', reason: 'b' });
    expect(all.json.nextCursor).toBeNull();
    const p1 = await call('GET', `${p(f.id, 'history')}?limit=2`, admin);
    expect(p1.json.items).toHaveLength(2);
    const p2 = await call('GET', `${p(f.id, 'history')}?limit=2&cursor=${p1.json.nextCursor}`, admin);
    expect(p2.json.items.map((e: { type: string }) => e.type)).toEqual(['assigned']);
    expect(p2.json.nextCursor).toBeNull();
    expect((await call('GET', `${p(f.id, 'history')}?cursor=zzz`, admin)).json.details.code).toBe('invalid_cursor');
  });

  it("hides another team's finding history from a team-owner", async () => {
    expect((await call('GET', p(w.seeded['platFix']!.id, 'history'), payOwner)).status).toBe(404);
  });
});

describe('expiry and rescans through the API', () => {
  it('an expired snooze no longer counts and shows up as expired in history', async () => {
    const f = w.seeded['payAffected']!;
    await call('POST', p(f.id, 'suppress'), admin, { kind: 'snooze', until: '2026-11-28T12:02:00Z', reason: 'two minutes' });
    (w.deps.clock as unknown as { set(v: string): void }).set('2026-11-28T12:03:00.000Z');
    const h = await call('GET', p(f.id, 'history'), admin);
    expect(h.json.current.suppression).toBeNull();
    expect(h.json.items.map((e: { type: string }) => e.type)).toEqual(['suppressed', 'expired']);
    expect((await call('DELETE', p(f.id, 'suppress'), admin)).json.details.code).toBe('not_suppressed');
  });

  it('the decision covers the same package version in another file, not a new version', async () => {
    const f = w.seeded['payNew']!;
    await call('POST', p(f.id, 'suppress'), admin, { kind: 'accepted-risk', until: '2027-01-01T00:00:00Z', reason: 'r' });
    // Same advisory, package, version and target in another manifest => another finding id, same decision.
    const otherFile = finding('a1', { state: 'NEW', asset: { ...f.asset, id: 'asset-lock', location: { ...f.asset.location, manifestPath: 'package-lock.json' } }, id: 'finding:other-file' });
    // A new version is a new question.
    const bumped = finding('a2', { state: 'NEW', asset: { ...f.asset, id: 'asset-v2', version: '1.0.1' }, id: 'finding:bumped' });
    await w.findings.upsert(tctx, otherFile);
    await w.findings.upsert(tctx, bumped);
    const h = await call('GET', p(otherFile.id, 'history'), admin);
    expect(h.json.current.suppression).toMatchObject({ kind: 'accepted-risk' });
    expect(h.json.items).toHaveLength(1);
    const b = await call('GET', p(bumped.id, 'history'), admin);
    expect(b.json.current.suppression).toBeNull();
    expect(b.json.items).toEqual([]);
  });

  it('a Findings row (one version in several files) is triaged and un-triaged as a whole', async () => {
    const f = w.seeded['payAffected']!;
    const twin = finding('twin', { state: 'AFFECTED', asset: { ...f.asset, id: 'asset-twin', location: { ...f.asset.location, manifestPath: 'web/package.json' } }, id: 'finding:twin' });
    await w.findings.upsert(tctx, twin);
    const body = { ids: [f.id, twin.id], kind: 'not-affected', justification: 'vulnerable_code_not_in_execute_path', reason: 'not called' };
    const r = await call('POST', '/v1/triage/suppress', admin, body);
    expect(r.json.results.map((x: { ok: boolean; state?: string }) => x.ok && x.state)).toEqual(['NOT_AFFECTED', 'NOT_AFFECTED']);
    // One decision, not one per file.
    expect((await call('GET', p(twin.id, 'history'), admin)).json.items).toHaveLength(1);
    const un = await call('POST', '/v1/triage/unsuppress', admin, { ids: [f.id, twin.id] });
    expect(un.json.results.map((x: { ok: boolean; state?: string }) => x.ok && x.state)).toEqual(['NEW', 'NEW']);
  });
});

describe('bulk', () => {
  it('suppresses many findings, reporting per-id results; out-of-scope ids fail individually', async () => {
    const s = w.seeded;
    const ids = [s['payNew']!.id, s['payHuman']!.id, s['platFix']!.id, 'finding:missing', s['payNew']!.id];
    const r = await call('POST', '/v1/triage/suppress', payOwner, { ids, kind: 'snooze', until: LATER, reason: 'release freeze' });
    expect(r.status).toBe(200);
    expect(r.json.succeeded).toBe(2);
    expect(r.json.failed).toBe(2);
    expect(r.json.results.map((x: { ok: boolean; code?: string }) => x.ok || x.code)).toEqual([true, true, 'not_found', 'not_found']);
    expect(auditOf('finding.suppressed').map((e) => e.data['bulk'])).toEqual([true, true]);
    expect(auditOf('finding.triage.bulk')[0]?.data).toMatchObject({ op: 'suppress', requested: 4, succeeded: 2, failed: 2 });
  });

  it('a batch where every item fails is still audited (summary) and answers 200', async () => {
    const r = await call('POST', '/v1/triage/unsuppress', admin, { ids: [w.seeded['payNew']!.id] });
    expect(r.status).toBe(200);
    expect(r.json.results[0]).toMatchObject({ ok: false, status: 404, code: 'not_suppressed' });
    expect(auditOf('finding.triage.bulk')).toHaveLength(1);
  });

  it('bulk not-affected reports invalid transitions per item', async () => {
    const r = await call('POST', '/v1/triage/suppress', admin, { ids: [w.seeded['platFix']!.id, w.seeded['platFixed']!.id], kind: 'not-affected', justification: 'component_not_present', reason: 'x' });
    expect(r.json.results.map((x: { ok: boolean; code?: string }) => x.ok || x.code)).toEqual([true, 'invalid_transition']);
    const un = await call('POST', '/v1/triage/unsuppress', admin, { ids: [w.seeded['platFix']!.id] });
    expect(un.json.results[0]).toMatchObject({ ok: true, unsuppressed: 'not-affected', state: 'NEW' });
  });

  it('bulk assign', async () => {
    const r = await call('POST', '/v1/triage/assign', admin, { ids: [w.seeded['payNew']!.id, w.seeded['platFix']!.id], teamId: 'platform' });
    expect(r.json.succeeded).toBe(2);
    expect(auditOf('finding.assigned')).toHaveLength(2);
  });

  it(`enforces limits: 1..${TRIAGE_BULK_MAX} ids`, async () => {
    const tooMany = Array.from({ length: TRIAGE_BULK_MAX + 1 }, (_, i) => `finding:${i}`);
    const r = await call('POST', '/v1/triage/suppress', admin, { ids: tooMany, kind: 'snooze', until: LATER, reason: 'x' });
    expect(r.status).toBe(400);
    expect(r.json.details).toEqual({ code: 'bulk_limit', max: TRIAGE_BULK_MAX, got: TRIAGE_BULK_MAX + 1 });
    expect((await call('POST', '/v1/triage/suppress', admin, { ids: [], kind: 'snooze', until: LATER, reason: 'x' })).json.details.code).toBe('invalid_ids');
    expect((await call('POST', '/v1/triage/suppress', admin, { ids: [1], kind: 'snooze', until: LATER, reason: 'x' })).json.details.code).toBe('invalid_ids');
    const max = Array.from({ length: TRIAGE_BULK_MAX }, (_, i) => `finding:${i}`);
    const ok = await call('POST', '/v1/triage/assign', admin, { ids: max, teamId: 'payments' });
    expect(ok.status).toBe(200);
    expect(ok.json.failed).toBe(TRIAGE_BULK_MAX);
    expect(auditOf('finding.triage.bulk')).toHaveLength(1);
  });
});

describe('GET /v1/findings and counts apply triage (Wave 14 integration, WP-97 finding)', () => {
  it('flags a snoozed finding in the list and detail, hides it with ?suppressed=hide, and leaves it out of counts', async () => {
    const f = w.seeded['payAffected']!;
    const before = (await call('GET', '/v1/findings/counts', admin)).json.total as number;
    expect((await call('POST', p(f.id, 'suppress'), payOwner, { kind: 'snooze', until: LATER, reason: 'planned' })).status).toBe(200);
    const list = await call('GET', '/v1/findings', admin);
    expect(list.json.items.find((x: { id: string }) => x.id === f.id)?.suppression?.kind).toBe('snooze');
    expect((await call('GET', `/v1/findings/${enc(f.id)}`, admin)).json.suppression?.kind).toBe('snooze');
    const hidden = await call('GET', '/v1/findings?suppressed=hide', admin);
    expect(hidden.json.items.some((x: { id: string }) => x.id === f.id)).toBe(false);
    expect((await call('GET', '/v1/findings/counts', admin)).json.total).toBe(before - 1);
    expect((await call('GET', '/v1/findings?suppressed=bogus', admin)).status).toBe(400);
  });
});
