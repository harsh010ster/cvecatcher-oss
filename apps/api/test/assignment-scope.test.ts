/**
 * Assignment is separate from the decision, and members see and decide on what is assigned to them.
 *
 * - The findings list and detail return each finding's assignment; `?assigned=` filters (me, none, team:, user:) and
 *   `?team=` also matches the assigned team.
 * - A team-owner (workspace member) sees and triages findings assigned to one of its teams or to itself, and still not
 *   other findings.
 * - Team membership routes (People page): add, list, remove, delete a team; owners/admins only; audited.
 * - A session principal's teams come from team membership (scopeToAssignments).
 * - The findings download carries the assignee.
 */
import type { AddressInfo } from 'node:net';
import type { Server } from 'node:http';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { T, tenantContext } from '@cvecatcher/contracts/fakes';
import { createPgliteDb, migrate, type Db } from '@cvecatcher/platform-core';
import { InMemoryTeamMemberStore } from '@cvecatcher/ownership';
import { PgTriageStore } from '../../../packages/platform-core/src/triage/index.js';
import { scopeToAssignments } from '../src/auth/finding-scope.js';
import type { Principal } from '../src/auth/principal.js';
import type { ApiDeps } from '../src/deps.js';
import { Router } from '../src/router.js';
import { reportRoutes } from '../src/routes/reports.js';
import { createApiServer, ROUTES } from '../src/server.js';
import { startWorld, tokenFor, type World } from './helpers.js';

const MIGRATIONS = new URL('../../../packages/platform-core/migrations', import.meta.url).pathname;
const tctx = tenantContext(T);
const enc = encodeURIComponent;

const admin = tokenFor({ roles: ['security-admin', 'tenant-admin'], email: 'lead@acme.example' });
/** A platform team-owner with no assignments yet. */
const platOwner = tokenFor({ roles: ['team-owner'], teams: ['platform'], email: 'plat@acme.example' });
/** A team-owner in no team: sees only what is assigned to them personally. */
const loner = tokenFor({ roles: ['team-owner'], teams: [], email: 'dev@acme.example' });

let w: World;
let db: Db;
let server: Server;
let base: string;
let members: InMemoryTeamMemberStore;

async function call(method: string, path: string, token: string, body?: unknown) {
  const headers: Record<string, string> = { authorization: `Bearer ${token}` };
  if (body !== undefined) headers['content-type'] = 'application/json';
  const res = await fetch(base + path, { method, headers, ...(body !== undefined ? { body: JSON.stringify(body) } : {}) });
  const text = await res.text();
  let json: any = null;
  try {
    json = text ? JSON.parse(text) : null;
  } catch {
    json = null;
  }
  return { status: res.status, json, text };
}
const ids = (r: { json: { items: { id: string }[] } }) => r.json.items.map((f) => f.id).sort();
const auditOf = (action: string) => (w.audit.events.get(T) ?? []).filter((e) => e.action === action);

beforeEach(async () => {
  w = await startWorld({ entitlements: ['detect', 'watch', 'fix'] });
  db = await createPgliteDb();
  await migrate(db, [MIGRATIONS]);
  members = new InMemoryTeamMemberStore();
  const deps: ApiDeps = { ...w.deps, triage: new PgTriageStore(db, w.findings), teamMembers: members };
  server = createApiServer(deps, new Router([...ROUTES.filter((r) => !r.path.startsWith('/v1/reports/')), ...reportRoutes({})]));
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
  base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
});
afterEach(async () => {
  await new Promise<void>((r) => server.close(() => r()));
  await w.close();
  await db.close();
});

describe('assignment widens what a member sees and may decide', () => {
  it('a team sees and triages findings assigned to it; the list carries the assignment and filters by it', async () => {
    const pay = w.seeded['payNew']!;
    expect((await call('GET', `/v1/findings/${enc(pay.id)}`, platOwner)).status).toBe(404);
    expect((await call('POST', `/v1/findings/${enc(pay.id)}/assignment`, admin, { teamId: 'platform' })).status).toBe(200);

    const list = await call('GET', '/v1/findings', platOwner);
    expect(ids(list)).toContain(pay.id);
    expect(list.json.items.find((f: { id: string }) => f.id === pay.id).assignment).toEqual({ teamId: 'platform' });
    // Still not the payments team's other findings.
    expect(ids(list)).not.toContain(w.seeded['payHuman']!.id);
    expect((await call('GET', `/v1/findings/${enc(pay.id)}`, platOwner)).json.assignment).toEqual({ teamId: 'platform' });

    // The decision is theirs now.
    const snooze = await call('POST', `/v1/findings/${enc(pay.id)}/suppress`, platOwner, { kind: 'snooze', until: '2027-01-15T00:00:00.000Z', reason: 'Upgrade planned' });
    expect(snooze.status, snooze.text).toBe(200);
    // Not on findings that are neither theirs nor assigned to them.
    expect((await call('POST', `/v1/findings/${enc(w.seeded['payHuman']!.id)}/suppress`, platOwner, { kind: 'snooze', until: '2027-01-15T00:00:00.000Z', reason: 'x' })).status).toBe(404);

    // Filters (tenant-wide caller).
    expect(ids(await call('GET', '/v1/findings?assigned=team:platform', admin))).toEqual([pay.id]);
    const none = ids(await call('GET', '/v1/findings?assigned=none', admin));
    expect(none).not.toContain(pay.id);
    expect(none.length).toBe(Object.keys(w.seeded).length - 1);
    // ?team= matches the assigned team too.
    expect(ids(await call('GET', '/v1/findings?team=platform', admin))).toContain(pay.id);
    expect((await call('GET', '/v1/findings?assigned=bogus', admin)).status).toBe(400);
  });

  it('a person sees what is assigned to them ("me"), and nothing else', async () => {
    const f = w.seeded['payHuman']!;
    expect((await call('GET', '/v1/findings', loner)).json.items).toEqual([]);
    const dev = await w.personalRefs.ref(T, 'email', 'dev@acme.example');
    expect((await call('POST', '/v1/triage/assign', admin, { ids: [f.id], userId: dev })).json.succeeded).toBe(1);
    expect(ids(await call('GET', '/v1/findings', loner))).toEqual([f.id]);
    expect(ids(await call('GET', '/v1/findings?assigned=me', loner))).toEqual([f.id]);
    expect(ids(await call('GET', `/v1/findings?assigned=user:${enc(dev)}`, admin))).toEqual([f.id]);
    // The admin has nothing assigned to them personally.
    expect((await call('GET', '/v1/findings?assigned=me', admin)).json.items).toEqual([]);
    const na = await call('POST', `/v1/findings/${enc(f.id)}/suppress`, loner, { kind: 'not-affected', justification: 'component_not_present', reason: 'Not shipped' });
    expect(na.status, na.text).toBe(200);
    // Unassigning takes it out of their view again.
    expect((await call('POST', `/v1/findings/${enc(f.id)}/assignment`, admin, {})).status).toBe(200);
    expect((await call('GET', '/v1/findings', loner)).json.items).toEqual([]);
  });

  it('the findings download names the assignee and filters by assignment', async () => {
    const f = w.seeded['payAffected']!;
    await call('POST', `/v1/findings/${enc(f.id)}/assignment`, admin, { teamId: 'platform' });
    const r = await call('GET', '/v1/reports/export?view=groups&format=json&assigned=team:platform', admin);
    expect(r.status, r.text).toBe(200);
    expect(r.json.rows.map((x: { findingIds: string }) => x.findingIds)).toEqual([f.id]);
    expect(r.json.rows[0]).toMatchObject({ assignedTeam: 'platform', assignedPerson: null });
    const csv = await call('GET', '/v1/reports/export?view=groups&format=csv&assigned=none', admin);
    expect(csv.text.split('\r\n')[0]).toContain('assignedTeam,assignedPerson');
    expect(csv.text).not.toContain(f.id);
  });
});

describe('"Assigned to me": me and my teams, and the menu count', () => {
  it('?assigned=mine matches my own and my teams\' assignments, including a teammate\'s', async () => {
    const dev = await w.personalRefs.ref(T, 'email', 'dev@acme.example');
    const mate = await w.personalRefs.ref(T, 'email', 'mate@acme.example');
    // dev is in the payments team on the People page; the team-owner token itself has no teams.
    await members.add(tctx, 'payments', dev, 'pr_admin', '2026-12-01T00:00:00.000Z');
    const [a, b, c] = [w.seeded['payNew']!, w.seeded['payHuman']!, w.seeded['platFix']!];
    await call('POST', '/v1/triage/assign', admin, { ids: [a.id], userId: dev });
    await call('POST', '/v1/triage/assign', admin, { ids: [b.id], teamId: 'payments' });
    await call('POST', '/v1/triage/assign', admin, { ids: [c.id], userId: mate });
    expect(ids(await call('GET', '/v1/findings?assigned=mine', loner))).toEqual([a.id, b.id].sort());
    expect(ids(await call('GET', '/v1/findings?assigned=me', loner))).toEqual([a.id]);
    // An admin in no team: only what is assigned to them personally (nothing here).
    expect((await call('GET', '/v1/findings?assigned=mine', admin)).json.items).toEqual([]);
  });

  it('counts assignments to me or my teams made since I last opened the view; opening resets it', async () => {
    const dev = await w.personalRefs.ref(T, 'email', 'dev@acme.example');
    await members.add(tctx, 'payments', dev, 'pr_admin', '2026-12-01T00:00:00.000Z');
    expect((await call('GET', '/v1/assignments/new', loner)).json).toEqual({ count: 0, seenAt: null });
    await call('POST', '/v1/triage/assign', admin, { ids: [w.seeded['payNew']!.id], userId: dev });
    await call('POST', '/v1/triage/assign', admin, { ids: [w.seeded['payHuman']!.id], teamId: 'payments' });
    // Closed findings and other people's assignments do not count.
    await call('POST', '/v1/triage/assign', admin, { ids: [w.seeded['platFix']!.id], teamId: 'platform' });
    expect((await call('GET', '/v1/assignments/new', loner)).json.count).toBe(2);
    const seen = await call('POST', '/v1/assignments/seen', loner);
    expect(seen.status).toBe(200);
    expect(auditOf('assignments.seen').length).toBe(1);
    expect((await call('GET', '/v1/assignments/new', loner)).json).toEqual({ count: 0, seenAt: seen.json.seenAt });
    // A new assignment after that counts again (the test clock is fixed, so move the seen time back).
    await members.markAssignmentsSeen(tctx, dev, '2026-01-01T00:00:00.000Z');
    expect((await call('GET', '/v1/assignments/new', loner)).json.count).toBe(2);
    // Assignments I made myself do not count.
    await members.markAssignmentsSeen(tctx, dev, '2026-01-01T00:00:00.000Z');
    await call('POST', `/v1/findings/${enc(w.seeded['payNew']!.id)}/assignment`, loner, { userId: dev });
    expect((await call('GET', '/v1/assignments/new', loner)).json.count).toBe(1);
  });
});

describe('team membership routes', () => {
  it('owners/admins add, list and remove people; delete a team (not the default); audited', async () => {
    const dev = await w.personalRefs.ref(T, 'email', 'dev@acme.example');
    const add = await call('PUT', `/v1/teams/platform/members/${enc(dev)}`, admin);
    expect([add.status, add.json.added]).toEqual([201, true]);
    expect((await call('PUT', `/v1/teams/platform/members/${enc(dev)}`, admin)).json.added).toBe(false);
    expect(auditOf('team.member_added').length).toBe(2);
    const teams = await call('GET', '/v1/teams', platOwner);
    expect(teams.json.members).toEqual({ payments: [], platform: [dev] });
    expect((await call('PUT', `/v1/teams/nope/members/${enc(dev)}`, admin)).status).toBe(404);
    expect((await call('PUT', `/v1/teams/platform/members/${enc('dev@acme.example')}`, admin)).json.details.code).toBe('invalid_member');
    expect((await call('PUT', '/v1/teams/platform/members/pr_unknown', admin)).json.details.code).toBe('unknown_user');
    // Members cannot manage teams.
    expect((await call('PUT', `/v1/teams/platform/members/${enc(dev)}`, platOwner)).status).toBe(403);
    expect((await call('DELETE', `/v1/teams/platform/members/${enc(dev)}`, admin)).status).toBe(200);
    expect((await call('DELETE', `/v1/teams/platform/members/${enc(dev)}`, admin)).status).toBe(404);

    await call('PUT', `/v1/teams/platform/members/${enc(dev)}`, admin);
    await w.teams.setDefaultTeamId(tctx, 'payments');
    expect((await call('DELETE', '/v1/teams/payments', admin)).json.details.code).toBe('default_team');
    const del = await call('DELETE', '/v1/teams/platform', admin);
    expect(del.json).toEqual({ id: 'platform', deleted: true, removedMembers: 1 });
    expect(await w.teams.get(tctx, 'platform')).toBeNull();
    expect(await members.list(tctx)).toEqual([]);
    expect(auditOf('team.deleted')[0]?.data).toMatchObject({ removedMembers: 1 });
  });
});

describe('scopeToAssignments', () => {
  const principal = (over: Partial<Principal> = {}): Principal => {
    const roles = over.roles ?? ['team-owner'];
    return {
      tenantId: T,
      roles,
      permissions: ['findings.read', 'findings.write', 'teams.read', 'workspace.read'],
      teams: [],
      findingScope: { kind: 'teams', teamIds: [] },
      actorRef: async () => 'pr_me',
      can: (p) => p === 'findings.read' || p === 'findings.write',
      session: { userId: 'u1', sessionId: 's1', tenantId: T, role: 'member', viaCookie: true },
      ...over,
    };
  };

  it("a session member's teams come from team membership, with its personal ref", async () => {
    const store = new InMemoryTeamMemberStore();
    await store.add(tctx, 'platform', 'pr_me', 'pr_admin', '2026-12-04T00:00:00.000Z');
    const p = await scopeToAssignments({ teamMembers: store }, tctx, principal());
    expect(p.teams).toEqual(['platform']);
    expect(p.findingScope).toEqual({ kind: 'teams', teamIds: ['platform'], personRef: 'pr_me' });
  });

  it('leaves tenant-wide principals without a personal ref, and anonymous ones alone', async () => {
    const tenant = principal({ findingScope: { kind: 'tenant' } });
    expect((await scopeToAssignments({}, tctx, tenant)).findingScope).toEqual({ kind: 'tenant' });
    const anon = principal({ anonymous: true });
    expect(await scopeToAssignments({ teamMembers: new InMemoryTeamMemberStore() }, tctx, anon)).toBe(anon);
  });
});
