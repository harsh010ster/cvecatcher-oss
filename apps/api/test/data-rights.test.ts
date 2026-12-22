import type { IncomingMessage } from 'node:http';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import type { TenantId, WorkspaceRole } from '@cvecatcher/contracts';
import { RecordingLogger, fixedClock } from '@cvecatcher/contracts/fakes';
import type { Db } from '@cvecatcher/platform-core';
import {
  DataRightsService, Ed25519ReceiptSigner, ErasureEngine, PgAccessLog, PgDeletionLedger, PgErasureRequestStore, PgReceiptStore, SubjectHasher,
  verifyReceipt, type ErasureNotifier, type SignedReceipt,
} from '@cvecatcher/platform-core';
import { fullDb } from '../../../packages/platform-core/test/erasure/world.js';
import { seedWorkspace } from '../../../packages/platform-core/test/erasure/seed.js';
import type { Authenticator, Principal } from '../src/auth/principal.js';
import { rolesForWorkspaceRole } from '../src/auth/roles.js';
import { PUBLIC_ROUTE_PERMISSION } from '../src/auth/session-auth.js';
import { permissionsFor } from '../src/rbac.js';
import { Router } from '../src/router.js';
import { ACCOUNT_CONFIRMATION, DATA_RIGHTS_PUBLIC_ROUTES, DATA_RIGHTS_SESSION_ROUTES, dataRightsRoutes, soleOwnerWorkspaces } from '../src/routes/data-rights.js';
import { createApiServer, ROUTES } from '../src/server.js';
import { startWorld, type World } from './helpers.js';

const WS = 't-dr-acme' as TenantId;
const NOW = '2026-11-30T10:00:00.000Z';
const DAY = 86_400_000;

/** "userId:role" in x-test-session -> a session principal for WS; no header -> anonymous (public routes only). */
class StubSessionAuthenticator implements Authenticator {
  async authenticate(req: IncomingMessage): Promise<Principal> {
    const h = req.headers['x-test-session'];
    if (typeof h !== 'string') {
      return {
        tenantId: WS, roles: [], permissions: [], teams: [], findingScope: { kind: 'teams', teamIds: [] },
        actorRef: async () => 'anonymous', can: (p) => p === PUBLIC_ROUTE_PERMISSION, anonymous: true,
      };
    }
    const [userId, role] = h.split(':') as [string, WorkspaceRole];
    const roles = rolesForWorkspaceRole(role);
    const permissions = permissionsFor(roles);
    return {
      tenantId: WS, roles, permissions, teams: [], findingScope: { kind: 'tenant' },
      actorRef: async () => `pr_${userId}`, can: (p) => permissions.includes(p),
      session: { userId, sessionId: `s-${userId}`, tenantId: WS, role, viaCookie: false },
    };
  }
}

let world: World;
let db: Db;
let clock: ReturnType<typeof fixedClock>;
let svc: DataRightsService;
let mails: { receiptId: string; receiptToken: string }[];
let keys: { privateKeyPem: string; publicKeyPem: string };
let accessLog: PgAccessLog;
let server: import('node:http').Server;
let base: string;

async function call(method: string, path: string, o: { as?: string; body?: unknown } = {}) {
  const headers: Record<string, string> = {};
  if (o.as) headers['x-test-session'] = o.as;
  if (o.body !== undefined) headers['content-type'] = 'application/json';
  const res = await fetch(base + path, { method, headers, ...(o.body !== undefined ? { body: JSON.stringify(o.body) } : {}) });
  const text = await res.text();
  let json: any = null;
  try { json = JSON.parse(text); } catch { json = null; }
  return { status: res.status, json, text, headers: res.headers };
}

beforeEach(async () => {
  db = await fullDb();
  await seedWorkspace(db, { tenantId: WS, userId: 'u-ada', email: 'ada@example.com' });
  clock = fixedClock(NOW);
  mails = [];
  keys = Ed25519ReceiptSigner.generatePem();
  const engine = new ErasureEngine({ db, logger: new RecordingLogger(), clock });
  const notifier: ErasureNotifier = {
    async scheduled() {},
    async completed(i) { mails.push({ receiptId: i.receiptId, receiptToken: i.receiptToken }); },
  };
  const receipts = new PgReceiptStore(db);
  svc = new DataRightsService({
    db, engine, requests: new PgErasureRequestStore(db), receipts, signer: new Ed25519ReceiptSigner(keys.privateKeyPem),
    ledger: new PgDeletionLedger(db), hasher: new SubjectHasher('api-test-pepper-0123456789'), logger: new RecordingLogger(), clock, notifier,
  });
  accessLog = new PgAccessLog(db);
  world = await startWorld();
  const deps = { ...world.deps, clock, authenticator: new StubSessionAuthenticator() };
  const router = new Router([
    ...ROUTES,
    ...dataRightsRoutes({
      service: svc, exporter: engine, accessLog, receipts,
      workspaceName: async (t) => (t === WS ? 'Acme' : null),
      soleOwnerOf: async (u) => (u === 'u-ada' ? [WS] : []),
      receiptKey: { keyId: 'k', publicKeyUrl: 'https://example.com/.well-known/deletion-receipt-key.pem' },
    }),
  ]);
  server = createApiServer(deps, router);
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
  base = `http://127.0.0.1:${(server.address() as import('node:net').AddressInfo).port}`;
});
afterEach(async () => {
  await new Promise<void>((r) => server.close(() => r()));
  await world.close();
  await db.close();
});

describe('workspace deletion routes', () => {
  it('owners confirm by typing the name; undo works in the window; admins cannot delete', async () => {
    expect((await call('POST', '/v1/data/workspace-deletion', { as: 'u-ada:owner', body: { confirm: 'acme' } })).json.details.code).toBe('confirmation_mismatch');
    expect((await call('POST', '/v1/data/workspace-deletion', { as: 'u-ada:owner', body: {} })).status).toBe(400);
    expect((await call('POST', '/v1/data/workspace-deletion', { as: 'u-bob:admin', body: { confirm: 'Acme' } })).status).toBe(403);
    expect((await call('POST', '/v1/data/workspace-deletion', { body: { confirm: 'Acme' } })).status).toBe(401);

    const r = await call('POST', '/v1/data/workspace-deletion', { as: 'u-ada:owner', body: { confirm: 'Acme' } });
    expect(r.status).toBe(202);
    expect(r.json.deletion).toMatchObject({ status: 'pending', undoable: true, executeAfter: new Date(new Date(NOW).getTime() + 7 * DAY).toISOString() });
    expect(r.json.undoWindowDays).toBe(7);
    expect([...world.audit.events.values()].flat().some((e) => e.action === 'workspace.deletion-requested')).toBe(true);

    expect((await call('POST', '/v1/data/workspace-deletion', { as: 'u-ada:owner', body: { confirm: 'Acme' } })).status).toBe(409);
    expect((await call('GET', '/v1/data/workspace-deletion', { as: 'u-cy:viewer' })).json.deletion.status).toBe('pending');
    expect((await call('DELETE', '/v1/data/workspace-deletion', { as: 'u-bob:admin' })).status).toBe(403);
    const undo = await call('DELETE', '/v1/data/workspace-deletion', { as: 'u-ada:owner' });
    expect(undo.status).toBe(200);
    expect(undo.json.deletion.status).toBe('cancelled');
    expect((await call('DELETE', '/v1/data/workspace-deletion', { as: 'u-ada:owner' })).status).toBe(404);
  });

  it('after the window the receipt is downloadable with the emailed token and verifies', async () => {
    await call('POST', '/v1/data/workspace-deletion', { as: 'u-ada:owner', body: { confirm: 'Acme' } });
    clock.set(new Date(new Date(NOW).getTime() + 7 * DAY).toISOString());
    expect((await svc.runDue())[0]?.status).toBe('completed');
    expect((await call('DELETE', '/v1/data/workspace-deletion', { as: 'u-ada:owner' })).status).toBe(404);
    const { receiptId, receiptToken } = mails[0]!;
    const got = await call('GET', `/v1/data/receipts/${receiptId}?token=${receiptToken}`);
    expect(got.status).toBe(200);
    expect(got.headers.get('cache-control')).toBe('no-store');
    const { verify, ...receipt } = got.json;
    expect(verify.publicKeyUrl).toMatch(/^https:/);
    expect(verifyReceipt(receipt as SignedReceipt, keys.publicKeyPem)).toBe(true);
    expect((await call('GET', `/v1/data/receipts/${receiptId}?token=${'x'.repeat(32)}`)).status).toBe(404);
    expect((await call('GET', `/v1/data/receipts/${receiptId}`)).status).toBe(404);
  });
});

describe('account deletion routes', () => {
  it('needs the exact phrase and refuses a sole owner', async () => {
    expect((await call('POST', '/v1/data/account-deletion', { as: 'u-bob:member', body: { confirm: 'yes' } })).status).toBe(400);
    const sole = await call('POST', '/v1/data/account-deletion', { as: 'u-ada:owner', body: { confirm: ACCOUNT_CONFIRMATION } });
    expect(sole.status).toBe(409);
    expect(sole.json.details).toMatchObject({ code: 'sole_owner', workspaces: [WS] });
    const ok = await call('POST', '/v1/data/account-deletion', { as: 'u-bob:member', body: { confirm: 'Delete my account' } });
    expect(ok.status).toBe(202);
    expect((await call('GET', '/v1/data/account-deletion', { as: 'u-bob:member' })).json.deletion.status).toBe('pending');
    expect((await call('DELETE', '/v1/data/account-deletion', { as: 'u-bob:member' })).json.deletion.status).toBe('cancelled');
  });
});

describe('access log and export', () => {
  it('shows what we read (JSON and CSV), owners and admins only', async () => {
    await accessLog.record(WS, [
      { at: NOW, provider: 'github', repo: 'acme/api', path: 'package-lock.json', commit: 'c1', purpose: 'inventory', fileClass: 'dependency', outcome: 'read' },
      { at: NOW, provider: 'github', repo: 'acme/api', path: '=cmd|calc', commit: 'c1', purpose: 'inventory', fileClass: 'other', outcome: 'denied' },
    ]);
    expect((await call('GET', '/v1/data/access-log', { as: 'u-cy:viewer' })).status).toBe(403);
    const j = await call('GET', '/v1/data/access-log?limit=1', { as: 'u-bob:admin' });
    expect(j.status).toBe(200);
    expect(j.json.items).toHaveLength(1);
    expect(j.json.cursor).toBeTruthy();
    const all = await call('GET', '/v1/data/access-log', { as: 'u-ada:owner' });
    expect(all.json.summary).toEqual({ dependencyFiles: 2, ownershipFiles: 0, checkouts: 0, other: 0, denied: 1 });
    const csv = await call('GET', '/v1/data/access-log?format=csv', { as: 'u-ada:owner' });
    expect(csv.headers.get('content-type')).toMatch(/text\/csv/);
    expect(csv.text.split('\n')[0]).toBe('at,repo,path,commit,purpose,fileClass,outcome,provider');
    expect(csv.text).toContain("'=cmd|calc"); // formula injection neutralised
    expect((await call('GET', '/v1/data/access-log?before=abc', { as: 'u-ada:owner' })).status).toBe(400);
  });

  it('exports every store of the workspace as JSON and audits the export', async () => {
    const r = await call('GET', '/v1/data/export', { as: 'u-ada:owner' });
    expect(r.status).toBe(200);
    expect(r.headers.get('content-disposition')).toContain('attachment');
    for (const t of ['findings', 'targets', 'sboms', 'git_connections', 'memberships', 'repo_access_log', 'audit_log', 'tenants']) expect(r.json.tables[t]?.length, t).toBeGreaterThan(0);
    expect(r.json.notExported).toEqual(expect.arrayContaining(['tenant_secrets', 'tenant_keys']));
    expect([...world.audit.events.values()].flat().some((e) => e.action === 'workspace.exported')).toBe(true);
    expect((await call('GET', '/v1/data/export', { as: 'u-bob:member' })).status).toBe(403);
  });
});

describe('soleOwnerWorkspaces', () => {
  it('lists workspaces where the person is the only owner', async () => {
    const m = (tenantId: string, userId: string, role: WorkspaceRole) => ({ tenantId: tenantId as TenantId, userId, role, joinedAt: NOW });
    const all = [m('t1', 'u1', 'owner'), m('t1', 'u2', 'member'), m('t2', 'u1', 'owner'), m('t2', 'u3', 'owner'), m('t3', 'u1', 'admin')];
    const f = soleOwnerWorkspaces({
      memberships: async (u) => all.filter((x) => x.userId === u),
      members: async (t) => all.filter((x) => x.tenantId === t),
    });
    expect(await f('u1')).toEqual(['t1']);
    expect(await f('u2')).toEqual([]);
  });
});

describe('route registration', () => {
  it('lists every session route and the public receipt route', () => {
    const routes = dataRightsRoutes({} as never).map((r) => `${r.method} ${r.path}`);
    const listed = [...DATA_RIGHTS_SESSION_ROUTES, ...DATA_RIGHTS_PUBLIC_ROUTES].map((r) => `${r.method} ${r.path}`);
    expect(listed.sort()).toEqual(routes.sort());
  });
});
