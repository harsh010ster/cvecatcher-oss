/**
 * WP-110 attack test: cross-workspace access (IDOR) on EVERY API route.
 *
 * Threat: a signed-in user of workspace B (attacker) guesses or learns ids of workspace A (victim) — connection ids,
 * repo/target ids, finding ids, team ids, invite ids, user ids, the tenant id — and calls every route with them.
 * Control proved: the router takes the tenant from the session (never from the path or body), RLS scopes every
 * query, and workspace routes refuse a path workspace that is not the session's. B never sees A's data, A's data is
 * unchanged afterwards, and an anonymous caller gets 401 on every non-public route.
 *
 * The route list is read from the real hosted composition (`w.api.router.list()`), so a new route is attacked
 * automatically; a new route with a new `:param` fails the coverage assertion until it gets an A-owned id below.
 * One hosted world (one PGlite) for the file (lesson 14).
 */
import { DATA_RIGHTS_PUBLIC_ROUTES } from '../../src/routes/data-rights.js';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { ADV_LODASH, sampleAsset, sampleFinding } from '@cvecatcher/contracts/fakes';
import { findingId, type Finding, type TenantContext } from '@cvecatcher/contracts';
import { AUTH_PUBLIC_ROUTES } from '../../src/routes/auth.js';
import { INVITE_PUBLIC_ROUTES } from '../../src/routes/workspaces.js';
import { hostedEnv, ALL_FLAGS_ON, startHostedWorld, type HostedWorld, type Res } from '../hosted-world.js';

let w: HostedWorld;

const A_OWNERSHIP = `version: 1
teams:
  team-a-victim-7f3: { slack: "#victim-sec-channel", notifyThreshold: medium }
rules:
  - match: { repo: "acme-group/payments" }
    team: team-a-victim-7f3
default: team-a-victim-7f3
`;

/**
 * Known cross-workspace leaks: none.
 * Ratchet: a route NOT listed here that leaks fails the test; a listed route that stops leaking is only reported.
 */
const KNOWN_LEAKS: Record<string, string> = {
  // Empty since the Wave 16 integration: teams/ownership, privacy, triage and usage read ctx.tenant.tenantId.
};

/** Workspace A (victim): ids of real resources it owns. */
const A = { cookie: '', csrf: {} as Record<string, string>, tenantId: '', userId: '', email: '', connectionId: '', repoId: '', targetId: '', findingId: '', teamId: 'team-a-victim-7f3', inviteId: '', personRef: '' };
/** Workspace B (attacker). */
const B = { cookie: '', csrf: {} as Record<string, string>, tenantId: '', userId: '' };

/** Strings that only workspace A's data contains; none may appear in a response to B. */
let markers: string[] = [];

const ctxFor = (tenantId: string): TenantContext => ({ tenantId, region: 'eu', logger: w.logger });

async function snapshotA(): Promise<string> {
  const reads = await Promise.all(['/v1/repos', '/v1/connections', `/v1/findings/${encodeURIComponent(A.findingId)}`, `/v1/teams/${A.teamId}`, `/v1/workspaces/${A.tenantId}/members`, `/v1/workspaces/${A.tenantId}/invites`, '/v1/entitlements'].map((p) => w.call('GET', p, { cookie: A.cookie })));
  for (const r of reads) expect(r.status, r.text).toBe(200);
  // Volatile fields (timestamps of reads) are not part of these bodies; the JSON is A's state.
  return JSON.stringify(reads.map((r) => r.json));
}
let aBefore = '';
let aAuditBefore = -1;
async function auditCount(tenantId: string): Promise<number> {
  const { rows } = await w.db.admin((sql) => sql.query<{ n: string }>('SELECT count(*)::text AS n FROM audit_log WHERE tenant_id = $1', [tenantId]));
  return Number(rows[0]!.n);
}

beforeAll(async () => {
  w = await startHostedWorld(hostedEnv(ALL_FLAGS_ON));
  // ---- A: GitHub sign-in, a GitLab connection, a repo (target), a team, a finding, an invite
  const a = await w.signIn('github');
  A.cookie = a.cookie;
  A.csrf = a.csrf;
  A.tenantId = a.me.json.tenantId;
  A.userId = a.me.json.user.id;
  A.personRef = a.me.json.personRef;
  expect(A.personRef).toBeTruthy();
  A.email = a.me.json.user.email;
  const c = await w.call('POST', '/v1/connections', { cookie: A.cookie, headers: A.csrf, body: { provider: 'gitlab', auth: 'token', token: 'glpat-hostedworld-0001' } });
  expect(c.status, c.text).toBe(201);
  A.connectionId = c.json.connection.id;
  const add = await w.call('POST', '/v1/repos', { cookie: A.cookie, headers: A.csrf, body: { connectionId: A.connectionId, fullName: 'acme-group/payments' } });
  expect(add.status, add.text).toBeLessThan(300);
  const repos = await w.call('GET', '/v1/repos', { cookie: A.cookie });
  const repo = (repos.json.items ?? repos.json.repos ?? repos.json)[0];
  A.repoId = repo.id;
  A.targetId = repo.targetId ?? repo.id;
  // Teams come from A's ownership.yaml.
  const own = await w.call('PUT', '/v1/ownership', { cookie: A.cookie, headers: A.csrf, body: { yaml: A_OWNERSHIP } });
  expect(own.status, own.text).toBe(200);
  expect((await w.call('GET', `/v1/teams/${A.teamId}`, { cookie: A.cookie })).status).toBe(200);
  const asset = sampleAsset('victim-private-pkg', '1.2.3');
  const base = sampleFinding(asset, ADV_LODASH);
  const f: Finding = { ...base, tenantId: A.tenantId, id: findingId(A.tenantId, ADV_LODASH.id, asset.id, A.teamId), owner: { ...base.owner, teamId: A.teamId } };
  await w.api.deps.findings.upsert(ctxFor(A.tenantId), f);
  A.findingId = f.id;
  const inv = await w.call('POST', `/v1/workspaces/${A.tenantId}/invites`, { cookie: A.cookie, headers: A.csrf, body: { email: 'carol@victim.example', role: 'admin' } });
  // The invite is stored, then the hosted Mailer rejects the template data (500, EmailTemplateDataError: see the
  // out-of-scope notes); the stored invite is what B attacks.
  expect([201, 500]).toContain(inv.status);
  const invites = await w.api.modules.accountsStore.invites(A.tenantId);
  expect(invites.length).toBe(1);
  A.inviteId = invites[0]!.id;
  expect((await w.call('GET', `/v1/findings/${encodeURIComponent(A.findingId)}`, { cookie: A.cookie })).status).toBe(200);

  // ---- B: magic-link sign-in (a different person, a different workspace)
  const n = w.external.emails.length;
  expect((await w.call('POST', '/v1/auth/email/start', { body: { email: 'mallory@attacker.example' } })).status).toBe(202);
  const token = decodeURIComponent(/https:\/\/app\.cvecatcher\.example\/sign-in\/email\?token=([A-Za-z0-9_.~%-]+)/.exec(w.external.emails[n]!.text)![1]!);
  const v = await w.call('POST', '/v1/auth/email/verify', { body: { token } });
  B.cookie = v.setCookie('__Host-vc_session')!;
  const bMe = await w.call('GET', '/v1/me', { cookie: B.cookie });
  B.tenantId = bMe.json.tenantId;
  B.userId = bMe.json.user.id;
  B.csrf = { 'x-csrf-token': String(bMe.json.csrfToken) };
  expect(B.tenantId).not.toBe(A.tenantId);

  markers = [A.tenantId, A.userId, A.connectionId, A.repoId, A.findingId, A.teamId, A.inviteId, A.email, 'acme-group/payments', 'victim-private-pkg', '#victim-sec-channel', 'carol@victim.example'];
  aBefore = await snapshotA();
  aAuditBefore = await auditCount(A.tenantId);
}, 120_000);

afterAll(async () => {
  await w?.close();
});

function stringsIn(v: unknown): string[] {
  if (typeof v === 'string') return [v];
  if (Array.isArray(v)) return v.flatMap(stringsIn);
  if (v && typeof v === 'object') return Object.values(v).flatMap(stringsIn);
  return [];
}

async function adoptB(cookie: string): Promise<void> {
  B.cookie = cookie;
  const me = await w.call('GET', '/v1/me', { cookie });
  // POST /v1/workspaces switches B into B's own new workspace: fine, as long as it is never A.
  expect(me.json.tenantId).not.toBe(A.tenantId);
  expect((me.json.workspaces as { tenantId: string }[]).map((x) => x.tenantId)).not.toContain(A.tenantId);
  B.csrf = { 'x-csrf-token': String(me.json.csrfToken) };
}

/** A-owned value for every path parameter. A route with an unknown parameter fails the coverage test. */
function paramValue(path: string, key: string): string | undefined {
  if (key === 'provider') return 'github';
  if (key === 'targetId') return A.targetId;
  // WP-123 GET /v1/repos/:repo/timeline: :repo is the target id.
  if (key === 'repo') return A.targetId;
  if (key === 'userId') return A.userId;
  // Team membership routes: A's personal ref id (GET /v1/me personRef).
  if (key === 'ref') return A.personRef;
  // WP-105 operator route PUT /v1/admin/flags/:flag/workspaces/:tenantId (platform-admin only).
  if (key === 'flag') return 'comply';
  if (key === 'tenantId') return A.tenantId;
  if (key !== 'id') return undefined;
  if (path.startsWith('/v1/findings/')) return A.findingId;
  // GET /v1/reports/scans/:id: a well-formed report id (reports are per workspace, RLS).
  if (path.startsWith('/v1/reports/scans/')) return `rpt_${'a'.repeat(24)}`;
  if (path.startsWith('/v1/teams/')) return A.teamId;
  if (path.startsWith('/v1/connections/')) return A.connectionId;
  if (path.startsWith('/v1/repos/')) return A.repoId;
  if (path.startsWith('/v1/workspaces/')) return A.tenantId;
  if (path.startsWith('/v1/invites/')) return A.inviteId;
  // A well-formed receipt id (receipts are public with their e-mailed token; B has no token).
  if (path.startsWith('/v1/data/receipts/')) return `rcpt_${'0'.repeat(24)}`;
  return undefined;
}

/** A valid body per route, carrying A's ids wherever the route takes an id in the body. */
function bodyFor(method: string, path: string): unknown {
  const until = '2027-06-01T00:00:00.000Z';
  const key = `${method} ${path}`;
  const table: Record<string, unknown> = {
    'POST /v1/findings/:id/verdict': { verdict: 'not_affected', justification: 'component_not_present' },
    'POST /v1/findings/:id/assign': {},
    'PUT /v1/teams/:id': { name: 'attacker overwrite' },
    // A valid document: B overwriting the shared document must not change A's.
    'PUT /v1/ownership': { yaml: 'version: 1\nteams:\n  team-b: {}\ndefault: team-b\n' },
    'PUT /v1/entitlements': { entitlements: [{ product: 'detect' }] },
    'POST /v1/privacy/erase': { email: A.email },
    'POST /v1/targets/:targetId/uploads': { files: [{ path: 'package-lock.json', content: Buffer.from('{"lockfileVersion":3,"packages":{}}').toString('base64') }] },
    'POST /v1/connections': { provider: 'gitlab', auth: 'token', token: 'glpat-hostedworld-0001' },
    'POST /v1/connections/callback': { state: 'forged.state', code: 'x' },
    'POST /v1/repos': { connectionId: A.connectionId, fullName: 'acme-group/payments' },
    'POST /v1/repos/url': { gitUrl: 'https://gitlab.com/acme-group/payments.git', deployKey: A.connectionId },
    'POST /v1/repos/upload': { name: 'x', files: [] },
    'PUT /v1/repos/:id': { environment: 'dev' },
    'POST /v1/findings/:id/suppress': { kind: 'snooze', reason: 'attacker', until },
    'POST /v1/findings/:id/assignment': { teamId: 'team-b' },
    'POST /v1/triage/suppress': { ids: [A.findingId], kind: 'snooze', reason: 'attacker', until },
    'POST /v1/triage/unsuppress': { ids: [A.findingId] },
    'POST /v1/triage/assign': { ids: [A.findingId], teamId: 'team-b' },
    'POST /v1/auth/email/start': { email: A.email },
    'POST /v1/workspaces': { name: 'attacker second workspace' },
    'PUT /v1/workspaces/:id/members/:userId': { role: 'viewer' },
    'POST /v1/workspaces/:id/invites': { email: 'mallory2@attacker.example', role: 'owner' },
    'POST /v1/invites/:id/accept': {},
  };
  if (key in table) return table[key];
  return method === 'GET' || method === 'DELETE' ? undefined : {};
}

function fill(path: string): string | null {
  let missing = false;
  const out = path.replace(/:([A-Za-z]+)/g, (_m, k: string) => {
    const v = paramValue(path, k);
    if (v === undefined) missing = true;
    return encodeURIComponent(v ?? '');
  });
  return missing ? null : out;
}

// The receipt download (token in the e-mail) and the receipt key are public.
const PUBLIC = new Set(
  [...AUTH_PUBLIC_ROUTES, ...INVITE_PUBLIC_ROUTES, ...DATA_RIGHTS_PUBLIC_ROUTES, { method: 'GET', path: '/v1/data/receipt-key' }].map(
    (r) => `${r.method} ${r.path}`,
  ),
);
/** Routes whose path carries an id of A. B must be refused outright: 403 (workspace mismatch), 404 or 410 (unknown in B's workspace). */
const DENIED = [403, 404, 410];
/**
 * Create-or-replace by a caller-chosen id: B writing team "team-a-victim-7f3" writes B's own team of that name, never
 * A's (A's team is checked unchanged afterwards). It answered 500 in the hosted product until the Wave 16 integration (SA-11).
 */
const UPSERT_BY_ID = new Set(['PUT /v1/teams/:id']);
/** Collection/creation routes act on B's own workspace; any status is fine as long as no A data leaks and A is unchanged. */

describe('IDOR: workspace B attacks every route with workspace A ids', () => {
  const results: { route: string; status: number }[] = [];

  it('covers every route of the hosted router with an A-owned id for each path parameter', () => {
    const routes = w.api.router.list();
    // Printed for a security review ("how many routes").
    console.log(`[wp110] hosted API routes: ${routes.length}`);
    expect(routes.length).toBeGreaterThanOrEqual(61);
    const unfilled = routes.filter((r) => fill(r.path) === null).map((r) => `${r.method} ${r.path}`);
    expect(unfilled, 'add an A-owned id for these path params in paramValue()').toEqual([]);
  });

  it('B gets no A data from any route, and is refused on every route that names an A id in its path', async () => {
    const leaks: string[] = [];
    const notDenied: string[] = [];
    const knownSeen: string[] = [];
    // Destructive routes last so earlier reads still see A's objects (they must survive anyway).
    const routes = [...w.api.router.list()].sort((x, y) => Number(x.method === 'DELETE') - Number(y.method === 'DELETE'));
    for (const r of routes) {
      const key = `${r.method} ${r.path}`;
      // Logout would end B's own session (no effect on A); it is attacked in auth.test.ts.
      if (key === 'POST /v1/auth/logout') continue;
      const path = fill(r.path)!;
      const body = bodyFor(r.method, r.path);
      const res: Res = await w.call(r.method, path, { cookie: B.cookie, headers: B.csrf, ...(body !== undefined ? { body } : {}) });
      results.push({ route: key, status: res.status });
      // The email-start route mails a link to A's address: that answer is the same for any address (no leak).
      // A refresh (or switch) rotates B's session: keep attacking with the new cookie.
      const rotated = res.setCookie('__Host-vc_session');
      if (rotated && rotated !== '__Host-vc_session=') await adoptB(rotated);
      if (key.startsWith('POST /v1/triage/')) expect(res.json.succeeded ?? 0, `${key}: ${res.text}`).toBe(0);
      // Values B itself sent (A's ids in the body) may be echoed back; that is not a leak, anything else is.
      let text = res.text + (res.location ?? '');
      for (const e of stringsIn(body)) text = text.split(e).join('<echo>');
      // An upsert by id creates B's own object under the id B put in the path (A's object is checked unchanged below).
      // B's own audit export (open to every workspace since WP-138) lists B's own upsert of that id, in B's tenant: not A's data.
      if (key === 'GET /v1/comply/audit-export') text = text.split(A.teamId).join('<echo>');
      if (UPSERT_BY_ID.has(key)) for (const seg of path.split('/').filter(Boolean)) text = text.split(decodeURIComponent(seg)).join('<echo>');
      const leaked = markers.filter((m) => text.includes(m));
      if (leaked.length && KNOWN_LEAKS[key]) knownSeen.push(key);
      else for (const m of leaked) leaks.push(`${key} -> ${res.status} contains ${m === A.email ? 'A email' : m}`);
      const namesA = /:(id|targetId|userId|repo)\b/.test(r.path) && !UPSERT_BY_ID.has(key);
      if (namesA && !DENIED.includes(res.status)) notDenied.push(`${key} -> ${res.status} ${res.text.slice(0, 120)}`);
    }
    console.log(`[wp110] IDOR matrix (B with A ids): ${results.map((x) => `${x.route}=${x.status}`).join('; ')}`);
    const fixed = Object.keys(KNOWN_LEAKS).filter((k) => !knownSeen.includes(k));
    if (fixed.length) console.log(`[wp110] known leaks no longer reproduced (remove from KNOWN_LEAKS): ${fixed.join(', ')}`);
    expect(leaks).toEqual([]);
    expect(notDenied).toEqual([]);
  });

  it("A's data is unchanged after B's attack", async () => {
    expect(await snapshotA()).toBe(aBefore);
    // A's finding was not suppressed, re-assigned or given a verdict in A's workspace.
    const f = await w.api.deps.findings.get(ctxFor(A.tenantId), A.findingId);
    expect(f?.state).toBe('NEW');
    // B's attack wrote nothing into A's audit trail, and A's hash chain still verifies.
    expect(await auditCount(A.tenantId)).toBe(aAuditBefore);
    expect((await w.api.deps.audit.verify(A.tenantId)).ok).toBe(true);
    // B's invite-accept without the token did not make B a member of A.
    expect(await w.api.modules.accountsStore.membership(A.tenantId, B.userId)).toBeNull();
    // No workflow was started or signalled in A's tenant by B's calls (A's own first scan is the only start).
    expect(w.temporal.signals.filter((s) => s.tenantId === A.tenantId)).toEqual([]);
  });

  it('B cannot switch its session into A (not a member)', async () => {
    const r = await w.call('POST', `/v1/workspaces/${A.tenantId}/switch`, { cookie: B.cookie, headers: B.csrf, body: {} });
    expect([403, 404]).toContain(r.status);
    expect(r.setCookie('__Host-vc_session')).toBeUndefined();
  });

  it('a body id of A is never honoured: adding a repo through A\'s connection id fails in B', async () => {
    const r = await w.call('POST', '/v1/repos', { cookie: B.cookie, headers: B.csrf, body: { connectionId: A.connectionId, fullName: 'acme-group/payments' } });
    expect(r.status).toBeGreaterThanOrEqual(400);
    const list = await w.call('GET', '/v1/repos', { cookie: B.cookie });
    expect(list.text).not.toContain('acme-group/payments');
  });
});

describe('anonymous caller', () => {
  it('gets 401 on every non-public route', async () => {
    const open: string[] = [];
    for (const r of w.api.router.list()) {
      const key = `${r.method} ${r.path}`;
      if (PUBLIC.has(key)) continue;
      const path = fill(r.path)!;
      const body = bodyFor(r.method, r.path);
      const res = await w.call(r.method, path, body !== undefined ? { body } : {});
      if (res.status !== 401) open.push(`${key} -> ${res.status}`);
    }
    expect(open).toEqual([]);
  });

  it('public routes reveal nothing about A', async () => {
    // GET /v1/invites/:id answers only with the invite token, which the attacker does not have.
    for (const r of [...AUTH_PUBLIC_ROUTES, ...INVITE_PUBLIC_ROUTES]) {
      if (r.method !== 'GET') continue;
      const res = await w.call('GET', fill(r.path)!);
      for (const m of markers) expect(res.text + (res.location ?? '')).not.toContain(m);
    }
  });
});
