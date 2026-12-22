import { afterEach, describe, expect, it } from 'vitest';
import { workflowIds } from '@cvecatcher/contracts';
import { T, tenantContext } from '@cvecatcher/contracts/fakes';
import { parseEntitlements } from '../src/routes/entitlements.js';
import { asRole, NOW, startWorld, type World } from './helpers.js';

let w: World;
afterEach(() => w?.close());
const admin = () => asRole('tenant-admin');

const YAML = `version: 1
teams:
  payments: { slack: "#payments-sec", notifyThreshold: medium }
  it-ops:
    channels: { servicenow: IT-OPS }
    department: it
rules:
  - match: { repo: "acme/payments-*" }
    team: payments
  - match: { vendor: "atlassian" }
    team: billing
default: it-ops
`;

describe('teams', () => {
  it('lists teams with the default team', async () => {
    w = await startWorld();
    const r = await w.call('GET', '/v1/teams', { token: asRole('viewer') });
    expect(r.json.teams.map((t: { id: string }) => t.id)).toEqual(['payments', 'platform']);
    expect(r.json.defaultTeamId).toBe('security-triage');
    expect((await w.call('GET', '/v1/teams/nope')).status).toBe(404);
  });

  it('creates and updates a team (201 then 200), audited', async () => {
    w = await startWorld();
    const r = await w.call('PUT', '/v1/teams/sre', { token: admin(), body: { name: 'SRE', channels: { slack: '#sre', jira: null }, notifyThreshold: 'critical', department: 'engineering' } });
    expect(r.status).toBe(201);
    expect(await w.teams.get(tenantContext(T), 'sre')).toEqual({ id: 'sre', tenantId: T, name: 'SRE', channels: { slack: '#sre' }, notifyThreshold: 'critical', department: 'engineering' });
    expect((await w.call('PUT', '/v1/teams/sre', { token: admin(), body: { name: 'SRE team' } })).status).toBe(200);
    expect((await w.audit.list(T)).map((e) => [e.action, e.subject.id, e.data['created']])).toEqual([['team.upserted', 'sre', true], ['team.upserted', 'sre', false]]);
  });

  it.each([
    ['bad id', '/v1/teams/Bad%20Id', { name: 'x' }],
    ['unknown field', '/v1/teams/sre', { name: 'x', owner: 'alice@acme.example' }],
    ['unknown channel', '/v1/teams/sre', { channels: { email: 'x' } }],
    ['bad threshold', '/v1/teams/sre', { notifyThreshold: 'urgent' }],
    ['bad department', '/v1/teams/sre', { department: 'hr' }],
  ])('rejects %s', async (_n, path, body) => {
    w = await startWorld();
    expect((await w.call('PUT', path, { token: admin(), body })).status).toBe(400);
    expect(await w.audit.list(T)).toEqual([]);
  });
});

describe('ownership.yaml', () => {
  it('validates with the ownership loader, stores the document, syncs teams and audits', async () => {
    w = await startWorld();
    expect((await w.call('GET', '/v1/ownership')).status).toBe(404);
    const r = await w.call('PUT', '/v1/ownership', { token: admin(), raw: YAML, headers: { 'content-type': 'application/yaml' } });
    expect(r.status).toBe(200);
    expect(r.json).toMatchObject({ upserted: ['it-ops', 'payments'], placeholders: ['billing'], defaultTeamId: 'it-ops' });
    const ctx = tenantContext(T);
    expect(await w.teams.defaultTeamId(ctx)).toBe('it-ops');
    expect((await w.teams.get(ctx, 'it-ops'))?.department).toBe('it');
    const got = await w.call('GET', '/v1/ownership', { token: asRole('viewer') });
    expect(got.text).toBe(YAML);
    expect(got.headers.get('content-type')).toMatch(/yaml/);
    const [ev] = await w.audit.list(T);
    expect(ev).toMatchObject({ action: 'ownership.updated', data: { teams: 2, rules: 2, defaultTeamId: 'it-ops', placeholders: ['billing'], sha256: r.json.sha256 } });
  });

  it('accepts JSON { yaml }', async () => {
    w = await startWorld();
    expect((await w.call('PUT', '/v1/ownership', { token: admin(), body: { yaml: YAML } })).status).toBe(200);
  });

  it('rejects invalid ownership.yaml with every issue and changes nothing', async () => {
    w = await startWorld();
    const r = await w.call('PUT', '/v1/ownership', { token: admin(), raw: 'teams:\n  Bad Team: {}\nrules: 7\n', headers: { 'content-type': 'text/yaml' } });
    expect(r.status).toBe(400);
    expect(r.json.error).toBe('invalid ownership.yaml');
    expect(r.json.details.issues.length).toBeGreaterThanOrEqual(2);
    expect((await w.call('GET', '/v1/ownership')).status).toBe(404);
    expect(await w.audit.list(T)).toEqual([]);
    expect((await w.call('PUT', '/v1/ownership', { token: admin(), raw: YAML, headers: { 'content-type': 'application/octet-stream' } })).status).toBe(415);
  });
});

describe('entitlements', () => {
  it('lists entitlements and which are active', async () => {
    w = await startWorld({ entitlements: ['detect', 'watch'] });
    await w.entitlements.grant(T, { product: 'fix', trial: true, expiresAt: '2026-01-01T00:00:00.000Z' });
    const r = await w.call('GET', '/v1/entitlements', { token: admin() });
    expect(r.json.active).toEqual(['detect', 'watch']);
    expect(r.json.entitlements.map((e: { product: string }) => e.product)).toEqual(['detect', 'watch', 'fix']);
  });

  it('applies the desired set, signals entitlementChanged to open findings only, and audits', async () => {
    w = await startWorld({ entitlements: ['detect', 'watch'] });
    const r = await w.call('PUT', '/v1/entitlements', {
      token: admin(),
      body: { entitlements: [{ product: 'detect' }, { product: 'fix', trial: true, expiresAt: '2027-01-01T00:00:00Z' }] },
    });
    expect(r.status).toBe(200);
    expect(r.json.active).toEqual(['detect', 'fix']);
    expect(r.json.changes).toEqual([{ product: 'watch', granted: false }, { product: 'fix', granted: true }]);
    expect(await w.entitlements.list(T)).toEqual([{ product: 'detect' }, { product: 'fix', trial: true, expiresAt: '2027-01-01T00:00:00.000Z' }]);
    const open = ['payNew', 'payHuman', 'payAffected', 'platFix'].map((k) => workflowIds.lifecycle(w.seeded[k]!.id));
    const targets = [...new Set(w.workflows.signals.map((s) => s.workflowId))].sort();
    expect(targets).toEqual(open.sort());
    expect(w.workflows.signals.every((s) => s.signal === 'entitlementChanged')).toBe(true);
    expect(w.workflows.signals).toHaveLength(8);
    expect(r.json.delivery).toEqual({ signalled: 8, notRunning: 0, failed: 0 });
    const [ev] = await w.audit.list(T);
    expect(ev).toMatchObject({ action: 'entitlements.changed', data: { granted: ['fix'], revoked: ['watch'], activeBefore: ['detect', 'watch'], activeAfter: ['detect', 'fix'] } });
  });

  it('re-sending the same set changes nothing and sends no signals', async () => {
    w = await startWorld({ entitlements: ['detect'] });
    const r = await w.call('PUT', '/v1/entitlements', { token: admin(), body: { entitlements: [{ product: 'detect' }] } });
    expect(r.json.changes).toEqual([]);
    expect(w.workflows.signals).toEqual([]);
    expect((await w.audit.list(T)).length).toBe(1);
  });

  it('counts findings whose workflow is not running instead of failing', async () => {
    w = await startWorld({ entitlements: ['detect'], startWorkflows: false });
    const r = await w.call('PUT', '/v1/entitlements', { token: admin(), body: { entitlements: [{ product: 'detect' }, { product: 'watch' }] } });
    expect(r.status).toBe(200);
    expect(r.json.delivery).toEqual({ signalled: 0, notRunning: 4, failed: 0 });
  });

  it('validates input', () => {
    expect(() => parseEntitlements({ entitlements: [{ product: 'detect' }, { product: 'detect' }] })).toThrow(/duplicate/);
    expect(() => parseEntitlements({ entitlements: [{ product: 'premium' }] })).toThrow(/product/);
    expect(() => parseEntitlements({ entitlements: [{ product: 'fix', expiresAt: 'tomorrow' }] })).toThrow(/ISO-8601/);
    expect(() => parseEntitlements({ entitlements: [{ product: 'fix', seats: 3 }] })).toThrow(/unknown fields/);
    expect(() => parseEntitlements({ products: [] })).toThrow();
    expect(parseEntitlements({ entitlements: [{ product: 'comply' }, { product: 'detect', trial: false }] })).toEqual([{ product: 'detect' }, { product: 'comply' }]);
  });
});
