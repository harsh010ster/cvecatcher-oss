import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import type { AddressInfo } from 'node:net';
import type { Server } from 'node:http';
import { T } from '@cvecatcher/contracts/fakes';
import { createApiServer, ROUTES } from '../src/server.js';
import { Router } from '../src/router.js';
import { DAY_MS, DEFAULT_DUE_DAYS, reportRoutes, type DuePolicy } from '../src/routes/reports.js';
import { parseDuePolicy } from '../src/routes/settings.js';
import { asRole, InMemoryDuePolicyStore, startWorld, type World } from './helpers.js';

const CUSTOM: DuePolicy = { exploited: 5, critical: 14, high: 60, medium: null, low: 365 };
const admin = () => asRole('tenant-admin');

describe('parseDuePolicy', () => {
  it('accepts whole days 1..3650 and null (no due date) for the tiers', () => {
    expect(parseDuePolicy(CUSTOM)).toEqual(CUSTOM);
    expect(parseDuePolicy({ exploited: 1 })).toEqual({ exploited: 1, critical: null, high: null, medium: null, low: null });
    expect(parseDuePolicy({ exploited: 3650, critical: 3650, high: 1, medium: 1, low: 1 }).critical).toBe(3650);
  });

  it('rejects a missing or null exploited value, out-of-range, fractional or string days and unknown fields', () => {
    for (const bad of [
      {}, { exploited: null }, { exploited: 0 }, { exploited: 3651 }, { exploited: 2, high: 1.5 }, { exploited: 2, medium: '30' },
      { exploited: 2, low: -1 }, { exploited: 2, critical: 0 }, { exploited: 2, urgent: 1 }, [], 'x',
    ]) {
      expect(() => parseDuePolicy(bad), JSON.stringify(bad)).toThrow();
    }
  });
});

describe('GET/PUT /v1/settings/due-policy', () => {
  let w: World;
  let store: InMemoryDuePolicyStore;
  beforeAll(async () => {
    w = await startWorld();
    store = w.deps.duePolicies as InMemoryDuePolicyStore;
  });
  afterAll(() => w.close());

  it('answers the default policy until the workspace sets one', async () => {
    const r = await w.call('GET', '/v1/settings/due-policy', { token: asRole('viewer') });
    expect(r.status).toBe(200);
    expect(r.json).toEqual({ policy: DEFAULT_DUE_DAYS, isDefault: true, defaultPolicy: DEFAULT_DUE_DAYS });
  });

  it('owners and admins save it (stored for the request workspace, audited with old and new values); any member reads it', async () => {
    const put = await w.call('PUT', '/v1/settings/due-policy', { token: admin(), body: CUSTOM });
    expect(put.status, put.text).toBe(200);
    expect(put.json).toEqual({ policy: CUSTOM, isDefault: false, defaultPolicy: DEFAULT_DUE_DAYS });
    expect(store.byTenant.get(T)).toEqual(CUSTOM);
    const audit = (await w.audit.list(T)).filter((e) => e.action === 'settings.due_policy_changed');
    expect(audit).toHaveLength(1);
    expect(audit[0]!.subject).toEqual({ type: 'workspace', id: T });
    expect(audit[0]!.data).toMatchObject({ before: DEFAULT_DUE_DAYS, after: CUSTOM });
    for (const role of ['viewer', 'team-owner'] as const) {
      const r = await w.call('GET', '/v1/settings/due-policy', { token: asRole(role, ['payments']) });
      expect(r.json.policy, role).toEqual(CUSTOM);
    }
  });

  it('refuses other roles (403) and invalid values (400) without changing anything', async () => {
    const before = (await w.audit.list(T)).length;
    for (const role of ['viewer', 'team-owner', 'security-admin'] as const) {
      const r = await w.call('PUT', '/v1/settings/due-policy', { token: asRole(role, ['payments']), body: { ...CUSTOM, exploited: 1 } });
      expect(r.status, role).toBe(403);
    }
    const bad = await w.call('PUT', '/v1/settings/due-policy', { token: admin(), body: { ...CUSTOM, high: 0 } });
    expect(bad.status).toBe(400);
    expect(bad.json.details).toEqual({ code: 'invalid_input' });
    const noExploited = await w.call('PUT', '/v1/settings/due-policy', { token: admin(), body: { ...CUSTOM, exploited: null } });
    expect(noExploited.status).toBe(400);
    expect(store.byTenant.get(T)).toEqual(CUSTOM);
    expect((await w.audit.list(T)).length).toBe(before);
  });

  it('PUT answers 503 not configured without a store; GET still answers the default', async () => {
    const bare = await startWorld({ deps: { duePolicies: undefined } });
    try {
      expect((await bare.call('PUT', '/v1/settings/due-policy', { token: admin(), body: CUSTOM })).status).toBe(503);
      expect((await bare.call('GET', '/v1/settings/due-policy', { token: admin() })).json.isDefault).toBe(true);
    } finally {
      await bare.close();
    }
  });
});

describe('reports use the workspace policy', () => {
  const servers: Server[] = [];
  afterAll(async () => {
    for (const s of servers) await new Promise<void>((r) => s.close(() => r()));
  });

  async function summaryOf(w: World, fallback?: DuePolicy) {
    const server = createApiServer(w.deps, new Router([...ROUTES, ...reportRoutes(fallback ? { duePolicy: fallback } : {})]));
    await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
    servers.push(server);
    const res = await fetch(`http://127.0.0.1:${(server.address() as AddressInfo).port}/v1/reports/summary`, { headers: { authorization: `Bearer ${asRole('viewer')}` } });
    return (await res.json()) as { duePolicy: DuePolicy; fixFirst: { tier: string; urgency: { exploited: boolean; since: string; dueAt: string | null } }[] };
  }
  const days = (u: { since: string; dueAt: string | null }) => (u.dueAt === null ? null : (Date.parse(u.dueAt) - Date.parse(u.since)) / DAY_MS);

  it('the workspace policy wins, then the server option, then the default', async () => {
    const w = await startWorld();
    const store = w.deps.duePolicies as InMemoryDuePolicyStore;
    try {
      const fallback: DuePolicy = { exploited: 4, critical: 8, high: 31, medium: 91, low: 400 };
      expect((await summaryOf(w)).duePolicy).toEqual(DEFAULT_DUE_DAYS);
      expect((await summaryOf(w, fallback)).duePolicy).toEqual(fallback);
      await store.set({ tenantId: T }, CUSTOM);
      const s = await summaryOf(w, fallback);
      expect(s.duePolicy).toEqual(CUSTOM);
      // Due dates follow it: the exploited finding is due 5 days after its clock started, high 60, medium none.
      const exploited = s.fixFirst.find((r) => r.urgency.exploited)!;
      expect(days(exploited.urgency)).toBe(CUSTOM.exploited);
      const high = s.fixFirst.find((r) => !r.urgency.exploited && r.tier === 'high')!;
      expect(days(high.urgency)).toBe(CUSTOM.high);
      const medium = s.fixFirst.find((r) => !r.urgency.exploited && r.tier === 'medium')!;
      expect(medium.urgency.dueAt).toBeNull();
    } finally {
      await w.close();
    }
  });

  it('another workspace\'s policy never applies', async () => {
    const w = await startWorld();
    try {
      await (w.deps.duePolicies as InMemoryDuePolicyStore).set({ tenantId: 't-other' }, CUSTOM);
      expect((await summaryOf(w)).duePolicy).toEqual(DEFAULT_DUE_DAYS);
    } finally {
      await w.close();
    }
  });
});
