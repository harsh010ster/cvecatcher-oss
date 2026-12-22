/**
 * Every workspace has a default team from the start, so alerts and the weekly summary are always sent.
 */
import { describe, expect, it } from 'vitest';
import type { Finding, Membership, NotificationEvent } from '@cvecatcher/contracts';
import { FakeMailer, InMemoryFindingRepository, InMemoryNotificationRefRepository, InMemoryTeamRepository, RecordingLogger, sampleFinding, tenantContext } from '@cvecatcher/contracts/fakes';
import { createNotifyActivities, EmailNotifier } from '@cvecatcher/notify';
import { createHostedActivities, type HostedActivityDeps } from '../../src/hosted/activities.js';
import { accountsTeamDirectory, withDefaultEmailChannel } from '../../src/hosted/email.js';

const W = 'w-new';
const logger = new RecordingLogger();
// Everyone here opted in to optional e-mail (the opt-in itself is tested in packages/notify).
const optedIn = { hasOptedIn: async () => true };
const ctxFor = (t: string) => ({ ...tenantContext(t), logger });

function members(list: Array<[string, Membership['role']]>) {
  const state = { list };
  const accounts = { members: async (t: string): Promise<Membership[]> => state.list.map(([userId, role]) => ({ tenantId: t, userId, role, joinedAt: '2026-12-01T00:00:00Z' })) };
  return { state, directory: accountsTeamDirectory(accounts) };
}

function alertWorld(raw: InMemoryTeamRepository, wrap: boolean) {
  const m = members([['u-owner', 'owner'], ['u-viewer', 'viewer']]);
  const mailer = new FakeMailer();
  const links = { finding: () => 'https://app/f', findings: () => 'https://app/fs' };
  const email = new EmailNotifier({ mailer, members: m.directory, links, consent: optedIn });
  const acts = createNotifyActivities({
    notifiers: [email], teams: wrap ? withDefaultEmailChannel(raw) : raw, refs: new InMemoryNotificationRefRepository(), context: (t) => ctxFor(t),
  });
  return { m, mailer, acts };
}

const exploited = (): NotificationEvent => {
  const base = sampleFinding();
  const f: Finding = {
    ...base, tenantId: W, id: 'f-kev', state: 'AFFECTED', owner: { teamId: 'payments', resolvedBy: 'codeowners', matchedRule: 'x' },
    priority: { ...base.priority, tier: 'critical', factors: { ...base.priority.factors, kev: true } },
  };
  return { kind: 'affected', finding: f, actions: [], aiDerived: false, mentionOnCall: false };
};

describe('new workspace, exploited finding (the audit gap)', () => {
  it('reaches the workspace members by e-mail without anyone saving a team', async () => {
    const w = alertWorld(new InMemoryTeamRepository(), true);
    expect(await w.acts.notifyOwner(W, exploited())).toEqual({ sent: true });
    expect(w.mailer.sent.map((m) => m.to)).toEqual([{ userId: 'u-owner' }]); // viewers read the dashboard only
  });

  it('without the default team the alert is dropped (the behaviour before WP-137)', async () => {
    const w = alertWorld(new InMemoryTeamRepository(), false);
    expect(await w.acts.notifyOwner(W, exploited())).toEqual({ sent: false });
    expect(w.mailer.sent).toEqual([]);
  });

  it('members added or removed later are reflected on the next alert (resolved at send time)', async () => {
    const w = alertWorld(new InMemoryTeamRepository(), true);
    w.m.state.list.push(['u-new', 'member']);
    await w.acts.notifyOwner(W, exploited());
    expect(w.mailer.sent.map((m) => (m.to as { userId: string }).userId).sort()).toEqual(['u-new', 'u-owner']);
    w.mailer.sent.length = 0;
    w.m.state.list = [['u-new', 'owner']];
    await w.acts.notifyOwner(W, { ...exploited(), finding: { ...exploited().finding, id: 'f-2' } });
    expect(w.mailer.sent.map((m) => (m.to as { userId: string }).userId)).toEqual(['u-new']);
  });

  it('a team the customer saved keeps its own settings', async () => {
    const raw = new InMemoryTeamRepository();
    const c = ctxFor(W);
    await raw.upsert(c, { id: 'payments', tenantId: W, name: 'Payments', channels: {}, notifyThreshold: 'low' });
    const w = alertWorld(raw, true);
    await w.acts.notifyOwner(W, exploited());
    expect((await raw.list(c)).map((t) => t.id).sort()).toEqual(['everyone', 'payments']);
    expect(w.mailer.sent).toHaveLength(1);
  });
});

function hostedDeps(teams: InMemoryTeamRepository, tenants: string[], mailer = new FakeMailer(), findings = new InMemoryFindingRepository()): HostedActivityDeps {
  const m = members([['u-owner', 'owner']]);
  return {
    tenants: {
      list: async () => tenants.map((id) => ({ id, region: 'eu', name: `ws ${id}` })),
      get: async (id: string) => ({ id, region: 'eu', name: `ws ${id}` }),
    } as unknown as HostedActivityDeps['tenants'],
    context: async (t) => ctxFor(t), region: 'eu', excludeTenantIds: [],
    limits: { limits: async () => ({ rescanIntervalMinutes: 1440 }), grantProducts: async () => undefined } as unknown as HostedActivityDeps['limits'],
    targets: { list: async () => [] } as unknown as HostedActivityDeps['targets'], findings, teams,
    schedules: () => ({ get: async () => null, create: async () => undefined, update: async () => undefined, list: async () => [] }) as never,
    digest: { mailer, members: m.directory, links: { finding: () => 'u', findings: () => 'u' }, consent: optedIn },
    logger,
  };
}

describe('backfill from the maintenance run', () => {
  it('gives each existing workspace without a team the default team, idempotently, logging counts only', async () => {
    logger.lines.length = 0;
    const teams = new InMemoryTeamRepository();
    const a = createHostedActivities(hostedDeps(teams, ['w1', 'w2']));
    await a.hostedReconcileSchedules();
    for (const t of ['w1', 'w2']) expect(await teams.defaultTeamId(tenantContext(t))).toBe('everyone');
    const before = JSON.stringify([await teams.list(tenantContext('w1')), await teams.list(tenantContext('w2'))]);
    await a.hostedReconcileSchedules();
    expect(JSON.stringify([await teams.list(tenantContext('w1')), await teams.list(tenantContext('w2'))])).toBe(before);
    const counts = logger.lines.filter((l) => l.msg === 'default teams backfilled').map((l) => l.fields);
    expect(counts).toEqual([{ created: 2, failed: 0 }, { created: 0, failed: 0 }]);
  });

  it('one failing workspace does not stop the others', async () => {
    const teams = new InMemoryTeamRepository();
    const real = teams.upsert.bind(teams);
    teams.upsert = async (c, t) => { if (c.tenantId === 'w1') throw new TypeError('db'); return real(c, t); };
    await createHostedActivities(hostedDeps(teams, ['w1', 'w2'])).hostedReconcileSchedules();
    expect(await teams.defaultTeamId(tenantContext('w2'))).toBe('everyone');
  });
});

describe('weekly summary', () => {
  it('is sent for a workspace that never opened the Notifications page', async () => {
    const teams = new InMemoryTeamRepository();
    const findings = new InMemoryFindingRepository();
    const f = sampleFinding();
    await findings.upsert(ctxFor(W), { ...f, tenantId: W, state: 'AFFECTED', owner: { teamId: 'payments', resolvedBy: 'codeowners', matchedRule: 'x' }, createdAt: '2026-11-25T09:00:00.000Z', updatedAt: '2026-11-25T09:00:00.000Z' });
    const mailer = new FakeMailer();
    const r = await createHostedActivities(hostedDeps(teams, [W], mailer, findings)).hostedWeeklyDigest(W, '2026-12-02T09:00:00.000Z');
    expect(r).toEqual({ teams: 1, sent: 1 });
    expect(mailer.sent.map((m) => m.template)).toEqual(['weekly-digest']);
  });
});
