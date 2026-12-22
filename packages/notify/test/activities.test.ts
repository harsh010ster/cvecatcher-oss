import { describe, expect, it } from 'vitest';
import { FactoryRegistry, type NotificationEvent, type Notifier, type NotifierKey, type PriorityTier } from '@cvecatcher/contracts';
import {
  InMemoryNotificationRefRepository, InMemorySecretStore, InMemoryTeamRepository, RecordingNotifier, sampleFinding, sampleTeam, T, tenantContext,
} from '@cvecatcher/contracts/fakes';
import { createNotifyActivities, meetsThreshold, shouldPost, SLACK_BOT_TOKEN_SECRET, SlackNotifier } from '../src/index.js';
import { CapturingSlack, TOKEN } from './helpers.js';

const ctx = tenantContext();

function ev(tier: PriorityTier, over: Partial<NotificationEvent> = {}): NotificationEvent {
  const f = sampleFinding(undefined, undefined, { state: 'AFFECTED', priority: { score: 50, tier, factors: { kev: false, internetFacing: true, environment: 'prod', direct: true, malicious: false } } });
  return { kind: 'affected', finding: f, actions: ['not_affected', 'take_it'], aiDerived: false, mentionOnCall: false, ...over };
}

async function setup(threshold: PriorityTier = 'medium', notifiers: Notifier[] = [new RecordingNotifier('slack')]) {
  const teams = new InMemoryTeamRepository();
  await teams.upsert(ctx, sampleTeam('payments', { notifyThreshold: threshold }));
  const refs = new InMemoryNotificationRefRepository();
  const acts = createNotifyActivities({ notifiers, teams, refs, context: () => ctx });
  return { teams, refs, acts, notifiers };
}

describe('meetsThreshold / shouldPost', () => {
  it('orders tiers low < medium < high < critical', () => {
    expect(meetsThreshold('critical', 'high')).toBe(true);
    expect(meetsThreshold('high', 'high')).toBe(true);
    expect(meetsThreshold('medium', 'high')).toBe(false);
    expect(meetsThreshold('low', 'low')).toBe(true);
  });
  it('applies the policy per event kind', () => {
    const team = sampleTeam('payments', { notifyThreshold: 'critical' });
    expect(shouldPost(ev('high'), team)).toBe(false);
    expect(shouldPost(ev('critical'), team)).toBe(true);
    expect(shouldPost(ev('low', { kind: 'needs_human' }), team)).toBe(true);
    expect(shouldPost(ev('low', { kind: 'awaiting_review' }), team)).toBe(true);
    expect(shouldPost(ev('critical', { kind: 'state_changed' }), team)).toBe(false);
    expect(shouldPost(ev('critical', { kind: 'fixed' }), team)).toBe(false);
  });
});

describe('notifyOwner', () => {
  it('posts when the tier meets the team threshold and stores the ref', async () => {
    const { acts, refs, notifiers } = await setup('medium');
    const e = ev('high');
    expect(await acts.notifyOwner(T, e)).toEqual({ sent: true });
    const n = notifiers[0] as RecordingNotifier;
    expect(n.posts).toHaveLength(1);
    expect(n.posts[0]!.team).toBe('payments');
    expect(await refs.get(ctx, e.finding.id, 'slack')).toEqual(n.posts[0]!.ref);
  });

  it('no-ops below the team threshold', async () => {
    const { acts, notifiers } = await setup('high');
    expect(await acts.notifyOwner(T, ev('medium'))).toEqual({ sent: false });
    expect((notifiers[0] as RecordingNotifier).posts).toHaveLength(0);
  });

  it('always posts needs_human and awaiting_review regardless of threshold', async () => {
    const { acts, notifiers } = await setup('critical');
    expect(await acts.notifyOwner(T, ev('low', { kind: 'needs_human' }))).toEqual({ sent: true });
    const other = sampleFinding(undefined, undefined, { advisoryId: 'CVE-2099-0001', id: 'finding:other' });
    expect(await acts.notifyOwner(T, { ...ev('low', { kind: 'awaiting_review' }), finding: other })).toEqual({ sent: true });
    expect((notifiers[0] as RecordingNotifier).posts).toHaveLength(2);
  });

  it('updates the existing message in place instead of posting again', async () => {
    const { acts, notifiers } = await setup('medium');
    const e = ev('high');
    await acts.notifyOwner(T, e);
    expect(await acts.notifyOwner(T, { ...e, kind: 'state_changed', finding: { ...e.finding, state: 'PR_OPEN' } })).toEqual({ sent: true });
    expect(await acts.notifyOwner(T, { ...e, kind: 'fixed', finding: { ...e.finding, state: 'FIXED' } })).toEqual({ sent: true });
    const n = notifiers[0] as RecordingNotifier;
    expect(n.posts).toHaveLength(1);
    expect(n.updates.map((u) => u.event.finding.state)).toEqual(['PR_OPEN', 'FIXED']);
    expect(n.updates.every((u) => u.ref.id === n.posts[0]!.ref.id)).toBe(true);
  });

  it('does not start a thread for state_changed / fixed when nothing was posted', async () => {
    const { acts, notifiers } = await setup('low');
    expect(await acts.notifyOwner(T, ev('critical', { kind: 'state_changed' }))).toEqual({ sent: false });
    expect(await acts.notifyOwner(T, ev('critical', { kind: 'fixed' }))).toEqual({ sent: false });
    expect((notifiers[0] as RecordingNotifier).posts).toHaveLength(0);
  });

  it('falls back to the default team when the owning team is unknown', async () => {
    const teams = new InMemoryTeamRepository('platform');
    await teams.upsert(ctx, sampleTeam('platform', { channels: { slack: '#platform-alerts' } }));
    const n = new RecordingNotifier('slack');
    const acts = createNotifyActivities({ notifiers: [n], teams, refs: new InMemoryNotificationRefRepository(), context: () => ctx });
    expect(await acts.notifyOwner(T, ev('high'))).toEqual({ sent: true });
    expect(n.posts[0]!.team).toBe('platform');
  });

  it('returns sent:false when neither the owning nor the default team exists', async () => {
    const teams = new InMemoryTeamRepository('nobody');
    const acts = createNotifyActivities({ notifiers: [new RecordingNotifier()], teams, refs: new InMemoryNotificationRefRepository(), context: () => ctx });
    expect(await acts.notifyOwner(T, ev('critical'))).toEqual({ sent: false });
  });

  it('skips notifiers the team has no channel for', async () => {
    const teams = new InMemoryTeamRepository();
    await teams.upsert(ctx, sampleTeam('payments', { channels: { jira: 'PAY' } }));
    const slack = new RecordingNotifier('slack');
    const jira = new RecordingNotifier('jira');
    const acts = createNotifyActivities({ notifiers: [slack, jira], teams, refs: new InMemoryNotificationRefRepository(), context: () => ctx });
    expect(await acts.notifyOwner(T, ev('high'))).toEqual({ sent: true });
    expect(slack.posts).toHaveLength(0);
    expect(jira.posts).toHaveLength(1);
  });

  it('accepts a FactoryRegistry of notifiers', async () => {
    const n = new RecordingNotifier('slack');
    const registry = new FactoryRegistry<NotifierKey, Notifier>('notifiers').register(n);
    const { teams } = await setup();
    const acts = createNotifyActivities({ notifiers: registry, teams, refs: new InMemoryNotificationRefRepository(), context: () => ctx });
    expect(await acts.notifyOwner(T, ev('high'))).toEqual({ sent: true });
    expect(n.posts).toHaveLength(1);
  });

  it('rejects an event whose finding belongs to another tenant', async () => {
    const { acts } = await setup();
    await expect(acts.notifyOwner('t-other', ev('high'))).rejects.toThrow(/different tenant/);
  });

  it('retry after a partial failure updates instead of double-posting', async () => {
    const slack = new RecordingNotifier('slack');
    let failJira = true;
    const jira: Notifier = {
      key: 'jira',
      async notify() { if (failJira) throw new Error('jira down'); return { provider: 'jira', channel: 'PAY', id: 'PAY-1' }; },
      async update() {},
    };
    const teams = new InMemoryTeamRepository();
    await teams.upsert(ctx, sampleTeam('payments', { channels: { slack: '#payments-sec', jira: 'PAY' } }));
    const acts = createNotifyActivities({ notifiers: [slack, jira], teams, refs: new InMemoryNotificationRefRepository(), context: () => ctx });
    const e = ev('high');
    await expect(acts.notifyOwner(T, e)).rejects.toThrow('jira down');
    failJira = false;
    expect(await acts.notifyOwner(T, e)).toEqual({ sent: true });
    expect(slack.posts).toHaveLength(1);
    expect(slack.updates).toHaveLength(1);
  });

  it('end-to-end with SlackNotifier: post then chat.update of the same ts', async () => {
    const http = new CapturingSlack();
    const secrets = new InMemorySecretStore();
    await secrets.put(T, SLACK_BOT_TOKEN_SECRET, TOKEN);
    const { acts } = await setup('medium', [new SlackNotifier({ http, secrets })]);
    const e = ev('high');
    await acts.notifyOwner(T, e);
    await acts.notifyOwner(T, { ...e, kind: 'state_changed', actions: [], finding: { ...e.finding, state: 'FIXED' } });
    expect(http.posts).toHaveLength(1);
    expect(http.updates).toHaveLength(1);
    expect(http.updates[0]!.json).toMatchObject({ channel: 'C0PAYMENTS', ts: '1700000000.000100' });
  });
});
