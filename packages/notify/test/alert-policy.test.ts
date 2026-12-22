/** Which alerts a workspace gets, gated in one place (notifyOwner's alertPolicy) by the installation's `slack` limit and the Watch product. */
import { describe, expect, it } from 'vitest';
import type { Finding, NotificationEvent, TenantContext } from '@cvecatcher/contracts';
import { FAKE_LIMITS, InMemoryNotificationRefRepository, InMemoryTeamRepository, RecordingNotifier, sampleTeam, T, tenantContext } from '@cvecatcher/contracts/fakes';
import { alertPolicyFor, createNotifyActivities, EmailNotifier, InMemoryEmailConsent, UNRESTRICTED_ALERTS, type DigestInbox } from '../src/index.js';
import { finding } from './email/fixtures.js';
import { ScriptedMailer } from './email/helpers.js';

const ctx = tenantContext(T);
const REDUCED = { ...FAKE_LIMITS, slack: false, entitlements: ['detect' as const] };
const FULL = { ...FAKE_LIMITS, slack: true, entitlements: ['detect' as const, 'watch' as const] };
const FIX = { currentVersion: '1', targetVersion: '2', bump: 'patch' as const, fixedVersions: ['2'], remainingAdvisories: [], withinConstraint: true, foundAt: '2026-11-25T00:00:00Z' };
const ev = (f: Finding, kind: NotificationEvent['kind'] = 'affected'): NotificationEvent => ({ kind, finding: f, actions: [], aiDerived: false, mentionOnCall: false });

async function world(full: boolean | null) {
  const teams = new InMemoryTeamRepository();
  await teams.upsert(ctx, sampleTeam('payments', { channels: { slack: '#payments', email: 'members' }, notifyThreshold: 'low' }));
  const mailer = new ScriptedMailer();
  const digest: string[] = [];
  const inbox: DigestInbox = { add: async (_c: TenantContext, team, id) => void digest.push(`${team}:${id}`) };
  const email = new EmailNotifier({ mailer, members: { memberUserIds: async () => ['u-1'] }, consent: new InMemoryEmailConsent(['u-1']), links: { finding: (_c, id) => `https://app.example/f/${id}`, findings: () => 'https://app.example/f' }, digestInbox: inbox });
  const slack = new RecordingNotifier('slack');
  const acts = createNotifyActivities({
    notifiers: [slack, email], teams, refs: new InMemoryNotificationRefRepository(), context: () => ctx,
    ...(full === null ? {} : { alertPolicy: async () => alertPolicyFor(full ? FULL : REDUCED) }),
  });
  const templates = () => mailer.sent.map((m) => m.template);
  return { acts, slack, digest, templates };
}

describe('alertPolicyFor', () => {
  it('every workspace alerts instantly; chat follows the slack limit, fix-released alerts the Watch product', () => {
    expect(alertPolicyFor(REDUCED)).toEqual({ cadence: 'instant', chat: false, fixReleased: false });
    expect(alertPolicyFor(FULL)).toEqual({ cadence: 'instant', chat: true, fixReleased: true });
    expect(UNRESTRICTED_ALERTS).toEqual({ cadence: 'instant', chat: true });
  });
});

describe.each([
  [false, false],
  [true, true],
  [null, true], // no limits configured
] as const)('alerts with Slack and Watch: %s', (full, chat) => {
  it('an exploited finding alerts right away', async () => {
    const w = await world(full);
    await w.acts.notifyOwner(T, ev(finding('f-kev', { tier: 'low', kev: true })));
    expect(w.templates()).toEqual(['finding-alert']);
    expect(w.digest).toEqual([]);
    expect(w.slack.posts).toHaveLength(chat ? 1 : 0);
  });

  it('a critical finding with a fix alerts right away', async () => {
    const w = await world(full);
    await w.acts.notifyOwner(T, ev(finding('f-crit', { tier: 'critical', fix: FIX })));
    expect(w.templates()).toEqual(['finding-alert']);
    expect(w.digest).toEqual([]);
  });

  it('a digest-only finding that becomes exploited is alerted then', async () => {
    const w = await world(full);
    await w.acts.notifyOwner(T, ev(finding('f-x', { tier: 'medium' })));
    expect(w.templates()).toEqual([]);
    await w.acts.notifyOwner(T, ev(finding('f-x', { tier: 'medium', kev: true })));
    expect(w.templates()).toEqual(['finding-alert']);
  });

  it(`fix-released alert after an alert: ${chat ? 'sent' : 'not sent'}`, async () => {
    const w = await world(full);
    await w.acts.notifyOwner(T, ev(finding('f-r', { tier: 'low', kev: true })));
    await w.acts.notifyOwner(T, ev(finding('f-r', { tier: 'low', kev: true, state: 'FIX_AVAILABLE', fix: FIX }), 'state_changed'));
    expect(w.templates()).toEqual(chat ? ['finding-alert', 'fix-released'] : ['finding-alert']);
  });
});
