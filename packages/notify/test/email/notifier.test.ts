import { describe, expect, it } from 'vitest';
import type { NotificationEvent, TenantContext } from '@cvecatcher/contracts';
import { notifierConformance } from '@cvecatcher/contracts/conformance';
import { InMemoryTeamRepository, sampleTeam, tenantContext } from '@cvecatcher/contracts/fakes';
import {
  checkEmail, EmailNotifier, EmailProviderError, EmailRecipientError, InMemoryEmailConsent, isUrgent, sendWeeklyDigest, type DigestInbox, type EmailLinks, type TeamMemberDirectory,
} from '../../src/email/index.js';
import { finding, sampleDigest } from './fixtures.js';
import { ScriptedMailer } from './helpers.js';

const links: EmailLinks = {
  finding: (_ctx, id) => `https://app.cvecatcher.example/findings/${encodeURIComponent(id)}`,
  findings: (_ctx, team) => `https://app.cvecatcher.example/findings?team=${team}`,
};
const members: TeamMemberDirectory = { async memberUserIds(_ctx, teamId) { return teamId === 'payments' ? ['u-eli', 'u-dana', 'u-dana'] : []; } };

const everyone = new InMemoryEmailConsent(['u-eli', 'u-dana']);

class Inbox implements DigestInbox {
  readonly items: string[] = [];
  async add(_ctx: TenantContext, teamId: string, findingId: string) { this.items.push(`${teamId}:${findingId}`); }
}

const ev = (over: Partial<NotificationEvent> & { f?: Parameters<typeof finding>[1] } = {}): NotificationEvent => {
  const { f, ...rest } = over;
  return { kind: 'affected', finding: finding('f-1', f ?? {}), actions: ['not_affected', 'take_it'], aiDerived: false, mentionOnCall: false, ...rest };
};

function setup() {
  const mailer = new ScriptedMailer();
  const inbox = new Inbox();
  return { mailer, inbox, notifier: new EmailNotifier({ mailer, members, links, consent: everyone, digestInbox: inbox }) };
}

notifierConformance('email', async () => setup().notifier);

describe('isUrgent', () => {
  it('is true for exploited, or critical with a fix, on actionable events (the daily-check rule)', () => {
    const fix = { currentVersion: '1', targetVersion: '2', bump: 'patch' as const, fixedVersions: ['2'], remainingAdvisories: [], withinConstraint: true, foundAt: '2026-11-25T00:00:00Z' };
    expect(isUrgent(ev({ f: { tier: 'critical', fix } }))).toBe(true);
    expect(isUrgent(ev({ f: { tier: 'critical', fix }, kind: 'needs_human' }))).toBe(true);
    expect(isUrgent(ev({ f: { tier: 'low', kev: true } }))).toBe(true);
    expect(isUrgent(ev({ f: { tier: 'critical', fix: undefined } }))).toBe(false);
    expect(isUrgent(ev({ f: { tier: 'high', fix } }))).toBe(false);
    expect(isUrgent(ev({ f: { tier: 'medium' } }))).toBe(false);
    expect(isUrgent(ev({ f: { tier: 'critical', fix }, kind: 'digest' }))).toBe(false);
    expect(isUrgent(ev({ f: { tier: 'critical', fix }, kind: 'state_changed' }))).toBe(false);
  });

  it('agrees with checkEmail for a new finding', () => {
    const high = finding('f-h', { tier: 'high' });
    expect(checkEmail({ newFindings: [high], nowExploited: [], fixed: 0 }).send).toBe('digest');
    expect(isUrgent(ev({ finding: high }))).toBe(false);
  });
});

describe('EmailNotifier', () => {
  it('emails every team member once for an urgent finding', async () => {
    const { mailer, inbox, notifier } = setup();
    const ctx = tenantContext();
    const ref = await notifier.notify(ctx, sampleTeam('payments', { name: 'Payments' }), ev({ f: { tier: 'critical', kev: true } }));
    expect(ref).toEqual({ provider: 'email', channel: 'team:payments', id: 'alert:f-1' });
    expect(mailer.sent.map((m) => [m.to, m.template, m.idempotencyKey])).toEqual([
      [{ userId: 'u-dana' }, 'finding-alert', 'finding-alert:t-acme:f-1:u-dana'],
      [{ userId: 'u-eli' }, 'finding-alert', 'finding-alert:t-acme:f-1:u-eli'],
    ]);
    expect(mailer.sent[0]!.data).toMatchObject({ teamName: 'Payments', exploited: true, tier: 'critical', url: 'https://app.cvecatcher.example/findings/f-1' });
    expect(inbox.items).toEqual([]);
  });

  it('defers everything else to the digest without sending', async () => {
    const { mailer, inbox, notifier } = setup();
    const ref = await notifier.notify(tenantContext(), sampleTeam(), ev({ f: { tier: 'medium' } }));
    expect(ref.id).toBe('digest:f-1');
    expect(mailer.sent).toEqual([]);
    expect(inbox.items).toEqual(['payments:f-1']);
  });

  it('sends the alert when a digest-only finding becomes urgent, then fix-released once a fix appears', async () => {
    const { mailer, notifier } = setup();
    const teams = new InMemoryTeamRepository();
    const ctx = tenantContext();
    await teams.upsert(ctx, sampleTeam('payments', { name: 'Payments' }));
    const n = new EmailNotifier({ mailer, members, links, consent: everyone, teams });
    await n.update(ctx, { provider: n.key, channel: 'team:payments', id: 'digest:f-1' }, ev({ f: { tier: 'medium' }, kind: 'state_changed' }));
    expect(mailer.sent).toEqual([]);
    await n.update(ctx, { provider: n.key, channel: 'team:payments', id: 'digest:f-1' }, ev({ f: { tier: 'medium', kev: true } }));
    expect(mailer.sent.map((m) => m.template)).toEqual(['finding-alert', 'finding-alert']);
    const fixed = ev({ kind: 'state_changed', f: { tier: 'high', state: 'FIX_AVAILABLE', fix: { currentVersion: '4.17.20', targetVersion: '4.17.21', bump: 'patch', fixedVersions: ['4.17.21'], remainingAdvisories: [], withinConstraint: true, foundAt: '2026-11-29T00:00:00Z' } } });
    await n.update(ctx, { provider: n.key, channel: 'team:payments', id: 'alert:f-1' }, fixed);
    await n.update(ctx, { provider: n.key, channel: 'team:payments', id: 'alert:f-1' }, fixed);
    const fr = mailer.sent.filter((m) => m.template === 'fix-released');
    expect(fr.map((m) => m.idempotencyKey)).toEqual(['fix-released:t-acme:f-1:4.17.21:u-dana', 'fix-released:t-acme:f-1:4.17.21:u-eli']);
    expect(fr[0]!.data).toMatchObject({ teamName: 'Payments', fixVersion: '4.17.21', currentVersion: '4.17.20' });
  });

  it('skips members that fail permanently, and rethrows retryable failures after trying everyone', async () => {
    const { mailer, notifier } = setup();
    mailer.failFor.set('u-dana', new EmailRecipientError('gone'));
    await notifier.notify(tenantContext(), sampleTeam(), ev({ f: { tier: 'low', kev: true } }));
    expect(mailer.sent.map((m) => m.to)).toEqual([{ userId: 'u-eli' }]);
    const second = setup();
    second.mailer.failFor.set('u-dana', new EmailProviderError('postmark', 503, 'http_503'));
    await expect(second.notifier.notify(tenantContext(), sampleTeam(), ev({ f: { tier: 'low', kev: true } }))).rejects.toBeInstanceOf(EmailProviderError);
    expect(second.mailer.sent.map((m) => m.to)).toEqual([{ userId: 'u-eli' }]);
  });

  it('never logs addresses or package data', async () => {
    const { notifier } = setup();
    const ctx = tenantContext();
    await notifier.notify(ctx, sampleTeam(), ev({ f: { tier: 'low', kev: true } }));
    const lines = JSON.stringify((ctx.logger as unknown as { lines: unknown[] }).lines);
    expect(lines).not.toContain('lodash');
    expect(lines).not.toContain('@');
  });
});

describe('sendWeeklyDigest', () => {
  it('sends one digest per member, idempotent per week', async () => {
    const mailer = new ScriptedMailer();
    const digest = sampleDigest();
    const ctx = tenantContext();
    const n = await sendWeeklyDigest(ctx, { mailer, members, links, consent: everyone }, { team: { id: 'payments', name: 'Payments' }, workspaceName: 'Acme', digest });
    await sendWeeklyDigest(ctx, { mailer, members, links, consent: everyone }, { team: { id: 'payments', name: 'Payments' }, workspaceName: 'Acme', digest });
    expect(n).toBe(2);
    expect(mailer.sent.map((m) => m.idempotencyKey)).toEqual([
      'weekly-digest:t-acme:payments:2026-11-23T00:00:00.000Z:u-dana',
      'weekly-digest:t-acme:payments:2026-11-23T00:00:00.000Z:u-eli',
    ]);
    expect(mailer.sent[0]!.data).toMatchObject({ teamName: 'Payments', workspaceName: 'Acme', url: 'https://app.cvecatcher.example/findings?team=payments' });
  });
});

describe('e-mail opt-in (default off)', () => {
  const ctx = tenantContext();
  const fixed = ev({ kind: 'state_changed', f: { tier: 'high', state: 'FIX_AVAILABLE', fix: { currentVersion: '4.17.20', targetVersion: '4.17.21', bump: 'patch', fixedVersions: ['4.17.21'], remainingAdvisories: [], withinConstraint: true, foundAt: '2026-11-29T00:00:00Z' } } });

  it('members who did not opt in get no finding alert, no fix-released mail and no weekly digest', async () => {
    const mailer = new ScriptedMailer();
    const nobody = new InMemoryEmailConsent();
    const n = new EmailNotifier({ mailer, members, links, consent: nobody });
    await n.notify(ctx, sampleTeam('payments'), ev({ f: { tier: 'low', kev: true } }));
    await n.update(ctx, { provider: n.key, channel: 'team:payments', id: 'alert:f-1' }, fixed);
    expect(await sendWeeklyDigest(ctx, { mailer, members, links, consent: nobody }, { team: { id: 'payments', name: 'Payments' }, workspaceName: 'Acme', digest: sampleDigest() })).toBe(0);
    expect(mailer.sent).toEqual([]);
  });

  it('only the members who opted in are mailed', async () => {
    const mailer = new ScriptedMailer();
    const consent = new InMemoryEmailConsent(['u-eli']);
    const n = new EmailNotifier({ mailer, members, links, consent });
    await n.notify(ctx, sampleTeam('payments'), ev({ f: { tier: 'low', kev: true } }));
    await sendWeeklyDigest(ctx, { mailer, members, links, consent }, { team: { id: 'payments', name: 'Payments' }, workspaceName: 'Acme', digest: sampleDigest() });
    expect(mailer.sent.map((m) => [m.template, m.to])).toEqual([['finding-alert', { userId: 'u-eli' }], ['weekly-digest', { userId: 'u-eli' }]]);
  });
});
