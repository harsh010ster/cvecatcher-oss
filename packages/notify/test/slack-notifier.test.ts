import { describe, expect, it } from 'vitest';
import type { NotificationEvent } from '@cvecatcher/contracts';
import { notifierConformance } from '@cvecatcher/contracts/conformance';
import { InMemorySecretStore, RecordingLogger, sampleFinding, sampleTeam, T, tenantContext } from '@cvecatcher/contracts/fakes';
import {
  isPermanentSlackError, SLACK_BOT_TOKEN_SECRET, SlackApiError, SlackConfigError, SlackNotifier, SlackRateLimitedError,
} from '../src/index.js';
import { CapturingSlack, SLACK, TOKEN } from './helpers.js';

async function setup(http = new CapturingSlack()) {
  const secrets = new InMemorySecretStore();
  await secrets.put(T, SLACK_BOT_TOKEN_SECRET, TOKEN);
  return { http, secrets, notifier: new SlackNotifier({ http, secrets }) };
}

const event = (over: Partial<NotificationEvent> = {}): NotificationEvent => ({
  kind: 'affected', finding: sampleFinding(), actions: ['not_affected', 'take_it'], aiDerived: false, mentionOnCall: false, ...over,
});

notifierConformance('slack', async () => (await setup()).notifier);

describe('SlackNotifier', () => {
  it('posts via chat.postMessage with the bot token and returns channel id + ts as the ref', async () => {
    const { http, notifier } = await setup();
    const ref = await notifier.notify(tenantContext(), sampleTeam(), event());
    expect(ref).toEqual({ provider: 'slack', channel: 'C0PAYMENTS', id: '1700000000.000100' });
    expect(http.inner.requests).toEqual([`POST ${SLACK}/chat.postMessage`]);
    const [call] = http.posts;
    expect(call!.headers.authorization).toBe(`Bearer ${TOKEN}`);
    expect(call!.headers['content-type']).toBe('application/json; charset=utf-8');
    expect(call!.json.channel).toBe('#payments-sec');
    expect(call!.json.unfurl_links).toBe(false);
    expect(typeof call!.json.text).toBe('string');
    expect(Array.isArray(call!.json.blocks)).toBe(true);
  });

  it('updates in place via chat.update using the stored channel + ts', async () => {
    const { http, notifier } = await setup();
    await notifier.update(tenantContext(), { provider: 'slack', channel: 'C0PAYMENTS', id: '1700000000.000100' }, event({ kind: 'state_changed', actions: [] }));
    expect(http.inner.requests).toEqual([`POST ${SLACK}/chat.update`]);
    expect(http.updates[0]!.json).toMatchObject({ channel: 'C0PAYMENTS', ts: '1700000000.000100' });
  });

  it('mentions the on-call group on post', async () => {
    const { http, notifier } = await setup();
    await notifier.notify(tenantContext(), sampleTeam('payments', { onCallSlackGroup: 'S0ONCALL' }), event({ mentionOnCall: true }));
    expect(String(http.posts[0]!.json.text)).toContain('<!subteam^S0ONCALL>');
  });

  it('never logs the token', async () => {
    const { notifier } = await setup();
    const ctx = tenantContext();
    await notifier.notify(ctx, sampleTeam(), event());
    expect(JSON.stringify((ctx.logger as RecordingLogger).lines)).not.toContain(TOKEN);
  });

  it('fails with SlackConfigError when the token secret is missing', async () => {
    const http = new CapturingSlack();
    const notifier = new SlackNotifier({ http, secrets: new InMemorySecretStore() });
    const err = await notifier.notify(tenantContext(), sampleTeam(), event()).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(SlackConfigError);
    expect(isPermanentSlackError(err)).toBe(true);
    expect(http.calls).toHaveLength(0);
  });

  it('fails with SlackConfigError when the team has no Slack channel', async () => {
    const { notifier } = await setup();
    await expect(notifier.notify(tenantContext(), sampleTeam('payments', { channels: {} }), event())).rejects.toBeInstanceOf(SlackConfigError);
  });

  it('maps ok:false to SlackApiError without leaking the token', async () => {
    const { notifier } = await setup(new CapturingSlack({ [`POST ${SLACK}/chat.postMessage`]: { body: { ok: false, error: 'channel_not_found' } } }));
    const ctx = tenantContext();
    const err = await notifier.notify(ctx, sampleTeam(), event()).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(SlackApiError);
    expect((err as SlackApiError).slackError).toBe('channel_not_found');
    expect(isPermanentSlackError(err)).toBe(true);
    expect(String((err as Error).message)).not.toContain(TOKEN);
    expect(JSON.stringify((ctx.logger as RecordingLogger).lines)).not.toContain(TOKEN);
  });

  it('maps HTTP 429 to a retryable SlackRateLimitedError with Retry-After', async () => {
    const { notifier } = await setup(new CapturingSlack({ [`POST ${SLACK}/chat.update`]: { status: 429, headers: { 'Retry-After': '30' }, body: { ok: false, error: 'ratelimited' } } }));
    const err = await notifier.update(tenantContext(), { provider: 'slack', channel: 'C1', id: '1.2' }, event()).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(SlackRateLimitedError);
    expect((err as SlackRateLimitedError).retryAfterSeconds).toBe(30);
    expect(isPermanentSlackError(err)).toBe(false);
  });

  it('treats a non-JSON response as an API error', async () => {
    const { notifier } = await setup(new CapturingSlack({ [`POST ${SLACK}/chat.postMessage`]: { status: 502, body: '<html>bad gateway</html>' } }));
    await expect(notifier.notify(tenantContext(), sampleTeam(), event())).rejects.toMatchObject({ name: 'SlackApiError', slackError: 'invalid_json_response' });
  });

  it('refuses to update a non-slack ref', async () => {
    const { notifier } = await setup();
    await expect(notifier.update(tenantContext(), { provider: 'jira', channel: 'PAY', id: 'PAY-1' }, event())).rejects.toBeInstanceOf(SlackConfigError);
  });

  it('honours a custom base URL', async () => {
    const http = new CapturingSlack({ 'POST https://slack.test/api/chat.postMessage': { body: { ok: true, channel: 'C9', ts: '9.9' } } });
    const secrets = new InMemorySecretStore();
    await secrets.put(T, SLACK_BOT_TOKEN_SECRET, TOKEN);
    const n = new SlackNotifier({ http, secrets, baseUrl: 'https://slack.test/api/' });
    expect(await n.notify(tenantContext(), sampleTeam(), event())).toEqual({ provider: 'slack', channel: 'C9', id: '9.9' });
  });
});
