import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { MockSlackServer, tokenFingerprint } from '../src/index.js';

const TOKEN = 'xoxb-test-0000000000-abcdefabcdef';
let slack: MockSlackServer;

const call = async (method: string, body: Record<string, unknown> | URLSearchParams, token: string | null = TOKEN) => {
  const form = body instanceof URLSearchParams;
  const res = await fetch(`${slack.apiUrl}${method}`, {
    method: 'POST',
    headers: { 'content-type': form ? 'application/x-www-form-urlencoded' : 'application/json; charset=utf-8', ...(token ? { authorization: `Bearer ${token}` } : {}) },
    body: form ? body.toString() : JSON.stringify(body),
  });
  return { status: res.status, headers: res.headers, json: (await res.json()) as Record<string, unknown> };
};

beforeEach(async () => { slack = await MockSlackServer.start({ token: TOKEN }); });
afterEach(async () => { await slack.close(); });

describe('MockSlackServer', () => {
  it('starts on a random local port', async () => {
    const other = await MockSlackServer.start();
    try {
      expect(slack.apiUrl).toMatch(/^http:\/\/127\.0\.0\.1:\d+\/api\/$/);
      expect(other.port).not.toBe(slack.port);
    } finally {
      await other.close();
    }
  });

  it('posts and updates a message in place', async () => {
    const blocks = [{ type: 'section', text: { type: 'mrkdwn', text: '*CVE-2021-23337* lodash' } }];
    const post = await call('chat.postMessage', { channel: '#payments-sec', text: 'CVE-2021-23337 affects lodash', blocks });
    expect(post.status).toBe(200);
    expect(post.json).toMatchObject({ ok: true, channel: slack.channelId('#payments-sec') });
    const ts = post.json['ts'] as string;
    expect(ts).toMatch(/^\d{10}\.\d{6}$/);

    const upd = await call('chat.update', { channel: post.json['channel'] as string, ts, text: 'Fixed' });
    expect(upd.json).toMatchObject({ ok: true, ts, text: 'Fixed' });
    const msgs = slack.messagesIn('#payments-sec');
    expect(msgs).toHaveLength(1);
    expect(msgs[0]).toMatchObject({ text: 'Fixed', edits: 1, blocks });
    expect(slack.callsOf('chat.update')[0]!.params).toMatchObject({ ts, text: 'Fixed' });

    expect((await call('chat.update', { channel: post.json['channel'] as string, ts: '1.000000', text: 'x' })).json).toEqual({ ok: false, error: 'message_not_found' });
  });

  it('accepts form-encoded bodies (blocks as JSON string)', async () => {
    const res = await call('chat.postMessage', new URLSearchParams({ channel: 'C0123456789', text: 'hi', blocks: '[{"type":"divider"}]' }));
    expect(res.json['ok']).toBe(true);
    expect(slack.messagesIn('C0123456789')[0]!.blocks).toEqual([{ type: 'divider' }]);
  });

  it('enforces auth like Slack (HTTP 200 + ok:false)', async () => {
    expect((await call('auth.test', {}, null)).json).toEqual({ ok: false, error: 'not_authed' });
    expect((await call('auth.test', {}, 'xoxb-wrong-000000000000')).json).toEqual({ ok: false, error: 'invalid_auth' });
    expect((await call('auth.test', {})).json).toMatchObject({ ok: true, team_id: 'T0TESTKIT' });
    expect((await call('nope.method', {})).json).toMatchObject({ ok: false, error: 'unknown_method' });
  });

  it('records calls without storing the token', async () => {
    await call('chat.postMessage', { channel: '#x', text: 't' });
    const c = slack.calls.at(-1)!;
    expect(c).toMatchObject({ method: 'POST', path: '/api/chat.postMessage', status: 200, route: '/api/:method' });
    expect(c.headers['authorization']).toBe('[REDACTED]');
    expect(c.tokenFingerprint).toBe(tokenFingerprint(TOKEN));
    expect(JSON.stringify(slack.calls)).not.toContain(TOKEN);
  });

  it('can inject rate limits and errors, and custom methods', async () => {
    slack.failMethod('chat.postMessage', 'ratelimited').failMethod('chat.update', 'channel_not_found');
    const r = await call('chat.postMessage', { channel: '#x', text: 't' });
    expect(r.status).toBe(429);
    expect(r.headers.get('retry-after')).toBe('1');
    expect((await call('chat.postMessage', { channel: '#x', text: 't' })).json['ok']).toBe(true);
    expect((await call('chat.update', { channel: '#x', ts: '1', text: 't' })).json).toEqual({ ok: false, error: 'channel_not_found' });

    slack.method('users.lookupByEmail', () => ({ user: { id: 'U0FAKE' } }));
    expect((await call('users.lookupByEmail', { email: 'x' })).json).toEqual({ ok: true, user: { id: 'U0FAKE' } });
    const groups = await call('usergroups.list', {});
    expect((groups.json['usergroups'] as { handle: string }[]).map((g) => g.handle)).toEqual(['payments-oncall', 'security-oncall']);
  });

  it('reset() clears recorded calls', async () => {
    await call('auth.test', {});
    slack.reset();
    expect(slack.calls).toHaveLength(0);
  });
});
