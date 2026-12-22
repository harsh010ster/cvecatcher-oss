/**
 * WP-110 attack tests: rate limits and email-gate abuse on the hosted sign-in routes (real hosted composition with
 * the production limits from auth/rate-limit.ts AUTH_RATE_LIMITS; the world's clock is fixed, so windows only move
 * when the test moves the clock).
 *
 * Threats: mail bombing through magic links (one inbox, or many inboxes from one client), brute force of magic-link
 * tokens and OAuth callbacks, account enumeration through the email sign-in answer, and limit bypass by spoofing
 * X-Forwarded-For. One hosted world for the file (lesson 14).
 */
import type { IncomingMessage } from 'node:http';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { AUTH_RATE_LIMITS, clientKey } from '../../src/auth/rate-limit.js';
import { hostedEnv, ALL_FLAGS_ON, NOW, startHostedWorld, type HostedWorld } from '../hosted-world.js';

let w: HostedWorld;
let minutes = 0;
/** Moves the fixed clock past every window (the longest is 15 minutes). */
function nextWindow(): void {
  minutes += 16;
  w.clock.set(new Date(Date.parse(NOW) + minutes * 60_000).toISOString());
}

beforeAll(async () => {
  w = await startHostedWorld(hostedEnv(ALL_FLAGS_ON));
}, 120_000);

afterAll(async () => {
  await w?.close();
});

describe('magic-link email gate', () => {
  it('one client gets at most 5 sign-in emails per 15 minutes, whatever addresses it asks for', async () => {
    nextWindow();
    const sent = w.external.emails.length;
    const limit = AUTH_RATE_LIMITS['email-start'].limit;
    for (let i = 0; i < limit; i++) {
      expect((await w.call('POST', '/v1/auth/email/start', { body: { email: `victim${i}@spam.example` } })).status).toBe(202);
    }
    const blocked = await w.call('POST', '/v1/auth/email/start', { body: { email: 'one-more@spam.example' } });
    expect(blocked.status).toBe(429);
    expect(blocked.json.details.code).toBe('rate_limited');
    expect(blocked.json.details.retryAfterSec).toBeGreaterThan(0);
    expect(w.external.emails.length - sent).toBe(limit);
  });

  it('one inbox gets at most 3 sign-in emails per 15 minutes (address normalised: case and spaces)', async () => {
    nextWindow();
    const sent = w.external.emails.length;
    const variants = ['Target@Inbox.example', ' target@inbox.example', 'TARGET@INBOX.EXAMPLE '];
    for (const email of variants) expect((await w.call('POST', '/v1/auth/email/start', { body: { email } })).status).toBe(202);
    expect((await w.call('POST', '/v1/auth/email/start', { body: { email: 'target@inbox.example' } })).status).toBe(429);
    expect(w.external.emails.length - sent).toBe(3);
  });

  it('spoofed X-Forwarded-For does not reset the limit (VC_TRUST_PROXY is off by default)', async () => {
    nextWindow();
    for (let i = 0; i < AUTH_RATE_LIMITS['email-start'].limit; i++) {
      await w.call('POST', '/v1/auth/email/start', { body: { email: `xff${i}@spam.example` }, headers: { 'x-forwarded-for': `203.0.113.${i}` } });
    }
    const r = await w.call('POST', '/v1/auth/email/start', { body: { email: 'xff-last@spam.example' }, headers: { 'x-forwarded-for': '198.51.100.77' } });
    expect(r.status).toBe(429);
  });

  it('the answer is the same for a known and an unknown address (no account enumeration)', async () => {
    nextWindow();
    // Make "known@victim.example" a real user first.
    const n = w.external.emails.length;
    expect((await w.call('POST', '/v1/auth/email/start', { body: { email: 'known@victim.example' } })).status).toBe(202);
    const token = decodeURIComponent(/https:\/\/app\.cvecatcher\.example\/sign-in\/email\?token=([A-Za-z0-9_.~%-]+)/.exec(w.external.emails[n]!.text)![1]!);
    expect((await w.call('POST', '/v1/auth/email/verify', { body: { token } })).setCookie('__Host-vc_session')).toBeTruthy();
    nextWindow();
    const known = await w.call('POST', '/v1/auth/email/start', { body: { email: 'known@victim.example' } });
    const unknown = await w.call('POST', '/v1/auth/email/start', { body: { email: 'nobody-here@victim.example' } });
    expect(known.status).toBe(unknown.status);
    expect(Object.keys(known.json).sort()).toEqual(Object.keys(unknown.json).sort());
    expect(known.json.expiresAt).toBe(unknown.json.expiresAt);
    expect(known.text.length).toBe(unknown.text.length);
  });

  it('invalid input is refused before anything is sent, and the body size is capped', async () => {
    nextWindow();
    const sent = w.external.emails.length;
    expect((await w.call('POST', '/v1/auth/email/start', { body: { email: '' } })).status).toBe(400);
    expect((await w.call('POST', '/v1/auth/email/start', { body: { email: ['a@b.example'] } })).status).toBe(400);
    expect((await w.call('POST', '/v1/auth/email/start', { raw: '{"email":"a@b.example"}', headers: { 'content-type': 'text/plain' } })).status).toBe(415);
    const big = await w.call('POST', '/v1/auth/email/start', { body: { email: 'a@b.example', pad: 'x'.repeat(8000) } });
    expect(big.status).toBe(413);
    expect(w.external.emails.length).toBe(sent);
  });
});

describe('brute force of sign-in tokens', () => {
  it('magic-link verification is limited to 30 tries a minute per client; guessed tokens never sign in', async () => {
    nextWindow();
    const limit = AUTH_RATE_LIMITS['email-verify'].limit;
    let sessions = 0;
    for (let i = 0; i < limit; i++) {
      const r = await w.call('POST', '/v1/auth/email/verify', { body: { token: `ml_${i.toString(16).padStart(32, '0')}` } });
      expect(r.status).toBe(302);
      if (r.setCookie('__Host-vc_session')) sessions++;
    }
    expect(sessions).toBe(0);
    const r = await w.call('POST', '/v1/auth/email/verify', { body: { token: 'ml_guess' } });
    expect(r.status).toBe(429);
    // The GET redirect shares the bucket (it spends nothing, but scanning old links is still damped).
    expect((await w.call('GET', '/v1/auth/email/verify?token=ml_guess')).status).toBe(429);
  });

  it('OAuth start and callback are limited to 30 a minute per client', async () => {
    nextWindow();
    for (let i = 0; i < AUTH_RATE_LIMITS.start.limit; i++) expect((await w.call('GET', '/v1/auth/github/start')).status).toBe(302);
    expect((await w.call('GET', '/v1/auth/github/start')).status).toBe(429);
    for (let i = 0; i < AUTH_RATE_LIMITS.callback.limit; i++) {
      const r = await w.call('GET', `/v1/auth/github/callback?code=guess${i}&state=guess`);
      expect(r.setCookie('__Host-vc_session')).toBeUndefined();
    }
    expect((await w.call('GET', '/v1/auth/github/callback?code=x&state=y')).status).toBe(429);
  });

  it('refresh is limited to 60 a minute per client', async () => {
    nextWindow();
    for (let i = 0; i < AUTH_RATE_LIMITS.refresh.limit; i++) {
      expect((await w.call('POST', '/v1/auth/refresh', { cookie: `__Host-vc_session=a.b.c~sid${i}.guess` })).status).toBe(401);
    }
    expect((await w.call('POST', '/v1/auth/refresh', { cookie: '__Host-vc_session=a.b.c~sid.guess' })).status).toBe(429);
  });
});

describe('client key behind a proxy (VC_TRUST_PROXY=1)', () => {
  const req = (xff: string | undefined, remote = '10.0.0.5') => ({ headers: xff === undefined ? {} : { 'x-forwarded-for': xff }, socket: { remoteAddress: remote } }) as unknown as IncomingMessage;

  it('uses the entry the ingress appended (the last), so client-sent entries cannot pick the bucket', () => {
    const real = clientKey(req('203.0.113.9'), true);
    expect(clientKey(req('1.1.1.1, 203.0.113.9'), true)).toBe(real);
    expect(clientKey(req('evil, 8.8.8.8, 203.0.113.9'), true)).toBe(real);
    expect(clientKey(req('203.0.113.10'), true)).not.toBe(real);
    // IPv6: one /64 is one client, however the address is written.
    const v6 = clientKey(req('2001:db8:1:2::1'), true);
    expect(clientKey(req('2001:db8:1:2:ffff:1:2:3'), true)).toBe(v6);
    expect(clientKey(req('2001:0db8:0001:0002::9'), true)).toBe(v6);
    expect(clientKey(req('2001:db8:1:3::1'), true)).not.toBe(v6);
  });

  it('ignores X-Forwarded-For entirely when the proxy is not trusted, and never stores the raw address', () => {
    expect(clientKey(req('203.0.113.9'), false)).toBe(clientKey(req(undefined), false));
    expect(clientKey(req(undefined), false)).toMatch(/^[0-9a-f]{32}$/);
    expect(clientKey(req(undefined), false)).not.toContain('10.0.0.5');
  });
});
