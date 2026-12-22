import { createHmac } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { fixedClock, RecordingLogger } from '@cvecatcher/contracts/fakes';
import {
  addressHash, createEmailEndpoints, InMemoryDeliverabilityStore, InMemoryUnsubscribeStore, parsePostmarkEvents, parseResendEvents,
  parseSesNotification, SnsVerifier, UnsubscribeTokens, verifySvixSignature, type EmailHttpRequest,
} from '../../src/email/index.js';
import { CapturingHttp, NOW, SECRET } from './helpers.js';

const CERT_URL = 'https://sns.eu-west-1.amazonaws.com/SimpleNotificationService-test.pem';
const TOPIC = 'arn:aws:sns:eu-west-1:123456789012:ses-feedback';
const cert = readFileSync(new URL('./fixtures/sns-test-cert.pem', import.meta.url), 'utf8');
const sns = JSON.parse(readFileSync(new URL('./fixtures/sns-messages.json', import.meta.url), 'utf8')) as Record<string, Record<string, string>>;
const RESEND_SECRET = `whsec_${Buffer.from('resend-webhook-secret-test-0123').toString('base64')}`;
const nowS = Date.parse(NOW) / 1000;

const req = (over: Partial<EmailHttpRequest> = {}): EmailHttpRequest => ({ method: 'POST', query: new URLSearchParams(), headers: {}, body: '', ...over });

function world() {
  const deliverability = new InMemoryDeliverabilityStore();
  const unsubscribes = new InMemoryUnsubscribeStore();
  const tokens = new UnsubscribeTokens([SECRET]);
  const http = new CapturingHttp({
    [`GET ${CERT_URL}`]: { body: cert },
    [`GET ${sns['subscriptionV2']!['SubscribeURL']}`]: { body: '<ConfirmSubscriptionResponse/>' },
  });
  const logger = new RecordingLogger();
  const endpoints = createEmailEndpoints({
    tokens, unsubscribes, deliverability, clock: fixedClock(NOW), logger,
    postmark: { webhookBasicAuth: 'pm-hook:s3cret' },
    resend: { webhookSecret: RESEND_SECRET },
    ses: { snsTopicArns: [TOPIC], http },
  });
  return { deliverability, unsubscribes, tokens, http, logger, endpoints };
}

function svix(body: string, ts = nowS, id = 'msg_2abc') {
  const key = Buffer.from(RESEND_SECRET.slice(6), 'base64');
  const sig = createHmac('sha256', key).update(`${id}.${ts}.${body}`).digest('base64');
  return { 'svix-id': id, 'svix-timestamp': String(ts), 'svix-signature': `v1,bm9wZQ== v1,${sig}` };
}

describe('unsubscribe endpoint', () => {
  it('GET shows a confirmation page and changes nothing; POST unsubscribes (one-click)', async () => {
    const w = world();
    const token = w.tokens.sign('user:u-dana', 'weekly-digest', nowS);
    const query = new URLSearchParams({ token });
    const get = await w.endpoints.unsubscribe(req({ method: 'GET', query }));
    expect(get.status).toBe(200);
    expect(get.body).toContain('Unsubscribe from the weekly digest?');
    expect(get.body).toContain('method="post"');
    // Vault look, dark only, styled by one inline <style> element so the page needs nothing beyond style-src 'unsafe-inline'.
    expect(get.body).toContain('<meta name="color-scheme" content="dark">');
    expect(get.body).toContain('background:#e3c36f;color:#0a1210;');
    expect(get.body).toContain('button:focus-visible{outline:3px solid #e3c36f;');
    expect(get.body).not.toMatch(/ style="|<link|<script|src=|url\(|@import/i);
    expect(w.unsubscribes.entries.size).toBe(0);
    const post = await w.endpoints.unsubscribe(req({ query, body: 'List-Unsubscribe=One-Click', headers: { 'content-type': 'application/x-www-form-urlencoded' } }));
    expect(post.status).toBe(200);
    expect(post.body).toContain('You are unsubscribed');
    expect(await w.unsubscribes.isUnsubscribed('user:u-dana', 'weekly-digest')).toBe(true);
    expect(await w.unsubscribes.isUnsubscribed('user:u-dana', 'finding-alert')).toBe(false);
  });

  it('rejects bad and expired tokens with 400', async () => {
    const w = world();
    const bad = await w.endpoints.unsubscribe(req({ query: new URLSearchParams({ token: 'nope' }) }));
    expect(bad.status).toBe(400);
    const expired = new UnsubscribeTokens([SECRET], 60).sign('user:u-dana', 'all', nowS - 61);
    const r = await w.endpoints.unsubscribe(req({ query: new URLSearchParams({ token: expired }) }));
    expect(r.status).toBe(400);
    expect(r.body).toContain('It has expired.');
    expect(w.unsubscribes.entries.size).toBe(0);
    expect((await w.endpoints.unsubscribe(req({ method: 'PUT', query: new URLSearchParams({ token: w.tokens.sign('user:x', 'all', nowS) }) }))).status).toBe(405);
  });
});

describe('Postmark webhook', () => {
  const auth = { authorization: `Basic ${Buffer.from('pm-hook:s3cret').toString('base64')}` };
  const hard = JSON.stringify({ RecordType: 'Bounce', Type: 'HardBounce', TypeCode: 1, Email: 'Gone@Example.org', MessageID: 'x' });

  it('marks hard bounces and spam complaints, ignores soft bounces', async () => {
    const w = world();
    expect(await w.endpoints.webhook('postmark', req({ headers: auth, body: hard }))).toMatchObject({ status: 200 });
    await w.endpoints.webhook('postmark', req({ headers: auth, body: JSON.stringify({ RecordType: 'SpamComplaint', Email: 'angry@example.org' }) }));
    await w.endpoints.webhook('postmark', req({ headers: auth, body: JSON.stringify({ RecordType: 'Bounce', Type: 'SoftBounce', Email: 'full@example.org' }) }));
    expect(await w.deliverability.isUndeliverable(addressHash('gone@example.org'))).toBe(true);
    expect(w.deliverability.entries.get(addressHash('angry@example.org'))?.reason).toBe('complaint');
    expect(await w.deliverability.isUndeliverable(addressHash('full@example.org'))).toBe(false);
    expect(JSON.stringify(w.logger.lines)).not.toContain('@');
  });

  it('requires the configured Basic credentials', async () => {
    const w = world();
    expect((await w.endpoints.webhook('postmark', req({ body: hard }))).status).toBe(401);
    expect((await w.endpoints.webhook('postmark', req({ headers: { authorization: 'Basic d3Jvbmc6d3Jvbmc=' }, body: hard }))).status).toBe(401);
    expect(w.deliverability.entries.size).toBe(0);
    expect(parsePostmarkEvents('not json')).toEqual([]);
  });
});

describe('Resend webhook', () => {
  const bounced = JSON.stringify({ type: 'email.bounced', created_at: NOW, data: { email_id: 'e1', to: ['gone@example.org'], bounce: { type: 'Permanent' } } });

  it('verifies the Svix signature and marks bounces and complaints', async () => {
    const w = world();
    expect((await w.endpoints.webhook('resend', req({ headers: svix(bounced), body: bounced }))).status).toBe(200);
    const complained = JSON.stringify({ type: 'email.complained', data: { to: ['angry@example.org'] } });
    await w.endpoints.webhook('resend', req({ headers: svix(complained), body: complained }));
    expect(w.deliverability.entries.size).toBe(2);
    expect(parseResendEvents(JSON.stringify({ type: 'email.bounced', data: { to: ['x@y.example'], bounce: { type: 'Transient' } } }))).toEqual([]);
    expect(parseResendEvents(JSON.stringify({ type: 'email.delivered', data: { to: ['x@y.example'] } }))).toEqual([]);
  });

  it('rejects bad signatures and stale timestamps', async () => {
    const w = world();
    expect((await w.endpoints.webhook('resend', req({ headers: svix(bounced), body: bounced.replace('gone', 'other') }))).status).toBe(401);
    expect((await w.endpoints.webhook('resend', req({ headers: svix(bounced, nowS - 301), body: bounced }))).status).toBe(401);
    expect(verifySvixSignature(RESEND_SECRET, { ...svix(bounced), 'svix-signature': 'v2,abc' }, bounced, nowS)).toBe(false);
    expect(w.deliverability.entries.size).toBe(0);
  });
});

describe('SES webhook (SNS)', () => {
  it('verifies SignatureVersion 1 and 2 against the fetched certificate', async () => {
    const v = new SnsVerifier(new CapturingHttp({ [`GET ${CERT_URL}`]: { body: cert } }));
    expect(await v.verify(JSON.stringify(sns['bounceV1']))).not.toBeNull();
    expect(await v.verify(JSON.stringify(sns['complaintV2']))).not.toBeNull();
    expect(await v.verify(JSON.stringify(sns['subscriptionV2']))).not.toBeNull();
  });

  it('rejects tampered messages and certificates from other hosts', async () => {
    const http = new CapturingHttp({ [`GET ${CERT_URL}`]: { body: cert }, ['GET https://evil.example/cert.pem']: { body: cert } });
    const v = new SnsVerifier(http);
    expect(await v.verify(JSON.stringify({ ...sns['bounceV1'], Message: sns['bounceV1']!['Message']!.replace('gone', 'someone') }))).toBeNull();
    expect(await v.verify(JSON.stringify({ ...sns['bounceV1'], SigningCertURL: 'https://evil.example/cert.pem' }))).toBeNull();
    expect(await v.verify(JSON.stringify({ ...sns['bounceV1'], SigningCertURL: 'http://sns.eu-west-1.amazonaws.com/x.pem' }))).toBeNull();
    expect(await v.verify(JSON.stringify({ ...sns['bounceV1'], SignatureVersion: '3' }))).toBeNull();
    expect(http.calls.map((c) => c.url)).toEqual([CERT_URL]);
  });

  it('marks permanent bounces and complaints from allowed topics, confirms subscriptions', async () => {
    const w = world();
    expect((await w.endpoints.webhook('ses', req({ body: JSON.stringify(sns['bounceV1']) }))).body).toBe('{"ok":true,"marked":1}');
    await w.endpoints.webhook('ses', req({ body: JSON.stringify(sns['complaintV2']) }));
    await w.endpoints.webhook('ses', req({ body: JSON.stringify(sns['softBounceV2']) }));
    expect([...w.deliverability.entries.keys()].sort()).toEqual([addressHash('gone@example.org'), addressHash('angry@example.org')].sort());
    expect((await w.endpoints.webhook('ses', req({ body: JSON.stringify(sns['otherTopicV2']) }))).status).toBe(403);
    const sub = await w.endpoints.webhook('ses', req({ body: JSON.stringify(sns['subscriptionV2']) }));
    expect(sub.status).toBe(200);
    expect(w.http.calls.map((c) => c.url)).toContain(sns['subscriptionV2']!['SubscribeURL']);
    expect((await w.endpoints.webhook('ses', req({ body: '{}' }))).status).toBe(401);
  });

  it('parses SES event publishing too (eventType)', () => {
    expect(parseSesNotification(JSON.stringify({ eventType: 'Bounce', bounce: { bounceType: 'Permanent', bouncedRecipients: [{ emailAddress: 'a@b.example' }] } }))).toEqual([{ address: 'a@b.example', reason: 'hard-bounce' }]);
    expect(parseSesNotification('nope')).toEqual([]);
  });

  it('answers 404 for providers without settings and 405 for GET', async () => {
    const endpoints = createEmailEndpoints({
      tokens: new UnsubscribeTokens([SECRET]), unsubscribes: new InMemoryUnsubscribeStore(), deliverability: new InMemoryDeliverabilityStore(),
      clock: fixedClock(NOW), logger: new RecordingLogger(),
    });
    for (const p of ['postmark', 'resend', 'ses'] as const) expect((await endpoints.webhook(p, req())).status).toBe(404);
    expect((await endpoints.webhook('ses', req({ method: 'GET' }))).status).toBe(405);
  });
});
