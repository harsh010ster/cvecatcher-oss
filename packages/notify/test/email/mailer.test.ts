import { describe, expect, it } from 'vitest';
import { FakeAccountsStore } from '@cvecatcher/contracts/fakes';
import {
  accountsRecipientResolver, addressHash, createMailer, EmailConfigError, EmailProviderError, EmailRecipientError, EmailRejectedError,
  EmailTemplateDataError, isPermanentEmailError, recipientKey, SUPPRESSED_UNDELIVERABLE, SUPPRESSED_UNSUBSCRIBED, UnsubscribeTokens,
  InMemoryDeliverabilityStore, InMemoryEmailConsent, InMemoryEmailIdempotencyStore, InMemoryUnsubscribeStore, NO_EMAIL_CONSENT, requiresEmailConsent,
  SUPPRESSED_NO_CONSENT, EMAIL_TEMPLATES,
} from '../../src/email/index.js';
import { fixedClock, RecordingLogger } from '@cvecatcher/contracts/fakes';
import { SAMPLE_DATA } from './fixtures.js';
import { CapturingHttp, CapturingTransport, config, mailerWorld, message, NOW, recipients, SECRET, USER_EMAIL } from './helpers.js';

describe('EmailMailer', () => {
  it('renders and delivers through the transport', async () => {
    const w = mailerWorld();
    const r = await w.mailer.send(message());
    expect(r).toEqual({ messageId: 'pm-1' });
    const [out] = w.transport.sent;
    expect(out!.to).toBe(USER_EMAIL);
    expect(out!.from).toEqual({ address: 'alerts@mail.cvecatcher.example', name: 'cvecatcher' });
    expect(out!.subject).toBe('Your sign-in link for cvecatcher');
    expect(out!.headers).toEqual({ 'Auto-Submitted': 'auto-generated' });
    expect(out!.messageIdHeader).toMatch(/^<[0-9a-f]{32}@mail\.cvecatcher\.example>$/);
  });

  it('sends once per idempotency key', async () => {
    const w = mailerWorld();
    const a = await w.mailer.send(message());
    const b = await w.mailer.send(message());
    const c = await w.mailer.send(message({ data: { url: 'https://app.cvecatcher.example/other', expiresInMinutes: 5 } }));
    expect(w.transport.sent).toHaveLength(1);
    expect(a).toEqual(b);
    expect(c).toEqual(a);
    await w.mailer.send(message({ idempotencyKey: 'magic-link:req-2' }));
    expect(w.transport.sent).toHaveLength(2);
  });

  it('does not record the key when delivery fails, so the retry sends', async () => {
    const w = mailerWorld();
    w.transport.failWith = new EmailProviderError('postmark', 503, 'http_503');
    await expect(w.mailer.send(message())).rejects.toBeInstanceOf(EmailProviderError);
    expect(w.idempotency.entries.size).toBe(0);
    w.transport.failWith = null;
    await w.mailer.send(message());
    expect(w.transport.sent).toHaveLength(1);
  });

  it('adds one-click unsubscribe headers with a valid signed token to notification email', async () => {
    const w = mailerWorld();
    await w.mailer.send(message({ template: 'finding-alert', data: SAMPLE_DATA['finding-alert'], idempotencyKey: 'fa-1' }));
    const out = w.transport.sent[0]!;
    expect(out.headers['List-Unsubscribe-Post']).toBe('List-Unsubscribe=One-Click');
    const m = /^<(https:\/\/app\.cvecatcher\.example\/email\/unsubscribe\?token=([^>]+))>$/.exec(out.headers['List-Unsubscribe']!);
    expect(m).not.toBeNull();
    expect(out.html).toContain(m![1]!.replace(/&/g, '&amp;'));
    const v = new UnsubscribeTokens([SECRET]).verify(decodeURIComponent(m![2]!), Date.parse(NOW) / 1000);
    expect(v).toEqual({ ok: true, payload: expect.objectContaining({ recipient: 'user:u-dana', category: 'finding-alert' }) });
  });

  it('skips unsubscribed recipients for that category only, and never for account email', async () => {
    const w = mailerWorld();
    await w.unsubscribes.unsubscribe(recipientKey({ userId: 'u-dana' }), 'weekly-digest', NOW);
    const digest = await w.mailer.send(message({ template: 'weekly-digest', data: SAMPLE_DATA['weekly-digest'], idempotencyKey: 'wd-1' }));
    expect(digest).toEqual({ messageId: SUPPRESSED_UNSUBSCRIBED });
    await w.mailer.send(message({ template: 'finding-alert', data: SAMPLE_DATA['finding-alert'], idempotencyKey: 'fa-1' }));
    await w.unsubscribes.unsubscribe(recipientKey({ userId: 'u-dana' }), 'all', NOW);
    expect(await w.mailer.send(message({ template: 'fix-released', data: SAMPLE_DATA['fix-released'], idempotencyKey: 'fr-1' }))).toEqual({ messageId: SUPPRESSED_UNSUBSCRIBED });
    await w.mailer.send(message({ template: 'deletion-scheduled', data: SAMPLE_DATA['deletion-scheduled'], idempotencyKey: 'ds-1' }));
    expect(w.transport.sent.map((s) => s.template)).toEqual(['finding-alert', 'deletion-scheduled']);
  });

  it('opt-in, default off: a person who did not opt in gets no optional e-mail, and still every mandatory one', async () => {
    const w = mailerWorld({ consent: new InMemoryEmailConsent() });
    const optional = ['finding-alert', 'weekly-digest', 'fix-released', 'scan-done', 'fix-available'] as const;
    for (const t of optional) {
      expect(await w.mailer.send(message({ template: t, data: SAMPLE_DATA[t], idempotencyKey: `o-${t}` }))).toEqual({ messageId: SUPPRESSED_NO_CONSENT });
    }
    expect(w.transport.sent).toEqual([]);
    const mandatory = ['magic-link', 'deletion-scheduled', 'deletion-completed', 'source-data-expiring'] as const;
    for (const t of mandatory) await w.mailer.send(message({ template: t, data: SAMPLE_DATA[t], idempotencyKey: `m-${t}` }));
    await w.mailer.send(message({ to: { email: 'new@customer.example' }, template: 'invite', data: SAMPLE_DATA.invite, idempotencyKey: 'inv-1' }));
    expect(w.transport.sent.map((m) => m.template)).toEqual([...mandatory, 'invite']);
    const receipt = w.transport.sent.find((m) => m.template === 'deletion-completed')!;
    expect(receipt.text).toContain('Receipt number: rcpt_1');
    expect(receipt.headers['List-Unsubscribe']).toBeUndefined();
  });

  it('sends optional e-mail once the person opted in; never to a bare address; nobody when consent is not wired', async () => {
    const w = mailerWorld({ consent: new InMemoryEmailConsent(['u-dana']) });
    await w.mailer.send(message({ template: 'weekly-digest', data: SAMPLE_DATA['weekly-digest'], idempotencyKey: 'wd-1' }));
    expect(await w.mailer.send(message({ to: { email: 'x@customer.example' }, template: 'finding-alert', data: SAMPLE_DATA['finding-alert'], idempotencyKey: 'fa-x' })))
      .toEqual({ messageId: SUPPRESSED_NO_CONSENT });
    expect(w.transport.sent.map((m) => m.template)).toEqual(['weekly-digest']);
    const bare = mailerWorld({ consent: NO_EMAIL_CONSENT });
    expect(await bare.mailer.send(message({ template: 'finding-alert', data: SAMPLE_DATA['finding-alert'], idempotencyKey: 'fa-1' }))).toEqual({ messageId: SUPPRESSED_NO_CONSENT });
  });

  it('every template is either optional (needs the opt-in, has an unsubscribe link) or mandatory', () => {
    const optional = EMAIL_TEMPLATES.filter(requiresEmailConsent).sort();
    expect(optional).toEqual(['finding-alert', 'fix-available', 'fix-released', 'scan-done', 'weekly-digest']);
  });

  it('skips undeliverable addresses', async () => {
    const w = mailerWorld();
    await w.deliverability.markUndeliverable(addressHash(USER_EMAIL.toUpperCase()), 'hard-bounce', NOW);
    expect(await w.mailer.send(message())).toEqual({ messageId: SUPPRESSED_UNDELIVERABLE });
    expect(w.transport.sent).toHaveLength(0);
  });

  it('marks the address undeliverable when the provider says the recipient is inactive', async () => {
    const w = mailerWorld();
    w.transport.failWith = new EmailRejectedError('postmark', 422, 'postmark_406');
    await expect(w.mailer.send(message())).rejects.toBeInstanceOf(EmailRejectedError);
    expect(await w.deliverability.isUndeliverable(addressHash(USER_EMAIL))).toBe(true);
  });

  it('accepts a raw address (invites) and rejects unknown users and bad addresses', async () => {
    const w = mailerWorld();
    await w.mailer.send(message({ to: { email: 'new.person@example.org' }, template: 'invite', data: SAMPLE_DATA.invite, idempotencyKey: 'inv-1' }));
    expect(w.transport.sent[0]!.to).toBe('new.person@example.org');
    await expect(w.mailer.send(message({ to: { userId: 'u-nobody' }, idempotencyKey: 'x1' }))).rejects.toBeInstanceOf(EmailRecipientError);
    await expect(w.mailer.send(message({ to: { email: 'a@b.example\r\nBcc: c@d.example' }, idempotencyKey: 'x2' }))).rejects.toBeInstanceOf(EmailRecipientError);
    await expect(w.mailer.send(message({ data: {}, idempotencyKey: 'x3' }))).rejects.toBeInstanceOf(EmailTemplateDataError);
    expect(isPermanentEmailError(new EmailRecipientError('x'))).toBe(true);
    expect(isPermanentEmailError(new EmailProviderError('ses', 503, 'x'))).toBe(false);
  });

  it('never logs addresses, subjects, bodies or links', async () => {
    const w = mailerWorld();
    await w.mailer.send(message({ template: 'finding-alert', data: SAMPLE_DATA['finding-alert'], idempotencyKey: 'fa-1' }));
    await w.mailer.send(message({ template: 'finding-alert', data: SAMPLE_DATA['finding-alert'], idempotencyKey: 'fa-1' }));
    w.transport.failWith = new EmailRejectedError('postmark', 422, 'postmark_406');
    await w.mailer.send(message({ to: { email: 'eve@example.org' }, idempotencyKey: 'x' })).catch(() => undefined);
    const logged = JSON.stringify(w.logger.lines);
    expect(w.logger.lines.length).toBeGreaterThan(2);
    for (const secret of [USER_EMAIL, 'eve@example.org', 'log4j', 'CVE-2026-1234', 'unsubscribe?token', 'magic?token', 'Exploited', '@']) expect(logged).not.toContain(secret);
  });

  it('resolves users through the accounts store', async () => {
    const accounts = new FakeAccountsStore();
    const { user } = await accounts.signIn({ provider: 'google', subject: 'g-1', email: 'sam@example.org', emailVerified: true, displayName: 'Sam' }, NOW);
    const r = accountsRecipientResolver(accounts);
    expect(await r.addressOf(user.id)).toBe('sam@example.org');
    expect(await r.addressOf('missing')).toBeNull();
  });

  it('chooses the transport from config and checks it', () => {
    const deps = {
      http: new CapturingHttp({}), clock: fixedClock(NOW), logger: new RecordingLogger(), recipients: recipients(),
      idempotency: new InMemoryEmailIdempotencyStore(), deliverability: new InMemoryDeliverabilityStore(), unsubscribes: new InMemoryUnsubscribeStore(),
    };
    expect(createMailer(config({ provider: 'postmark', serverToken: 't' }), deps).key).toBe('postmark');
    expect(createMailer(config({ provider: 'resend', apiKey: 'k' }), deps).key).toBe('resend');
    expect(createMailer(config({ provider: 'ses', region: 'eu-west-1', accessKeyId: 'a', secretAccessKey: 's' }), deps).key).toBe('ses');
    expect(createMailer(config({ provider: 'smtp', host: 'h', port: 587, secure: false }), deps).key).toBe('smtp');
    expect(() => createMailer(config({ provider: 'postmark', serverToken: '' }), deps)).toThrow(EmailConfigError);
    expect(() => createMailer({ ...config(), from: { address: 'not-an-address', name: 'x' } }, deps)).toThrow(EmailConfigError);
    expect(() => createMailer({ ...config(), appBaseUrl: 'http://app.example' }, deps)).toThrow(/https/);
    expect(() => createMailer({ ...config(), unsubscribe: { secrets: ['short'] } }, deps)).toThrow(EmailConfigError);
    const t = new CapturingTransport('resend');
    expect(() => mailerWorldWithMismatch(t)).toThrow(EmailConfigError);
  });
});

function mailerWorldWithMismatch(transport: CapturingTransport) {
  const w = mailerWorld();
  return new (w.mailer.constructor as new (d: unknown) => unknown)({
    config: config(), transport, recipients: recipients(), idempotency: w.idempotency, deliverability: w.deliverability, unsubscribes: w.unsubscribes, clock: w.clock, logger: w.logger,
  });
}
