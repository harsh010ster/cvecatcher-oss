import type { Clock, EmailMessage, HttpClient, Mailer } from '@cvecatcher/contracts';
import { fixedClock, RecordingLogger } from '@cvecatcher/contracts/fakes';
import { RecordedHttpClient } from '@cvecatcher/platform-core';
import {
  EmailMailer, InMemoryDeliverabilityStore, InMemoryEmailIdempotencyStore, InMemoryUnsubscribeStore,
  type EmailConfig, type EmailConsent, type EmailProviderConfig, type EmailTransport, type OutgoingEmail, type RecipientResolver, type SmtpConnector, type SmtpSocket,
} from '../../src/email/index.js';

export const NOW = '2026-11-29T12:00:00.000Z';
export const SECRET = 'unsubscribe-secret-0123456789abcdef-test';
export const USER_EMAIL = 'dana@customer.example';

export function config(provider: EmailProviderConfig = { provider: 'postmark', serverToken: 'pm-server-token-test' }): EmailConfig {
  return {
    provider,
    from: { address: 'alerts@mail.cvecatcher.example', name: 'cvecatcher' },
    sender: { companyName: 'Cvecatcher Ltd', postalAddress: '1 Example Street, 10115 Berlin, Germany' },
    appBaseUrl: 'https://app.cvecatcher.example',
    unsubscribe: { secrets: [SECRET] },
  };
}

export function providerFor(key: EmailTransport['key']): EmailProviderConfig {
  switch (key) {
    case 'postmark': return { provider: 'postmark', serverToken: 'pm-server-token-test' };
    case 'resend': return { provider: 'resend', apiKey: 're_test_key' };
    case 'ses': return { provider: 'ses', region: 'eu-west-1', accessKeyId: 'AKIDEXAMPLE', secretAccessKey: 'wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY' };
    case 'smtp': return { provider: 'smtp', host: 'smtp.test', port: 587, secure: false, username: 'mailer', password: 'smtp-password-test' };
  }
}

export const recipients = (map: Record<string, string> = { 'u-dana': USER_EMAIL, 'u-eli': 'eli@customer.example' }): RecipientResolver => ({
  async addressOf(id) { return map[id] ?? null; },
});

export class CapturingTransport implements EmailTransport {
  readonly sent: OutgoingEmail[] = [];
  failWith: Error | null = null;
  constructor(readonly key: EmailTransport['key'] = 'postmark') {}
  async deliver(msg: OutgoingEmail) {
    if (this.failWith) throw this.failWith;
    this.sent.push(msg);
    return { messageId: `pm-${this.sent.length}` };
  }
}

/** Opt-in for every user id (most mailer tests are about something else); pass `consent` to test the opt-in. */
export const EVERYONE_OPTED_IN: EmailConsent = { hasOptedIn: async () => true };

export function mailerWorld(opts: { transport?: CapturingTransport; clock?: Clock & { set(iso: string): void }; consent?: EmailConsent } = {}) {
  const transport = opts.transport ?? new CapturingTransport();
  const clock = opts.clock ?? fixedClock(NOW);
  const logger = new RecordingLogger();
  const idempotency = new InMemoryEmailIdempotencyStore();
  const deliverability = new InMemoryDeliverabilityStore();
  const unsubscribes = new InMemoryUnsubscribeStore();
  const mailer = new EmailMailer({
    config: config(providerFor(transport.key)),
    transport, recipients: recipients(), idempotency, deliverability, unsubscribes, clock, logger, consent: opts.consent ?? EVERYONE_OPTED_IN,
  });
  return { mailer, transport, clock, logger, idempotency, deliverability, unsubscribes };
}

/** HttpClient that records every request (method, url, headers, body) and answers from recordings. */
export class CapturingHttp implements HttpClient {
  readonly inner: RecordedHttpClient;
  readonly calls: { method: string; url: string; headers: Record<string, string>; body: string }[] = [];
  constructor(recordings: ConstructorParameters<typeof RecordedHttpClient>[0]) {
    this.inner = new RecordedHttpClient(recordings);
  }
  async request(req: Parameters<HttpClient['request']>[0]) {
    const body = typeof req.body === 'string' ? req.body : new TextDecoder().decode(req.body ?? new Uint8Array());
    this.calls.push({ method: req.method, url: req.url, headers: req.headers ?? {}, body });
    return this.inner.request(req);
  }
}

/** Scripted SMTP server: answers each client line from `replies`, records what the client wrote. */
export function scriptedSmtp(script: { greeting?: string; ehlo?: string[]; ehloAfterTls?: string[]; replies?: Partial<Record<string, string>> }) {
  const written: string[] = [];
  const events: string[] = [];
  let tls = false;
  const queue: string[] = [script.greeting ?? '220 smtp.test ESMTP ready'];
  const reply = (line: string): string[] => {
    const verb = line.split(/[ :]/)[0]!.toUpperCase();
    const custom = script.replies?.[verb];
    if (custom) return custom.split('\n');
    switch (verb) {
      case 'EHLO': {
        const ext = tls ? (script.ehloAfterTls ?? ['AUTH PLAIN LOGIN']) : (script.ehlo ?? ['STARTTLS', 'AUTH PLAIN LOGIN']);
        return ['250-smtp.test', ...ext.map((e, i) => `250${i === ext.length - 1 ? ' ' : '-'}${e}`)];
      }
      case 'STARTTLS': return ['220 go ahead'];
      case 'AUTH': return ['235 2.7.0 ok'];
      case 'MAIL': return ['250 2.1.0 ok'];
      case 'RCPT': return ['250 2.1.5 ok'];
      case 'DATA': return ['354 end with .'];
      case 'QUIT': return ['221 bye'];
      default: return ['500 unknown'];
    }
  };
  let inData = false;
  let data = '';
  const socket: SmtpSocket = {
    get secure() { return tls; },
    async readLine() {
      const l = queue.shift();
      if (l === undefined) throw new Error('scripted smtp: client read with nothing queued');
      return l;
    },
    async write(chunk: string) {
      written.push(chunk);
      if (inData) {
        data += chunk;
        if (data.endsWith('\r\n.\r\n')) {
          inData = false;
          queue.push(...(script.replies?.['.'] ?? '250 2.0.0 queued as ABC123').split('\n'));
        }
        return;
      }
      const line = chunk.replace(/\r\n$/, '');
      const r = reply(line);
      queue.push(...r);
      if (line.toUpperCase() === 'DATA' && r[0]!.startsWith('354')) inData = true;
    },
    async startTls() { tls = true; events.push('starttls'); },
    close() { events.push('close'); },
  };
  const connector: SmtpConnector = async (o) => {
    events.push(`connect ${o.host}:${o.port} secure=${o.secure}`);
    if (o.secure) tls = true;
    return socket;
  };
  return { connector, written, events, data: () => data };
}

export const message = (over: Partial<EmailMessage> = {}): EmailMessage => ({
  to: { userId: 'u-dana' },
  template: 'magic-link',
  data: { url: 'https://app.cvecatcher.example/auth/magic?token=abc', expiresInMinutes: 15 },
  idempotencyKey: 'magic-link:req-1',
  ...over,
});

/** A Mailer that records sends (and can fail some), for notifier tests. */
export class ScriptedMailer implements Mailer {
  readonly key = 'fake' as const;
  readonly sent: EmailMessage[] = [];
  readonly failFor = new Map<string, Error>();
  async send(m: EmailMessage) {
    const userId = 'userId' in m.to ? m.to.userId : '';
    const err = this.failFor.get(userId);
    if (err) throw err;
    if (!this.sent.some((s) => s.idempotencyKey === m.idempotencyKey)) this.sent.push(m);
    return { messageId: `m-${this.sent.length}` };
  }
}
