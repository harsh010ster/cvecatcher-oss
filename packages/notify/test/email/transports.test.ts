import { createServer, type AddressInfo } from 'node:net';
import { afterEach, describe, expect, it } from 'vitest';
import { fixedClock } from '@cvecatcher/contracts/fakes';
import {
  buildMime, EmailConfigError, EmailProviderError, EmailRejectedError, isPostmarkUndeliverable, messageIdFor, nodeSmtpConnector, PostmarkTransport,
  ResendTransport, SesTransport, signV4, SmtpRejectedError, SmtpTransport, smtpDataPayload, type OutgoingEmail, type SmtpConfig,
} from '../../src/email/index.js';
import { CapturingHttp, NOW } from './helpers.js';

const out = (over: Partial<OutgoingEmail> = {}): OutgoingEmail => ({
  from: { address: 'alerts@mail.cvecatcher.example', name: 'cvecatcher' },
  to: 'dana@customer.example',
  subject: 'Weekly digest: 3 open',
  html: '<p>Hello</p>',
  text: 'Hello\n.\nA line that starts with a dot above',
  headers: { 'List-Unsubscribe': '<https://app.cvecatcher.example/email/unsubscribe?token=t>', 'List-Unsubscribe-Post': 'List-Unsubscribe=One-Click' },
  messageIdHeader: messageIdFor('wd-1', 'alerts@mail.cvecatcher.example'),
  idempotencyKey: 'wd-1',
  template: 'weekly-digest',
  ...over,
});

describe('PostmarkTransport', () => {
  const PM = 'https://api.postmarkapp.com/email';

  it('posts the documented request shape and returns MessageID', async () => {
    const http = new CapturingHttp({ [`POST ${PM}`]: { body: { To: 'dana@customer.example', SubmittedAt: '2026-11-29T12:00:00Z', MessageID: 'b7bc2f4a-e38e-4336-af7d-e6c392c2f817', ErrorCode: 0, Message: 'OK' } } });
    const r = await new PostmarkTransport({ provider: 'postmark', serverToken: 'pm-token', messageStream: 'notifications' }, http).deliver(out());
    expect(r).toEqual({ messageId: 'b7bc2f4a-e38e-4336-af7d-e6c392c2f817' });
    const call = http.calls[0]!;
    expect(call.headers).toEqual({ accept: 'application/json', 'content-type': 'application/json', 'x-postmark-server-token': 'pm-token' });
    expect(JSON.parse(call.body)).toEqual({
      From: '"cvecatcher" <alerts@mail.cvecatcher.example>', To: 'dana@customer.example', Subject: 'Weekly digest: 3 open',
      HtmlBody: '<p>Hello</p>', TextBody: out().text, Tag: 'weekly-digest', MessageStream: 'notifications', TrackOpens: false, TrackLinks: 'None',
      Headers: [
        { Name: 'List-Unsubscribe', Value: '<https://app.cvecatcher.example/email/unsubscribe?token=t>' },
        { Name: 'List-Unsubscribe-Post', Value: 'List-Unsubscribe=One-Click' },
      ],
      Metadata: { idempotency_key: 'wd-1' },
    });
  });

  it('maps errors: 422 inactive recipient is permanent and undeliverable, 429/500 retry, 401 permanent', async () => {
    const t = (status: number, body: object, headers: Record<string, string> = {}) =>
      new PostmarkTransport({ provider: 'postmark', serverToken: 'x' }, new CapturingHttp({ [`POST ${PM}`]: { status, body, headers } })).deliver(out());
    const inactive = await t(422, { ErrorCode: 406, Message: "You tried to send to recipient(s) that have been marked as inactive. Found inactive addresses: dana@customer.example." }).catch((e) => e);
    expect(inactive).toBeInstanceOf(EmailRejectedError);
    expect(isPostmarkUndeliverable(inactive)).toBe(true);
    expect((inactive as Error).message).not.toContain('dana@');
    const invalidFrom = await t(422, { ErrorCode: 400, Message: 'Sender signature not defined' }).catch((e) => e);
    expect(isPostmarkUndeliverable(invalidFrom)).toBe(false);
    const limited = await t(429, { ErrorCode: 429, Message: 'Rate limit' }, { 'Retry-After': '30' }).catch((e) => e);
    expect(limited).toBeInstanceOf(EmailProviderError);
    expect((limited as EmailProviderError).retryAfterSeconds).toBe(30);
    await expect(t(500, { ErrorCode: 500, Message: 'oops' })).rejects.toBeInstanceOf(EmailProviderError);
    await expect(t(401, { ErrorCode: 10, Message: 'Bad or missing API token' })).rejects.toBeInstanceOf(EmailRejectedError);
  });

  it('turns network failures into a retryable error without the request', async () => {
    const http = { request: async () => { throw new Error('connect ECONNREFUSED dana@customer.example'); } };
    const err = await new PostmarkTransport({ provider: 'postmark', serverToken: 'x' }, http).deliver(out()).catch((e) => e);
    expect(err).toBeInstanceOf(EmailProviderError);
    expect((err as Error).message).toBe('postmark send failed: network_error');
  });
});

describe('ResendTransport', () => {
  const RS = 'https://api.resend.com/emails';

  it('posts the documented request shape with an Idempotency-Key', async () => {
    const http = new CapturingHttp({ [`POST ${RS}`]: { body: { id: '49a3999c-0ce1-4ea6-ab68-afcd6dc2e794' } } });
    const r = await new ResendTransport({ provider: 'resend', apiKey: 're_123' }, http).deliver(out());
    expect(r).toEqual({ messageId: '49a3999c-0ce1-4ea6-ab68-afcd6dc2e794' });
    const call = http.calls[0]!;
    expect(call.headers).toEqual({ authorization: 'Bearer re_123', 'content-type': 'application/json', 'idempotency-key': 'wd-1' });
    expect(JSON.parse(call.body)).toEqual({
      from: '"cvecatcher" <alerts@mail.cvecatcher.example>', to: ['dana@customer.example'], subject: 'Weekly digest: 3 open',
      html: '<p>Hello</p>', text: out().text, headers: out().headers, tags: [{ name: 'template', value: 'weekly-digest' }],
    });
  });

  it('maps errors', async () => {
    const t = (status: number, body: object) => new ResendTransport({ provider: 'resend', apiKey: 'k' }, new CapturingHttp({ [`POST ${RS}`]: { status, body } })).deliver(out());
    await expect(t(422, { statusCode: 422, name: 'validation_error', message: 'Invalid `to` field.' })).rejects.toThrow(new EmailRejectedError('resend', 422, 'validation_error'));
    await expect(t(429, { statusCode: 429, name: 'rate_limit_exceeded', message: 'Too many requests' })).rejects.toBeInstanceOf(EmailProviderError);
    await expect(t(409, { statusCode: 409, name: 'concurrent_idempotent_requests', message: '...' })).rejects.toBeInstanceOf(EmailProviderError);
    await expect(t(409, { statusCode: 409, name: 'invalid_idempotent_request', message: '...' })).rejects.toBeInstanceOf(EmailRejectedError);
    await expect(t(200, { nope: true })).rejects.toBeInstanceOf(EmailProviderError);
  });
});

describe('SigV4', () => {
  it('matches the AWS test suite vector get-vanilla', () => {
    const h = signV4({
      method: 'GET', url: 'https://example.amazonaws.com/', headers: {}, body: '', region: 'us-east-1', service: 'service',
      credentials: { accessKeyId: 'AKIDEXAMPLE', secretAccessKey: 'wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY' }, date: new Date('2015-08-30T12:36:00Z'),
    });
    expect(h['authorization']).toBe(
      'AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/service/aws4_request, SignedHeaders=host;x-amz-date, Signature=5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31',
    );
  });
});

describe('SesTransport', () => {
  const SES = 'https://email.eu-west-1.amazonaws.com/v2/email/outbound-emails';
  const cfg = { provider: 'ses' as const, region: 'eu-west-1', accessKeyId: 'AKIDEXAMPLE', secretAccessKey: 'wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY', configurationSet: 'vc-feedback' };

  it('sends raw MIME through SendEmail v2, signed', async () => {
    const http = new CapturingHttp({ [`POST ${SES}`]: { body: { MessageId: '0102018c-ses-message-id' } } });
    const r = await new SesTransport(cfg, http, fixedClock(NOW)).deliver(out());
    expect(r).toEqual({ messageId: '0102018c-ses-message-id' });
    const call = http.calls[0]!;
    expect(call.headers['x-amz-date']).toBe('20261129T120000Z');
    expect(call.headers['authorization']).toMatch(/^AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE\/20261129\/eu-west-1\/ses\/aws4_request, SignedHeaders=content-type;host;x-amz-date, Signature=[0-9a-f]{64}$/);
    const body = JSON.parse(call.body);
    expect(body).toMatchObject({ FromEmailAddress: 'alerts@mail.cvecatcher.example', Destination: { ToAddresses: ['dana@customer.example'] }, ConfigurationSetName: 'vc-feedback' });
    const mime = Buffer.from(body.Content.Raw.Data, 'base64').toString('utf8');
    expect(mime).toBe(buildMime(out(), new Date(NOW)));
    expect(mime).toContain('\r\nList-Unsubscribe-Post: List-Unsubscribe=One-Click\r\n');
  });

  it('maps SES error types', async () => {
    const t = (status: number, type: string) => new SesTransport(cfg, new CapturingHttp({ [`POST ${SES}`]: { status, body: { message: 'x' }, headers: { 'x-amzn-ErrorType': `${type}:http://internal.amazon.com/coral/com.amazonaws.sesv2/` } } }), fixedClock(NOW)).deliver(out());
    await expect(t(400, 'MessageRejected')).rejects.toThrow(new EmailRejectedError('ses', 400, 'MessageRejected'));
    await expect(t(429, 'TooManyRequestsException')).rejects.toBeInstanceOf(EmailProviderError);
    await expect(t(400, 'LimitExceededException')).rejects.toBeInstanceOf(EmailProviderError);
    await expect(t(503, 'ServiceUnavailable')).rejects.toBeInstanceOf(EmailProviderError);
    await expect(t(403, 'SignatureDoesNotMatch')).rejects.toBeInstanceOf(EmailRejectedError);
  });
});

describe('MIME', () => {
  it('builds a deterministic multipart/alternative message with base64 bodies', () => {
    const m = buildMime(out({ subject: 'Prüfung: Sicherheitslücke', from: { address: 'a@b.example', name: 'Ünïcode "q"' } }), new Date(NOW));
    expect(m).toBe(buildMime(out({ subject: 'Prüfung: Sicherheitslücke', from: { address: 'a@b.example', name: 'Ünïcode "q"' } }), new Date(NOW)));
    expect(m).toMatch(/^From: =\?UTF-8\?B\?[A-Za-z0-9+/=]+\?= <a@b\.example>\r\n/);
    expect(m).toContain('Subject: =?UTF-8?B?');
    expect(m).toContain('Date: Sun, 29 Nov 2026 12:00:00 +0000');
    expect(m).toContain(`Message-ID: ${out().messageIdHeader}`);
    expect(m).toMatch(/Content-Type: multipart\/alternative; boundary="vc-[0-9a-f]{24}"/);
    expect(m.split('\r\n').every((l) => l.length <= 998)).toBe(true);
    expect(m).not.toMatch(/[^\r]\n/);
  });

  it('refuses header injection', () => {
    expect(() => buildMime(out({ to: 'a@b.example\r\nBcc: x@y.example' }), new Date(NOW))).toThrow(/invalid header/);
    expect(() => buildMime(out({ headers: { 'X-Bad': 'a\r\nBcc: x@y.example' } }), new Date(NOW))).toThrow(/invalid header/);
  });
});

describe('SmtpTransport (scripted server)', async () => {
  const { scriptedSmtp } = await import('./helpers.js');
  const cfg: SmtpConfig = { provider: 'smtp', host: 'smtp.test', port: 587, secure: false, username: 'mailer', password: 'pw' };

  it('runs EHLO, STARTTLS, EHLO, AUTH PLAIN, MAIL, RCPT, DATA (dot-stuffed), QUIT', async () => {
    const s = scriptedSmtp({});
    const r = await new SmtpTransport(cfg, fixedClock(NOW), s.connector).deliver(out());
    expect(r.messageId).toBe(out().messageIdHeader.slice(1, -1));
    const cmds = s.written.filter((w) => !w.includes('\r\n.\r\n') && w.length < 200).map((w) => w.trim());
    expect(cmds).toEqual([
      'EHLO mail.cvecatcher.example', 'STARTTLS', 'EHLO mail.cvecatcher.example',
      `AUTH PLAIN ${Buffer.from('\0mailer\0pw').toString('base64')}`,
      'MAIL FROM:<alerts@mail.cvecatcher.example>', 'RCPT TO:<dana@customer.example>', 'DATA', 'QUIT',
    ]);
    expect(s.events).toEqual(['connect smtp.test:587 secure=false', 'starttls', 'close']);
    expect(s.data()).toBe(`${buildMime(out(), new Date(NOW))}.\r\n`);
  });

  it('dot-stuffs lines that start with a dot', () => {
    expect(smtpDataPayload('.first\r\nok\r\n.\r\n..two\r\n')).toBe('..first\r\nok\r\n..\r\n...two\r\n.\r\n');
    expect(smtpDataPayload('no newline')).toBe('no newline\r\n.\r\n');
  });

  it('uses AUTH LOGIN when PLAIN is not offered, and implicit TLS on 465', async () => {
    const login = scriptedLogin();
    await new SmtpTransport({ ...cfg, secure: true, port: 465 }, fixedClock(NOW), login.connector).deliver(out());
    expect(login.commands).toEqual(['EHLO mail.cvecatcher.example', 'AUTH LOGIN', Buffer.from('mailer').toString('base64'), Buffer.from('pw').toString('base64'), 'MAIL FROM:<alerts@mail.cvecatcher.example>', 'RCPT TO:<dana@customer.example>', 'DATA', 'QUIT']);
  });

  it('refuses to send without TLS unless requireTls is off', async () => {
    const s = scriptedSmtp({ ehlo: ['AUTH PLAIN'] });
    await expect(new SmtpTransport(cfg, fixedClock(NOW), s.connector).deliver(out())).rejects.toBeInstanceOf(EmailConfigError);
    const s2 = scriptedSmtp({ ehlo: ['SIZE 1000'] });
    const { username: _u, password: _p, ...noAuth } = cfg;
    await expect(new SmtpTransport({ ...noAuth, requireTls: false }, fixedClock(NOW), s2.connector).deliver(out())).resolves.toBeTruthy();
  });

  it('maps replies: 550 5.1.1 on RCPT is a dead mailbox, 451 retries, 535 is a config error', async () => {
    const dead = await new SmtpTransport(cfg, fixedClock(NOW), scriptedSmtp({ replies: { RCPT: '550 5.1.1 user unknown' } }).connector).deliver(out()).catch((e) => e);
    expect(dead).toBeInstanceOf(SmtpRejectedError);
    expect((dead as SmtpRejectedError).mailboxUnavailable).toBe(true);
    expect((dead as SmtpRejectedError).code).toBe('rcpt_550_5.1.1');
    const policy = await new SmtpTransport(cfg, fixedClock(NOW), scriptedSmtp({ replies: { RCPT: '550 5.7.1 relaying denied' } }).connector).deliver(out()).catch((e) => e);
    expect((policy as SmtpRejectedError).mailboxUnavailable).toBe(false);
    await expect(new SmtpTransport(cfg, fixedClock(NOW), scriptedSmtp({ replies: { MAIL: '451 4.3.0 try later' } }).connector).deliver(out())).rejects.toBeInstanceOf(EmailProviderError);
    await expect(new SmtpTransport(cfg, fixedClock(NOW), scriptedSmtp({ replies: { AUTH: '535 5.7.8 bad credentials' } }).connector).deliver(out())).rejects.toBeInstanceOf(EmailConfigError);
    await expect(new SmtpTransport(cfg, fixedClock(NOW), scriptedSmtp({ replies: { '.': '554 5.6.0 message rejected' } }).connector).deliver(out())).rejects.toBeInstanceOf(EmailRejectedError);
    const failing = async () => { throw new Error('ECONNREFUSED'); };
    await expect(new SmtpTransport(cfg, fixedClock(NOW), failing).deliver(out())).rejects.toThrow('smtp send failed: connect_failed');
  });
});

function scriptedLogin() {
  const commands: string[] = [];
  const queue = ['220 ready'];
  let data = false;
  let step = 0;
  return {
    commands,
    connector: async () => ({
      secure: true,
      async readLine() { return queue.shift()!; },
      async write(chunk: string) {
        if (data) {
          if (chunk.endsWith('\r\n.\r\n')) { data = false; queue.push('250 queued'); }
          return;
        }
        const line = chunk.trim();
        commands.push(line);
        if (line.startsWith('EHLO')) queue.push('250-smtp.test', '250 AUTH LOGIN');
        else if (line === 'AUTH LOGIN') { step = 1; queue.push('334 VXNlcm5hbWU6'); }
        else if (step === 1) { step = 2; queue.push('334 UGFzc3dvcmQ6'); }
        else if (step === 2) { step = 0; queue.push('235 ok'); }
        else if (line.startsWith('MAIL') || line.startsWith('RCPT')) queue.push('250 ok');
        else if (line === 'DATA') { data = true; queue.push('354 go'); }
        else if (line === 'QUIT') queue.push('221 bye');
      },
      async startTls() {},
      close() {},
    }),
  };
}

describe('nodeSmtpConnector (loopback server)', () => {
  let close: (() => void) | null = null;
  afterEach(() => close?.());

  it('delivers over a real socket to a local SMTP server', async () => {
    const received: string[] = [];
    const server = createServer((sock) => {
      sock.setEncoding('utf8');
      let buf = '';
      let inData = false;
      sock.write('220 local ESMTP\r\n');
      sock.on('data', (chunk: string) => {
        buf += chunk;
        let i: number;
        while ((i = buf.indexOf('\r\n')) >= 0) {
          const line = buf.slice(0, i);
          buf = buf.slice(i + 2);
          if (inData) {
            if (line === '.') { inData = false; sock.write('250 queued\r\n'); } else received.push(line);
            continue;
          }
          if (line.startsWith('EHLO')) sock.write('250-local\r\n250 SIZE 10000000\r\n');
          else if (line.startsWith('MAIL') || line.startsWith('RCPT')) sock.write('250 ok\r\n');
          else if (line === 'DATA') { inData = true; sock.write('354 go\r\n'); }
          else if (line === 'QUIT') { sock.write('221 bye\r\n'); sock.end(); }
        }
      });
    });
    await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
    close = () => server.close();
    const port = (server.address() as AddressInfo).port;
    const t = new SmtpTransport({ provider: 'smtp', host: '127.0.0.1', port, secure: false, requireTls: false }, fixedClock(NOW), nodeSmtpConnector, 5_000);
    const r = await t.deliver(out());
    expect(r.messageId).toMatch(/@mail\.cvecatcher\.example$/);
    expect(received.join('\r\n')).toBe(buildMime(out(), new Date(NOW)).replace(/\r\n$/, '').replace(/\r\n\./g, '\r\n..'));
  });
});
