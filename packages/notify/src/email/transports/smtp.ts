/**
 * A small SMTP submission client (RFC 5321 + STARTTLS RFC 3207 + AUTH PLAIN/LOGIN RFC 4954) over node:net / node:tls.
 * One connection per message: simple, and fine for our volume (alerts and a weekly digest).
 * The conversation is never logged: it contains addresses and the message.
 */
import { connect as netConnect, type Socket } from 'node:net';
import { connect as tlsConnect, type TLSSocket } from 'node:tls';
import type { Clock } from '@cvecatcher/contracts';
import type { SmtpConfig } from '../config.js';
import { EmailConfigError, EmailProviderError, EmailRejectedError } from '../errors.js';
import { buildMime, type EmailTransport, type OutgoingEmail } from '../mime.js';

/** A line-oriented connection. `startTls` upgrades in place. */
export interface SmtpSocket {
  readonly secure: boolean;
  readLine(): Promise<string>;
  write(data: string): Promise<void>;
  startTls(servername: string): Promise<void>;
  close(): void;
}

export type SmtpConnector = (opts: { host: string; port: number; secure: boolean; timeoutMs: number }) => Promise<SmtpSocket>;

export interface SmtpReply {
  code: number;
  lines: string[];
}

/** SMTP replies that mean "this mailbox does not exist / cannot receive", so the address is marked undeliverable. */
export function isSmtpMailboxError(reply: SmtpReply): boolean {
  if (reply.code !== 550 && reply.code !== 551 && reply.code !== 553) return false;
  const first = reply.lines[0] ?? '';
  const enhanced = /^5\.(\d+)\.(\d+)/.exec(first);
  return enhanced ? enhanced[1] === '1' : true;
}

function smtpCode(stage: string, reply: SmtpReply): string {
  const enhanced = /^(\d\.\d+\.\d+)/.exec(reply.lines[0] ?? '')?.[1];
  return enhanced ? `${stage}_${reply.code}_${enhanced}` : `${stage}_${reply.code}`;
}

/** Error thrown for a 5xx reply; carries the reply code and whether it is a dead mailbox. */
export class SmtpRejectedError extends EmailRejectedError {
  constructor(readonly stage: string, readonly reply: SmtpReply) {
    super('smtp', reply.code, smtpCode(stage, reply));
    this.name = 'EmailRejectedError';
  }
  get mailboxUnavailable(): boolean {
    return this.stage === 'rcpt' && isSmtpMailboxError(this.reply);
  }
}

export class SmtpTransport implements EmailTransport {
  readonly key = 'smtp' as const;
  constructor(
    private readonly cfg: SmtpConfig,
    private readonly clock: Clock,
    private readonly connector: SmtpConnector = nodeSmtpConnector,
    private readonly timeoutMs = 30_000,
  ) {}

  async deliver(msg: OutgoingEmail): Promise<{ messageId: string }> {
    let sock: SmtpSocket;
    try {
      sock = await this.connector({ host: this.cfg.host, port: this.cfg.port, secure: this.cfg.secure, timeoutMs: this.timeoutMs });
    } catch {
      throw new EmailProviderError('smtp', null, 'connect_failed');
    }
    try {
      await this.session(sock, msg);
      return { messageId: msg.messageIdHeader.slice(1, -1) };
    } catch (err) {
      if (err instanceof EmailRejectedError || err instanceof EmailProviderError || err instanceof EmailConfigError) throw err;
      throw new EmailProviderError('smtp', null, 'connection_error');
    } finally {
      sock.close();
    }
  }

  private async session(sock: SmtpSocket, msg: OutgoingEmail): Promise<void> {
    const helo = this.cfg.heloName ?? msg.from.address.slice(msg.from.address.lastIndexOf('@') + 1);
    await expect(sock, 'greeting', [220]);
    let ext = await ehlo(sock, helo);
    if (!sock.secure) {
      if (ext.has('STARTTLS')) {
        await command(sock, 'starttls', 'STARTTLS', [220]);
        await sock.startTls(this.cfg.host);
        ext = await ehlo(sock, helo);
      } else if (this.cfg.requireTls !== false) {
        throw new EmailConfigError('smtp server offers no STARTTLS and requireTls is on');
      }
    }
    if (this.cfg.username !== undefined && this.cfg.password !== undefined) {
      const mechs = (ext.get('AUTH') ?? '').toUpperCase().split(/\s+/);
      if (mechs.includes('PLAIN')) {
        await command(sock, 'auth', `AUTH PLAIN ${Buffer.from(`\0${this.cfg.username}\0${this.cfg.password}`, 'utf8').toString('base64')}`, [235]);
      } else if (mechs.includes('LOGIN')) {
        await command(sock, 'auth', 'AUTH LOGIN', [334]);
        await command(sock, 'auth', Buffer.from(this.cfg.username, 'utf8').toString('base64'), [334]);
        await command(sock, 'auth', Buffer.from(this.cfg.password, 'utf8').toString('base64'), [235]);
      } else {
        throw new EmailConfigError('smtp server offers neither AUTH PLAIN nor AUTH LOGIN');
      }
    }
    await command(sock, 'mail', `MAIL FROM:<${msg.from.address}>`, [250]);
    await command(sock, 'rcpt', `RCPT TO:<${msg.to}>`, [250, 251]);
    await command(sock, 'data', 'DATA', [354]);
    const mime = buildMime(msg, this.clock.now());
    // Dot-stuffing (RFC 5321 4.5.2), then the terminating "."
    await sock.write(smtpDataPayload(mime));
    await expect(sock, 'data_end', [250]);
    try {
      await command(sock, 'quit', 'QUIT', [221]);
    } catch {
      // The message is accepted; a failed QUIT does not matter.
    }
  }
}

/** DATA payload: dot-stuffing (RFC 5321 4.5.2) and the terminating "." line. */
export function smtpDataPayload(message: string): string {
  const stuffed = message.replace(/\r\n\./g, '\r\n..').replace(/^\./, '..');
  return `${stuffed}${stuffed.endsWith('\r\n') ? '' : '\r\n'}.\r\n`;
}

export async function readReply(sock: SmtpSocket): Promise<SmtpReply> {
  const lines: string[] = [];
  for (;;) {
    const line = await sock.readLine();
    const m = /^(\d{3})([ -])(.*)$/.exec(line);
    if (!m) throw new EmailProviderError('smtp', null, 'protocol_error');
    lines.push(m[3]!);
    if (m[2] === ' ') return { code: Number(m[1]), lines };
  }
}

async function expect(sock: SmtpSocket, stage: string, ok: number[]): Promise<SmtpReply> {
  const reply = await readReply(sock);
  if (ok.includes(reply.code)) return reply;
  if (reply.code >= 500) throw new SmtpRejectedError(stage, reply);
  if (stage === 'auth' && reply.code === 535) throw new EmailConfigError('smtp authentication failed');
  throw new EmailProviderError('smtp', reply.code, `${stage}_${reply.code}`);
}

async function command(sock: SmtpSocket, stage: string, line: string, ok: number[]): Promise<SmtpReply> {
  if (/[\r\n]/.test(line)) throw new EmailConfigError('smtp command contains a line break');
  await sock.write(`${line}\r\n`);
  if (stage === 'auth') {
    const reply = await readReply(sock);
    if (ok.includes(reply.code)) return reply;
    if (reply.code === 535 || reply.code === 534 || reply.code === 538) throw new EmailConfigError('smtp authentication failed');
    if (reply.code >= 500) throw new SmtpRejectedError(stage, reply);
    throw new EmailProviderError('smtp', reply.code, `${stage}_${reply.code}`);
  }
  return expect(sock, stage, ok);
}

async function ehlo(sock: SmtpSocket, name: string): Promise<Map<string, string>> {
  const reply = await command(sock, 'ehlo', `EHLO ${name}`, [250]);
  const ext = new Map<string, string>();
  for (const l of reply.lines.slice(1)) {
    const [k, ...rest] = l.trim().split(/[\s=]+/);
    if (k) ext.set(k.toUpperCase(), rest.join(' '));
  }
  return ext;
}

/** Node implementation over node:net / node:tls. */
export const nodeSmtpConnector: SmtpConnector = ({ host, port, secure, timeoutMs }) =>
  new Promise((resolve, reject) => {
    const raw: Socket | TLSSocket = secure ? tlsConnect({ host, port, servername: host }) : netConnect({ host, port });
    const onError = (e: Error) => reject(e);
    raw.once('error', onError);
    raw.setTimeout(timeoutMs, () => raw.destroy(new Error('timeout')));
    raw.once(secure ? 'secureConnect' : 'connect', () => {
      raw.off('error', onError);
      resolve(new NodeSmtpSocket(raw, secure, timeoutMs));
    });
  });

class NodeSmtpSocket implements SmtpSocket {
  private buf = '';
  private waiters: { resolve(l: string): void; reject(e: Error): void }[] = [];
  private failed: Error | null = null;
  secure: boolean;

  constructor(private sock: Socket | TLSSocket, secure: boolean, private readonly timeoutMs: number) {
    this.secure = secure;
    this.attach(sock);
  }

  private attach(sock: Socket | TLSSocket) {
    sock.setEncoding('utf8');
    sock.on('data', (chunk: string) => {
      this.buf += chunk;
      this.drain();
    });
    const fail = (e: Error) => {
      this.failed = e;
      for (const w of this.waiters.splice(0)) w.reject(e);
    };
    sock.on('error', fail);
    sock.on('close', () => fail(new Error('closed')));
  }

  private drain() {
    let i: number;
    while (this.waiters.length && (i = this.buf.indexOf('\n')) >= 0) {
      const line = this.buf.slice(0, i).replace(/\r$/, '');
      this.buf = this.buf.slice(i + 1);
      this.waiters.shift()!.resolve(line);
    }
  }

  readLine(): Promise<string> {
    return new Promise((resolve, reject) => {
      if (this.failed && this.buf.indexOf('\n') < 0) return reject(this.failed);
      this.waiters.push({ resolve, reject });
      this.drain();
    });
  }

  write(data: string): Promise<void> {
    return new Promise((resolve, reject) => this.sock.write(data, 'utf8', (e) => (e ? reject(e) : resolve())));
  }

  startTls(servername: string): Promise<void> {
    return new Promise((resolve, reject) => {
      const plain = this.sock;
      plain.removeAllListeners('data');
      plain.removeAllListeners('error');
      plain.removeAllListeners('close');
      this.buf = '';
      const tls = tlsConnect({ socket: plain as Socket, servername });
      tls.setTimeout(this.timeoutMs, () => tls.destroy(new Error('timeout')));
      tls.once('error', reject);
      tls.once('secureConnect', () => {
        tls.off('error', reject);
        this.sock = tls;
        this.secure = true;
        this.failed = null;
        this.attach(tls);
        resolve();
      });
    });
  }

  close() {
    this.sock.destroy();
  }
}
