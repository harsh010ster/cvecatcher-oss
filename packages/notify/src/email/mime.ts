/**
 * The provider-neutral outgoing message and its RFC 5322 / MIME encoding (used by SMTP and SES raw sends).
 */
import { createHash } from 'node:crypto';
import type { EmailTemplateKey } from '@cvecatcher/contracts';
import type { EmailProviderKey } from './config.js';

export interface OutgoingEmail {
  from: { address: string; name: string };
  to: string;
  replyTo?: string;
  subject: string;
  html: string;
  text: string;
  /** Extra headers (List-Unsubscribe, List-Unsubscribe-Post, ...). Values are single-line. */
  headers: Record<string, string>;
  /** Our deterministic Message-ID ("<hash@from-domain>"), derived from the idempotency key. */
  messageIdHeader: string;
  idempotencyKey: string;
  /** Product mail: its template. `outreach`: a queued outreach e-mail sent by the platform admin (apps/api, own SMTP). */
  template: EmailTemplateKey | 'outreach';
}

/** One provider. Implementations throw EmailProviderError (retryable) or EmailRejectedError (permanent). */
export interface EmailTransport {
  readonly key: EmailProviderKey;
  deliver(msg: OutgoingEmail): Promise<{ messageId: string }>;
}

export function messageIdFor(idempotencyKey: string, fromAddress: string): string {
  const domain = fromAddress.slice(fromAddress.lastIndexOf('@') + 1);
  return `<${createHash('sha256').update(idempotencyKey, 'utf8').digest('hex').slice(0, 32)}@${domain}>`;
}

/** RFC 2047 encoded-word for non-ASCII header text; ASCII passes through. */
export function encodeHeaderText(s: string): string {
  if (/^[\x20-\x7e]*$/.test(s)) return s;
  // Split into chunks so each encoded word stays under 75 characters.
  const words: string[] = [];
  let chunk = '';
  for (const ch of s) {
    if (Buffer.byteLength(chunk + ch, 'utf8') > 45) {
      words.push(chunk);
      chunk = '';
    }
    chunk += ch;
  }
  if (chunk) words.push(chunk);
  return words.map((w) => `=?UTF-8?B?${Buffer.from(w, 'utf8').toString('base64')}?=`).join('\r\n ');
}

export function formatMailbox(m: { address: string; name: string }): string {
  if (!m.name) return m.address;
  const name = /^[\x20-\x7e]*$/.test(m.name) ? `"${m.name.replace(/[\\"]/g, '\\$&')}"` : encodeHeaderText(m.name);
  return `${name} <${m.address}>`;
}

function base64Lines(s: string): string {
  return (Buffer.from(s, 'utf8').toString('base64').match(/.{1,76}/g) ?? []).join('\r\n');
}

function assertSingleLine(name: string, value: string): void {
  if (/[\r\n]/.test(value) || /[^\x21-\x39\x3b-\x7e]/.test(name)) throw new Error(`invalid header ${JSON.stringify(name)}`);
}

/** Builds the full message (CRLF line endings, multipart/alternative, base64 bodies). Deterministic for a given date. */
export function buildMime(msg: OutgoingEmail, date: Date): string {
  const boundary = `vc-${createHash('sha256').update(`b|${msg.idempotencyKey}`).digest('hex').slice(0, 24)}`;
  const headers: [string, string][] = [
    ['From', formatMailbox(msg.from)],
    ['To', msg.to],
    ...(msg.replyTo ? [['Reply-To', msg.replyTo] as [string, string]] : []),
    ['Subject', encodeHeaderText(msg.subject)],
    ['Date', date.toUTCString().replace('GMT', '+0000')],
    ['Message-ID', msg.messageIdHeader],
    ['MIME-Version', '1.0'],
    ...Object.entries(msg.headers),
    ['Content-Type', `multipart/alternative; boundary="${boundary}"`],
  ];
  for (const [k, v] of headers) if (k !== 'Subject') assertSingleLine(k, v);
  return [
    ...headers.map(([k, v]) => `${k}: ${v}`),
    '',
    `--${boundary}`,
    'Content-Type: text/plain; charset=utf-8',
    'Content-Transfer-Encoding: base64',
    '',
    base64Lines(msg.text),
    `--${boundary}`,
    'Content-Type: text/html; charset=utf-8',
    'Content-Transfer-Encoding: base64',
    '',
    base64Lines(msg.html),
    `--${boundary}--`,
    '',
  ].join('\r\n');
}
