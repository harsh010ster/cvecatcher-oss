/**
 * Postmark (https://postmarkapp.com/developer/api/email-api): POST /email with X-Postmark-Server-Token.
 * Postmark has no idempotency header; the Mailer's idempotency store covers retries.
 */
import type { HttpClient } from '@cvecatcher/contracts';
import type { PostmarkConfig } from '../config.js';
import { EmailProviderError, EmailRejectedError } from '../errors.js';
import { formatMailbox, type EmailTransport, type OutgoingEmail } from '../mime.js';
import { parseJson, send, statusError } from './http-util.js';

export const POSTMARK_API_BASE_URL = 'https://api.postmarkapp.com';

/** Postmark ErrorCodes meaning the recipient address is dead (406: inactive recipient, 300: invalid address). */
export const POSTMARK_UNDELIVERABLE_CODES: readonly number[] = [300, 406];

export class PostmarkTransport implements EmailTransport {
  readonly key = 'postmark' as const;
  private readonly baseUrl: string;
  constructor(private readonly cfg: PostmarkConfig, private readonly http: HttpClient, private readonly timeoutMs = 10_000) {
    this.baseUrl = (cfg.baseUrl ?? POSTMARK_API_BASE_URL).replace(/\/+$/, '');
  }

  async deliver(msg: OutgoingEmail): Promise<{ messageId: string }> {
    const body = {
      From: formatMailbox(msg.from),
      To: msg.to,
      ...(msg.replyTo ? { ReplyTo: msg.replyTo } : {}),
      Subject: msg.subject,
      HtmlBody: msg.html,
      TextBody: msg.text,
      Tag: msg.template,
      MessageStream: this.cfg.messageStream ?? 'outbound',
      TrackOpens: false,
      TrackLinks: 'None',
      Headers: Object.entries(msg.headers).map(([Name, Value]) => ({ Name, Value })),
      Metadata: { idempotency_key: msg.idempotencyKey },
    };
    const resp = await send('postmark', this.http, {
      method: 'POST',
      url: `${this.baseUrl}/email`,
      headers: { accept: 'application/json', 'content-type': 'application/json', 'x-postmark-server-token': this.cfg.serverToken },
      body: JSON.stringify(body),
      timeoutMs: this.timeoutMs,
    });
    const json = parseJson(resp);
    const errorCode = typeof json?.['ErrorCode'] === 'number' ? (json['ErrorCode'] as number) : null;
    if (resp.status === 200 && errorCode === 0 && typeof json?.['MessageID'] === 'string') return { messageId: json['MessageID'] as string };
    if (resp.status === 200) throw new EmailProviderError('postmark', 200, 'unexpected_response');
    // 422 carries a Postmark ErrorCode; 401 = bad token; 429 / 5xx retry.
    if (resp.status === 422 && errorCode !== null) throw new EmailRejectedError('postmark', 422, `postmark_${errorCode}`);
    throw statusError('postmark', resp, errorCode !== null ? `postmark_${errorCode}` : `http_${resp.status}`);
  }
}

export function isPostmarkUndeliverable(err: unknown): boolean {
  return err instanceof EmailRejectedError && err.provider === 'postmark' && POSTMARK_UNDELIVERABLE_CODES.some((c) => err.code === `postmark_${c}`);
}
