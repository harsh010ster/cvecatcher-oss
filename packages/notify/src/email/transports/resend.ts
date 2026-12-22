/**
 * Resend (https://resend.com/docs/api-reference/emails/send-email): POST /emails with a Bearer key.
 * Resend honours an Idempotency-Key header for 24 hours, so a retry racing the store still sends once.
 */
import type { HttpClient } from '@cvecatcher/contracts';
import type { ResendConfig } from '../config.js';
import { EmailProviderError } from '../errors.js';
import { formatMailbox, type EmailTransport, type OutgoingEmail } from '../mime.js';
import { parseJson, send, statusError } from './http-util.js';

export const RESEND_API_BASE_URL = 'https://api.resend.com';

export class ResendTransport implements EmailTransport {
  readonly key = 'resend' as const;
  private readonly baseUrl: string;
  constructor(private readonly cfg: ResendConfig, private readonly http: HttpClient, private readonly timeoutMs = 10_000) {
    this.baseUrl = (cfg.baseUrl ?? RESEND_API_BASE_URL).replace(/\/+$/, '');
  }

  async deliver(msg: OutgoingEmail): Promise<{ messageId: string }> {
    const body = {
      from: formatMailbox(msg.from),
      to: [msg.to],
      ...(msg.replyTo ? { reply_to: msg.replyTo } : {}),
      subject: msg.subject,
      html: msg.html,
      text: msg.text,
      headers: msg.headers,
      tags: [{ name: 'template', value: msg.template.replace(/[^A-Za-z0-9_-]/g, '_') }],
    };
    const resp = await send('resend', this.http, {
      method: 'POST',
      url: `${this.baseUrl}/emails`,
      headers: {
        authorization: `Bearer ${this.cfg.apiKey}`,
        'content-type': 'application/json',
        // Resend limits the key to 256 characters.
        'idempotency-key': msg.idempotencyKey.length <= 256 ? msg.idempotencyKey : msg.messageIdHeader,
      },
      body: JSON.stringify(body),
      timeoutMs: this.timeoutMs,
    });
    const json = parseJson(resp);
    if (resp.status >= 200 && resp.status < 300) {
      if (typeof json?.['id'] === 'string') return { messageId: json['id'] as string };
      throw new EmailProviderError('resend', resp.status, 'unexpected_response');
    }
    const name = typeof json?.['name'] === 'string' ? (json['name'] as string).replace(/[^a-z0-9_]/gi, '') : `http_${resp.status}`;
    // 409 concurrent_idempotent_requests: the first attempt is still in flight; retry later.
    if (resp.status === 409 && name === 'concurrent_idempotent_requests') throw new EmailProviderError('resend', 409, name, 1);
    throw statusError('resend', resp, name);
  }
}
