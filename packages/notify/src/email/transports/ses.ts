/**
 * Amazon SES v2 SendEmail with raw MIME content (so List-Unsubscribe and our Message-ID headers go through as-is),
 * signed with SigV4. https://docs.aws.amazon.com/ses/latest/APIReference-V2/API_SendEmail.html
 */
import type { Clock, HttpClient } from '@cvecatcher/contracts';
import type { SesConfig } from '../config.js';
import { EmailProviderError, EmailRejectedError } from '../errors.js';
import { buildMime, type EmailTransport, type OutgoingEmail } from '../mime.js';
import { headerValue, parseJson, send, statusError } from './http-util.js';
import { signV4 } from './sigv4.js';

/** SES error types that a retry may fix (throttling, transient service errors). */
const SES_RETRYABLE = new Set(['TooManyRequestsException', 'LimitExceededException', 'InternalFailure', 'ServiceUnavailable', 'ThrottlingException']);

export class SesTransport implements EmailTransport {
  readonly key = 'ses' as const;
  private readonly url: string;
  constructor(private readonly cfg: SesConfig, private readonly http: HttpClient, private readonly clock: Clock, private readonly timeoutMs = 10_000) {
    this.url = `${(cfg.endpoint ?? `https://email.${cfg.region}.amazonaws.com`).replace(/\/+$/, '')}/v2/email/outbound-emails`;
  }

  async deliver(msg: OutgoingEmail): Promise<{ messageId: string }> {
    const now = this.clock.now();
    const payload = JSON.stringify({
      FromEmailAddress: msg.from.address,
      Destination: { ToAddresses: [msg.to] },
      Content: { Raw: { Data: Buffer.from(buildMime(msg, now), 'utf8').toString('base64') } },
      ...(this.cfg.configurationSet ? { ConfigurationSetName: this.cfg.configurationSet } : {}),
      EmailTags: [{ Name: 'template', Value: msg.template.replace(/[^A-Za-z0-9_-]/g, '_') }],
    });
    const headers = signV4({
      method: 'POST', url: this.url, headers: { 'content-type': 'application/json' }, body: payload, region: this.cfg.region, service: 'ses',
      credentials: { accessKeyId: this.cfg.accessKeyId, secretAccessKey: this.cfg.secretAccessKey, ...(this.cfg.sessionToken ? { sessionToken: this.cfg.sessionToken } : {}) },
      date: now,
    });
    const resp = await send('ses', this.http, { method: 'POST', url: this.url, headers, body: payload, timeoutMs: this.timeoutMs });
    const json = parseJson(resp);
    if (resp.status === 200) {
      if (typeof json?.['MessageId'] === 'string') return { messageId: json['MessageId'] as string };
      throw new EmailProviderError('ses', 200, 'unexpected_response');
    }
    // x-amzn-ErrorType: "MessageRejected:http://internal.amazon.com/..." -> "MessageRejected"
    const type = (headerValue(resp.headers, 'x-amzn-errortype') ?? '').split(':')[0]!.replace(/[^A-Za-z]/g, '') || `http_${resp.status}`;
    if (SES_RETRYABLE.has(type)) throw new EmailProviderError('ses', resp.status, type);
    if (resp.status >= 400 && resp.status < 500 && resp.status !== 429 && resp.status !== 408) throw new EmailRejectedError('ses', resp.status, type);
    throw statusError('ses', resp, type);
  }
}
