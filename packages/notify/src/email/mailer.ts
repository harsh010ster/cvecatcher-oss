/**
 * `Mailer` implementation shared by every provider: idempotency, recipient resolution, suppression (undeliverable
 * addresses, unsubscribes), rendering, one-click unsubscribe headers, then one transport call.
 * Logs carry template, provider, message id and a hash of the idempotency key: never an address, subject or body.
 */
import { createHash } from 'node:crypto';
import type { Clock, EmailMessage, HttpClient, Logger, Mailer } from '@cvecatcher/contracts';
import { addressHash, recipientKey, resolveAddress, type RecipientResolver } from './address.js';
import { validateEmailConfig, type EmailConfig, type EmailProviderKey } from './config.js';
import { EmailConfigError, EmailRejectedError } from './errors.js';
import { messageIdFor, type EmailTransport, type OutgoingEmail } from './mime.js';
import { NO_EMAIL_CONSENT, type DeliverabilityStore, type EmailConsent, type EmailIdempotencyStore, type UnsubscribeStore } from './stores.js';
import { renderEmail } from './templates.js';
import { isPostmarkUndeliverable, PostmarkTransport } from './transports/postmark.js';
import { ResendTransport } from './transports/resend.js';
import { SesTransport } from './transports/ses.js';
import { nodeSmtpConnector, SmtpRejectedError, SmtpTransport, type SmtpConnector } from './transports/smtp.js';
import { requiresEmailConsent, unsubscribeCategoryOf, UnsubscribeTokens } from './unsubscribe.js';

export interface EmailMailerDeps {
  config: EmailConfig;
  transport: EmailTransport;
  recipients: RecipientResolver;
  idempotency: EmailIdempotencyStore;
  deliverability: DeliverabilityStore;
  unsubscribes: UnsubscribeStore;
  /**
   * Who opted in to optional e-mail (alerts, digest, reminders). Absent: nobody, so only mandatory e-mail goes out.
   * Optional e-mail to a bare address (`to: { email }`) is never sent: there is no account to hold the consent.
   */
  consent?: EmailConsent;
  clock: Clock;
  logger: Logger;
}

/** messageId returned (and nothing sent) when the recipient opted out or the address is known dead. */
export const SUPPRESSED_UNSUBSCRIBED = 'suppressed:unsubscribed';
export const SUPPRESSED_UNDELIVERABLE = 'suppressed:undeliverable';
/** messageId returned (and nothing sent) for optional e-mail to someone who has not opted in. */
export const SUPPRESSED_NO_CONSENT = 'suppressed:no-consent';

export function unsubscribeUrl(appBaseUrl: string, token: string): string {
  return `${appBaseUrl.replace(/\/+$/, '')}/email/unsubscribe?token=${encodeURIComponent(token)}`;
}

const keyHash = (k: string) => createHash('sha256').update(k, 'utf8').digest('hex').slice(0, 16);

export class EmailMailer implements Mailer {
  readonly key: EmailProviderKey;
  private readonly tokens: UnsubscribeTokens;
  private readonly log: Logger;

  constructor(private readonly deps: EmailMailerDeps) {
    validateEmailConfig(deps.config);
    if (deps.transport.key !== deps.config.provider.provider) throw new EmailConfigError('transport does not match config.provider');
    this.key = deps.transport.key;
    this.tokens = new UnsubscribeTokens(deps.config.unsubscribe.secrets, deps.config.unsubscribe.ttlSeconds);
    this.log = deps.logger.child({ component: 'mailer', provider: this.key });
  }

  /** The signer the unsubscribe endpoint must share (same secrets). */
  get unsubscribeTokens(): UnsubscribeTokens {
    return this.tokens;
  }

  async send(message: EmailMessage): Promise<{ messageId: string }> {
    const { deps } = this;
    const log = this.log.child({ template: message.template, idempotency_key_hash: keyHash(message.idempotencyKey) });
    if (!message.idempotencyKey) throw new EmailConfigError('idempotencyKey is required');

    const done = await deps.idempotency.get(message.idempotencyKey);
    if (done) {
      log.info('email already sent; skipping', { message_id: done.messageId });
      return done;
    }

    if (requiresEmailConsent(message.template)) {
      const consent = deps.consent ?? NO_EMAIL_CONSENT;
      if (!('userId' in message.to) || !(await consent.hasOptedIn(message.to.userId))) {
        log.info('email suppressed: recipient has not opted in to optional e-mail');
        return { messageId: SUPPRESSED_NO_CONSENT };
      }
    }

    const category = unsubscribeCategoryOf(message.template);
    const rkey = recipientKey(message.to);
    if (category && (await deps.unsubscribes.isUnsubscribed(rkey, category))) {
      log.info('email suppressed: recipient unsubscribed', { category });
      return { messageId: SUPPRESSED_UNSUBSCRIBED };
    }

    const address = await resolveAddress(deps.recipients, message.to);
    const hash = addressHash(address);
    if (await deps.deliverability.isUndeliverable(hash)) {
      log.info('email suppressed: address undeliverable');
      return { messageId: SUPPRESSED_UNDELIVERABLE };
    }

    const now = deps.clock.now();
    const product = deps.config.productName ?? 'cvecatcher';
    const unsubUrl = category ? unsubscribeUrl(deps.config.appBaseUrl, this.tokens.sign(rkey, category, now.getTime() / 1000)) : undefined;
    const rendered = renderEmail(message.template, message.data, {
      productName: product, sender: deps.config.sender, ...(unsubUrl ? { unsubscribeUrl: unsubUrl } : {}),
      ...(deps.config.contactUrl ? { contactUrl: deps.config.contactUrl } : {}),
    });

    const headers: Record<string, string> = { 'Auto-Submitted': 'auto-generated' };
    if (unsubUrl) {
      headers['List-Unsubscribe'] = `<${unsubUrl}>`;
      headers['List-Unsubscribe-Post'] = 'List-Unsubscribe=One-Click';
    }
    const out: OutgoingEmail = {
      from: deps.config.from, to: address, ...(deps.config.replyTo ? { replyTo: deps.config.replyTo } : {}),
      subject: rendered.subject, html: rendered.html, text: rendered.text, headers,
      messageIdHeader: messageIdFor(message.idempotencyKey, deps.config.from.address),
      idempotencyKey: message.idempotencyKey, template: message.template,
    };

    let result: { messageId: string };
    try {
      result = await deps.transport.deliver(out);
    } catch (err) {
      if (isPostmarkUndeliverable(err) || (err instanceof SmtpRejectedError && err.mailboxUnavailable)) {
        await deps.deliverability.markUndeliverable(hash, 'rejected', now.toISOString());
        log.warn('provider rejected the recipient; address marked undeliverable', { code: (err as EmailRejectedError).code });
      } else {
        log.warn('email send failed', { error: err instanceof Error ? err.name : 'unknown', code: (err as { code?: unknown }).code });
      }
      throw err;
    }
    await deps.idempotency.put(message.idempotencyKey, result.messageId, now.toISOString());
    log.info('email sent', { message_id: result.messageId });
    return result;
  }
}

export interface CreateMailerDeps extends Omit<EmailMailerDeps, 'transport' | 'config'> {
  http: HttpClient;
  /** SMTP only; defaults to node:net / node:tls. */
  smtpConnector?: SmtpConnector;
}

/** Chooses the transport from `config.provider`. */
export function createTransport(config: EmailConfig, deps: Pick<CreateMailerDeps, 'http' | 'clock' | 'smtpConnector'>): EmailTransport {
  const p = config.provider;
  switch (p.provider) {
    case 'postmark':
      return new PostmarkTransport(p, deps.http);
    case 'resend':
      return new ResendTransport(p, deps.http);
    case 'ses':
      return new SesTransport(p, deps.http, deps.clock);
    case 'smtp':
      return new SmtpTransport(p, deps.clock, deps.smtpConnector ?? nodeSmtpConnector);
  }
}

export function createMailer(config: EmailConfig, deps: CreateMailerDeps): EmailMailer {
  validateEmailConfig(config);
  return new EmailMailer({ ...deps, config, transport: createTransport(config, deps) });
}
