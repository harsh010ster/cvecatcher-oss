/**
 * Email configuration. Built by the integrator from env/secrets (`emailConfigFromEnv`) and passed in; nothing here
 * reads process.env by itself.
 */
import { isValidAddress } from './address.js';
import { EmailConfigError } from './errors.js';

export type EmailProviderKey = 'smtp' | 'postmark' | 'resend' | 'ses';

export interface PostmarkConfig {
  provider: 'postmark';
  serverToken: string;
  /** Postmark message stream. Default "outbound" (transactional). */
  messageStream?: string;
  /** Basic-auth credential ("user:password") Postmark sends with bounce/complaint webhooks. */
  webhookBasicAuth?: string;
  baseUrl?: string;
}

export interface ResendConfig {
  provider: 'resend';
  apiKey: string;
  /** Svix signing secret of the Resend webhook ("whsec_..."). */
  webhookSecret?: string;
  baseUrl?: string;
}

export interface SesConfig {
  provider: 'ses';
  region: string;
  accessKeyId: string;
  secretAccessKey: string;
  sessionToken?: string;
  configurationSet?: string;
  /** SNS topic ARNs whose bounce/complaint notifications we accept. Empty = reject all. */
  snsTopicArns?: readonly string[];
  endpoint?: string;
}

export interface SmtpConfig {
  provider: 'smtp';
  host: string;
  port: number;
  /** true = implicit TLS (port 465). false = plain connect, then STARTTLS. */
  secure: boolean;
  username?: string;
  password?: string;
  /** Refuse to send without TLS (default true). Only a local test relay should set false. */
  requireTls?: boolean;
  /** Name sent in EHLO. Default: the From domain. */
  heloName?: string;
}

export type EmailProviderConfig = PostmarkConfig | ResendConfig | SesConfig | SmtpConfig;

export interface EmailConfig {
  provider: EmailProviderConfig;
  from: { address: string; name: string };
  replyTo?: string;
  /**
   * Sender identity in every footer: the name, and a postal address when one is configured (no
   * postal address is required; without one the footer leaves the address line out).
   */
  sender: { companyName: string; postalAddress?: string };
  /** Product name shown in subjects and copy. Default "cvecatcher". */
  productName?: string;
  /**
   * Base URL of unsubscribe links: they point to `${appBaseUrl}/email/unsubscribe`, which the API serves. (The name is
   * historical; emailConfigFromEnv fills it from VC_PUBLIC_API_URL when set, else VC_APP_BASE_URL. Links to the web
   * app come from the caller, never from here.)
   */
  appBaseUrl: string;
  unsubscribe: { secrets: readonly string[]; ttlSeconds?: number };
  /**
   * The "Suggest a feature or report a problem" link in every footer. https only. VC_EMAIL_CONTACT_URL; unset: no link.
   */
  contactUrl?: string;
}

/** Throws EmailConfigError on anything that would break at send time. Names fields, never values. */
export function validateEmailConfig(c: EmailConfig): EmailConfig {
  if (!isValidAddress(c.from.address)) throw new EmailConfigError('from.address is not a valid address');
  if (/[\r\n"]/.test(c.from.name)) throw new EmailConfigError('from.name must not contain quotes or line breaks');
  if (c.replyTo !== undefined && !isValidAddress(c.replyTo)) throw new EmailConfigError('replyTo is not a valid address');
  if (!c.sender.companyName.trim()) throw new EmailConfigError('sender.companyName is required');
  let base: URL;
  try {
    base = new URL(c.appBaseUrl);
  } catch {
    throw new EmailConfigError('appBaseUrl is not a URL');
  }
  if (base.protocol !== 'https:' && base.hostname !== 'localhost') throw new EmailConfigError('appBaseUrl must be https');
  if (c.contactUrl !== undefined && !/^https:\/\/[^\s"'<>]+$/.test(c.contactUrl)) throw new EmailConfigError('contactUrl must be an https URL');
  if (c.unsubscribe.secrets.length === 0 || c.unsubscribe.secrets.some((s) => s.length < 32)) {
    throw new EmailConfigError('unsubscribe.secrets needs at least one secret of 32+ characters');
  }
  const p = c.provider;
  switch (p.provider) {
    case 'postmark':
      if (!p.serverToken) throw new EmailConfigError('postmark.serverToken is required');
      break;
    case 'resend':
      if (!p.apiKey) throw new EmailConfigError('resend.apiKey is required');
      break;
    case 'ses':
      if (!p.region || !p.accessKeyId || !p.secretAccessKey) throw new EmailConfigError('ses.region, ses.accessKeyId and ses.secretAccessKey are required');
      if (!/^[a-z0-9-]+$/.test(p.region)) throw new EmailConfigError('ses.region is not a region name');
      break;
    case 'smtp':
      if (!p.host || !Number.isInteger(p.port) || p.port <= 0 || p.port > 65535) throw new EmailConfigError('smtp.host and smtp.port are required');
      if ((p.username === undefined) !== (p.password === undefined)) throw new EmailConfigError('smtp.username and smtp.password go together');
      break;
    default:
      throw new EmailConfigError(`unknown provider "${(p as { provider: string }).provider}"`);
  }
  return c;
}

type Env = Readonly<Record<string, string | undefined>>;

function req(env: Env, name: string): string {
  const v = env[name];
  if (v === undefined || v === '') throw new EmailConfigError(`${name} is not set`);
  return v;
}

/** The footer name when VC_EMAIL_COMPANY_NAME is not set. */
export const DEFAULT_COMPANY_NAME = 'cvecatcher';

/**
 * Reads `VC_EMAIL_*` variables from an env object (the integrator passes process.env plus secrets):
 *   VC_EMAIL_PROVIDER=postmark|resend|ses|smtp, VC_EMAIL_FROM, VC_EMAIL_FROM_NAME, VC_EMAIL_REPLY_TO,
 *   VC_EMAIL_COMPANY_NAME (default "cvecatcher"), VC_EMAIL_POSTAL_ADDRESS (optional), VC_EMAIL_UNSUBSCRIBE_SECRETS (comma-separated),
 *   unsubscribe link base: VC_PUBLIC_API_URL (the API serves /email/unsubscribe), else VC_APP_BASE_URL (the
 *     hosted worker's VC_APP_BASE_URL is the web app origin, which does not serve that path),
 *   postmark: VC_POSTMARK_SERVER_TOKEN, VC_POSTMARK_MESSAGE_STREAM, VC_POSTMARK_WEBHOOK_BASIC_AUTH
 *   resend:   VC_RESEND_API_KEY, VC_RESEND_WEBHOOK_SECRET
 *   ses:      VC_SES_REGION, VC_SES_ACCESS_KEY_ID, VC_SES_SECRET_ACCESS_KEY, VC_SES_SESSION_TOKEN, VC_SES_CONFIGURATION_SET, VC_SES_SNS_TOPIC_ARNS
 *   smtp:     VC_SMTP_HOST, VC_SMTP_PORT, VC_SMTP_SECURE (true|false), VC_SMTP_USERNAME, VC_SMTP_PASSWORD
 */
export function emailConfigFromEnv(env: Env): EmailConfig {
  const kind = req(env, 'VC_EMAIL_PROVIDER');
  let provider: EmailProviderConfig;
  const opt = (n: string) => (env[n] ? env[n] : undefined);
  switch (kind) {
    case 'postmark':
      provider = { provider: 'postmark', serverToken: req(env, 'VC_POSTMARK_SERVER_TOKEN'), ...defined({ messageStream: opt('VC_POSTMARK_MESSAGE_STREAM'), webhookBasicAuth: opt('VC_POSTMARK_WEBHOOK_BASIC_AUTH') }) };
      break;
    case 'resend':
      provider = { provider: 'resend', apiKey: req(env, 'VC_RESEND_API_KEY'), ...defined({ webhookSecret: opt('VC_RESEND_WEBHOOK_SECRET') }) };
      break;
    case 'ses':
      provider = {
        provider: 'ses', region: req(env, 'VC_SES_REGION'), accessKeyId: req(env, 'VC_SES_ACCESS_KEY_ID'), secretAccessKey: req(env, 'VC_SES_SECRET_ACCESS_KEY'),
        ...defined({ sessionToken: opt('VC_SES_SESSION_TOKEN'), configurationSet: opt('VC_SES_CONFIGURATION_SET') }),
        snsTopicArns: (opt('VC_SES_SNS_TOPIC_ARNS') ?? '').split(',').map((s) => s.trim()).filter(Boolean),
      };
      break;
    case 'smtp': {
      const secure = (opt('VC_SMTP_SECURE') ?? 'false') === 'true';
      provider = {
        provider: 'smtp', host: req(env, 'VC_SMTP_HOST'), port: Number(opt('VC_SMTP_PORT') ?? (secure ? '465' : '587')), secure,
        ...defined({ username: opt('VC_SMTP_USERNAME'), password: opt('VC_SMTP_PASSWORD') }),
      };
      break;
    }
    default:
      throw new EmailConfigError(`VC_EMAIL_PROVIDER must be one of smtp, postmark, resend, ses`);
  }
  return validateEmailConfig({
    provider,
    from: { address: req(env, 'VC_EMAIL_FROM'), name: opt('VC_EMAIL_FROM_NAME') ?? 'cvecatcher' },
    ...defined({ replyTo: opt('VC_EMAIL_REPLY_TO') }),
    sender: { companyName: opt('VC_EMAIL_COMPANY_NAME')?.trim() || DEFAULT_COMPANY_NAME, ...defined({ postalAddress: opt('VC_EMAIL_POSTAL_ADDRESS')?.trim() || undefined }) },
    appBaseUrl: unsubscribeBaseUrl(env),
    unsubscribe: { secrets: req(env, 'VC_EMAIL_UNSUBSCRIBE_SECRETS').split(',').map((s) => s.trim()).filter(Boolean) },
    ...defined({ contactUrl: opt('VC_EMAIL_CONTACT_URL')?.trim() || undefined }),
  });
}

/** VC_PUBLIC_API_URL when set, else VC_APP_BASE_URL (either one is required). */
export function unsubscribeBaseUrl(env: Env): string {
  const api = env['VC_PUBLIC_API_URL']?.trim();
  if (api) return api;
  const app = env['VC_APP_BASE_URL']?.trim();
  if (!app) throw new EmailConfigError('VC_PUBLIC_API_URL (or VC_APP_BASE_URL) is not set');
  return app;
}

/** Drops undefined values (exactOptionalPropertyTypes-friendly spreading). */
export function defined<T extends Record<string, unknown>>(o: T): { [K in keyof T]?: Exclude<T[K], undefined> } {
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(o)) if (v !== undefined) out[k] = v;
  return out as { [K in keyof T]?: Exclude<T[K], undefined> };
}
