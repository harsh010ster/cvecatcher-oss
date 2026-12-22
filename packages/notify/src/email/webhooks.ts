/**
 * Unauthenticated HTTP endpoints, framework-neutral so the integrator can mount them (apps/api has only
 * authenticated routes; these belong next to the webhook bridge or on a public prefix):
 *   GET  /email/unsubscribe?token=   -> small confirmation page (link scanners must not unsubscribe people)
 *   POST /email/unsubscribe?token=   -> RFC 8058 one-click (body "List-Unsubscribe=One-Click") or the page's form
 *   POST /email/webhooks/postmark    -> Basic auth; Bounce (HardBounce) and SpamComplaint records
 *   POST /email/webhooks/resend      -> Svix signature; email.bounced / email.complained
 *   POST /email/webhooks/ses         -> SNS signature (cert fetched from *.amazonaws.com); Bounce (Permanent) / Complaint
 * Hard bounces and complaints mark the address undeliverable (by hash); soft bounces are ignored.
 */
import { createHmac, createVerify, timingSafeEqual, X509Certificate } from 'node:crypto';
import type { Clock, HttpClient, Logger } from '@cvecatcher/contracts';
import { addressHash } from './address.js';
import type { PostmarkConfig, ResendConfig, SesConfig } from './config.js';
import type { DeliverabilityStore, UndeliverableReason, UnsubscribeStore } from './stores.js';
import { escapeHtml } from './template-engine.js';
import type { UnsubscribeTokens } from './unsubscribe.js';

export interface EmailHttpRequest {
  method: string;
  /** Query string parameters. */
  query: URLSearchParams;
  /** Lower-case header names. */
  headers: Readonly<Record<string, string | undefined>>;
  /** Raw body as received (signatures are computed over it). */
  body: string;
}

export interface EmailHttpReply {
  status: number;
  contentType: 'application/json' | 'text/html; charset=utf-8';
  body: string;
}

export interface BounceEvent {
  address: string;
  reason: UndeliverableReason;
}

const json = (status: number, v: unknown): EmailHttpReply => ({ status, contentType: 'application/json', body: JSON.stringify(v) });

function safeEqual(a: string, b: string): boolean {
  const x = Buffer.from(a, 'utf8');
  const y = Buffer.from(b, 'utf8');
  return x.length === y.length && timingSafeEqual(x, y);
}

function parseObject(body: string): Record<string, unknown> | null {
  try {
    const v: unknown = JSON.parse(body);
    return v !== null && typeof v === 'object' && !Array.isArray(v) ? (v as Record<string, unknown>) : null;
  } catch {
    return null;
  }
}

// ---------------------------------------------------------------- Postmark

/** Postmark sends webhooks with the Basic credentials embedded in the configured URL. */
export function verifyPostmarkWebhook(cfg: Pick<PostmarkConfig, 'webhookBasicAuth'>, headers: EmailHttpRequest['headers']): boolean {
  if (!cfg.webhookBasicAuth) return false;
  const want = `Basic ${Buffer.from(cfg.webhookBasicAuth, 'utf8').toString('base64')}`;
  return safeEqual(headers['authorization'] ?? '', want);
}

/** Postmark bounce types that mean the address is gone for good. */
const POSTMARK_HARD = new Set(['HardBounce', 'BadEmailAddress', 'ManuallyDeactivated', 'SpamNotification', 'Blocked']);

export function parsePostmarkEvents(body: string): BounceEvent[] {
  const o = parseObject(body);
  if (!o || typeof o['Email'] !== 'string') return [];
  if (o['RecordType'] === 'SpamComplaint') return [{ address: o['Email'], reason: 'complaint' }];
  if (o['RecordType'] === 'Bounce' && typeof o['Type'] === 'string' && POSTMARK_HARD.has(o['Type'])) return [{ address: o['Email'], reason: 'hard-bounce' }];
  return [];
}

// ---------------------------------------------------------------- Resend (Svix)

export const SVIX_TOLERANCE_SECONDS = 300;

/** Svix: HMAC-SHA256(base64 secret after "whsec_", "{id}.{timestamp}.{body}"), header "v1,<b64> v1,<b64>". */
export function verifySvixSignature(secret: string, headers: EmailHttpRequest['headers'], body: string, nowSeconds: number): boolean {
  const id = headers['svix-id'];
  const ts = headers['svix-timestamp'];
  const sigs = headers['svix-signature'];
  if (!id || !ts || !sigs || !/^\d+$/.test(ts)) return false;
  if (Math.abs(nowSeconds - Number(ts)) > SVIX_TOLERANCE_SECONDS) return false;
  const key = Buffer.from(secret.startsWith('whsec_') ? secret.slice(6) : secret, 'base64');
  const want = createHmac('sha256', key).update(`${id}.${ts}.${body}`, 'utf8').digest('base64');
  return sigs.split(' ').some((s) => {
    const [v, sig] = s.split(',', 2);
    return v === 'v1' && sig !== undefined && safeEqual(sig, want);
  });
}

export function parseResendEvents(body: string): BounceEvent[] {
  const o = parseObject(body);
  const data = o?.['data'] as Record<string, unknown> | undefined;
  if (!o || !data) return [];
  const to = Array.isArray(data['to']) ? (data['to'] as unknown[]).filter((x): x is string => typeof x === 'string') : [];
  if (o['type'] === 'email.complained') return to.map((address) => ({ address, reason: 'complaint' as const }));
  if (o['type'] === 'email.bounced') {
    // Resend reports bounce.type "Permanent" / "Transient" (from SES underneath); absent = treat as permanent.
    const type = (data['bounce'] as Record<string, unknown> | undefined)?.['type'];
    if (type === undefined || type === 'Permanent') return to.map((address) => ({ address, reason: 'hard-bounce' as const }));
  }
  return [];
}

// ---------------------------------------------------------------- SES (SNS)

const SNS_CERT_HOST = /^sns\.[a-z0-9-]+\.amazonaws\.com(\.cn)?$/;

export interface SnsMessage {
  Type: 'Notification' | 'SubscriptionConfirmation' | 'UnsubscribeConfirmation';
  MessageId: string;
  TopicArn: string;
  Message: string;
  Timestamp: string;
  SignatureVersion: '1' | '2';
  Signature: string;
  SigningCertURL: string;
  Subject?: string;
  SubscribeURL?: string;
  Token?: string;
}

export function snsStringToSign(m: SnsMessage): string {
  const keys = m.Type === 'Notification'
    ? ['Message', 'MessageId', ...(m.Subject !== undefined ? ['Subject'] : []), 'Timestamp', 'TopicArn', 'Type']
    : ['Message', 'MessageId', 'SubscribeURL', 'Timestamp', 'Token', 'TopicArn', 'Type'];
  return keys.map((k) => `${k}\n${String((m as unknown as Record<string, unknown>)[k] ?? '')}\n`).join('');
}

export class SnsVerifier {
  private readonly certs = new Map<string, string>();
  constructor(private readonly http: HttpClient) {}

  /** Parses and verifies an SNS POST body. Returns null if anything is off. */
  async verify(body: string): Promise<SnsMessage | null> {
    const o = parseObject(body) as Partial<SnsMessage> | null;
    if (!o || typeof o.Type !== 'string' || typeof o.Signature !== 'string' || typeof o.SigningCertURL !== 'string' || typeof o.TopicArn !== 'string') return null;
    if (o.Type !== 'Notification' && o.Type !== 'SubscriptionConfirmation' && o.Type !== 'UnsubscribeConfirmation') return null;
    if (o.SignatureVersion !== '1' && o.SignatureVersion !== '2') return null;
    let certUrl: URL;
    try {
      certUrl = new URL(o.SigningCertURL);
    } catch {
      return null;
    }
    if (certUrl.protocol !== 'https:' || !SNS_CERT_HOST.test(certUrl.hostname) || !certUrl.pathname.endsWith('.pem')) return null;
    const pem = await this.cert(certUrl.toString());
    if (!pem) return null;
    const m = o as SnsMessage;
    try {
      const verifier = createVerify(m.SignatureVersion === '1' ? 'RSA-SHA1' : 'RSA-SHA256');
      verifier.update(snsStringToSign(m), 'utf8');
      return verifier.verify(new X509Certificate(pem).publicKey, m.Signature, 'base64') ? m : null;
    } catch {
      return null;
    }
  }

  private async cert(url: string): Promise<string | null> {
    const hit = this.certs.get(url);
    if (hit) return hit;
    try {
      const resp = await this.http.request({ method: 'GET', url, timeoutMs: 5_000 });
      if (resp.status !== 200) return null;
      const pem = new TextDecoder().decode(resp.body);
      if (!pem.includes('BEGIN CERTIFICATE')) return null;
      this.certs.set(url, pem);
      return pem;
    } catch {
      return null;
    }
  }
}

export function parseSesNotification(message: string): BounceEvent[] {
  const o = parseObject(message);
  if (!o) return [];
  const type = o['notificationType'] ?? o['eventType'];
  if (type === 'Complaint') {
    const list = ((o['complaint'] as Record<string, unknown> | undefined)?.['complainedRecipients'] ?? []) as { emailAddress?: unknown }[];
    return list.filter((r) => typeof r.emailAddress === 'string').map((r) => ({ address: r.emailAddress as string, reason: 'complaint' as const }));
  }
  if (type === 'Bounce') {
    const b = o['bounce'] as Record<string, unknown> | undefined;
    if (b?.['bounceType'] !== 'Permanent') return [];
    const list = (b['bouncedRecipients'] ?? []) as { emailAddress?: unknown }[];
    return list.filter((r) => typeof r.emailAddress === 'string').map((r) => ({ address: r.emailAddress as string, reason: 'hard-bounce' as const }));
  }
  return [];
}

// ---------------------------------------------------------------- endpoints

export interface EmailEndpointDeps {
  tokens: UnsubscribeTokens;
  unsubscribes: UnsubscribeStore;
  deliverability: DeliverabilityStore;
  clock: Clock;
  logger: Logger;
  productName?: string;
  /**
   * Turns the person's e-mail opt-in off (category `product`: launch mails and the trial reminder link here, and `all`
   * does it too); `userId` comes from the signed `user:<id>` recipient. Absent: `product` links answer "not valid".
   */
  productOptOut?: (userId: string, at: string) => Promise<void>;
  /** Provider webhook settings; a provider without settings answers 404. */
  postmark?: Pick<PostmarkConfig, 'webhookBasicAuth'>;
  resend?: Pick<ResendConfig, 'webhookSecret'>;
  ses?: Pick<SesConfig, 'snsTopicArns'> & { http: HttpClient };
}

export interface EmailEndpoints {
  unsubscribe(req: EmailHttpRequest): Promise<EmailHttpReply>;
  webhook(provider: 'postmark' | 'resend' | 'ses', req: EmailHttpRequest): Promise<EmailHttpReply>;
}

/**
 * The Vault look (dark only). Styles sit in one inline <style> element: the hosting CSP is
 * `default-src 'none'; style-src 'unsafe-inline'`, so no stylesheet or web font is fetched and Sora is used only when installed.
 */
const PAGE_CSS = [
  "html{background:#0a1210;}",
  "body{margin:0;padding:48px 16px;background:#0a1210;color:#e9ece6;font-family:Sora,system-ui,-apple-system,'Segoe UI',Roboto,Helvetica,Arial,sans-serif;font-size:17px;line-height:1.6;}",
  ".card{max-width:480px;margin:0 auto;padding:28px;background:#0f1a16;border:1px solid #2a3a33;border-radius:16px;}",
  "h1{margin:0 0 12px;font-size:22px;line-height:1.25;font-weight:600;letter-spacing:-0.03em;color:#e9ece6;}",
  "p{margin:0 0 12px;color:#b9c2bb;}",
  "form{margin:20px 0 0;}",
  "button{font:inherit;font-size:16px;font-weight:700;padding:11px 20px;border:0;border-radius:10px;background:#e3c36f;color:#0a1210;cursor:pointer;}",
  "button:focus-visible{outline:3px solid #e3c36f;outline-offset:3px;}",
].join('');

function page(title: string, inner: string): EmailHttpReply {
  return {
    status: 200,
    contentType: 'text/html; charset=utf-8',
    body: `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><meta name="color-scheme" content="dark"><meta name="robots" content="noindex"><title>${escapeHtml(title)}</title><style>${PAGE_CSS}</style></head><body><main class="card">${inner}</main></body></html>`,
  };
}

const CATEGORY_LABEL: Readonly<Record<string, string>> = {
  'finding-alert': 'finding alerts', 'weekly-digest': 'the weekly digest', 'fix-released': 'fix-released emails', all: 'all notification emails',
  product: 'reminders, alerts about your repositories and the weekly summary',
};

export function createEmailEndpoints(deps: EmailEndpointDeps): EmailEndpoints {
  const log = deps.logger.child({ component: 'email-endpoints' });
  const sns = deps.ses ? new SnsVerifier(deps.ses.http) : null;

  async function mark(events: BounceEvent[], provider: string): Promise<EmailHttpReply> {
    const at = deps.clock.now().toISOString();
    for (const e of events) await deps.deliverability.markUndeliverable(addressHash(e.address), e.reason, at);
    log.info('email deliverability events processed', { provider, marked: events.length });
    return json(200, { ok: true, marked: events.length });
  }

  return {
    async unsubscribe(req) {
      const token = req.query.get('token') ?? '';
      const now = deps.clock.now().getTime() / 1000;
      const v = deps.tokens.verify(token, now);
      if (!v.ok) {
        log.info('unsubscribe token rejected', { reason: v.reason });
        const r = page('Link not valid', `<h1>This link is not valid</h1><p>${v.reason === 'expired' ? 'It has expired.' : 'It may be incomplete.'} You can change email settings in the app.</p>`);
        return { ...r, status: 400 };
      }
      const label = CATEGORY_LABEL[v.payload.category] ?? 'these emails';
      const productUser = v.payload.category === 'product' && v.payload.recipient.startsWith('user:') ? v.payload.recipient.slice(5) : null;
      if (v.payload.category === 'product' && (!deps.productOptOut || !productUser)) {
        return { ...page('Link not valid', `<h1>This link is not valid</h1><p>You can change email settings in the app.</p>`), status: 400 };
      }
      if (req.method === 'GET') {
        // A GET must not change anything: mail scanners follow links. The form POSTs the same URL.
        return page('Unsubscribe', `<h1>Unsubscribe from ${escapeHtml(label)}?</h1><form method="post" action="?token=${escapeHtml(encodeURIComponent(token))}"><input type="hidden" name="List-Unsubscribe" value="One-Click"><button type="submit">Unsubscribe</button></form>`);
      }
      if (req.method !== 'POST') return json(405, { error: 'method_not_allowed' });
      if (productUser) await deps.productOptOut!(productUser, deps.clock.now().toISOString());
      else {
        await deps.unsubscribes.unsubscribe(v.payload.recipient, v.payload.category, deps.clock.now().toISOString());
        // "All notification emails" also turns the person's e-mail opt-in off.
        if (v.payload.category === 'all' && v.payload.recipient.startsWith('user:') && deps.productOptOut) {
          await deps.productOptOut(v.payload.recipient.slice(5), deps.clock.now().toISOString());
        }
      }
      log.info('recipient unsubscribed', { category: v.payload.category });
      // One-click clients only look at the status code; browsers get a page.
      return page('Unsubscribed', `<h1>You are unsubscribed</h1><p>You will no longer get ${escapeHtml(label)} from ${escapeHtml(deps.productName ?? 'cvecatcher')}. Account emails (sign-in links, billing) still arrive.</p>`);
    },

    async webhook(provider, req) {
      if (req.method !== 'POST') return json(405, { error: 'method_not_allowed' });
      switch (provider) {
        case 'postmark':
          if (!deps.postmark?.webhookBasicAuth) return json(404, { error: 'not_configured' });
          if (!verifyPostmarkWebhook(deps.postmark, req.headers)) return json(401, { error: 'bad_credentials' });
          return mark(parsePostmarkEvents(req.body), provider);
        case 'resend':
          if (!deps.resend?.webhookSecret) return json(404, { error: 'not_configured' });
          if (!verifySvixSignature(deps.resend.webhookSecret, req.headers, req.body, deps.clock.now().getTime() / 1000)) return json(401, { error: 'bad_signature' });
          return mark(parseResendEvents(req.body), provider);
        case 'ses': {
          if (!deps.ses || !sns) return json(404, { error: 'not_configured' });
          const m = await sns.verify(req.body);
          if (!m) return json(401, { error: 'bad_signature' });
          if (!(deps.ses.snsTopicArns ?? []).includes(m.TopicArn)) return json(403, { error: 'topic_not_allowed' });
          if (m.Type === 'SubscriptionConfirmation') {
            const url = m.SubscribeURL ? new URL(m.SubscribeURL) : null;
            if (!url || url.protocol !== 'https:' || !SNS_CERT_HOST.test(url.hostname)) return json(400, { error: 'bad_subscribe_url' });
            const resp = await deps.ses.http.request({ method: 'GET', url: url.toString(), timeoutMs: 5_000 });
            log.info('sns subscription confirmed', { status: resp.status });
            return json(resp.status === 200 ? 200 : 502, { ok: resp.status === 200 });
          }
          if (m.Type !== 'Notification') return json(200, { ok: true, marked: 0 });
          return mark(parseSesNotification(m.Message), provider);
        }
      }
    },
  };
}
