/**
 * Signed one-click unsubscribe tokens (RFC 8058). Format: base64url(JSON payload) "." base64url(HMAC-SHA256).
 * Several secrets can be configured for rotation: the first signs, any verifies.
 */
import { createHmac, timingSafeEqual } from 'node:crypto';
import type { EmailTemplateKey } from '@cvecatcher/contracts';

/**
 * Notification categories a recipient can opt out of. `all` = every notification email (never account email).
 * `product`: the scan-done mail. Its link turns the person's e-mail opt-in off (EmailEndpointDeps.productOptOut), which stops every optional e-mail; an earlier `all`
 * opt-out covers it too.
 */
export type UnsubscribeCategory = 'finding-alert' | 'weekly-digest' | 'fix-released' | 'product' | 'all';
export const UNSUBSCRIBE_CATEGORIES: readonly UnsubscribeCategory[] = ['finding-alert', 'weekly-digest', 'fix-released', 'product', 'all'];

/** Default token lifetime: 180 days, long enough for people who read old email. */
export const DEFAULT_UNSUBSCRIBE_TTL_SECONDS = 180 * 24 * 3600;

export interface UnsubscribePayload {
  /** recipientKey(): `user:<id>` or `addr:<hash>`. */
  recipient: string;
  category: UnsubscribeCategory;
  /** Expiry, seconds since epoch. */
  exp: number;
}

export type UnsubscribeVerifyResult =
  | { ok: true; payload: UnsubscribePayload }
  | { ok: false; reason: 'malformed' | 'bad-signature' | 'expired' };

/** The unsubscribe category of a notification template, or null for account email (no unsubscribe). */
export function unsubscribeCategoryOf(template: EmailTemplateKey): Exclude<UnsubscribeCategory, 'all'> | null {
  switch (template) {
    case 'finding-alert':
    case 'weekly-digest':
    case 'fix-released':
      return template;
    // The per-repository "fixes now available" mail shares the fix-released opt-out.
    case 'fix-available':
      return 'fix-released';
    case 'scan-done':
      return 'product';
    default:
      return null;
  }
}

/**
 * Optional e-mail: sent only to people who opted in. Every template with an unsubscribe category:
 * finding alerts, the weekly digest, fix-released, fix-available and the scan-done mail. Everything else is
 * mandatory: sign-in links, invitations someone sent, data-rights notices (deletion scheduled/completed, source data
 * expiring).
 */
export function requiresEmailConsent(template: EmailTemplateKey): boolean {
  return unsubscribeCategoryOf(template) !== null;
}

export class UnsubscribeTokens {
  private readonly secrets: readonly Buffer[];
  constructor(secrets: readonly string[], readonly ttlSeconds = DEFAULT_UNSUBSCRIBE_TTL_SECONDS) {
    if (secrets.length === 0 || secrets.some((s) => s.length < 32)) {
      throw new Error('UnsubscribeTokens: need at least one secret of 32+ characters');
    }
    this.secrets = secrets.map((s) => Buffer.from(s, 'utf8'));
  }

  sign(recipient: string, category: UnsubscribeCategory, nowSeconds: number): string {
    const payload: UnsubscribePayload = { recipient, category, exp: Math.floor(nowSeconds) + this.ttlSeconds };
    const body = Buffer.from(JSON.stringify({ r: payload.recipient, c: payload.category, e: payload.exp }), 'utf8').toString('base64url');
    return `${body}.${this.mac(this.secrets[0]!, body).toString('base64url')}`;
  }

  verify(token: string, nowSeconds: number): UnsubscribeVerifyResult {
    const parts = token.split('.');
    if (parts.length !== 2 || !/^[A-Za-z0-9_-]+$/.test(parts[0]!) || !/^[A-Za-z0-9_-]+$/.test(parts[1]!)) return { ok: false, reason: 'malformed' };
    const [body, sig] = parts as [string, string];
    const given = Buffer.from(sig, 'base64url');
    const valid = this.secrets.some((s) => {
      const want = this.mac(s, body);
      return want.length === given.length && timingSafeEqual(want, given);
    });
    if (!valid) return { ok: false, reason: 'bad-signature' };
    let raw: unknown;
    try {
      raw = JSON.parse(Buffer.from(body, 'base64url').toString('utf8'));
    } catch {
      return { ok: false, reason: 'malformed' };
    }
    if (typeof raw !== 'object' || raw === null) return { ok: false, reason: 'malformed' };
    const { r, c, e } = raw as Record<string, unknown>;
    if (typeof r !== 'string' || typeof e !== 'number' || !UNSUBSCRIBE_CATEGORIES.includes(c as UnsubscribeCategory)) {
      return { ok: false, reason: 'malformed' };
    }
    if (nowSeconds >= e) return { ok: false, reason: 'expired' };
    return { ok: true, payload: { recipient: r, category: c as UnsubscribeCategory, exp: e } };
  }

  private mac(secret: Buffer, body: string): Buffer {
    return createHmac('sha256', secret).update(`vc-unsub-v1.${body}`, 'utf8').digest();
  }
}
