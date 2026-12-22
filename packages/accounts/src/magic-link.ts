/**
 * Email sign-in by magic link: a single-use, 15-minute secret sent through the Mailer (template `magic-link`).
 * Only sha256(secret) is stored. The address waits in the link row until the link is used or expires (then purged);
 * start() answers the same whether or not the address has an account, so it cannot be used to probe for accounts.
 */
import type { Mailer, ProviderProfile } from '@cvecatcher/contracts';
import { emailHash, normaliseEmail, randomId, randomToken, sha256 } from './crypto.js';
import { LoginError } from './errors.js';
import type { SessionStore } from './session-store.js';

export const MAGIC_LINK_TTL_SEC = 15 * 60;

export interface MagicLinkOptions {
  store: Pick<SessionStore, 'createMagicLink' | 'consumeMagicLink'>;
  mailer: Mailer;
  /** Absolute URL of GET /v1/auth/email/verify; the token is appended as ?token=. */
  verifyUrl: string;
  ttlSec?: number;
}

export class MagicLinkService {
  private readonly ttl: number;
  constructor(private readonly opts: MagicLinkOptions) {
    this.ttl = opts.ttlSec ?? MAGIC_LINK_TTL_SEC;
  }

  /** Sends a link. Throws LoginError('link_invalid') only for a malformed address. */
  async start(rawEmail: string, opts: { returnTo?: string }, nowIso: string): Promise<{ expiresAt: string }> {
    const email = typeof rawEmail === 'string' ? normaliseEmail(rawEmail) : null;
    if (!email) throw new LoginError('link_invalid', 'enter a valid email address');
    const id = randomId('ml');
    const secret = randomToken();
    const issued = new Date(nowIso);
    const expiresAt = new Date(issued.getTime() + this.ttl * 1000).toISOString();
    await this.opts.store.createMagicLink({
      id,
      secretHash: sha256(secret),
      email,
      emailHash: emailHash(email),
      ...(opts.returnTo ? { returnTo: opts.returnTo } : {}),
      issuedAt: issued.toISOString(),
      expiresAt,
    });
    const url = new URL(this.opts.verifyUrl);
    url.searchParams.set('token', `${id}.${secret}`);
    await this.opts.mailer.send({
      to: { email },
      template: 'magic-link',
      data: { url: url.toString(), expiresAt, expiresInMinutes: Math.round(this.ttl / 60) },
      idempotencyKey: `magic-link:${id}`,
    });
    return { expiresAt };
  }

  /** Consumes the link: the address is proven, so the profile is verified. */
  async verify(token: string, nowIso: string): Promise<{ profile: ProviderProfile; returnTo?: string }> {
    const m = typeof token === 'string' && token.length <= 256 ? /^(ml_[0-9a-f]{32})\.([A-Za-z0-9_-]{20,})$/.exec(token) : null;
    if (!m) throw new LoginError('link_invalid', 'this sign-in link is invalid');
    const hit = await this.opts.store.consumeMagicLink(m[1]!, sha256(m[2]!), new Date(nowIso).toISOString());
    if (!hit) throw new LoginError('link_invalid', 'this sign-in link was already used or has expired; request a new one');
    return {
      profile: { provider: 'email', subject: emailHash(hit.email), email: hit.email, emailVerified: true, displayName: hit.email.split('@')[0]! },
      ...(hit.returnTo ? { returnTo: hit.returnTo } : {}),
    };
  }
}
