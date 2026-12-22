/**
 * digest_opened without tracking pixels: links in digest emails point at a signed redirect (`/l/<token>`) that counts
 * one click and sends the person on to an app path. The token is HMAC-signed, carries the workspace id, the
 * recipient's actor HMAC (never the user id or address), which link was clicked and an expiry. The target is always
 * an app-relative path on the configured base URL, so the handler is not an open redirect.
 */
import { createHmac, timingSafeEqual } from 'node:crypto';
import type { IncomingMessage, ServerResponse } from 'node:http';
import type { EventSink, Logger, TenantId } from '@cvecatcher/contracts';
import { ACTOR_RE, DIGEST_LINKS, TENANT_ID_RE } from '../schema.js';

export type DigestLink = (typeof DIGEST_LINKS)[number];
export const DIGEST_LINK_TTL_MS = 60 * 86_400_000;
export const DIGEST_LINK_PREFIX = '/l/';
const PATH_RE = /^\/(?!\/)[A-Za-z0-9._~\-/]*(\?[A-Za-z0-9._~\-=&%]*)?(#[A-Za-z0-9._~\-]*)?$/;

interface Payload { t: TenantId; a?: string; l: DigestLink; p: string; e: number }

export interface DigestLinkSignerOptions {
  /** At least 32 bytes, from the secret store. */
  secret: string;
  /** Public base of the link host (where createDigestLinkHandler is mounted), e.g. https://api.example.com */
  linkBaseUrl: string;
  /** Where the redirect lands, e.g. https://app.example.com */
  appBaseUrl: string;
  now?: () => number;
}

export class DigestLinkSigner {
  private readonly key: Buffer;
  private readonly now: () => number;
  constructor(private readonly opts: DigestLinkSignerOptions) {
    this.key = Buffer.from(opts.secret, 'utf8');
    if (this.key.length < 32) throw new Error('digest link secret must be at least 32 bytes');
    this.now = opts.now ?? Date.now;
  }

  /** A tracked link for an email. `path` is app-relative ("/findings?state=NEW"). */
  link(input: { tenantId: TenantId; actor?: string; link: DigestLink; path: string }): string {
    if (!TENANT_ID_RE.test(input.tenantId)) throw new Error('invalid tenant id');
    if (input.actor !== undefined && !ACTOR_RE.test(input.actor)) throw new Error('actor must be an HMAC');
    if (!(DIGEST_LINKS as readonly string[]).includes(input.link)) throw new Error('unknown link');
    if (!PATH_RE.test(input.path)) throw new Error('path must be app-relative');
    const p: Payload = { t: input.tenantId, l: input.link, p: input.path, e: this.now() + DIGEST_LINK_TTL_MS, ...(input.actor ? { a: input.actor } : {}) };
    const body = Buffer.from(JSON.stringify(p)).toString('base64url');
    return `${this.opts.linkBaseUrl.replace(/\/+$/, '')}${DIGEST_LINK_PREFIX}${body}.${this.sign(body)}`;
  }

  /** The payload of a valid, unexpired token; null otherwise. */
  verify(token: string): Payload | null {
    const [body, sig, extra] = token.split('.');
    if (!body || !sig || extra !== undefined || body.length > 2048) return null;
    const want = Buffer.from(this.sign(body));
    const got = Buffer.from(sig);
    if (want.length !== got.length || !timingSafeEqual(want, got)) return null;
    let p: Payload;
    try {
      p = JSON.parse(Buffer.from(body, 'base64url').toString('utf8')) as Payload;
    } catch {
      return null;
    }
    if (typeof p.e !== 'number' || p.e < this.now()) return null;
    if (typeof p.t !== 'string' || !TENANT_ID_RE.test(p.t) || typeof p.p !== 'string' || !PATH_RE.test(p.p)) return null;
    if (!(DIGEST_LINKS as readonly string[]).includes(p.l)) return null;
    if (p.a !== undefined && (typeof p.a !== 'string' || !ACTOR_RE.test(p.a))) return null;
    return p;
  }

  target(p: Pick<Payload, 'p'>): string {
    return `${this.opts.appBaseUrl.replace(/\/+$/, '')}${p.p}`;
  }

  get appBase(): string {
    return this.opts.appBaseUrl.replace(/\/+$/, '') + '/';
  }

  private sign(body: string): string {
    return createHmac('sha256', this.key).update(`digest-link:v1:${body}`).digest('base64url').slice(0, 32);
  }
}

/**
 * Node handler for GET /l/<token>. Returns false when the path is not a digest link (let the caller continue).
 * Invalid or expired tokens redirect to the app home without counting.
 */
export function createDigestLinkHandler(opts: { signer: DigestLinkSigner; sink: EventSink; logger?: Logger; now?: () => number }) {
  const now = opts.now ?? Date.now;
  return async (req: IncomingMessage, res: ServerResponse, url: URL): Promise<boolean> => {
    if (!url.pathname.startsWith(DIGEST_LINK_PREFIX)) return false;
    if (req.method !== 'GET' && req.method !== 'HEAD') {
      res.writeHead(405, { Allow: 'GET, HEAD' }).end();
      return true;
    }
    const p = opts.signer.verify(url.pathname.slice(DIGEST_LINK_PREFIX.length));
    // HEAD requests are link scanners (mail security gateways): redirect but do not count them.
    if (p && req.method === 'GET') {
      opts.sink
        .record({ name: 'digest_opened', tenantId: p.t, at: new Date(now()).toISOString(), ...(p.a ? { actor: p.a } : {}), props: { link: p.l, source: 'email' } })
        .catch(() => opts.logger?.warn('product event dropped', { event: 'digest_opened' }));
    }
    res.writeHead(302, { Location: p ? opts.signer.target(p) : opts.signer.appBase, 'Cache-Control': 'no-store', 'Referrer-Policy': 'no-referrer' }).end();
    return true;
  };
}
