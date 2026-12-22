/**
 * SessionIssuer: our own signed sessions for the hosted product.
 *
 * - Access token: compact JWS, HS256, 12 h, claims { iss, aud, sub, tenantId, role, iat, exp, sid }. The key comes
 *   from the SecretStore (`accounts.session_signing_key` under the `platform` tenant); several keys may be passed for
 *   rotation (the first signs, all verify, selected by `kid`).
 * - Refresh token: opaque `<sid>.<secret>`, 30 days, rotated on every use; only sha256(secret) is stored. Presenting
 *   an already-rotated refresh token is treated as theft and revokes every session of that person in that workspace.
 * - Revocation: every issued session is recorded in the `sessions` table; verify() rejects revoked sessions, so
 *   sign-out, role changes and removals take effect immediately rather than at expiry.
 * - CSRF: a token bound to the session (HMAC of its id) for cookie-authenticated mutations.
 */
import { randomBytes } from 'node:crypto';
import type { Logger, SecretStore, SessionClaims, SessionIssuer, TenantId, WorkspaceRole } from '@cvecatcher/contracts';
import { hmac, randomId, randomToken, safeEqual, sha256 } from './crypto.js';
import type { SessionStore } from './session-store.js';

export const SESSION_KEY_SECRET = 'accounts.session_signing_key';
/** SecretStore tenant for platform-wide (not per-workspace) secrets. */
export const PLATFORM_SECRET_TENANT: TenantId = 'platform';
export const SESSION_TTL_SEC = 12 * 3600;
export const REFRESH_TTL_SEC = 30 * 24 * 3600;
const ROLES: readonly WorkspaceRole[] = ['owner', 'admin', 'member', 'viewer'];

export interface SigningKey {
  kid: string;
  /** At least 32 bytes. */
  secret: Uint8Array;
}

/** Loads the session signing key, creating a random 256-bit key on first start. The key is never logged. */
export async function loadOrCreateSessionKey(secrets: SecretStore, logger?: Logger): Promise<SigningKey> {
  const existing = await secrets.get(PLATFORM_SECRET_TENANT, SESSION_KEY_SECRET);
  if (existing) return parseKey(existing);
  const fresh = `k${Date.now().toString(36)}:${randomBytes(32).toString('base64url')}`;
  await secrets.put(PLATFORM_SECRET_TENANT, SESSION_KEY_SECRET, fresh);
  logger?.warn('created a new session signing key (first start)');
  return parseKey((await secrets.get(PLATFORM_SECRET_TENANT, SESSION_KEY_SECRET)) ?? fresh);
}

/** Stored form: "<kid>:<base64url secret>". */
export function parseKey(stored: string): SigningKey {
  const i = stored.indexOf(':');
  if (i <= 0) throw new Error('session signing key is malformed');
  const secret = Buffer.from(stored.slice(i + 1), 'base64url');
  if (secret.length < 32) throw new Error('session signing key must be at least 32 bytes');
  return { kid: stored.slice(0, i), secret };
}

export interface JwtSessionIssuerOptions {
  keys: SigningKey[];
  /** Revocation list and refresh tokens. Without it, sessions cannot be revoked or refreshed (tests only). */
  store?: SessionStore;
  sessionTtlSec?: number;
  refreshTtlSec?: number;
  issuer?: string;
  audience?: string;
  /** Allowed clock skew for iat (seconds). Default 30. */
  clockToleranceSec?: number;
}

export type VerifiedSession = SessionClaims & { sid: string };

export interface StartedSession {
  token: string;
  refreshToken: string;
  sessionId: string;
  /** Seconds since epoch. */
  expiresAt: number;
  refreshExpiresAt: number;
}

const b64json = (v: unknown) => Buffer.from(JSON.stringify(v)).toString('base64url');
const iso = (sec: number) => new Date(sec * 1000).toISOString();

export class JwtSessionIssuer implements SessionIssuer {
  private readonly ttl: number;
  private readonly refreshTtl: number;
  private readonly iss: string;
  private readonly aud: string;
  private readonly skew: number;

  constructor(private readonly opts: JwtSessionIssuerOptions) {
    if (!opts.keys.length) throw new Error('JwtSessionIssuer needs at least one key');
    for (const k of opts.keys) if (k.secret.length < 32) throw new Error('session signing keys must be at least 32 bytes');
    this.ttl = opts.sessionTtlSec ?? SESSION_TTL_SEC;
    this.refreshTtl = opts.refreshTtlSec ?? REFRESH_TTL_SEC;
    this.iss = opts.issuer ?? 'cvecatcher';
    this.aud = opts.audience ?? 'cvecatcher-session';
    this.skew = opts.clockToleranceSec ?? 30;
  }

  /** SessionIssuer contract: the access token only (the session is still recorded, so it can be revoked). */
  async issue(claims: Omit<SessionClaims, 'iat' | 'exp'>, now: number): Promise<string> {
    return (await this.start(claims, now)).token;
  }

  /** Issues an access token plus a refresh token and records the session. */
  async start(claims: Omit<SessionClaims, 'iat' | 'exp'>, now: number): Promise<StartedSession> {
    if (!claims.sub || !claims.tenantId || !ROLES.includes(claims.role)) throw new Error('session claims need sub, tenantId and a workspace role');
    const iat = Math.floor(now);
    const sid = randomId('ses');
    const secret = randomToken();
    const exp = iat + this.ttl;
    const refreshExp = iat + this.refreshTtl;
    await this.opts.store?.record({
      id: sid,
      userId: claims.sub,
      tenantId: claims.tenantId,
      refreshHash: sha256(secret),
      issuedAt: iso(iat),
      expiresAt: iso(exp),
      refreshExpiresAt: iso(refreshExp),
    });
    return { token: this.sign({ sub: claims.sub, tenantId: claims.tenantId, role: claims.role, iat, exp, sid }), refreshToken: `${sid}.${secret}`, sessionId: sid, expiresAt: exp, refreshExpiresAt: refreshExp };
  }

  private sign(c: VerifiedSession): string {
    const key = this.opts.keys[0]!;
    const input = `${b64json({ alg: 'HS256', typ: 'JWT', kid: key.kid })}.${b64json({ iss: this.iss, aud: this.aud, ...c })}`;
    return `${input}.${hmac(key.secret, input)}`;
  }

  /** Signature, issuer, audience, expiry and (with a store) revocation. Null on any problem, never throws. */
  async verify(token: string, now: number): Promise<VerifiedSession | null> {
    if (typeof token !== 'string' || token.length > 4096) return null;
    const parts = token.split('.');
    if (parts.length !== 3) return null;
    const [h, p, s] = parts as [string, string, string];
    let header: Record<string, unknown>;
    let payload: Record<string, unknown>;
    try {
      header = JSON.parse(Buffer.from(h, 'base64url').toString('utf8')) as Record<string, unknown>;
      payload = JSON.parse(Buffer.from(p, 'base64url').toString('utf8')) as Record<string, unknown>;
    } catch {
      return null;
    }
    if (!header || header['alg'] !== 'HS256' || header['crit'] !== undefined) return null;
    const key = this.opts.keys.find((k) => k.kid === header['kid']);
    if (!key || !safeEqual(hmac(key.secret, `${h}.${p}`), s)) return null;
    if (!payload || payload['iss'] !== this.iss || payload['aud'] !== this.aud) return null;
    const { sub, tenantId, role, iat, exp, sid } = payload;
    if (typeof sub !== 'string' || !sub || typeof tenantId !== 'string' || !tenantId || typeof sid !== 'string' || !sid) return null;
    if (typeof role !== 'string' || !ROLES.includes(role as WorkspaceRole)) return null;
    if (typeof iat !== 'number' || typeof exp !== 'number') return null;
    const t = Math.floor(now);
    if (t >= exp || iat > t + this.skew) return null;
    if (this.opts.store && !(await this.opts.store.isActive(sid, iso(t)))) return null;
    return { sub, tenantId, role: role as WorkspaceRole, iat, exp, sid };
  }

  /**
   * Rotates a refresh token. `currentRole` re-reads the membership, so a removed member cannot refresh and the new
   * token carries the current role. Returns null when the token is unknown, expired, revoked or reused.
   */
  async refresh(refreshToken: string, now: number, currentRole: (userId: string, tenantId: TenantId) => Promise<WorkspaceRole | null>): Promise<StartedSession | null> {
    const store = this.opts.store;
    if (!store || typeof refreshToken !== 'string' || refreshToken.length > 512) return null;
    const dot = refreshToken.indexOf('.');
    if (dot <= 0) return null;
    const sid = refreshToken.slice(0, dot);
    const secret = refreshToken.slice(dot + 1);
    const rec = await store.get(sid);
    if (!rec || !safeEqual(sha256(secret), rec.refreshHash)) return null;
    const at = iso(Math.floor(now));
    if (rec.revokedAt) {
      // A rotated token presented again: someone else holds a copy. End every session of this person here.
      if (rec.replacedBy) await store.revokeUser(rec.userId, rec.tenantId, at);
      return null;
    }
    if (rec.refreshExpiresAt <= at) return null;
    const role = await currentRole(rec.userId, rec.tenantId);
    if (!role) {
      await store.revoke(sid, at);
      return null;
    }
    const next = await this.start({ sub: rec.userId, tenantId: rec.tenantId, role }, now);
    if (!(await store.replace(sid, next.sessionId, at))) {
      await store.revoke(next.sessionId, at);
      return null;
    }
    return next;
  }

  /** Sign-out of one session. */
  async revoke(sessionId: string, now: number): Promise<void> {
    await this.opts.store?.revoke(sessionId, iso(Math.floor(now)));
  }

  /** CSRF token bound to a session; the web app echoes it in the X-CSRF-Token header on mutations. */
  csrfToken(sessionId: string): string {
    return hmac(this.opts.keys[0]!.secret, `csrf:${sessionId}`);
  }

  verifyCsrf(sessionId: string, token: string | undefined): boolean {
    if (typeof token !== 'string' || !token) return false;
    return this.opts.keys.some((k) => safeEqual(hmac(k.secret, `csrf:${sessionId}`), token));
  }
}
