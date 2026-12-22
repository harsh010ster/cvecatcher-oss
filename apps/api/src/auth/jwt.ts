/**
 * OIDC access-token verification: JWS compact serialization, signature checked against the issuer's JWKS with
 * node:crypto (no extra dependency). Only asymmetric algorithms are accepted; "none" and HMAC are always rejected,
 * so a token can never be verified with a public key used as an HMAC secret.
 */
import { createPublicKey, verify as cryptoVerify, type JsonWebKey, type KeyObject } from 'node:crypto';
import type { Clock, HttpClient, Logger } from '@cvecatcher/contracts';

export type JwtAlgorithm = 'RS256' | 'RS384' | 'RS512' | 'PS256' | 'PS384' | 'PS512' | 'ES256' | 'ES384' | 'ES512' | 'EdDSA';
export const SUPPORTED_ALGORITHMS: readonly JwtAlgorithm[] = ['RS256', 'RS384', 'RS512', 'PS256', 'PS384', 'PS512', 'ES256', 'ES384', 'ES512', 'EdDSA'];

export type JwtClaims = Record<string, unknown> & {
  iss?: string;
  sub?: string;
  aud?: string | string[];
  exp?: number;
  nbf?: number;
  iat?: number;
};

/** Why a token was rejected. The message is safe to log and to return (it never contains the token). */
export class TokenError extends Error {
  constructor(readonly reason: string) {
    super(reason);
    this.name = 'TokenError';
  }
}

export interface Jwk extends JsonWebKey {
  kid?: string;
  alg?: string;
  use?: string;
}

export interface JwksSource {
  /** Returns the key for `kid` (or the single key when the token has no kid), refreshing the set when unknown. */
  getKey(kid: string | undefined, alg: JwtAlgorithm): Promise<KeyObject>;
}

export interface JwksClientOptions {
  /** Explicit JWKS URL; otherwise discovered from `${issuer}/.well-known/openid-configuration`. */
  jwksUrl?: string;
  issuer: string;
  http: HttpClient;
  clock?: Clock;
  logger?: Logger;
  /** How long a fetched key set is used before it is refetched. Default 10 minutes. */
  cacheTtlMs?: number;
  /** Minimum time between refetches triggered by an unknown kid (DoS guard). Default 30 s. */
  minRefreshIntervalMs?: number;
}

function requireHttps(url: string, what: string): string {
  let u: URL;
  try {
    u = new URL(url);
  } catch {
    throw new TokenError(`${what} is not a valid URL`);
  }
  const loopback = u.hostname === 'localhost' || u.hostname === '127.0.0.1' || u.hostname === '[::1]';
  if (u.protocol !== 'https:' && !(u.protocol === 'http:' && loopback)) throw new TokenError(`${what} must use https`);
  return u.toString();
}

/** Fetches and caches the issuer's JSON Web Key Set through the injected HttpClient. */
export class JwksClient implements JwksSource {
  private keys: Map<string, { jwk: Jwk; key: KeyObject }> | null = null;
  private fetchedAt = 0;
  private lastRefresh = -Infinity;
  private inflight: Promise<void> | null = null;
  private resolvedJwksUrl: string | undefined;
  private readonly clock: Clock;
  private readonly ttl: number;
  private readonly minRefresh: number;

  constructor(private readonly opts: JwksClientOptions) {
    this.clock = opts.clock ?? { now: () => new Date() };
    this.ttl = opts.cacheTtlMs ?? 10 * 60_000;
    this.minRefresh = opts.minRefreshIntervalMs ?? 30_000;
    this.resolvedJwksUrl = opts.jwksUrl ? requireHttps(opts.jwksUrl, 'JWKS URL') : undefined;
  }

  async getKey(kid: string | undefined, alg: JwtAlgorithm): Promise<KeyObject> {
    const now = this.clock.now().getTime();
    if (!this.keys || now - this.fetchedAt > this.ttl) await this.refresh();
    let hit = this.pick(kid, alg);
    if (!hit && now - this.lastRefresh >= this.minRefresh) {
      await this.refresh();
      hit = this.pick(kid, alg);
    }
    if (!hit) throw new TokenError('no matching signing key');
    return hit;
  }

  /** True once a key set has been fetched successfully (used by /readyz). */
  get loaded(): boolean {
    return this.keys !== null;
  }

  private pick(kid: string | undefined, alg: JwtAlgorithm): KeyObject | null {
    if (!this.keys) return null;
    const candidates = [...this.keys.values()].filter((k) => (kid === undefined || k.jwk.kid === kid) && (!k.jwk.alg || k.jwk.alg === alg) && (!k.jwk.use || k.jwk.use === 'sig'));
    // Without a kid the token is only accepted when exactly one key could have signed it.
    if (kid === undefined && candidates.length !== 1) return null;
    return candidates[0]?.key ?? null;
  }

  async refresh(): Promise<void> {
    if (!this.inflight) {
      this.inflight = this.load().finally(() => {
        this.inflight = null;
      });
    }
    return this.inflight;
  }

  private async getJson(url: string): Promise<unknown> {
    const res = await this.opts.http.request({ method: 'GET', url, headers: { accept: 'application/json' }, timeoutMs: 10_000 });
    if (res.status !== 200) throw new TokenError(`identity provider returned HTTP ${res.status}`);
    try {
      return JSON.parse(new TextDecoder().decode(res.body)) as unknown;
    } catch {
      throw new TokenError('identity provider returned invalid JSON');
    }
  }

  private async load(): Promise<void> {
    this.lastRefresh = this.clock.now().getTime();
    if (!this.resolvedJwksUrl) {
      const discoveryUrl = `${this.opts.issuer.replace(/\/+$/, '')}/.well-known/openid-configuration`;
      const doc = (await this.getJson(requireHttps(discoveryUrl, 'issuer'))) as { issuer?: unknown; jwks_uri?: unknown } | null;
      if (!doc || typeof doc.jwks_uri !== 'string') throw new TokenError('OIDC discovery document has no jwks_uri');
      if (doc.issuer !== this.opts.issuer) throw new TokenError('OIDC discovery issuer mismatch');
      this.resolvedJwksUrl = requireHttps(doc.jwks_uri, 'jwks_uri');
    }
    const set = (await this.getJson(this.resolvedJwksUrl)) as { keys?: unknown } | null;
    if (!set || !Array.isArray(set.keys)) throw new TokenError('JWKS has no keys');
    const keys = new Map<string, { jwk: Jwk; key: KeyObject }>();
    set.keys.forEach((raw: unknown, i: number) => {
      if (!raw || typeof raw !== 'object') return;
      const jwk = raw as Jwk;
      if (jwk.kty === 'oct') return; // never accept symmetric keys from a JWKS
      try {
        const key = createPublicKey({ key: jwk, format: 'jwk' });
        keys.set(jwk.kid ?? `#${i}`, { jwk, key });
      } catch {
        this.opts.logger?.warn('jwks: skipping unusable key', { kid: jwk.kid ?? null, kty: jwk.kty ?? null });
      }
    });
    this.keys = keys;
    this.fetchedAt = this.clock.now().getTime();
  }
}

export interface VerifyOptions {
  issuer: string;
  /** Accepted audiences; the token's `aud` must contain at least one. */
  audience: string[];
  clock?: Clock;
  /** Allowed clock skew in seconds for exp/nbf/iat. Default 60. */
  clockToleranceSec?: number;
  algorithms?: readonly JwtAlgorithm[];
  /** Reject tokens issued longer ago than this (seconds), when `iat` is present. Default: no limit. */
  maxAgeSec?: number;
}

function b64urlDecode(s: string, what: string): Buffer {
  if (!/^[A-Za-z0-9_-]*$/.test(s)) throw new TokenError(`malformed token ${what}`);
  return Buffer.from(s, 'base64url');
}

function parseJson(buf: Buffer, what: string): Record<string, unknown> {
  try {
    const v = JSON.parse(buf.toString('utf8')) as unknown;
    if (!v || typeof v !== 'object' || Array.isArray(v)) throw new Error();
    return v as Record<string, unknown>;
  } catch {
    throw new TokenError(`malformed token ${what}`);
  }
}

function verifySignature(alg: JwtAlgorithm, key: KeyObject, data: Buffer, sig: Buffer): boolean {
  const hash = alg === 'EdDSA' ? null : `sha${alg.slice(2)}`;
  if (alg.startsWith('RS')) {
    if (key.asymmetricKeyType !== 'rsa') return false;
    return cryptoVerify(hash, data, key, sig);
  }
  if (alg.startsWith('PS')) {
    if (key.asymmetricKeyType !== 'rsa' && key.asymmetricKeyType !== 'rsa-pss') return false;
    return cryptoVerify(hash, data, { key, padding: 6 /* RSA_PKCS1_PSS_PADDING */, saltLength: Number(alg.slice(2)) / 8 }, sig);
  }
  if (alg.startsWith('ES')) {
    if (key.asymmetricKeyType !== 'ec') return false;
    return cryptoVerify(hash, data, { key, dsaEncoding: 'ieee-p1363' }, sig);
  }
  if (key.asymmetricKeyType !== 'ed25519' && key.asymmetricKeyType !== 'ed448') return false;
  return cryptoVerify(null, data, key, sig);
}

/** Verifies a compact JWS and its registered claims. Throws TokenError on any problem. */
export async function verifyJwt(token: string, keys: JwksSource, opts: VerifyOptions): Promise<JwtClaims> {
  if (token.length > 16 * 1024) throw new TokenError('token too large');
  const parts = token.split('.');
  if (parts.length !== 3) throw new TokenError('malformed token');
  const [h, p, s] = parts as [string, string, string];
  const header = parseJson(b64urlDecode(h, 'header'), 'header');
  const alg = header['alg'];
  const allowed = opts.algorithms ?? SUPPORTED_ALGORITHMS;
  if (typeof alg !== 'string' || !(allowed as readonly string[]).includes(alg)) throw new TokenError('unsupported token algorithm');
  if (header['crit'] !== undefined) throw new TokenError('unsupported critical header');
  const kid = header['kid'];
  if (kid !== undefined && typeof kid !== 'string') throw new TokenError('malformed kid');
  const key = await keys.getKey(kid, alg as JwtAlgorithm);
  if (!verifySignature(alg as JwtAlgorithm, key, Buffer.from(`${h}.${p}`, 'ascii'), b64urlDecode(s, 'signature'))) {
    throw new TokenError('invalid token signature');
  }
  const claims = parseJson(b64urlDecode(p, 'payload'), 'payload') as JwtClaims;
  const now = Math.floor((opts.clock ?? { now: () => new Date() }).now().getTime() / 1000);
  const skew = opts.clockToleranceSec ?? 60;
  if (claims.iss !== opts.issuer) throw new TokenError('unexpected token issuer');
  const aud = typeof claims.aud === 'string' ? [claims.aud] : Array.isArray(claims.aud) ? claims.aud : [];
  if (!aud.some((a) => opts.audience.includes(a))) throw new TokenError('unexpected token audience');
  if (typeof claims.exp !== 'number') throw new TokenError('token has no expiry');
  if (now - skew >= claims.exp) throw new TokenError('token expired');
  if (claims.nbf !== undefined && (typeof claims.nbf !== 'number' || now + skew < claims.nbf)) throw new TokenError('token not yet valid');
  if (claims.iat !== undefined) {
    if (typeof claims.iat !== 'number' || claims.iat > now + skew) throw new TokenError('token issued in the future');
    if (opts.maxAgeSec !== undefined && now - claims.iat > opts.maxAgeSec + skew) throw new TokenError('token too old');
  }
  if (typeof claims.sub !== 'string' || !claims.sub) throw new TokenError('token has no subject');
  return claims;
}
