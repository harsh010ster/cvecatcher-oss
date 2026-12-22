/**
 * The browser side of an OAuth sign-in, stateless on the server:
 * begin() picks state, PKCE verifier and nonce and seals them (AES-256-GCM, key derived from the session key) into a
 * short-lived httpOnly cookie; complete() opens the cookie, checks the `state` query parameter against it, and
 * exchanges the code with the verifier. A callback without the matching cookie (login CSRF, a link opened in
 * another browser, replay after expiry) is rejected.
 */
import { createCipheriv, createDecipheriv, createHash, randomBytes } from 'node:crypto';
import type { ProviderProfile, Region } from '@cvecatcher/contracts';
import { createPkce, randomToken, safeEqual } from './crypto.js';
import { LoginError } from './errors.js';
import type { LoginProviderRegistry } from './providers/catalog.js';

export const LOGIN_STATE_TTL_SEC = 600;

export interface LoginFlowOptions {
  providers: LoginProviderRegistry;
  /** Secret for sealing the state cookie (the session signing key's secret is fine; a sub-key is derived). */
  secret: Uint8Array;
  /** The redirect URI registered with the provider, e.g. https://api.example.com/v1/auth/github/callback. */
  callbackUrl(provider: string): string;
  stateTtlSec?: number;
}

/** Opaque to callers; carried between begin() and complete() by the state cookie. */
interface SealedState {
  p: string; // provider
  h?: string; // host
  s: string; // state
  v: string; // PKCE verifier
  n: string; // nonce
  r?: string; // return path
  g?: Region; // region for a new workspace
  e: number; // expiry (s)
}

export interface BeginLogin {
  provider: string;
  host?: string;
  /** Validated by the caller (open-redirect safe path). */
  returnTo?: string;
  region?: Region;
}

export interface CompletedLogin {
  profile: ProviderProfile;
  returnTo?: string;
  region?: Region;
}

export class LoginFlow {
  private readonly key: Buffer;
  private readonly ttl: number;

  constructor(private readonly opts: LoginFlowOptions) {
    this.key = createHash('sha256').update('cvecatcher login-state v1').update(opts.secret).digest();
    this.ttl = opts.stateTtlSec ?? LOGIN_STATE_TTL_SEC;
  }

  begin(req: BeginLogin, nowSec: number): { authorizationUrl: string; stateCookie: string; maxAgeSec: number } {
    const provider = this.opts.providers.get(req.provider, req.host);
    const pkce = createPkce();
    const st: SealedState = {
      p: provider.key,
      ...(provider.host ? { h: provider.host } : {}),
      s: randomToken(24),
      v: pkce.verifier,
      n: randomToken(16),
      ...(req.returnTo ? { r: req.returnTo } : {}),
      ...(req.region ? { g: req.region } : {}),
      e: Math.floor(nowSec) + this.ttl,
    };
    const authorizationUrl = provider.authorizationUrl({ state: st.s, codeChallenge: pkce.challenge, redirectUri: this.opts.callbackUrl(provider.key), nonce: st.n });
    return { authorizationUrl, stateCookie: this.seal(st), maxAgeSec: this.ttl };
  }

  async complete(
    req: { provider: string; stateCookie: string | undefined; query: { code?: string | null; state?: string | null; error?: string | null } },
    nowSec: number,
  ): Promise<CompletedLogin> {
    const st = req.stateCookie ? this.open(req.stateCookie) : null;
    if (!st || st.p !== req.provider) throw new LoginError('state_mismatch', 'sign-in state is missing or does not match; start again');
    if (!req.query.state || !safeEqual(req.query.state, st.s)) throw new LoginError('state_mismatch', 'sign-in state is missing or does not match; start again');
    if (Math.floor(nowSec) >= st.e) throw new LoginError('state_expired', 'sign-in took too long; start again');
    if (req.query.error) throw new LoginError('provider_denied', 'the provider did not grant access');
    if (!req.query.code || req.query.code.length > 2048) throw new LoginError('state_mismatch', 'authorization code missing');
    const provider = this.opts.providers.get(st.p, st.h);
    const profile = await provider.exchange({ code: req.query.code, codeVerifier: st.v, redirectUri: this.opts.callbackUrl(provider.key) });
    return { profile, ...(st.r ? { returnTo: st.r } : {}), ...(st.g ? { region: st.g } : {}) };
  }

  private seal(st: SealedState): string {
    const iv = randomBytes(12);
    const c = createCipheriv('aes-256-gcm', this.key, iv);
    const ct = Buffer.concat([c.update(JSON.stringify(st), 'utf8'), c.final()]);
    return Buffer.concat([iv, c.getAuthTag(), ct]).toString('base64url');
  }

  private open(v: string): SealedState | null {
    if (v.length > 4096 || !/^[A-Za-z0-9_-]+$/.test(v)) return null;
    const buf = Buffer.from(v, 'base64url');
    if (buf.length < 29) return null;
    try {
      const d = createDecipheriv('aes-256-gcm', this.key, buf.subarray(0, 12));
      d.setAuthTag(buf.subarray(12, 28));
      const pt = Buffer.concat([d.update(buf.subarray(28)), d.final()]).toString('utf8');
      const st = JSON.parse(pt) as SealedState;
      return typeof st.s === 'string' && typeof st.v === 'string' && typeof st.e === 'number' ? st : null;
    } catch {
      return null;
    }
  }
}
