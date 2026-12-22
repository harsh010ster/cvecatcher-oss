/**
 * OAuth 2.0 / OIDC authorization-code flow with PKCE (S256), through the injected HttpClient. No SDKs.
 * Each provider supplies its endpoints, scopes and a profile reader; this module does the protocol.
 */
import type { HttpClient, LoginProviderKey, ProviderProfile } from '@cvecatcher/contracts';
import { LoginError } from '../errors.js';

export interface OAuthClientConfig {
  clientId: string;
  clientSecret: string;
}

export interface AuthorizationRequest {
  state: string;
  codeChallenge: string;
  redirectUri: string;
  /** OIDC nonce (Google, Microsoft, GitLab). */
  nonce?: string;
}

export interface CodeExchange {
  code: string;
  codeVerifier: string;
  redirectUri: string;
}

/** A sign-in method that goes through a provider's authorize page. */
export interface LoginProvider {
  readonly key: Exclude<LoginProviderKey, 'email'>;
  /** Base URL for self-managed hosts (GitLab); undefined for the public cloud. */
  readonly host?: string;
  authorizationUrl(req: AuthorizationRequest): string;
  /** Exchanges the code (with the PKCE verifier) and reads the person's profile. Throws LoginError. */
  exchange(req: CodeExchange): Promise<ProviderProfile>;
}

export interface TokenResponse {
  access_token: string;
  token_type?: string;
  id_token?: string;
  scope?: string;
}

export interface OAuthProviderSpec {
  key: Exclude<LoginProviderKey, 'email'>;
  host?: string;
  authorizeUrl: string;
  tokenUrl: string;
  scopes: string[];
  /** Extra authorize parameters (e.g. prompt). */
  authorizeParams?: Record<string, string>;
  /** 'body' (client_id + client_secret form fields) or 'basic' (HTTP Basic). Default 'body'. */
  clientAuth?: 'body' | 'basic';
  /** Whether the provider is OIDC (adds nonce). */
  oidc?: boolean;
  readProfile(api: ProviderApi, token: TokenResponse): Promise<Omit<ProviderProfile, 'provider' | 'host'>>;
}

const TIMEOUT_MS = 10_000;

/** Authenticated JSON GETs against a provider API, with errors that never echo provider bodies. */
export class ProviderApi {
  constructor(private readonly http: HttpClient, private readonly accessToken: string, private readonly provider: string) {}

  async get<T>(url: string, headers: Record<string, string> = {}): Promise<T> {
    const res = await this.http.request({
      method: 'GET',
      url,
      headers: { accept: 'application/json', authorization: `Bearer ${this.accessToken}`, 'user-agent': 'cvecatcher', ...headers },
      timeoutMs: TIMEOUT_MS,
    });
    if (res.status !== 200) throw new LoginError('profile_failed', `${this.provider} profile request returned HTTP ${res.status}`);
    return parseJson<T>(res.body, this.provider, 'profile_failed');
  }
}

function parseJson<T>(body: Uint8Array, provider: string, code: 'profile_failed' | 'token_exchange_failed'): T {
  try {
    return JSON.parse(new TextDecoder().decode(body)) as T;
  } catch {
    throw new LoginError(code, `${provider} returned invalid JSON`);
  }
}

export function requireHttpsUrl(raw: string, what: string): string {
  let u: URL;
  try {
    u = new URL(raw);
  } catch {
    throw new Error(`${what} is not a valid URL`);
  }
  if (u.protocol !== 'https:') throw new Error(`${what} must use https`);
  if (u.username || u.password || u.search || u.hash) throw new Error(`${what} must be a plain base URL`);
  return u.toString().replace(/\/+$/, '');
}

export class OAuthLoginProvider implements LoginProvider {
  readonly key: Exclude<LoginProviderKey, 'email'>;
  readonly host?: string;

  constructor(private readonly spec: OAuthProviderSpec, private readonly client: OAuthClientConfig, private readonly http: HttpClient) {
    if (!client.clientId || !client.clientSecret) throw new Error(`${spec.key}: client id and secret are required`);
    this.key = spec.key;
    if (spec.host) this.host = spec.host;
  }

  authorizationUrl(req: AuthorizationRequest): string {
    const u = new URL(this.spec.authorizeUrl);
    const params: Record<string, string> = {
      response_type: 'code',
      client_id: this.client.clientId,
      redirect_uri: req.redirectUri,
      scope: this.spec.scopes.join(' '),
      state: req.state,
      code_challenge: req.codeChallenge,
      code_challenge_method: 'S256',
      ...(this.spec.oidc && req.nonce ? { nonce: req.nonce } : {}),
      ...this.spec.authorizeParams,
    };
    for (const [k, v] of Object.entries(params)) u.searchParams.set(k, v);
    return u.toString();
  }

  async exchange(req: CodeExchange): Promise<ProviderProfile> {
    const form = new URLSearchParams({ grant_type: 'authorization_code', code: req.code, redirect_uri: req.redirectUri, code_verifier: req.codeVerifier });
    const headers: Record<string, string> = { accept: 'application/json', 'content-type': 'application/x-www-form-urlencoded', 'user-agent': 'cvecatcher' };
    if (this.spec.clientAuth === 'basic') {
      headers['authorization'] = `Basic ${Buffer.from(`${encodeURIComponent(this.client.clientId)}:${encodeURIComponent(this.client.clientSecret)}`).toString('base64')}`;
    } else {
      form.set('client_id', this.client.clientId);
      form.set('client_secret', this.client.clientSecret);
    }
    const res = await this.http.request({ method: 'POST', url: this.spec.tokenUrl, headers, body: form.toString(), timeoutMs: TIMEOUT_MS });
    // GitHub answers errors with HTTP 200 and { error }; others use 400/401. Never echo the body (it may hold tokens).
    const token = res.status === 200 ? parseJson<Partial<TokenResponse> & { error?: string }>(res.body, this.key, 'token_exchange_failed') : null;
    if (!token || token.error || typeof token.access_token !== 'string' || !token.access_token) {
      throw new LoginError('token_exchange_failed', `${this.key} rejected the authorization code (HTTP ${res.status}${token?.error ? `, ${safeCode(token.error)}` : ''})`);
    }
    if (token.token_type && token.token_type.toLowerCase() !== 'bearer') throw new LoginError('token_exchange_failed', `${this.key} returned an unsupported token type`);
    const profile = await this.spec.readProfile(new ProviderApi(this.http, token.access_token, this.key), token as TokenResponse);
    if (!profile.subject) throw new LoginError('profile_failed', `${this.key} profile has no stable id`);
    if (!profile.email) throw new LoginError('email_missing', `${this.key} did not share an email address; make one visible or use another sign-in method`);
    return { provider: this.key, ...profile, ...(this.host ? { host: this.host } : {}) };
  }
}

/** OAuth error codes are short ASCII identifiers; anything else is dropped. */
function safeCode(v: unknown): string {
  return typeof v === 'string' && /^[a-z0-9_.-]{1,64}$/i.test(v) ? v : 'error';
}
