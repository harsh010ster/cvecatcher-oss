/**
 * Hermetic OAuth authorization server built from recorded provider responses (test/fixtures/*.json).
 * It behaves like the real token endpoints where it matters for security: codes are single-use and bound to the
 * PKCE challenge, redirect URI and client id from the authorize request; profile calls need the issued token.
 */
import { createHash, randomBytes } from 'node:crypto';
import { readFileSync } from 'node:fs';
import type { HttpClient } from '@cvecatcher/contracts';

export interface ProviderFixture {
  tokenUrl: string;
  basicAuth?: boolean;
  token: Record<string, unknown> & { access_token: string };
  errorStatus: number;
  error: Record<string, unknown>;
  responses: Record<string, unknown>;
  expect: { subject: string; email: string; emailVerified: boolean; displayName: string; host?: string };
}

export const FIXTURE_NAMES = ['github', 'gitlab', 'gitlab-self-managed', 'bitbucket', 'microsoft', 'google'] as const;
export type FixtureName = (typeof FIXTURE_NAMES)[number];

export function loadFixture(name: FixtureName): ProviderFixture {
  return JSON.parse(readFileSync(new URL(`./fixtures/${name}.json`, import.meta.url), 'utf8')) as ProviderFixture;
}

export const CLIENT = { clientId: 'client-123', clientSecret: 'secret-xyz-do-not-log' };

interface PendingCode {
  fixture: ProviderFixture;
  challenge: string;
  redirectUri: string;
  clientId: string;
}

export class FakeOAuthServer implements HttpClient {
  readonly requests: { method: string; url: string; headers: Record<string, string>; body?: string }[] = [];
  private readonly codes = new Map<string, PendingCode>();
  private readonly tokens = new Map<string, ProviderFixture>();
  /** Overrides profile responses (e.g. an unverified email) per "METHOD url". */
  readonly overrides = new Map<string, unknown>();

  constructor(private readonly fixtures: ProviderFixture[] = FIXTURE_NAMES.map(loadFixture)) {}

  /** Simulates the person approving on the provider's authorize page: returns the code the provider would send. */
  approve(authorizationUrl: string): { code: string; state: string } {
    const u = new URL(authorizationUrl);
    const q = u.searchParams;
    if (q.get('code_challenge_method') !== 'S256' || !q.get('code_challenge')) throw new Error('fake oauth: PKCE S256 required');
    // The token endpoint sits next to the authorize endpoint, except Google's (another host).
    const fixture = u.host === 'accounts.google.com'
      ? this.fixtures.find((f) => f.tokenUrl === 'https://oauth2.googleapis.com/token')
      : this.fixtures.find((f) => sameDir(new URL(f.tokenUrl), u));
    if (!fixture) throw new Error(`fake oauth: no fixture for ${u.origin}${u.pathname}`);
    const code = randomBytes(12).toString('hex');
    this.codes.set(code, { fixture, challenge: q.get('code_challenge')!, redirectUri: q.get('redirect_uri')!, clientId: q.get('client_id')! });
    return { code, state: q.get('state')! };
  }

  async request(req: Parameters<HttpClient['request']>[0]) {
    const body = typeof req.body === 'string' ? req.body : req.body ? new TextDecoder().decode(req.body) : undefined;
    this.requests.push({ method: req.method, url: req.url, headers: req.headers ?? {}, ...(body !== undefined ? { body } : {}) });
    const fixture = this.fixtures.find((f) => f.tokenUrl === req.url);
    if (req.method === 'POST' && fixture) return this.token(fixture, req.headers ?? {}, body ?? '');
    const auth = (req.headers ?? {})['authorization'] ?? '';
    const tokenFixture = this.tokens.get(auth.replace(/^Bearer /, ''));
    const key = `${req.method} ${req.url}`;
    if (!tokenFixture || !(key in tokenFixture.responses)) return json(401, { message: 'Bad credentials' });
    return json(200, this.overrides.has(key) ? this.overrides.get(key) : tokenFixture.responses[key]);
  }

  private token(f: ProviderFixture, headers: Record<string, string>, body: string) {
    const form = new URLSearchParams(body);
    const code = form.get('code') ?? '';
    const pending = this.codes.get(code);
    this.codes.delete(code); // single use, even when the exchange fails
    let clientId = form.get('client_id');
    let clientSecret = form.get('client_secret');
    if (f.basicAuth) {
      const m = /^Basic (.+)$/.exec(headers['authorization'] ?? '');
      if (!m) return json(401, { error: 'invalid_client' });
      [clientId, clientSecret] = Buffer.from(m[1]!, 'base64').toString().split(':').map(decodeURIComponent) as [string, string];
    }
    const verifier = form.get('code_verifier') ?? '';
    const ok =
      pending &&
      pending.fixture === f &&
      form.get('grant_type') === 'authorization_code' &&
      clientId === pending.clientId &&
      clientSecret === CLIENT.clientSecret &&
      form.get('redirect_uri') === pending.redirectUri &&
      createHash('sha256').update(verifier).digest('base64url') === pending.challenge;
    if (!ok) return json(f.errorStatus, f.error);
    this.tokens.set(f.token.access_token, f);
    return json(200, f.token);
  }
}

function sameDir(a: URL, b: URL): boolean {
  const dir = (u: URL) => u.pathname.split('/').slice(0, -1).join('/');
  return a.host === b.host && dir(a) === dir(b);
}

function json(status: number, body: unknown) {
  return { status, headers: { 'content-type': 'application/json' }, body: new TextEncoder().encode(JSON.stringify(body)) };
}
