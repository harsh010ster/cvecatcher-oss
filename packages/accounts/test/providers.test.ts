import { describe, expect, it } from 'vitest';
import { randomBytes } from 'node:crypto';
import { LoginError } from '../src/errors.js';
import { LoginFlow } from '../src/login-flow.js';
import {
  bitbucketProvider,
  githubProvider,
  gitlabProvider,
  googleProvider,
  LoginProviderRegistry,
  loginProvidersFromEnv,
  microsoftProvider,
} from '../src/providers/catalog.js';
import { CLIENT, FakeOAuthServer, FIXTURE_NAMES, loadFixture, type FixtureName } from './fake-oauth.js';

const NOW = Date.parse('2026-11-29T10:00:00Z') / 1000;
const SELF_MANAGED = 'https://gitlab.acme.example';

function world() {
  const http = new FakeOAuthServer();
  const registry = new LoginProviderRegistry([
    githubProvider(CLIENT, http),
    gitlabProvider(CLIENT, http),
    gitlabProvider(CLIENT, http, SELF_MANAGED),
    bitbucketProvider(CLIENT, http),
    microsoftProvider(CLIENT, http),
    googleProvider(CLIENT, http),
  ]);
  const flow = new LoginFlow({ providers: registry, secret: randomBytes(32), callbackUrl: (p) => `https://api.cvecatcher.example/v1/auth/${p}/callback` });
  return { http, registry, flow };
}

const CASES: { fixture: FixtureName; provider: string; host?: string }[] = [
  { fixture: 'github', provider: 'github' },
  { fixture: 'gitlab', provider: 'gitlab' },
  { fixture: 'gitlab-self-managed', provider: 'gitlab', host: SELF_MANAGED },
  { fixture: 'bitbucket', provider: 'bitbucket' },
  { fixture: 'microsoft', provider: 'microsoft' },
  { fixture: 'google', provider: 'google' },
];

describe('login providers: authorization code + PKCE', () => {
  it('covers every recorded fixture', () => {
    expect(CASES.map((c) => c.fixture).sort()).toEqual([...FIXTURE_NAMES].sort());
  });

  it.each(CASES)('$fixture happy path', async ({ fixture, provider, host }) => {
    const { http, flow } = world();
    const begun = flow.begin({ provider, ...(host ? { host } : {}), returnTo: '/onboarding', region: 'us' }, NOW);
    const url = new URL(begun.authorizationUrl);
    expect(url.protocol).toBe('https:');
    expect(url.searchParams.get('code_challenge_method')).toBe('S256');
    expect(url.searchParams.get('redirect_uri')).toBe(`https://api.cvecatcher.example/v1/auth/${provider}/callback`);
    expect(begun.authorizationUrl).not.toContain(CLIENT.clientSecret);
    expect(begun.stateCookie).not.toContain(url.searchParams.get('state')!); // sealed, not readable

    const { code, state } = http.approve(begun.authorizationUrl);
    const done = await flow.complete({ provider, stateCookie: begun.stateCookie, query: { code, state } }, NOW + 30);
    const want = loadFixture(fixture).expect;
    expect(done.profile).toEqual({ provider, ...want });
    expect(done.returnTo).toBe('/onboarding');
    expect(done.region).toBe('us');

    // The code went to the token endpoint with the verifier; the secret only in the body or Basic header.
    const tokenReq = http.requests.find((r) => r.method === 'POST')!;
    expect(tokenReq.body).toMatch(/code_verifier=/);
    expect(tokenReq.url).not.toContain(CLIENT.clientSecret);
  });

  it('rejects a callback whose state does not match the cookie', async () => {
    const { http, flow } = world();
    const a = flow.begin({ provider: 'github' }, NOW);
    const b = flow.begin({ provider: 'github' }, NOW);
    const { code } = http.approve(a.authorizationUrl);
    const stateB = new URL(b.authorizationUrl).searchParams.get('state')!;
    await expect(flow.complete({ provider: 'github', stateCookie: a.stateCookie, query: { code, state: stateB } }, NOW)).rejects.toMatchObject({ code: 'state_mismatch' });
    await expect(flow.complete({ provider: 'github', stateCookie: undefined, query: { code, state: 'x' } }, NOW)).rejects.toMatchObject({ code: 'state_mismatch' });
    await expect(flow.complete({ provider: 'github', stateCookie: a.stateCookie + 'x', query: { code, state: 'x' } }, NOW)).rejects.toMatchObject({ code: 'state_mismatch' });
    // A cookie minted for one provider does not complete another.
    await expect(flow.complete({ provider: 'google', stateCookie: a.stateCookie, query: { code, state: new URL(a.authorizationUrl).searchParams.get('state') } }, NOW)).rejects.toMatchObject({ code: 'state_mismatch' });
  });

  it('rejects an expired state and a provider error', async () => {
    const { http, flow } = world();
    const a = flow.begin({ provider: 'google' }, NOW);
    const { code, state } = http.approve(a.authorizationUrl);
    await expect(flow.complete({ provider: 'google', stateCookie: a.stateCookie, query: { code, state } }, NOW + 601)).rejects.toMatchObject({ code: 'state_expired' });
    await expect(flow.complete({ provider: 'google', stateCookie: a.stateCookie, query: { error: 'access_denied', state } }, NOW)).rejects.toMatchObject({ code: 'provider_denied' });
  });

  it.each(CASES)('$fixture rejects a PKCE verifier that does not match the challenge', async ({ provider, host }) => {
    const { http, flow, registry } = world();
    const a = flow.begin({ provider, ...(host ? { host } : {}) }, NOW);
    const { code } = http.approve(a.authorizationUrl);
    const p = registry.get(provider, host);
    const err = await p.exchange({ code, codeVerifier: 'wrong-verifier-wrong-verifier-wrong-verifier', redirectUri: `https://api.cvecatcher.example/v1/auth/${provider}/callback` }).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(LoginError);
    expect((err as LoginError).code).toBe('token_exchange_failed');
    expect((err as LoginError).message).not.toContain('AADSTS'); // provider bodies are never echoed
  });

  it('codes are single use', async () => {
    const { http, flow } = world();
    const a = flow.begin({ provider: 'gitlab' }, NOW);
    const { code, state } = http.approve(a.authorizationUrl);
    await flow.complete({ provider: 'gitlab', stateCookie: a.stateCookie, query: { code, state } }, NOW);
    await expect(flow.complete({ provider: 'gitlab', stateCookie: a.stateCookie, query: { code, state } }, NOW)).rejects.toMatchObject({ code: 'token_exchange_failed' });
  });

  it('GitHub without a usable email fails with email_missing; unverified emails are reported as such', async () => {
    const { http, flow } = world();
    http.overrides.set('GET https://api.github.com/user/emails', [{ email: '1+x@users.noreply.github.com', primary: true, verified: true }]);
    let a = flow.begin({ provider: 'github' }, NOW);
    let r = http.approve(a.authorizationUrl);
    await expect(flow.complete({ provider: 'github', stateCookie: a.stateCookie, query: r }, NOW)).rejects.toMatchObject({ code: 'email_missing' });

    http.overrides.set('GET https://api.github.com/user/emails', [{ email: 'ada@example.com', primary: true, verified: false }]);
    a = flow.begin({ provider: 'github' }, NOW);
    r = http.approve(a.authorizationUrl);
    const done = await flow.complete({ provider: 'github', stateCookie: a.stateCookie, query: r }, NOW);
    expect(done.profile.emailVerified).toBe(false);
  });

  it('only configured providers and hosts resolve (no arbitrary GitLab hosts)', () => {
    const { registry } = world();
    expect(() => registry.get('gitlab', 'https://evil.example')).toThrow(/not configured/);
    expect(() => registry.get('gitlab', 'http://gitlab.acme.example')).toThrow(/not configured/);
    expect(() => registry.get('myspace')).toThrow(/unknown/);
    expect(registry.get('gitlab', 'https://gitlab.com').host).toBeUndefined();
    expect(registry.list().map((p) => p.key)).toEqual(['github', 'gitlab', 'gitlab', 'bitbucket', 'microsoft', 'google']);
  });

  it('reads providers from the environment', () => {
    const http = new FakeOAuthServer();
    const reg = loginProvidersFromEnv(
      {
        VC_AUTH_GITHUB_CLIENT_ID: 'a',
        VC_AUTH_GITHUB_CLIENT_SECRET: 'b',
        VC_AUTH_GITLAB_SELF_MANAGED_URL: SELF_MANAGED,
        VC_AUTH_GITLAB_SELF_MANAGED_CLIENT_ID: 'c',
        VC_AUTH_GITLAB_SELF_MANAGED_CLIENT_SECRET: 'd',
      },
      http,
    );
    expect(reg.list()).toEqual([{ key: 'github' }, { key: 'gitlab', host: SELF_MANAGED }]);
    expect(() => loginProvidersFromEnv({ VC_AUTH_GOOGLE_CLIENT_ID: 'x' }, http)).toThrow(/must be set together/);
    expect(() => loginProvidersFromEnv({ VC_AUTH_GITLAB_SELF_MANAGED_CLIENT_ID: 'x', VC_AUTH_GITLAB_SELF_MANAGED_CLIENT_SECRET: 'y' }, http)).toThrow(/URL is required/);
    const authUrl = new URL(reg.get('github').authorizationUrl({ state: 's', codeChallenge: 'c', redirectUri: 'https://x/cb' }));
    expect(authUrl.searchParams.get('client_id')).toBe('a');
  });
});
