/** Hosted configuration parsing (missing / invalid values) and the self-hosted start-up left unchanged. */
import { describe, expect, it } from 'vitest';
import { DeploymentConfigError } from '@cvecatcher/platform-core';
import { describeHostedConfig, isHosted, parseApiConfig, parseHostedConfig, signupAllowed } from '../src/config.js';
import { main } from '../src/main.js';
import { hostedEnv } from './hosted-world.js';

function problems(env: Record<string, string | undefined>): string[] {
  try {
    parseHostedConfig(env);
  } catch (e) {
    if (e instanceof DeploymentConfigError) return e.problems;
    throw e;
  }
  return [];
}

describe('parseHostedConfig', () => {
  it('parses a complete environment', () => {
    const c = parseHostedConfig(hostedEnv({ VC_AUTH_GOOGLE_CLIENT_ID: 'g', VC_AUTH_GOOGLE_CLIENT_SECRET: 'gs', VC_API_CORS_ORIGINS: 'https://admin.example' }));
    expect(c.apiUrl).toBe('https://api.cvecatcher.example');
    expect(c.appUrl).toBe('https://app.cvecatcher.example');
    expect(c.auth.providers).toEqual(['github', 'google']);
    expect(c.auth.emailSignIn).toBe(true);
    expect(c.sessionKeySecrets).toEqual(['accounts.session_signing_key']);
    expect(c.email).toMatchObject({ provider: 'postmark', unsubscribeBaseUrl: 'https://api.cvecatcher.example' });
    expect(c.connect.redirectUri).toBe('https://app.cvecatcher.example/connect/callback');
    expect(Object.keys(c.connect.oauth)).toEqual(['gitlab']);
    expect(c.connect.github).toBeUndefined();
    expect(c.corsOrigins).toEqual(['https://app.cvecatcher.example', 'https://admin.example']);
    expect(c.oidc).toBeUndefined();
    expect(c.jobs).toEqual({ enabled: true, sessionsPurgeIntervalHours: 24 });
  });

  it('lists every missing setting at once', () => {
    const p = problems({ VC_HOSTED: '1' });
    expect(p).toEqual(expect.arrayContaining([
      'VC_PUBLIC_API_URL is required',
      'VC_PUBLIC_APP_URL is required',
      'VC_EMAIL_PROVIDER is required (smtp, postmark, resend or ses)',
      'VC_EMAIL_FROM is required (email sender and footer)',
    ]));
    expect(p.length).toBeGreaterThanOrEqual(4);
    expect(p.join('\n')).not.toMatch(/VC_EMAIL_(COMPANY_NAME|POSTAL_ADDRESS)/);
  });

  it('rejects invalid values with names, never values', () => {
    const secret = 'super-secret-value-123';
    const p = problems(hostedEnv({
      VC_PUBLIC_API_URL: 'http://api.example.com',
      VC_AUTH_BITBUCKET_CLIENT_ID: 'only-the-id',
      VC_EMAIL_PROVIDER: 'ses',
      VC_HOSTED_DEFAULT_REGION: 'apac',
      VC_GITHUB_APP_ID: '123',
      VC_CONNECT_GITEA_CLIENT_SECRET: secret,
      VC_SESSIONS_PURGE_INTERVAL_HOURS: '0',
      VC_TRUST_PROXY: 'maybe',
      VC_OIDC_ISSUER: 'https://idp.example', // without an audience
    }));
    expect(p).toEqual(expect.arrayContaining([
      'VC_PUBLIC_API_URL must be an https URL without credentials',
      'VC_AUTH_BITBUCKET_CLIENT_ID and VC_AUTH_BITBUCKET_CLIENT_SECRET must be set together',
      'VC_SES_REGION is required with VC_EMAIL_PROVIDER=ses',
      'VC_HOSTED_DEFAULT_REGION must be eu or us',
      'VC_CONNECT_GITEA_CLIENT_ID and VC_CONNECT_GITEA_CLIENT_SECRET must be set together',
      'VC_SESSIONS_PURGE_INTERVAL_HOURS must be an integer 1..168',
      'VC_TRUST_PROXY must be true or false',
      'VC_OIDC_AUDIENCE is required (comma-separated list allowed)',
    ]));
    expect(p.find((x) => x.startsWith('the GitHub App needs all of'))).toContain('missing: VC_GITHUB_APP_SLUG');
    expect(p.join('\n')).not.toContain(secret);
  });

  it('needs at least one sign-in method', () => {
    expect(problems(hostedEnv({ VC_AUTH_GITHUB_CLIENT_ID: undefined, VC_AUTH_GITHUB_CLIENT_SECRET: undefined, VC_AUTH_EMAIL: 'false' })))
      .toContain('no sign-in method: set at least one VC_AUTH_<PROVIDER>_CLIENT_ID/_CLIENT_SECRET pair or VC_AUTH_EMAIL=true');
  });

  it('self-managed GitLab sign-in needs its URL', () => {
    const env = hostedEnv({ VC_AUTH_GITLAB_SELF_MANAGED_CLIENT_ID: 'a', VC_AUTH_GITLAB_SELF_MANAGED_CLIENT_SECRET: 'b' });
    expect(problems(env)).toContain('VC_AUTH_GITLAB_SELF_MANAGED_URL is required');
    expect(parseHostedConfig({ ...env, VC_AUTH_GITLAB_SELF_MANAGED_URL: 'https://gitlab.acme.example' }).auth.providers).toContain('gitlab-self-managed');
  });

  it('a full GitHub App and an OIDC fallback are picked up', () => {
    const c = parseHostedConfig(hostedEnv({
      VC_GITHUB_APP_ID: '4242', VC_GITHUB_APP_SLUG: 'cvecatcher', VC_GITHUB_APP_CLIENT_ID: 'Iv1.abc', VC_GITHUB_APP_CLIENT_SECRET: 's',
      VC_OIDC_ISSUER: 'https://idp.example', VC_OIDC_AUDIENCE: 'cvecatcher-api',
    }));
    expect(c.connect.github).toMatchObject({ appId: '4242', slug: 'cvecatcher', privateKey: { env: 'VC_GITHUB_APP_PRIVATE_KEY', name: 'github.app_private_key' } });
    expect(c.oidc?.issuer).toBe('https://idp.example');
  });

  it('the start-up description carries names and switches, no secrets', () => {
    const d = JSON.stringify(describeHostedConfig(parseHostedConfig(hostedEnv())));
    for (const v of ['secret-xyz-do-not-log', 'pm-server-token-test', 'gl-connect-secret-test']) expect(d).not.toContain(v);
    expect(d).toContain('"loginProviders":["github"]');
  });

  it('who may sign up: everyone by default, else the listed addresses and domains', () => {
    expect(parseHostedConfig(hostedEnv()).signupAllowed).toEqual([]);
    const list = parseHostedConfig(hostedEnv({ VC_SIGNUP_ALLOWED: 'Ada@Example.com, @acme.example' })).signupAllowed;
    expect(list).toEqual(['ada@example.com', '@acme.example']);
    expect(['ada@example.com', 'ADA@example.com', 'bob@acme.example'].map((e) => signupAllowed(list, e))).toEqual([true, true, true]);
    expect(['bob@example.com', 'x@evil-acme.example', 'x@sub.acme.example', 'acme.example'].map((e) => signupAllowed(list, e))).toEqual([false, false, false, false]);
    expect(signupAllowed([], 'anyone@example.net')).toBe(true);
    const p = problems(hostedEnv({ VC_SIGNUP_ALLOWED: 'not an address' }));
    expect(p.join()).toMatch(/VC_SIGNUP_ALLOWED .*1 invalid/);
    expect(p.join()).not.toContain('not an address');
  });

  it('limits, private Git hosts and the read-only GitHub App', () => {
    const d = parseHostedConfig(hostedEnv());
    expect(d).toMatchObject({ allowPrivateGitHosts: false, githubAppReadOnly: true });
    expect(d.limits.privateRepos).toBeNull(); // unlimited unless VC_LIMITS says so
    const c = parseHostedConfig(hostedEnv({ VC_LIMITS: '{"privateRepos":3}', VC_ALLOW_PRIVATE_GIT_HOSTS: 'true', VC_GITHUB_APP_READ_ONLY: 'false' }));
    expect(c).toMatchObject({ allowPrivateGitHosts: true, githubAppReadOnly: false, limits: { privateRepos: 3 } });
    expect(problems(hostedEnv({ VC_LIMITS: '{nope' })).join()).toContain('VC_LIMITS');
  });

  it('isHosted', () => {
    expect(isHosted({ VC_HOSTED: '1' })).toBe(true);
    expect(isHosted({ VC_HOSTED: 'true' })).toBe(true);
    expect(isHosted({ VC_HOSTED: '0' })).toBe(false);
    expect(isHosted({})).toBe(false);
  });
});

describe('start-up modes', () => {
  const deployment = {
    VC_COMPONENT: 'api', VC_TENANT_ID: 't-acme', VC_REGION: 'eu', DATABASE_URL: 'postgres://unused.invalid/db',
    VC_KMS_MODE: 'local', VC_KMS_LOCAL_MASTER_KEY: Buffer.alloc(32, 1).toString('base64'),
    VC_TEMPORAL_ADDRESS: 'temporal.invalid:7233', VC_TEMPORAL_NAMESPACE: 'vc-t-acme',
  };

  it('self-hosted (no VC_HOSTED) is unchanged: it still requires the OIDC issuer before touching anything', async () => {
    await expect(main(deployment)).rejects.toThrow(/VC_OIDC_ISSUER is required/);
    // parseApiConfig keeps its contract.
    expect(parseApiConfig({ VC_OIDC_ISSUER: 'https://idp.example', VC_OIDC_AUDIENCE: 'a' }).oidc.issuer).toBe('https://idp.example');
  });

  it('hosted fails fast with the full list before connecting to anything', async () => {
    const err = await main({ ...deployment, VC_HOSTED: '1' }).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(DeploymentConfigError);
    expect((err as DeploymentConfigError).problems).toContain('VC_PUBLIC_API_URL is required');
    expect((err as DeploymentConfigError).problems.join('\n')).not.toMatch(/VC_OIDC_ISSUER is required/);
  });
});
