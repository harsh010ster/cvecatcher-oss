/**
 * The five OAuth/OIDC sign-in providers and their configuration from the environment.
 * Client secrets are read once and never logged; `describeLoginConfig` reports which providers are enabled only.
 */
import type { HttpClient, LoginProviderKey } from '@cvecatcher/contracts';
import { LoginError } from '../errors.js';
import { OAuthLoginProvider, requireHttpsUrl, type LoginProvider, type OAuthClientConfig, type ProviderApi } from './oauth.js';

export const GITLAB_COM = 'https://gitlab.com';

interface GithubEmail { email: string; primary?: boolean; verified?: boolean }

export function githubProvider(client: OAuthClientConfig, http: HttpClient): LoginProvider {
  return new OAuthLoginProvider(
    {
      key: 'github',
      authorizeUrl: 'https://github.com/login/oauth/authorize',
      tokenUrl: 'https://github.com/login/oauth/access_token',
      scopes: ['read:user', 'user:email'],
      authorizeParams: { allow_signup: 'true' },
      async readProfile(api: ProviderApi) {
        const gh = { accept: 'application/vnd.github+json', 'x-github-api-version': '2022-11-28' };
        const user = await api.get<{ id?: number; login?: string; name?: string | null; created_at?: string }>('https://api.github.com/user', gh);
        const emails = await api.get<GithubEmail[]>('https://api.github.com/user/emails', gh);
        const list = Array.isArray(emails) ? emails.filter((e) => typeof e?.email === 'string') : [];
        // Primary+verified first, then any verified (never a GitHub noreply alias), then the primary unverified.
        const real = list.filter((e) => !/@users\.noreply\.github\.com$/i.test(e.email));
        const pick = real.find((e) => e.primary && e.verified) ?? real.find((e) => e.verified) ?? real.find((e) => e.primary);
        return {
          subject: typeof user.id === 'number' ? String(user.id) : '',
          email: pick?.email ?? '',
          emailVerified: pick?.verified === true,
          displayName: user.name || user.login || '',
          // The login and account age (free-scan audit trail, optional minimum age) and every verified address
          // (invites to any of them can be accepted).
          ...(typeof user.login === 'string' && user.login ? { login: user.login } : {}),
          ...(typeof user.created_at === 'string' && !Number.isNaN(Date.parse(user.created_at)) ? { accountCreatedAt: new Date(user.created_at).toISOString() } : {}),
          verifiedEmails: real.filter((e) => e.verified === true).map((e) => e.email),
        };
      },
    },
    client,
    http,
  );
}

/** gitlab.com or a self-managed instance (`baseUrl`). OIDC userinfo carries `email_verified`. */
export function gitlabProvider(client: OAuthClientConfig, http: HttpClient, baseUrl: string = GITLAB_COM): LoginProvider {
  const base = requireHttpsUrl(baseUrl, 'GitLab URL');
  return new OAuthLoginProvider(
    {
      key: 'gitlab',
      ...(base === GITLAB_COM ? {} : { host: base }),
      authorizeUrl: `${base}/oauth/authorize`,
      tokenUrl: `${base}/oauth/token`,
      scopes: ['openid', 'profile', 'email'],
      oidc: true,
      async readProfile(api: ProviderApi) {
        const u = await api.get<{ sub?: string; email?: string; email_verified?: boolean; name?: string; nickname?: string }>(`${base}/oauth/userinfo`);
        return { subject: u.sub ?? '', email: u.email ?? '', emailVerified: u.email_verified === true, displayName: u.name || u.nickname || '' };
      },
    },
    client,
    http,
  );
}

export function bitbucketProvider(client: OAuthClientConfig, http: HttpClient): LoginProvider {
  return new OAuthLoginProvider(
    {
      key: 'bitbucket',
      authorizeUrl: 'https://bitbucket.org/site/oauth2/authorize',
      tokenUrl: 'https://bitbucket.org/site/oauth2/access_token',
      scopes: ['account', 'email'],
      clientAuth: 'basic',
      async readProfile(api: ProviderApi) {
        const u = await api.get<{ account_id?: string; uuid?: string; display_name?: string; nickname?: string }>('https://api.bitbucket.org/2.0/user');
        const e = await api.get<{ values?: { email?: string; is_primary?: boolean; is_confirmed?: boolean }[] }>('https://api.bitbucket.org/2.0/user/emails');
        const list = (e.values ?? []).filter((x) => typeof x.email === 'string');
        const pick = list.find((x) => x.is_primary && x.is_confirmed) ?? list.find((x) => x.is_confirmed) ?? list.find((x) => x.is_primary);
        return {
          // account_id is the stable Atlassian account id; uuid is the Bitbucket user id (fallback).
          subject: u.account_id || u.uuid || '',
          email: pick?.email ?? '',
          emailVerified: pick?.is_confirmed === true,
          displayName: u.display_name || u.nickname || '',
        };
      },
    },
    client,
    http,
  );
}

/**
 * Microsoft Entra ID (work/school and personal accounts; also the Azure DevOps sign-in). `tenant` defaults to the
 * `common` endpoint. The email claim from multi-tenant Entra apps is NOT a verified address (any tenant admin can set
 * it), so Microsoft sign-ins never link to an existing user by email: emailVerified is always false.
 */
export function microsoftProvider(client: OAuthClientConfig, http: HttpClient, tenant = 'common'): LoginProvider {
  if (!/^[A-Za-z0-9.-]{1,100}$/.test(tenant)) throw new Error('Microsoft tenant must be "common", "organizations", "consumers" or a tenant id/domain');
  const base = `https://login.microsoftonline.com/${tenant}/oauth2/v2.0`;
  return new OAuthLoginProvider(
    {
      key: 'microsoft',
      authorizeUrl: `${base}/authorize`,
      tokenUrl: `${base}/token`,
      scopes: ['openid', 'profile', 'email'],
      oidc: true,
      authorizeParams: { response_mode: 'query', prompt: 'select_account' },
      async readProfile(api: ProviderApi) {
        const u = await api.get<{ sub?: string; email?: string; name?: string; preferred_username?: string }>('https://graph.microsoft.com/oidc/userinfo');
        return { subject: u.sub ?? '', email: u.email || u.preferred_username || '', emailVerified: false, displayName: u.name ?? '' };
      },
    },
    client,
    http,
  );
}

export function googleProvider(client: OAuthClientConfig, http: HttpClient): LoginProvider {
  return new OAuthLoginProvider(
    {
      key: 'google',
      authorizeUrl: 'https://accounts.google.com/o/oauth2/v2/auth',
      tokenUrl: 'https://oauth2.googleapis.com/token',
      scopes: ['openid', 'email', 'profile'],
      oidc: true,
      authorizeParams: { prompt: 'select_account' },
      async readProfile(api: ProviderApi) {
        const u = await api.get<{ sub?: string; email?: string; email_verified?: boolean; name?: string }>('https://openidconnect.googleapis.com/v1/userinfo');
        return { subject: u.sub ?? '', email: u.email ?? '', emailVerified: u.email_verified === true, displayName: u.name ?? '' };
      },
    },
    client,
    http,
  );
}

/** Configured providers, looked up by key (+ host for self-managed GitLab). Only configured hosts resolve. */
export class LoginProviderRegistry {
  private readonly byKey = new Map<string, LoginProvider>();

  constructor(providers: LoginProvider[]) {
    for (const p of providers) this.byKey.set(registryKey(p.key, p.host), p);
  }

  get(key: string, host?: string): LoginProvider {
    if (!['github', 'gitlab', 'bitbucket', 'microsoft', 'google'].includes(key)) throw new LoginError('unknown_provider', 'unknown sign-in provider');
    let h: string | undefined;
    if (host) {
      try {
        h = requireHttpsUrl(host, 'host');
      } catch {
        throw new LoginError('provider_not_configured', 'sign-in host is not configured');
      }
      if (h === GITLAB_COM) h = undefined;
    }
    const p = this.byKey.get(registryKey(key, h));
    if (!p) throw new LoginError('provider_not_configured', `${key} sign-in is not configured`);
    return p;
  }

  /** Enabled providers for the sign-in page: key and, for self-managed hosts, the base URL. */
  list(): { key: Exclude<LoginProviderKey, 'email'>; host?: string }[] {
    return [...this.byKey.values()].map((p) => ({ key: p.key, ...(p.host ? { host: p.host } : {}) }));
  }
}

function registryKey(key: string, host: string | undefined): string {
  return `${key}|${host ?? ''}`;
}

/**
 * Environment variables (all optional; a provider is enabled when its id and secret are both set):
 *   VC_AUTH_GITHUB_CLIENT_ID, VC_AUTH_GITHUB_CLIENT_SECRET
 *   VC_AUTH_GITLAB_CLIENT_ID, VC_AUTH_GITLAB_CLIENT_SECRET                       (gitlab.com)
 *   VC_AUTH_GITLAB_SELF_MANAGED_URL, VC_AUTH_GITLAB_SELF_MANAGED_CLIENT_ID, VC_AUTH_GITLAB_SELF_MANAGED_CLIENT_SECRET
 *   VC_AUTH_BITBUCKET_CLIENT_ID, VC_AUTH_BITBUCKET_CLIENT_SECRET
 *   VC_AUTH_MICROSOFT_CLIENT_ID, VC_AUTH_MICROSOFT_CLIENT_SECRET, VC_AUTH_MICROSOFT_TENANT (default "common")
 *   VC_AUTH_GOOGLE_CLIENT_ID, VC_AUTH_GOOGLE_CLIENT_SECRET
 */
export function loginProvidersFromEnv(env: Record<string, string | undefined>, http: HttpClient): LoginProviderRegistry {
  const get = (k: string) => env[k]?.trim() || undefined;
  const pair = (prefix: string): OAuthClientConfig | null => {
    const clientId = get(`${prefix}_CLIENT_ID`);
    const clientSecret = get(`${prefix}_CLIENT_SECRET`);
    if (!clientId && !clientSecret) return null;
    if (!clientId || !clientSecret) throw new Error(`${prefix}_CLIENT_ID and ${prefix}_CLIENT_SECRET must be set together`);
    return { clientId, clientSecret };
  };
  const out: LoginProvider[] = [];
  const gh = pair('VC_AUTH_GITHUB');
  if (gh) out.push(githubProvider(gh, http));
  const gl = pair('VC_AUTH_GITLAB');
  if (gl) out.push(gitlabProvider(gl, http));
  const glsm = pair('VC_AUTH_GITLAB_SELF_MANAGED');
  if (glsm) {
    const url = get('VC_AUTH_GITLAB_SELF_MANAGED_URL');
    if (!url) throw new Error('VC_AUTH_GITLAB_SELF_MANAGED_URL is required with the self-managed GitLab client');
    out.push(gitlabProvider(glsm, http, url));
  }
  const bb = pair('VC_AUTH_BITBUCKET');
  if (bb) out.push(bitbucketProvider(bb, http));
  const ms = pair('VC_AUTH_MICROSOFT');
  if (ms) out.push(microsoftProvider(ms, http, get('VC_AUTH_MICROSOFT_TENANT') ?? 'common'));
  const go = pair('VC_AUTH_GOOGLE');
  if (go) out.push(googleProvider(go, http));
  return new LoginProviderRegistry(out);
}
