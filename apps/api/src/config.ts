/**
 * API-specific configuration (SSO/OIDC, CORS). Deployment-wide settings come from platform-core's
 * parseDeploymentConfig; these extra variables are API-only.
 * TODO(contract-change): add the VC_OIDC_* / VC_API_* variables to parseDeploymentConfig and the Helm chart.
 */
import type { FeatureFlagKey, Region, WorkspaceLimits } from '@cvecatcher/contracts';
import { limitsFromEnv } from '@cvecatcher/limits';
import { DeploymentConfigError, flagDefaultsFromEnv } from '@cvecatcher/platform-core';
import { INSIGHTS_KEY_ENV, parseInsightsKeyHashes } from './auth/insights-key.js';
import { isRole, type Role } from './rbac.js';

export interface OidcConfig {
  issuer: string;
  /** Accepted `aud` values. */
  audience: string[];
  jwksUrl?: string;
  /** Claim holding role names (string or string[]); dotted paths allowed, e.g. "realm_access.roles". */
  rolesClaim: string;
  /** Claim holding the team ids a team-owner owns. */
  teamsClaim: string;
  /** Optional mapping from IdP group/role names to cvecatcher roles. Unmapped values that are role names pass through. */
  roleMap: Record<string, Role[]>;
  /** When set, the token's claim must equal the deployment's tenant id (multi-tenant IdPs). */
  tenantClaim?: string;
  clockToleranceSec: number;
}

export interface ApiConfig {
  oidc: OidcConfig;
  /** Browser origins allowed to call /v1 and /codec (the dashboard, the Temporal UI). */
  corsOrigins: string[];
  maxBodyBytes: number;
}

export function parseApiConfig(env: Record<string, string | undefined> = process.env): ApiConfig {
  const problems: string[] = [];
  const get = (k: string) => {
    const v = env[k]?.trim();
    return v ? v : undefined;
  };
  const list = (k: string) => (get(k) ?? '').split(',').map((s) => s.trim()).filter(Boolean);

  const issuer = get('VC_OIDC_ISSUER');
  if (!issuer) problems.push('VC_OIDC_ISSUER is required');
  else if (!/^https:\/\//.test(issuer) && !/^http:\/\/(localhost|127\.0\.0\.1)(:\d+)?(\/|$)/.test(issuer)) problems.push('VC_OIDC_ISSUER must be an https URL');
  const audience = list('VC_OIDC_AUDIENCE');
  if (!audience.length) problems.push('VC_OIDC_AUDIENCE is required (comma-separated list allowed)');

  let roleMap: Record<string, Role[]> = {};
  const mapRaw = get('VC_OIDC_ROLE_MAP');
  if (mapRaw) {
    try {
      const parsed = JSON.parse(mapRaw) as unknown;
      if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) throw new Error();
      roleMap = Object.fromEntries(
        Object.entries(parsed as Record<string, unknown>).map(([k, v]) => {
          const roles = (Array.isArray(v) ? v : [v]).map(String);
          if (!roles.every(isRole)) throw new Error();
          return [k, roles as Role[]];
        }),
      );
    } catch {
      problems.push('VC_OIDC_ROLE_MAP must be a JSON object of { "<idp group>": "<role>" | ["<role>", ...] }');
    }
  }

  const tolRaw = get('VC_OIDC_CLOCK_TOLERANCE_SEC');
  const clockToleranceSec = tolRaw === undefined ? 60 : Number(tolRaw);
  if (!Number.isInteger(clockToleranceSec) || clockToleranceSec < 0 || clockToleranceSec > 300) problems.push('VC_OIDC_CLOCK_TOLERANCE_SEC must be an integer 0..300');

  const bodyRaw = get('VC_API_MAX_BODY_BYTES');
  const maxBodyBytes = bodyRaw === undefined ? 1024 * 1024 : Number(bodyRaw);
  if (!Number.isInteger(maxBodyBytes) || maxBodyBytes < 1024) problems.push('VC_API_MAX_BODY_BYTES must be an integer >= 1024');

  const jwksUrl = get('VC_OIDC_JWKS_URL');
  const tenantClaim = get('VC_OIDC_TENANT_CLAIM');
  if (problems.length) throw new DeploymentConfigError(problems);
  return {
    oidc: {
      issuer: issuer!,
      audience,
      ...(jwksUrl ? { jwksUrl } : {}),
      rolesClaim: get('VC_OIDC_ROLES_CLAIM') ?? 'roles',
      teamsClaim: get('VC_OIDC_TEAMS_CLAIM') ?? 'teams',
      roleMap,
      ...(tenantClaim ? { tenantClaim } : {}),
      clockToleranceSec,
    },
    corsOrigins: list('VC_API_CORS_ORIGINS'),
    maxBodyBytes,
  };
}

// ---------------------------------------------------------------- hosted product (WP-98, VC_HOSTED=1)

/**
 * Where a hosted secret comes from: the environment variable `env` when it is set (the deploy injects it from its
 * secret manager), else the SecretStore entry `name` in the platform tenant. `autoCreate`: a random value is created
 * on first start (secrets only we use: signing and HMAC keys). Values are never part of the parsed config.
 */
export interface HostedSecretRef {
  env: string;
  name: string;
  autoCreate: boolean;
}

export const HOSTED_SECRETS = {
  connectState: { env: 'VC_CONNECT_STATE_SECRET', name: 'connections.state_secret', autoCreate: true },
  unsubscribe: { env: 'VC_EMAIL_UNSUBSCRIBE_SECRETS', name: 'email.unsubscribe_secret', autoCreate: true },
  githubAppPrivateKey: { env: 'VC_GITHUB_APP_PRIVATE_KEY', name: 'github.app_private_key', autoCreate: false },
} as const satisfies Record<string, HostedSecretRef>;

/** Default SecretStore name of the session signing key (same as @cvecatcher/accounts SESSION_KEY_SECRET). */
export const DEFAULT_SESSION_KEY_SECRET = 'accounts.session_signing_key';

export type HostedLoginProvider = 'github' | 'gitlab' | 'gitlab-self-managed' | 'bitbucket' | 'microsoft' | 'google';
export type HostedConnectProvider = 'gitlab' | 'bitbucket' | 'azure-devops' | 'gitea';
export const HOSTED_CONNECT_PROVIDERS: readonly HostedConnectProvider[] = ['gitlab', 'bitbucket', 'azure-devops', 'gitea'];

export interface HostedConfig {
  /** Public origin of this API (unsubscribe links, webhooks). Sign-in no longer goes here (see `signInUrl`). */
  apiUrl: string;
  /** Public origin of the web app (every browser redirect goes here). */
  appUrl: string;
  /**
   * Origin of the sign-in callbacks (`<signInUrl>/v1/auth/<provider>/callback`) and of the magic-link landing
   * page (`<signInUrl>/sign-in/email?token=`). The session cookie (`__Host-`, no Domain) lands on this origin, so it
   * must be the web app's: its server forwards /v1 to the API. VC_AUTH_CALLBACK_BASE_URL, default VC_PUBLIC_APP_URL.
   */
  signInUrl: string;
  /**
   * Verified sign-in e-mail addresses (lower-case) that hold platform-admin (flags and insights pages) in
   * hosted mode without an operator OIDC issuer. VC_PLATFORM_ADMIN_EMAILS, comma-separated; default none.
   */
  platformAdminEmails: string[];
  /** Region of workspaces created when the sign-in request names none. */
  defaultRegion: Region;
  /** Trust the last X-Forwarded-For entry for rate limits (behind our own ingress only). */
  trustProxy: boolean;
  auth: {
    /** Login providers whose client id AND secret are set (VC_AUTH_<PROVIDER>_CLIENT_ID / _CLIENT_SECRET). */
    providers: HostedLoginProvider[];
    /** Email magic links (VC_AUTH_EMAIL, default on). */
    emailSignIn: boolean;
  };
  /** SecretStore names (platform tenant) of the session signing keys; the first signs, all verify (rotation). */
  sessionKeySecrets: string[];
  email: {
    /** Raw env for @cvecatcher/notify emailConfigFromEnv (VC_EMAIL_*, provider credentials); validated here. */
    env: Record<string, string | undefined>;
    provider: 'smtp' | 'postmark' | 'resend' | 'ses';
    /** Base URL of the unsubscribe links: the API (default), where /email/unsubscribe is mounted. */
    unsubscribeBaseUrl: string;
    unsubscribeSecret: HostedSecretRef;
  };
  connect: {
    /** The web app page the Git host redirects back to (default `${appUrl}/connect/callback`). */
    redirectUri: string;
    stateSecret: HostedSecretRef;
    github?: {
      appId: string;
      slug: string;
      /** OAuth client of the GitHub App ("Request user authorization during installation"), to confirm installations. */
      clientId: string;
      clientSecret: string;
      apiBaseUrl?: string;
      privateKey: HostedSecretRef;
    };
    /** OAuth apps for connecting repos (not the login apps): VC_CONNECT_<PROVIDER>_CLIENT_ID / _CLIENT_SECRET. */
    oauth: Partial<Record<HostedConnectProvider, { clientId: string; clientSecret: string }>>;
  };
  jobs: {
    /** Run the periodic jobs in this process (sessions purge, scan-done mails). Default on; one replica is enough. */
    enabled: boolean;
    sessionsPurgeIntervalHours: number;
  };
  /** Bring-your-own OIDC next to our sessions (operator staff); absent unless VC_OIDC_ISSUER is set. */
  oidc?: OidcConfig;
  corsOrigins: string[];
  maxBodyBytes: number;
  /** What each workspace may use (VC_LIMITS, @cvecatcher/limits). */
  limits: WorkspaceLimits;
  /** What an untouched feature flag means (VC_FLAG_*); values stored by an operator win. */
  flagDefaults: Record<FeatureFlagKey, boolean>;
  /**
   * VC_SIGNUP_ALLOWED: who may create an account, as addresses and "@domain" entries. Empty: anyone who can reach the
   * sign-in page. People who already have an account are never locked out by it.
   */
  signupAllowed: string[];
  /** VC_ALLOW_PRIVATE_GIT_HOSTS (default off): Git hosts on private network addresses may be connected. */
  allowPrivateGitHosts: boolean;
  /**
   * VC_GITHUB_APP_READ_ONLY (default on): refuse GitHub App installations that hold a write or admin permission.
   * Switch it off to let cvecatcher open fix pull requests (the `auto-fix` flag).
   */
  githubAppReadOnly: boolean;
}

const LOGIN_ENV: Record<HostedLoginProvider, string> = {
  github: 'VC_AUTH_GITHUB',
  gitlab: 'VC_AUTH_GITLAB',
  'gitlab-self-managed': 'VC_AUTH_GITLAB_SELF_MANAGED',
  bitbucket: 'VC_AUTH_BITBUCKET',
  microsoft: 'VC_AUTH_MICROSOFT',
  google: 'VC_AUTH_GOOGLE',
};

const EMAIL_REQUIRED: Record<HostedConfig['email']['provider'], string[]> = {
  postmark: ['VC_POSTMARK_SERVER_TOKEN'],
  resend: ['VC_RESEND_API_KEY'],
  ses: ['VC_SES_REGION', 'VC_SES_ACCESS_KEY_ID', 'VC_SES_SECRET_ACCESS_KEY'],
  smtp: ['VC_SMTP_HOST'],
};

/** True when the process should start the hosted product (multi-tenant, our own sign-in). */
export function isHosted(env: Record<string, string | undefined> = process.env): boolean {
  const v = env['VC_HOSTED']?.trim().toLowerCase();
  return v === '1' || v === 'true';
}

function isHttpsUrl(v: string): boolean {
  try {
    const u = new URL(v);
    return (u.protocol === 'https:' || (u.protocol === 'http:' && (u.hostname === 'localhost' || u.hostname === '127.0.0.1'))) && !u.username && !u.password;
  } catch {
    return false;
  }
}

/** Origin of an https URL, without a trailing slash. */
const EMAIL = /^[^\s@,]+@[^\s@,]+\.[^\s@,]+$/;

/** VC_PLATFORM_ADMIN_EMAILS: comma-separated addresses, lower-cased; a malformed entry is a problem (never echoed). */
export function parsePlatformAdminEmails(raw: string | undefined, problems: string[]): string[] {
  const list = (raw ?? '').split(',').map((s) => s.trim().toLowerCase()).filter(Boolean);
  const bad = list.filter((e) => !EMAIL.test(e) || e.length > 254).length;
  if (bad) problems.push(`VC_PLATFORM_ADMIN_EMAILS must be a comma-separated list of e-mail addresses (${bad} invalid)`);
  return [...new Set(list.filter((e) => EMAIL.test(e) && e.length <= 254))];
}

/** VC_SIGNUP_ALLOWED: addresses (`me@example.com`) and domains (`@example.com`), lower-cased; malformed entries are a problem. */
export function parseSignupAllowed(raw: string | undefined, problems: string[]): string[] {
  const list = (raw ?? '').split(',').map((s) => s.trim().toLowerCase()).filter(Boolean);
  const valid = (e: string) => EMAIL.test(e) || /^@[a-z0-9.-]+\.[a-z0-9-]+$/.test(e);
  const bad = list.filter((e) => !valid(e)).length;
  if (bad) problems.push(`VC_SIGNUP_ALLOWED must be a comma-separated list of e-mail addresses and "@domain" entries (${bad} invalid)`);
  return [...new Set(list.filter(valid))];
}

/** May this address create an account? An empty list lets everyone in; a domain entry never matches its subdomains. */
export function signupAllowed(list: readonly string[], email: string): boolean {
  if (!list.length) return true;
  const e = email.trim().toLowerCase();
  return list.includes(e) || list.includes(e.slice(e.lastIndexOf('@')));
}

function origin(v: string): string {
  return new URL(v).origin;
}

/**
 * Parses and validates every hosted setting. Throws DeploymentConfigError listing EVERY problem (names only, never
 * values). Secrets are referenced (HostedSecretRef), resolved at start-up by hosted/secrets.ts.
 */
export function parseHostedConfig(env: Record<string, string | undefined> = process.env): HostedConfig {
  const problems: string[] = [];
  const get = (k: string) => {
    const v = env[k]?.trim();
    return v ? v : undefined;
  };
  const url = (k: string, required: boolean): string | undefined => {
    const v = get(k);
    if (!v) {
      if (required) problems.push(`${k} is required`);
      return undefined;
    }
    if (!isHttpsUrl(v)) {
      problems.push(`${k} must be an https URL without credentials`);
      return undefined;
    }
    return v;
  };
  const bool = (k: string, dflt: boolean): boolean => {
    const v = get(k)?.toLowerCase();
    if (v === undefined) return dflt;
    if (['1', 'true', 'on', 'yes'].includes(v)) return true;
    if (['0', 'false', 'off', 'no'].includes(v)) return false;
    problems.push(`${k} must be true or false`);
    return dflt;
  };
  const int = (k: string, dflt: number, min: number, max: number): number => {
    const raw = get(k);
    if (raw === undefined) return dflt;
    const n = Number(raw);
    if (!Number.isInteger(n) || n < min || n > max) {
      problems.push(`${k} must be an integer ${min}..${max}`);
      return dflt;
    }
    return n;
  };

  const apiUrl = url('VC_PUBLIC_API_URL', true);
  const appUrl = url('VC_PUBLIC_APP_URL', true);
  const regionRaw = get('VC_HOSTED_DEFAULT_REGION') ?? 'eu';
  if (regionRaw !== 'eu' && regionRaw !== 'us') problems.push('VC_HOSTED_DEFAULT_REGION must be eu or us');

  // Sign-in providers: a provider is on when both halves are set; one half alone is a mistake.
  const providers: HostedLoginProvider[] = [];
  for (const [key, prefix] of Object.entries(LOGIN_ENV) as [HostedLoginProvider, string][]) {
    const id = get(`${prefix}_CLIENT_ID`);
    const secret = get(`${prefix}_CLIENT_SECRET`);
    if (!id && !secret) continue;
    if (!id || !secret) {
      problems.push(`${prefix}_CLIENT_ID and ${prefix}_CLIENT_SECRET must be set together`);
      continue;
    }
    if (key === 'gitlab-self-managed' && !url('VC_AUTH_GITLAB_SELF_MANAGED_URL', true)) continue;
    providers.push(key);
  }
  const emailSignIn = bool('VC_AUTH_EMAIL', true);
  if (!providers.length && !emailSignIn) problems.push('no sign-in method: set at least one VC_AUTH_<PROVIDER>_CLIENT_ID/_CLIENT_SECRET pair or VC_AUTH_EMAIL=true');

  const sessionKeySecrets = (get('VC_SESSION_KEY_SECRETS') ?? DEFAULT_SESSION_KEY_SECRET).split(',').map((s) => s.trim()).filter(Boolean);
  if (!sessionKeySecrets.length || sessionKeySecrets.some((n) => !/^[A-Za-z0-9._/-]{1,128}$/.test(n))) {
    problems.push('VC_SESSION_KEY_SECRETS must be a comma-separated list of SecretStore names');
  }

  // Email: a mailer is required (magic links, invites). Required fields are checked here so every
  // missing one is listed; @cvecatcher/notify validates formats at start-up.
  const emailProvider = get('VC_EMAIL_PROVIDER');
  let provider: HostedConfig['email']['provider'] = 'smtp';
  if (!emailProvider) problems.push('VC_EMAIL_PROVIDER is required (smtp, postmark, resend or ses)');
  else if (!(emailProvider in EMAIL_REQUIRED)) problems.push('VC_EMAIL_PROVIDER must be one of smtp, postmark, resend, ses');
  else {
    provider = emailProvider as HostedConfig['email']['provider'];
    for (const k of EMAIL_REQUIRED[provider]) if (!get(k)) problems.push(`${k} is required with VC_EMAIL_PROVIDER=${provider}`);
  }
  // VC_EMAIL_COMPANY_NAME defaults to "cvecatcher"; VC_EMAIL_POSTAL_ADDRESS is optional (footer leaves the line out).
  if (!get('VC_EMAIL_FROM')) problems.push('VC_EMAIL_FROM is required (email sender and footer)');
  const unsubscribeBase = url('VC_APP_BASE_URL', false) ?? apiUrl;

  // Connecting repos.
  const redirectUri = url('VC_CONNECT_REDIRECT_URI', false) ?? (appUrl ? `${origin(appUrl)}/connect/callback` : undefined);
  let github: HostedConfig['connect']['github'];
  const ghVars = ['VC_GITHUB_APP_ID', 'VC_GITHUB_APP_SLUG', 'VC_GITHUB_APP_CLIENT_ID', 'VC_GITHUB_APP_CLIENT_SECRET'];
  const ghSet = ghVars.filter((k) => get(k));
  if (ghSet.length && ghSet.length < ghVars.length) problems.push(`the GitHub App needs all of ${ghVars.join(', ')} (missing: ${ghVars.filter((k) => !get(k)).join(', ')})`);
  else if (ghSet.length) {
    if (!/^\d+$/.test(get('VC_GITHUB_APP_ID')!)) problems.push('VC_GITHUB_APP_ID must be numeric');
    if (!/^[a-z0-9][a-z0-9-]{0,99}$/.test(get('VC_GITHUB_APP_SLUG')!)) problems.push('VC_GITHUB_APP_SLUG must be the app slug (lower-case, dashes)');
    const apiBase = url('VC_GITHUB_API_URL', false);
    github = {
      appId: get('VC_GITHUB_APP_ID')!,
      slug: get('VC_GITHUB_APP_SLUG')!,
      clientId: get('VC_GITHUB_APP_CLIENT_ID')!,
      clientSecret: get('VC_GITHUB_APP_CLIENT_SECRET')!,
      ...(apiBase ? { apiBaseUrl: apiBase.replace(/\/+$/, '') } : {}),
      privateKey: HOSTED_SECRETS.githubAppPrivateKey,
    };
  }
  const oauth: HostedConfig['connect']['oauth'] = {};
  for (const p of HOSTED_CONNECT_PROVIDERS) {
    const prefix = `VC_CONNECT_${p.toUpperCase().replace('-', '_')}`;
    const id = get(`${prefix}_CLIENT_ID`);
    const secret = get(`${prefix}_CLIENT_SECRET`);
    if (!id && !secret) continue;
    if (!id || !secret) problems.push(`${prefix}_CLIENT_ID and ${prefix}_CLIENT_SECRET must be set together`);
    else oauth[p] = { clientId: id, clientSecret: secret };
  }

  const jobs = {
    enabled: bool('VC_HOSTED_JOBS', true),
    sessionsPurgeIntervalHours: int('VC_SESSIONS_PURGE_INTERVAL_HOURS', 24, 1, 168),
  };

  // Optional OIDC fallback and the HTTP settings shared with self-hosted mode.
  let oidc: OidcConfig | undefined;
  let http: Pick<ApiConfig, 'corsOrigins' | 'maxBodyBytes'> = { corsOrigins: [], maxBodyBytes: 1024 * 1024 };
  try {
    if (get('VC_OIDC_ISSUER')) {
      const parsed = parseApiConfig(env);
      oidc = parsed.oidc;
      http = parsed;
    } else {
      http = parseApiConfig({ ...env, VC_OIDC_ISSUER: 'https://oidc.invalid', VC_OIDC_AUDIENCE: 'unused' });
    }
  } catch (e) {
    if (e instanceof DeploymentConfigError) problems.push(...e.problems);
    else throw e;
  }
  // The web app calls the API from its own origin with cookies: it must be an allowed CORS origin.
  const corsOrigins = [...new Set([...(appUrl ? [origin(appUrl)] : []), ...http.corsOrigins])];

  const trustProxy = bool('VC_TRUST_PROXY', false);

  // Sign-in through the web app's origin, which holds the session cookie (PR #104 finding A).
  const signInUrl = url('VC_AUTH_CALLBACK_BASE_URL', false) ?? appUrl;
  if (signInUrl && appUrl && origin(signInUrl) !== origin(appUrl)) {
    problems.push('VC_AUTH_CALLBACK_BASE_URL must be the web app origin (VC_PUBLIC_APP_URL): the session cookie is set there');
  }
  const platformAdminEmails = parsePlatformAdminEmails(get('VC_PLATFORM_ADMIN_EMAILS'), problems);

  const collect = <T>(fn: () => T): T | undefined => {
    try {
      return fn();
    } catch (e) {
      if (!(e instanceof DeploymentConfigError)) throw e;
      problems.push(...e.problems);
      return undefined;
    }
  };
  const flagDefaults = collect(() => flagDefaultsFromEnv(env));
  const limits = collect(() => limitsFromEnv(env));
  parseInsightsKeyHashes(env[INSIGHTS_KEY_ENV], problems);
  const signupAllowed = parseSignupAllowed(get('VC_SIGNUP_ALLOWED'), problems);
  const allowPrivateGitHosts = bool('VC_ALLOW_PRIVATE_GIT_HOSTS', false);
  const githubAppReadOnly = bool('VC_GITHUB_APP_READ_ONLY', true);

  if (problems.length) throw new DeploymentConfigError(problems);
  return {
    limits: limits!,
    flagDefaults: flagDefaults!,
    signupAllowed,
    allowPrivateGitHosts,
    githubAppReadOnly,
    apiUrl: origin(apiUrl!),
    appUrl: origin(appUrl!),
    signInUrl: origin(signInUrl!),
    platformAdminEmails,
    defaultRegion: regionRaw as Region,
    trustProxy,
    auth: { providers, emailSignIn },
    sessionKeySecrets,
    email: { env: { ...env }, provider, unsubscribeBaseUrl: unsubscribeBase!.replace(/\/+$/, ''), unsubscribeSecret: HOSTED_SECRETS.unsubscribe },
    connect: { redirectUri: redirectUri!, stateSecret: HOSTED_SECRETS.connectState, ...(github ? { github } : {}), oauth },
    jobs,
    ...(oidc ? { oidc } : {}),
    corsOrigins,
    maxBodyBytes: http.maxBodyBytes,
  };
}

/** Names of the variables that are set (for the start-up log): never values. */
export function describeHostedConfig(c: HostedConfig): Record<string, unknown> {
  return {
    apiUrl: c.apiUrl,
    appUrl: c.appUrl,
    defaultRegion: c.defaultRegion,
    loginProviders: c.auth.providers,
    emailSignIn: c.auth.emailSignIn,
    emailProvider: c.email.provider,
    githubApp: !!c.connect.github,
    connectOAuth: Object.keys(c.connect.oauth),
    oidcFallback: !!c.oidc,
    signInUrl: c.signInUrl,
    platformAdminEmails: c.platformAdminEmails.length, // a count: the addresses are personal data
    jobs: c.jobs.enabled,
    signup: c.signupAllowed.length ? 'restricted' : 'open',
    allowPrivateGitHosts: c.allowPrivateGitHosts,
    githubAppReadOnly: c.githubAppReadOnly,
  };
}
