/**
 * The hosted worker's settings that need more than `parseWorkerExtraEnv` (../extra-env.ts) gives.
 *
 * - **OAuth refresh parity with apps/api** (`apps/api/src/hosted/connect.ts` registryOAuthConfig): the Azure DevOps
 *   refresh grant carries the Entra ID scope, Bitbucket uses HTTP basic client auth, and the token URL defaults to the
 *   same cloud endpoint the API exchanged the code at, so `VC_GIT_<PROVIDER>_TOKEN_URL` is optional. Self-managed
 *   GitLab and Gitea connections refresh at their own host (`oauthTokenUrl(provider, connection.host)`, used per
 *   connection by hosts/credentials.ts).
 * - **The email unsubscribe secret from the SecretStore**, like the API (`VC_EMAIL_UNSUBSCRIBE_SECRETS` wins, else the
 *   platform secret `email.unsubscribe_secret`, created once if neither exists). The API verifies the links the worker
 *   signs, so both must hold the same value; the shared SecretStore entry guarantees it without copying the variable.
 * - **Unsubscribe links point to the API** (`VC_PUBLIC_API_URL`, read by @cvecatcher/notify emailConfigFromEnv), which
 *   serves `/email/unsubscribe`; `VC_APP_BASE_URL` stays the web app origin for the other links in email.
 *
 * Nothing here logs a value; errors name variables only.
 */
import { randomBytes } from 'node:crypto';
import type { Logger, SecretStore, TenantId } from '@cvecatcher/contracts';
import { emailConfigFromEnv, type EmailConfig } from '@cvecatcher/notify';
import type { OAuthClientConfig } from '@cvecatcher/platform-core';
import { GIT_OAUTH_PROVIDERS, parseWorkerExtraEnv, type GitOAuthProvider, type HostedWorkerEnv, type WorkerExtraEnv } from '../extra-env.js';

type Env = Record<string, string | undefined>;

/** Same values as apps/api config.ts HOSTED_SECRETS.unsubscribe and hosted/secrets.ts PLATFORM_TENANT. */
export const UNSUBSCRIBE_SECRET_ENV = 'VC_EMAIL_UNSUBSCRIBE_SECRETS';
export const UNSUBSCRIBE_SECRET_NAME = 'email.unsubscribe_secret';
export const PLATFORM_SECRET_TENANT: TenantId = 'platform';

/** Entra ID scope of the Azure DevOps resource (same as apps/api connect.ts AZURE_SCOPE). */
export const AZURE_DEVOPS_OAUTH_SCOPE = '499b84ac-1321-427f-aa17-267ca6975798/.default offline_access';

/**
 * Token endpoint of a connect OAuth app (same as apps/api connect.ts connectTokenUrl). `host` is the connection's
 * self-managed base URL; Bitbucket Cloud and Entra ID have one endpoint for everyone.
 */
export function oauthTokenUrl(p: GitOAuthProvider, host?: string): string {
  switch (p) {
    case 'gitlab':
      return new URL('/oauth/token', host ?? 'https://gitlab.com').toString();
    case 'gitea':
      return new URL('/login/oauth/access_token', host ?? 'https://gitea.com').toString();
    case 'bitbucket':
      return 'https://bitbucket.org/site/oauth2/access_token';
    case 'azure-devops':
      return 'https://login.microsoftonline.com/common/oauth2/v2.0/token';
  }
}

/** True when `tokenUrl` is the provider's default (cloud) endpoint, i.e. the operator did not pin one. */
export function isDefaultTokenUrl(p: GitOAuthProvider, tokenUrl: string): boolean {
  return tokenUrl === oauthTokenUrl(p);
}

/**
 * The refresh token URL for one connection: a self-managed GitLab or Gitea connection refreshes at its own host, unless
 * the operator pinned `VC_GIT_<PROVIDER>_TOKEN_URL` to something other than the cloud default.
 */
export function connectionOAuth(p: GitOAuthProvider, base: OAuthClientConfig, host: string | undefined): OAuthClientConfig {
  if (!host || (p !== 'gitlab' && p !== 'gitea') || !isDefaultTokenUrl(p, base.tokenUrl)) return base;
  return { ...base, tokenUrl: oauthTokenUrl(p, host) };
}

const envName = (p: GitOAuthProvider) => p.toUpperCase().replace(/-/g, '_');

/** Refresh settings per provider, from `VC_GIT_<PROVIDER>_CLIENT_ID` / `_CLIENT_SECRET` (and optional `_TOKEN_URL`). */
export function hostedGitOAuth(env: Env): Partial<Record<GitOAuthProvider, OAuthClientConfig>> {
  const get = (k: string) => (env[k]?.trim() ? env[k]!.trim() : undefined);
  const out: Partial<Record<GitOAuthProvider, OAuthClientConfig>> = {};
  for (const p of GIT_OAUTH_PROVIDERS) {
    const clientId = get(`VC_GIT_${envName(p)}_CLIENT_ID`);
    const clientSecret = get(`VC_GIT_${envName(p)}_CLIENT_SECRET`);
    if (!clientId || !clientSecret) continue;
    out[p] = {
      tokenUrl: get(`VC_GIT_${envName(p)}_TOKEN_URL`) ?? oauthTokenUrl(p),
      clientId,
      clientSecret,
      ...(p === 'bitbucket' ? { clientAuth: 'basic' as const } : {}),
      ...(p === 'azure-devops' ? { scope: AZURE_DEVOPS_OAUTH_SCOPE } : {}),
    };
  }
  return out;
}

export interface ParsedWorkerEnv {
  extra: WorkerExtraEnv;
  /**
   * Hosted with `VC_EMAIL_PROVIDER` set: the env to build the EmailConfig from once the SecretStore is open
   * (resolveHostedEmail). Absent otherwise (self-hosted, or hosted without email).
   */
  hostedEmailEnv?: Env;
}

/**
 * parseWorkerExtraEnv plus the WP-104 hosted rules. The email part is deferred: the unsubscribe secret may live only in
 * the SecretStore, which needs the database and the KMS.
 */
export function parseWorkerEnv(env: Env): ParsedWorkerEnv {
  const hostedOn = ['1', 'true'].includes(env['VC_HOSTED']?.trim() ?? '');
  const emailOn = !!env['VC_EMAIL_PROVIDER']?.trim();
  if (!hostedOn) return { extra: parseWorkerExtraEnv(env) };
  const extra = parseWorkerExtraEnv({ ...env, VC_EMAIL_PROVIDER: undefined });
  const hosted: HostedWorkerEnv = { ...extra.hosted!, gitOAuth: hostedGitOAuth(env) };
  return { extra: { ...extra, hosted }, ...(emailOn ? { hostedEmailEnv: { ...env } } : {}) };
}

/** The unsubscribe secret(s): env, else the platform SecretStore entry, else a new one stored there (as the API does). */
export async function resolveUnsubscribeSecrets(env: Env, secrets: SecretStore, logger: Logger): Promise<string> {
  const fromEnv = env[UNSUBSCRIBE_SECRET_ENV]?.trim();
  if (fromEnv) return fromEnv;
  const stored = await secrets.get(PLATFORM_SECRET_TENANT, UNSUBSCRIBE_SECRET_NAME);
  if (stored) return stored;
  await secrets.put(PLATFORM_SECRET_TENANT, UNSUBSCRIBE_SECRET_NAME, randomBytes(32).toString('base64url'));
  logger.warn('created a platform secret (first start)', { secret: UNSUBSCRIBE_SECRET_NAME });
  // Re-read: when the API created it at the same moment, whichever write landed last is what both now use.
  const now = await secrets.get(PLATFORM_SECRET_TENANT, UNSUBSCRIBE_SECRET_NAME);
  if (!now) throw new Error(`SecretStore "${PLATFORM_SECRET_TENANT}/${UNSUBSCRIBE_SECRET_NAME}" could not be read back`);
  return now;
}

/** EmailConfig for the hosted worker: unsubscribe secret resolved as above, links to the API (VC_PUBLIC_API_URL). */
export async function resolveHostedEmail(env: Env, secrets: SecretStore, logger: Logger): Promise<EmailConfig> {
  if (!env['VC_PUBLIC_API_URL']?.trim()) {
    logger.warn('VC_PUBLIC_API_URL is not set: unsubscribe links in worker email use VC_APP_BASE_URL, which must then route /email/* to the API');
  }
  const unsubscribe = await resolveUnsubscribeSecrets(env, secrets, logger);
  return emailConfigFromEnv({ ...env, [UNSUBSCRIBE_SECRET_ENV]: unsubscribe });
}

/** `extra` with the hosted email filled in (no-op without a pending email env). */
export async function withHostedEmail(parsed: ParsedWorkerEnv, secrets: SecretStore, logger: Logger): Promise<WorkerExtraEnv> {
  if (!parsed.hostedEmailEnv || !parsed.extra.hosted) return parsed.extra;
  const email = await resolveHostedEmail(parsed.hostedEmailEnv, secrets, logger);
  return { ...parsed.extra, hosted: { ...parsed.extra.hosted, email } };
}
