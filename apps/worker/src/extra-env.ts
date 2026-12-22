/**
 * Worker settings that are NOT yet part of the deploy/helm env contract (DeploymentConfig).
 * TODO(contract-change): add these to parseDeploymentConfig + the Helm chart (see the WP-24 PR). Until then they are
 * optional; every feature degrades to "off" with a startup warning when its setting is missing.
 */
import { emailConfigFromEnv, type EmailConfig } from '@cvecatcher/notify';
import { parseLocalRepos, type OAuthClientConfig } from '@cvecatcher/platform-core';
import type { WorkspaceLimits } from '@cvecatcher/contracts';
import { limitsFromEnv } from '@cvecatcher/limits';

/** OAuth-refreshable Git hosts (connections with auth 'oauth'). */
export const GIT_OAUTH_PROVIDERS = ['gitlab', 'bitbucket', 'azure-devops', 'gitea'] as const;
export type GitOAuthProvider = (typeof GIT_OAUTH_PROVIDERS)[number];

/**
 * The hosted product (VC_HOSTED=1): workspaces on every Git host, plans and email. Everything here is parsed
 * once at startup; a hosted worker without VC_APP_BASE_URL refuses to start.
 */
export interface HostedWorkerEnv {
  /** Web app origin for links in email (VC_APP_BASE_URL, same variable as apps/api). */
  appBaseUrl: string;
  /** What each workspace may use (VC_LIMITS, same as apps/api). */
  limits: WorkspaceLimits;
  /** VC_EMAIL_* (same as apps/api). Absent = no email: no alerts, no digests, a startup warning. */
  email?: EmailConfig;
  /** OAuth apps used to refresh `oauth` Git connections (VC_GIT_<PROVIDER>_TOKEN_URL / _CLIENT_ID / _CLIENT_SECRET). */
  gitOAuth: Partial<Record<GitOAuthProvider, OAuthClientConfig>>;
  /** GHES API base for the GitHub host client (VC_GITHUB_API_URL); default api.github.com. */
  githubApiBaseUrl?: string;
  /** VC_ALLOW_PRIVATE_GIT_HOSTS (same as apps/api): clone from Git servers on private network addresses. */
  allowPrivateGitHosts?: boolean;
  /** The erasure sweep (apps/worker/src/erasure/compose.ts). */
  erasure?: {
    /** VC_ERASURE_LEDGER_PATH: a file copy of the deletion ledger on a volume outside the database backups. */
    ledgerPath?: string;
    /** VC_PUBLIC_API_URL: receipt download links in the deletion e-mail. */
    apiBaseUrl?: string;
  };
}

const envName = (p: GitOAuthProvider) => p.toUpperCase().replace(/-/g, '_');

/** Hosted settings, or undefined when VC_HOSTED is not set. Throws with variable NAMES only (never values). */
export function parseHostedWorkerEnv(env: Record<string, string | undefined>): HostedWorkerEnv | undefined {
  const get = (k: string) => (env[k]?.trim() ? env[k]!.trim() : undefined);
  if (!['1', 'true'].includes(get('VC_HOSTED') ?? '')) return undefined;
  const appBaseUrl = get('VC_APP_BASE_URL');
  if (!appBaseUrl) throw new Error('VC_HOSTED=1 needs VC_APP_BASE_URL (links in email)');
  const gitOAuth: HostedWorkerEnv['gitOAuth'] = {};
  for (const p of GIT_OAUTH_PROVIDERS) {
    const tokenUrl = get(`VC_GIT_${envName(p)}_TOKEN_URL`);
    const clientId = get(`VC_GIT_${envName(p)}_CLIENT_ID`);
    const clientSecret = get(`VC_GIT_${envName(p)}_CLIENT_SECRET`);
    if (tokenUrl && clientId && clientSecret) {
      gitOAuth[p] = { tokenUrl, clientId, clientSecret, ...(p === 'bitbucket' ? { clientAuth: 'basic' as const } : {}) };
    }
  }
  const githubApiBaseUrl = get('VC_GITHUB_API_URL');
  return {
    appBaseUrl,
    limits: limitsFromEnv(env),
    ...(get('VC_EMAIL_PROVIDER') ? { email: emailConfigFromEnv(env) } : {}),
    gitOAuth,
    ...(/^(1|true|on|yes)$/i.test(env['VC_ALLOW_PRIVATE_GIT_HOSTS']?.trim() ?? '') ? { allowPrivateGitHosts: true } : {}),
    ...(githubApiBaseUrl ? { githubApiBaseUrl } : {}),
    erasure: {
      ...(get('VC_ERASURE_LEDGER_PATH') ? { ledgerPath: get('VC_ERASURE_LEDGER_PATH')! } : {}),
      ...(get('VC_PUBLIC_API_URL') ? { apiBaseUrl: get('VC_PUBLIC_API_URL')! } : {}),
    },
  };
}

export interface WorkerExtraEnv {
  /** GitHub App used for checkouts, CODEOWNERS, team lookups (same names as apps/webhook-bridge). */
  githubApp?: { appId: string; privateKeyPem: string };
  /** Raises GHSA rate limits (feed only). */
  githubToken?: string;
  nvdApiKey?: string;
  /** Dependency-Track API server; its API key lives in the tenant SecretStore (DEPENDENCY_TRACK_API_KEY_SECRET). */
  dependencyTrackUrl?: string;
  /** "owner/name" of the repository holding ownership.yaml. */
  ownershipConfigRepo?: string;
  /**
   * Static transitive resolution for Gradle builds without lockfile (VC_TRANSITIVE_RESOLVER=deps.dev). Opt-in: it
   * sends public package coordinates to deps.dev (Google) and Maven Central; list deps.dev as a sub-processor.
   */
  transitiveResolver?: 'deps.dev';
  /** Globs left out of repo SBOMs, e.g. intentionally vulnerable test fixtures (VC_INVENTORY_EXCLUDE, comma-separated). */
  inventoryExclude?: string[];
  /** DEV/DOGFOOD ONLY: "owner/repo=/path,..." local checkouts instead of the GitHub App (VC_DEV_LOCAL_REPOS). */
  devLocalRepos?: Record<string, string>;
  /** DEV/DOGFOOD ONLY: write notifications as JSON lines to this file instead of Slack (VC_DEV_NOTIFY_FILE). */
  devNotifyFile?: string;
  /** Hosted product (VC_HOSTED=1). */
  hosted?: HostedWorkerEnv;
}

export function parseWorkerExtraEnv(env: Record<string, string | undefined>): WorkerExtraEnv {
  const get = (k: string) => {
    const v = env[k]?.trim();
    return v ? v : undefined;
  };
  const out: WorkerExtraEnv = {};
  const appId = get('GITHUB_APP_ID');
  const key = env['GITHUB_APP_PRIVATE_KEY'];
  if (appId && key?.trim()) out.githubApp = { appId, privateKeyPem: key };
  const set = <K extends keyof WorkerExtraEnv>(k: K, v: WorkerExtraEnv[K] | undefined) => {
    if (v !== undefined) out[k] = v;
  };
  set('githubToken', get('GITHUB_TOKEN'));
  set('nvdApiKey', get('NVD_API_KEY'));
  set('dependencyTrackUrl', get('VC_DEPENDENCY_TRACK_URL'));
  set('ownershipConfigRepo', get('VC_OWNERSHIP_CONFIG_REPO'));
  const exclude = get('VC_INVENTORY_EXCLUDE')?.split(',').map((g) => g.trim()).filter(Boolean);
  set('inventoryExclude', exclude?.length ? exclude : undefined);
  set('transitiveResolver', get('VC_TRANSITIVE_RESOLVER') === 'deps.dev' ? 'deps.dev' : undefined);
  set('devLocalRepos', parseLocalRepos(get('VC_DEV_LOCAL_REPOS')));
  set('devNotifyFile', get('VC_DEV_NOTIFY_FILE'));
  set('hosted', parseHostedWorkerEnv(env));
  return out;
}

/** Safe to log: which optional integrations are configured, never their values. */
export function describeWorkerExtraEnv(x: WorkerExtraEnv): Record<string, boolean> {
  return {
    githubApp: !!x.githubApp,
    githubToken: !!x.githubToken,
    nvdApiKey: !!x.nvdApiKey,
    dependencyTrack: !!x.dependencyTrackUrl,
    ownershipConfigRepo: !!x.ownershipConfigRepo,
    inventoryExclude: !!x.inventoryExclude,
    transitiveResolver: !!x.transitiveResolver,
    devLocalRepos: !!x.devLocalRepos,
    devNotifyFile: !!x.devNotifyFile,
    hosted: !!x.hosted,
    hostedEmail: !!x.hosted?.email,
  };
}
