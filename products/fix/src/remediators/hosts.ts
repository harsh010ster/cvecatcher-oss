/**
 * Per-Git-host facts Fix needs to open a pull/merge request: the PR web URL (one function for every host),
 * Renovate's platform/endpoint/repository name, the HTTPS clone URL and the git Authorization header. Pure.
 * Public-cloud defaults match platform-core's host clients; a self-managed base URL may carry a path prefix
 * (https://git.example.com/gitlab).
 */
import type { GitProviderKey, RemediationRequest, Target } from '@cvecatcher/contracts';

/** Hosts that have pull requests (everything but `generic`, which is read-only). */
export type PrHostKey = Exclude<GitProviderKey, 'generic'>;
export const PR_HOSTS: readonly PrHostKey[] = ['azure-devops', 'bitbucket', 'gitea', 'github', 'gitlab'];
export const isPrHost = (p: GitProviderKey): p is PrHostKey => (PR_HOSTS as readonly string[]).includes(p);

const DEFAULT_BASE: Readonly<Record<PrHostKey, string>> = {
  github: 'https://github.com',
  gitlab: 'https://gitlab.com',
  bitbucket: 'https://bitbucket.org',
  'azure-devops': 'https://dev.azure.com',
  gitea: 'https://gitea.com',
};

/**
 * Web base URL (origin + optional path prefix, no trailing slash) of a host. Bitbucket is Cloud only: Bitbucket Data
 * Center has another URL shape and another Renovate platform, so a `host` is ignored for it (open question in WP-103).
 */
export function hostBase(provider: PrHostKey, host?: string): string {
  if (provider === 'bitbucket') return DEFAULT_BASE.bitbucket;
  const raw = host?.trim();
  if (!raw) return DEFAULT_BASE[provider];
  const u = new URL(raw);
  if (u.protocol !== 'https:' && u.protocol !== 'http:') throw new Error(`${provider}: host must be an http(s) URL`);
  return `${u.protocol}//${u.host}${u.pathname.replace(/\/+$/, '')}`;
}

function parts(repo: string, n: number): string[] {
  const p = repo.split('/');
  if (p.length < n || p.some((x) => !x)) throw new Error(`repository name "${repo}" does not have ${n} parts`);
  return p;
}

const enc = encodeURIComponent;
/** Each path segment URL-encoded ("Pay Ments" -> "Pay%20Ments"), slashes kept. */
const encPath = (repo: string) => repo.split('/').map(enc).join('/');

/**
 * The web URL of pull/merge request `n` in `repo` (Target.ref form):
 *  GitHub   {base}/{owner}/{repo}/pull/{n}
 *  GitLab   {base}/{group/.../project}/-/merge_requests/{n}
 *  Bitbucket https://bitbucket.org/{workspace}/{repo}/pull-requests/{n}
 *  Azure    {base}/{org}/{project}/_git/{repo}/pullrequest/{n}
 *  Gitea    {base}/{owner}/{repo}/pulls/{n}
 */
export function pullRequestUrl(provider: PrHostKey, host: string | undefined, repo: string, n: number): string {
  if (!Number.isInteger(n) || n <= 0) throw new Error(`invalid pull request number ${n}`);
  const base = hostBase(provider, host);
  switch (provider) {
    case 'github': parts(repo, 2); return `${base}/${encPath(repo)}/pull/${n}`;
    case 'gitlab': parts(repo, 2); return `${base}/${encPath(repo)}/-/merge_requests/${n}`;
    case 'bitbucket': parts(repo, 2); return `${base}/${encPath(repo)}/pull-requests/${n}`;
    case 'azure-devops': {
      const [org, project, name] = parts(repo, 3) as [string, string, string];
      return `${base}/${enc(org)}/${enc(project)}/_git/${enc(name)}/pullrequest/${n}`;
    }
    case 'gitea': parts(repo, 2); return `${base}/${encPath(repo)}/pulls/${n}`;
  }
}

/** Renovate platform names (Renovate calls Azure DevOps "azure"). */
export type RenovatePlatformName = 'github' | 'gitlab' | 'bitbucket' | 'azure' | 'gitea';

export interface RenovatePlatform {
  platform: RenovatePlatformName;
  /** Renovate `endpoint` (API base with a trailing slash); absent for github.com. */
  endpoint?: string;
  /** The repository name Renovate is given and logs (Azure DevOps: "project/repo"; the organisation is in the endpoint). */
  repository: string;
}

/** Renovate's platform settings for a repo on a non-GitHub host. GitHub keeps its own endpoint option (unchanged). */
export function renovatePlatform(provider: Exclude<PrHostKey, 'github'>, host: string | undefined, repo: string): Required<RenovatePlatform> {
  const base = hostBase(provider, host);
  switch (provider) {
    case 'gitlab': parts(repo, 2); return { platform: 'gitlab', endpoint: `${base}/api/v4/`, repository: repo };
    case 'bitbucket': parts(repo, 2); return { platform: 'bitbucket', endpoint: 'https://api.bitbucket.org/2.0/', repository: repo };
    case 'azure-devops': {
      const [org, project, name] = parts(repo, 3) as [string, string, string];
      return { platform: 'azure', endpoint: `${base}/${enc(org)}/`, repository: `${project}/${name}` };
    }
    case 'gitea': parts(repo, 2); return { platform: 'gitea', endpoint: `${base}/api/v1/`, repository: repo };
  }
}

/** HTTPS clone URL (same as platform-core's host clients). */
export function cloneUrl(provider: PrHostKey, host: string | undefined, repo: string): string {
  const base = hostBase(provider, host);
  if (provider === 'azure-devops') {
    const [org, project, name] = parts(repo, 3) as [string, string, string];
    return `${base}/${enc(org)}/${enc(project)}/_git/${enc(name)}`;
  }
  parts(repo, 2);
  return `${base}/${encPath(repo)}.git`;
}

/**
 * Credentials for one target on a non-GitHub host, resolved by the deployment (apps/worker: the target's
 * GitConnection via GitConnectionResolver). Secrets only ever reach RENOVATE_TOKEN/RENOVATE_PASSWORD or git's env.
 */
export interface HostAccess {
  /** Access token, OAuth access token, or (with `username`) a Bitbucket app password. */
  token: string;
  /** Basic-auth user (Bitbucket app passwords): Renovate then gets RENOVATE_PASSWORD and config.username. */
  username?: string;
  /** Self-managed base URL of the connection; wins over Target.host. */
  host?: string;
  /** git HTTP Authorization header value; default from token/username (see gitAuthorization). */
  authorization?: string;
}

/** Resolves HostAccess for a request on a non-GitHub host. */
export type HostAccessResolver = (req: RemediationRequest, provider: Exclude<PrHostKey, 'github'>) => Promise<HostAccess>;

const basic = (user: string, password: string) => `Basic ${Buffer.from(`${user}:${password}`).toString('base64')}`;

/** Default git Authorization header for a token (same users as platform-core's clients; Azure: PAT as basic). */
export function gitAuthorization(provider: Exclude<PrHostKey, 'github'>, access: Pick<HostAccess, 'token' | 'username' | 'authorization'>): string {
  if (access.authorization) return access.authorization;
  if (access.username) return basic(access.username, access.token);
  switch (provider) {
    case 'gitlab': return basic('oauth2', access.token);
    case 'bitbucket': return basic('x-token-auth', access.token);
    case 'azure-devops': return basic('', access.token);
    case 'gitea': return basic('oauth2', access.token);
  }
}

/** Provider of a target: an explicit override, else Target.provider, else 'github' (every target before v0.8). */
export const providerOf = (target: Pick<Target, 'provider'>, override?: GitProviderKey): GitProviderKey => override ?? target.provider ?? 'github';

/** Default SecretStore name of a host's token when no HostAccessResolver is given: "<provider>.token". */
export const defaultTokenSecret = (provider: PrHostKey): string => `${provider}.token`;
