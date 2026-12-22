/**
 * The host side of the connect flow (routes/connections.ts ConnectExchanger) and the Git URL probe
 * (routes/repos.ts GitUrlProbe), over the injected HttpClient. No SDKs. Tokens and codes are never logged; errors carry
 * the provider and HTTP status only.
 *
 * Accounts: GitHub = the installation id (verified against the user's installations); GitLab, Gitea and Bitbucket
 * OAuth/token connections = `*` (every repo the person can read, the hosts' "membership" listing) plus the person's
 * provider user id in `userId` (GitLab `GET /api/v4/user` .id, Gitea `GET /api/v1/user` .id, Bitbucket
 * `GET /2.0/user` .uuid), so the connection is stored per person and a second person in the same workspace can connect;
 * Azure DevOps = the one organisation the person belongs to (several: use the token form with an organisation-scoped PAT).
 */
import type { GitProviderKey, HttpClient } from '@cvecatcher/contracts';
import type { OAuthClientConfig } from '@cvecatcher/platform-core';
import type { HostedConfig, HostedConnectProvider } from '../config.js';
import type { ConnectExchanger } from '../routes/connections.js';
import type { GitUrlProbe } from '../routes/repos.js';
import { HttpError } from '../http.js';

export class ConnectExchangeError extends Error {
  constructor(readonly provider: GitProviderKey, readonly step: string, readonly status?: number) {
    super(`${provider}: ${step} failed${status ? ` (HTTP ${status})` : ''}`);
    this.name = 'ConnectExchangeError';
  }
}

const AZURE_SCOPE = '499b84ac-1321-427f-aa17-267ca6975798/.default offline_access';
const VSSPS = 'https://app.vssps.visualstudio.com';
const TIMEOUT_MS = 10_000;
const dec = new TextDecoder();

/** Token endpoints of the connect OAuth apps (also used by the GitHostRegistry to refresh `oauth` connections). */
export function connectTokenUrl(p: HostedConnectProvider, host?: string): string {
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

/** Refresh settings for createGitHostRegistry({ oauth }). Cloud token URLs (self-managed refresh: see the PR notes). */
export function registryOAuthConfig(oauth: HostedConfig['connect']['oauth']): Partial<Record<HostedConnectProvider, OAuthClientConfig>> {
  const out: Partial<Record<HostedConnectProvider, OAuthClientConfig>> = {};
  for (const [p, app] of Object.entries(oauth) as [HostedConnectProvider, { clientId: string; clientSecret: string }][]) {
    out[p] = {
      tokenUrl: connectTokenUrl(p),
      clientId: app.clientId,
      clientSecret: app.clientSecret,
      ...(p === 'bitbucket' ? { clientAuth: 'basic' as const } : {}),
      ...(p === 'azure-devops' ? { scope: AZURE_SCOPE } : {}),
    };
  }
  return out;
}

type PersonalProvider = 'gitlab' | 'gitea' | 'bitbucket';

/** The "who am I" endpoint of a person-scoped host. Bitbucket Cloud only (Data Center is refused earlier). */
function userUrl(p: PersonalProvider, host?: string): string {
  switch (p) {
    case 'gitlab':
      return new URL('/api/v4/user', host ?? 'https://gitlab.com').toString();
    case 'gitea':
      return new URL('/api/v1/user', host ?? 'https://gitea.com').toString();
    case 'bitbucket':
      return 'https://api.bitbucket.org/2.0/user';
  }
}

/** How an OAuth access token is sent to each host's API. */
function oauthHeaders(p: PersonalProvider, accessToken: string): Record<string, string> {
  return { authorization: p === 'gitea' ? `token ${accessToken}` : `Bearer ${accessToken}` };
}

export interface HostConnectExchangerOptions {
  http: HttpClient;
  github?: HostedConfig['connect']['github'];
  oauth: HostedConfig['connect']['oauth'];
  /**
   * WP-139 (launch promise "we never write to your repo"): refuse a GitHub App installation that holds any write or
   * admin permission. GitHub lists each installation's granted permissions in GET /user/installations; an installation
   * without that list is refused too (it cannot be checked). Hosted turns this on (VC_GITHUB_APP_READ_ONLY, default on).
   */
  requireReadOnlyGitHubApp?: boolean;
}

/** Permissions of a GitHub App installation that are not read-only (empty = read-only). */
export function writablePermissions(permissions: unknown): string[] | null {
  if (!permissions || typeof permissions !== 'object' || Array.isArray(permissions)) return null;
  return Object.entries(permissions as Record<string, unknown>).filter(([, v]) => v !== 'read').map(([k]) => k).sort();
}

export class HostConnectExchanger implements ConnectExchanger {
  constructor(private readonly o: HostConnectExchangerOptions) {}

  private async call(provider: GitProviderKey, step: string, req: Parameters<HttpClient['request']>[0], ok: number[] = [200]): Promise<{ status: number; json: unknown }> {
    let res: Awaited<ReturnType<HttpClient['request']>>;
    try {
      res = await this.o.http.request({ timeoutMs: TIMEOUT_MS, ...req, headers: { accept: 'application/json', 'user-agent': 'cvecatcher', ...req.headers } });
    } catch {
      throw new ConnectExchangeError(provider, step);
    }
    if (!ok.includes(res.status)) throw new ConnectExchangeError(provider, step, res.status);
    let json: unknown = null;
    try {
      json = res.body.length ? JSON.parse(dec.decode(res.body)) : null;
    } catch {
      throw new ConnectExchangeError(provider, `${step} (response)`, res.status);
    }
    return { status: res.status, json };
  }

  async complete(input: Parameters<ConnectExchanger['complete']>[0]): ReturnType<ConnectExchanger['complete']> {
    const p = input.provider;
    if (p === 'github') return this.github(input);
    if (p === 'generic') throw new ConnectExchangeError(p, 'connect flow (generic uses a deploy key)');
    const app = this.o.oauth[p];
    if (!app) throw new ConnectExchangeError(p, 'OAuth app not configured');
    if (!input.code) throw new ConnectExchangeError(p, 'authorization code missing');
    const form = new URLSearchParams({ grant_type: 'authorization_code', code: input.code, redirect_uri: input.redirectUri });
    const headers: Record<string, string> = { 'content-type': 'application/x-www-form-urlencoded' };
    if (p === 'bitbucket') headers['authorization'] = `Basic ${Buffer.from(`${app.clientId}:${app.clientSecret}`).toString('base64')}`;
    else {
      form.set('client_id', app.clientId);
      form.set('client_secret', app.clientSecret);
    }
    if (p === 'azure-devops') form.set('scope', AZURE_SCOPE);
    const { json } = await this.call(p, 'token exchange', { method: 'POST', url: connectTokenUrl(p, input.host), headers, body: form.toString() });
    const t = json as { access_token?: unknown; refresh_token?: unknown; expires_in?: unknown } | null;
    if (!t || typeof t.access_token !== 'string' || !t.access_token) throw new ConnectExchangeError(p, 'token exchange (no token)');
    const credential = JSON.stringify({
      accessToken: t.access_token,
      ...(typeof t.refresh_token === 'string' ? { refreshToken: t.refresh_token } : {}),
      ...(typeof t.expires_in === 'number' ? { expiresAt: new Date(Date.now() + t.expires_in * 1000).toISOString() } : {}),
    });
    if (p === 'azure-devops') return { account: await this.azureOrganisation(`Bearer ${t.access_token}`), auth: 'oauth', credential };
    const userId = await this.providerUserId(p, input.host, oauthHeaders(p, t.access_token), 'profile');
    return { account: '*', auth: 'oauth', credential, userId };
  }

  /**
   * The person's id at the host: GitLab and Gitea answer a numeric `.id`, Bitbucket a `{uuid}`. It names the person
   * only to the host, never to us (no name or email is read), and is the key of a person-scoped connection.
   */
  private async providerUserId(p: PersonalProvider, host: string | undefined, headers: Record<string, string>, step: string): Promise<string> {
    const { json } = await this.call(p, step, { method: 'GET', url: userUrl(p, host), headers });
    const me = json as { id?: unknown; uuid?: unknown } | null;
    const raw = p === 'bitbucket' ? me?.uuid : me?.id;
    const id = typeof raw === 'number' && Number.isSafeInteger(raw) ? String(raw) : typeof raw === 'string' ? raw.trim() : '';
    if (!id || id.length > 200 || /\s/.test(id)) throw new ConnectExchangeError(p, `${step} (no user id)`);
    return id;
  }

  /** GitHub App: the user-to-server code proves the person can access `installationId` (never trust the query alone). */
  private async github(input: Parameters<ConnectExchanger['complete']>[0]): ReturnType<ConnectExchanger['complete']> {
    if (!this.o.github) throw new ConnectExchangeError('github', 'GitHub App not configured');
    if (!input.installationId || !input.code) throw new ConnectExchangeError('github', 'installation confirmation (enable "Request user authorization (OAuth) during installation")');
    const found = (await this.userInstallations(input.code, input.redirectUri)).find((i) => String(i.id) === input.installationId);
    if (!found) throw new ConnectExchangeError('github', 'installation not accessible to this user');
    this.assertReadOnly(found.permissions);
    return { account: input.installationId, auth: 'app' };
  }

  /**
   * The callback of GitHub's sign-in page (no installation id). Every installation of the
   * App the person can access; when the operator requires a read-only App, writable installations are left out, and
   * if that leaves none of several, the same `app_not_read_only` error as a direct install is raised.
   */
  async githubInstallations(input: { host?: string; code: string; redirectUri: string }): Promise<string[]> {
    if (!this.o.github) throw new ConnectExchangeError('github', 'GitHub App not configured');
    const list = await this.userInstallations(input.code, input.redirectUri);
    const ids = (i: { id?: unknown }) => (typeof i.id === 'number' || typeof i.id === 'string' ? [String(i.id)] : []);
    if (!this.o.requireReadOnlyGitHubApp) return list.flatMap(ids);
    const readOnly = list.filter((i) => writablePermissions(i.permissions)?.length === 0);
    if (list.length && !readOnly.length) this.assertReadOnly(list[0]!.permissions);
    return readOnly.flatMap(ids);
  }

  /** Refuse an installation that holds any write or admin permission (or does not list them). */
  private assertReadOnly(permissions: unknown): void {
    if (!this.o.requireReadOnlyGitHubApp) return;
    const writable = writablePermissions(permissions);
    if (writable === null || writable.length > 0) {
      throw new HttpError(400, 'This GitHub App asks for more than read access, so it was not connected: cvecatcher only reads. The operator must set every permission of the App to read-only.', {
        code: 'app_not_read_only', ...(writable ? { permissions: writable.slice(0, 20) } : {}),
      });
    }
  }

  /** Exchanges the user-to-server code and lists GET /user/installations (this App's, up to 10 pages). */
  private async userInstallations(code: string, redirectUri: string): Promise<{ id?: unknown; permissions?: unknown }[]> {
    const gh = this.o.github!;
    const api = gh.apiBaseUrl ?? 'https://api.github.com';
    const web = gh.apiBaseUrl ? gh.apiBaseUrl.replace(/\/api\/v3$/, '') : 'https://github.com';
    const form = new URLSearchParams({ client_id: gh.clientId, client_secret: gh.clientSecret, code, redirect_uri: redirectUri });
    const { json } = await this.call('github', 'token exchange', {
      method: 'POST', url: `${web}/login/oauth/access_token`, headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: form.toString(),
    });
    const token = (json as { access_token?: unknown } | null)?.access_token;
    if (typeof token !== 'string' || !token) throw new ConnectExchangeError('github', 'token exchange (no token)');
    const out: { id?: unknown; permissions?: unknown }[] = [];
    for (let page = 1; page <= 10; page++) {
      const r = await this.call('github', 'list installations', {
        method: 'GET', url: `${api}/user/installations?per_page=100&page=${page}`, headers: { authorization: `Bearer ${token}`, accept: 'application/vnd.github+json' },
      });
      const list = ((r.json as { installations?: { id?: unknown; permissions?: unknown }[] } | null)?.installations ?? []);
      out.push(...list);
      if (list.length < 100) break;
    }
    return out;
  }

  /** The person's single Azure DevOps organisation. */
  private async azureOrganisation(authorization: string): Promise<string> {
    const me = await this.call('azure-devops', 'profile', { method: 'GET', url: `${VSSPS}/_apis/profile/profiles/me?api-version=7.1`, headers: { authorization } });
    const id = (me.json as { id?: unknown } | null)?.id;
    if (typeof id !== 'string') throw new ConnectExchangeError('azure-devops', 'profile (no id)');
    const acc = await this.call('azure-devops', 'organisations', { method: 'GET', url: `${VSSPS}/_apis/accounts?memberId=${encodeURIComponent(id)}&api-version=7.1`, headers: { authorization } });
    const names = ((acc.json as { value?: { accountName?: unknown }[] } | null)?.value ?? []).map((a) => a.accountName).filter((n): n is string => typeof n === 'string');
    if (names.length !== 1) throw new ConnectExchangeError('azure-devops', names.length ? 'several organisations (use an organisation-scoped token)' : 'no organisation');
    return names[0]!;
  }

  async inspectToken(input: { provider: GitProviderKey; host?: string; token: string }): Promise<{ account: string; userId?: string }> {
    const { provider: p, host, token } = input;
    switch (p) {
      case 'gitlab':
        return { account: '*', userId: await this.providerUserId(p, host, { 'private-token': token }, 'token check') };
      case 'gitea':
        return { account: '*', userId: await this.providerUserId(p, host, { authorization: `token ${token}` }, 'token check') };
      case 'bitbucket':
        if (host) throw new ConnectExchangeError(p, 'Bitbucket Data Center (connect it as a generic Git URL)');
        return { account: '*', userId: await this.providerUserId(p, undefined, { authorization: `Bearer ${token}` }, 'token check') };
      case 'azure-devops':
        if (host) throw new ConnectExchangeError(p, 'Azure DevOps Server tokens (not supported yet)');
        return { account: await this.azureOrganisation(`Basic ${Buffer.from(`:${token}`).toString('base64')}`) };
      default:
        throw new ConnectExchangeError(p, 'token form');
    }
  }
}

/**
 * Smart-HTTP probe: `GET <url>/info/refs?service=git-upload-pack` answers with the upload-pack advertisement (200) or
 * asks for credentials (401) on a Git server. SSH URLs cannot be probed without the deploy key: they pass, and the first
 * scan reports a coverage gap when the key is not installed. The repo route has already run the SSRF check on the host.
 */
export class HttpGitUrlProbe implements GitUrlProbe {
  constructor(private readonly http: HttpClient) {}

  async isGitRepository(input: { cloneUrl: string }): Promise<boolean> {
    let u: URL;
    try {
      u = new URL(input.cloneUrl);
    } catch {
      return input.cloneUrl.includes('@') && input.cloneUrl.includes(':'); // scp-like SSH form
    }
    if (u.protocol === 'ssh:') return true;
    if (u.protocol !== 'https:') return false;
    u.pathname = `${u.pathname.replace(/\/+$/, '')}/info/refs`;
    u.search = '?service=git-upload-pack';
    try {
      const res = await this.http.request({ method: 'GET', url: u.toString(), headers: { 'user-agent': 'git/2.45 (cvecatcher)' }, timeoutMs: TIMEOUT_MS });
      const type = Object.entries(res.headers).find(([k]) => k.toLowerCase() === 'content-type')?.[1] ?? '';
      if (res.status === 200) return type.startsWith('application/x-git-upload-pack-advertisement');
      return res.status === 401;
    } catch {
      return false;
    }
  }
}
