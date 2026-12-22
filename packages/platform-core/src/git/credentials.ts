import type { Clock, GitConnection, GitConnectionStore, GitProviderKey, HttpClient, SecretStore, TenantContext } from '@cvecatcher/contracts';
import { GitConnectionAmbiguousError, GitConnectionMissingError, GitCredentialError, GitHostApiError } from './errors.js';

/**
 * What a connection's secret (`GitConnection.secretRef` in the SecretStore) holds. Stored as JSON; a bare non-JSON
 * string is read as `{ kind: 'token', token }`.
 * - token: PAT / project / workspace access token.
 * - oauth: user OAuth token; refreshed with `refreshToken` shortly before `expiresAt` (ISO) and written back.
 * - basic: username + password (Bitbucket app passwords, Azure DevOps Server).
 * - ssh: deploy key (generic hosts). `knownHosts` pins the host key (recommended; without it the first key is accepted).
 */
export type GitCredential =
  | { kind: 'token'; token: string }
  | { kind: 'oauth'; accessToken: string; refreshToken?: string; expiresAt?: string }
  | { kind: 'basic'; username: string; password: string }
  | { kind: 'ssh'; privateKey: string; knownHosts?: string };

export function parseCredential(provider: GitProviderKey, raw: string): GitCredential {
  const text = raw.trim();
  if (!text.startsWith('{')) {
    if (text.includes('PRIVATE KEY-----')) return { kind: 'ssh', privateKey: raw };
    if (!text) throw new GitCredentialError(provider, 'empty secret');
    return { kind: 'token', token: text };
  }
  let v: Record<string, unknown>;
  try {
    v = JSON.parse(text) as Record<string, unknown>;
  } catch {
    throw new GitCredentialError(provider, 'secret is not valid JSON');
  }
  const str = (k: string) => (typeof v[k] === 'string' && v[k] !== '' ? (v[k] as string) : undefined);
  const privateKey = str('privateKey');
  if (privateKey) return { kind: 'ssh', privateKey, ...(str('knownHosts') ? { knownHosts: str('knownHosts')! } : {}) };
  const accessToken = str('accessToken') ?? str('access_token');
  if (accessToken) {
    const refreshToken = str('refreshToken') ?? str('refresh_token');
    const expiresAt = str('expiresAt');
    return { kind: 'oauth', accessToken, ...(refreshToken ? { refreshToken } : {}), ...(expiresAt ? { expiresAt } : {}) };
  }
  const username = str('username');
  const password = str('password') ?? str('appPassword');
  if (username && password) return { kind: 'basic', username, password };
  const token = str('token');
  if (token) return { kind: 'token', token };
  throw new GitCredentialError(provider, 'unrecognised secret shape');
}

export function serializeCredential(c: GitCredential): string {
  return JSON.stringify(c);
}

/** OAuth app of one provider, for refreshing user tokens. Loaded from config/secret manager; never logged. */
export interface OAuthClientConfig {
  tokenUrl: string;
  clientId: string;
  clientSecret: string;
  /** 'form' (client id/secret in the body: GitLab, Gitea, Entra ID) or 'basic' (HTTP basic: Bitbucket). Default form. */
  clientAuth?: 'form' | 'basic';
  /** Extra `scope` for the refresh grant (Entra ID needs the Azure DevOps resource scope). */
  scope?: string;
}

/** How a call names its connection: Target.connectionId / Target.host, from GitHostRegistry.forTarget. */
export interface GitConnectionBinding {
  connectionId?: string;
  host?: string;
}

export interface GitConnectionResolverOptions {
  provider: GitProviderKey;
  connections: GitConnectionStore;
  secrets: SecretStore;
  /** Needed only to refresh OAuth tokens. */
  http?: HttpClient;
  clock?: Clock;
  oauth?: OAuthClientConfig;
  /** Refresh OAuth tokens this long before they expire. Default 5 minutes. */
  refreshMarginMs?: number;
}

const systemClock: Clock = { now: () => new Date() };
const decoder = new TextDecoder();

/** Normalised host for comparisons: lowercase origin + path without trailing slash. */
export function normalizeHost(host: string | undefined): string | undefined {
  if (!host) return undefined;
  try {
    const u = new URL(host);
    return `${u.protocol}//${u.host}${u.pathname.replace(/\/+$/, '')}`.toLowerCase();
  } catch {
    return host.replace(/\/+$/, '').toLowerCase();
  }
}

/**
 * Finds the connection a repo call goes through and loads (and refreshes) its credential.
 * Rule: a bound connectionId wins; else the tenant's connections of this provider, filtered by the bound host; one left
 * is used; several are narrowed to those whose `account` is the repo's first path segment; zero is
 * GitConnectionMissingError and several is GitConnectionAmbiguousError.
 */
export class GitConnectionResolver {
  readonly provider: GitProviderKey;
  private readonly clock: Clock;
  private readonly margin: number;
  private readonly refreshing = new Map<string, Promise<GitCredential>>();

  constructor(private readonly opts: GitConnectionResolverOptions) {
    this.provider = opts.provider;
    this.clock = opts.clock ?? systemClock;
    this.margin = opts.refreshMarginMs ?? 5 * 60_000;
  }

  async connection(ctx: TenantContext, binding: GitConnectionBinding, repo?: string): Promise<GitConnection> {
    if (binding.connectionId) {
      const c = await this.opts.connections.get(ctx, binding.connectionId);
      if (!c || c.provider !== this.provider) throw new GitConnectionMissingError(this.provider, binding.host);
      return c;
    }
    const host = normalizeHost(binding.host);
    let all = (await this.opts.connections.list(ctx)).filter((c) => c.provider === this.provider);
    if (host) all = all.filter((c) => normalizeHost(c.host) === host || (this.provider === 'generic' && c.host && host.startsWith(normalizeHost(c.host)!)));
    if (all.length === 0) throw new GitConnectionMissingError(this.provider, binding.host);
    if (all.length === 1) return all[0]!;
    const owner = repo?.split('/')[0]?.toLowerCase();
    const byAccount = owner ? all.filter((c) => c.account.toLowerCase() === owner) : [];
    if (byAccount.length === 1) return byAccount[0]!;
    throw new GitConnectionAmbiguousError(this.provider, byAccount.length || all.length);
  }

  /** The credential of `c`, refreshed first when it is an OAuth token close to expiry (or `force`). */
  async credential(ctx: TenantContext, c: GitConnection, force = false): Promise<GitCredential> {
    const raw = await this.opts.secrets.get(ctx.tenantId, c.secretRef);
    if (raw === null) throw new GitCredentialError(this.provider, 'secret not found');
    const cred = parseCredential(this.provider, raw);
    if (cred.kind !== 'oauth') return cred;
    const expires = cred.expiresAt ? Date.parse(cred.expiresAt) : Number.NaN;
    const due = force || (!Number.isNaN(expires) && expires - this.margin <= this.clock.now().getTime());
    if (!due) return cred;
    if (!cred.refreshToken || !this.opts.oauth || !this.opts.http) {
      if (force) throw new GitCredentialError(this.provider, 'OAuth token rejected and cannot be refreshed');
      return cred; // let the host decide; a 401 comes back as GitHostApiError
    }
    const key = `${ctx.tenantId}\0${c.secretRef}`;
    const inflight = this.refreshing.get(key);
    if (inflight) return inflight;
    const p = this.refresh(ctx, c, cred).finally(() => this.refreshing.delete(key));
    this.refreshing.set(key, p);
    return p;
  }

  private async refresh(ctx: TenantContext, c: GitConnection, cred: Extract<GitCredential, { kind: 'oauth' }>): Promise<GitCredential> {
    const o = this.opts.oauth!;
    const form = new URLSearchParams({ grant_type: 'refresh_token', refresh_token: cred.refreshToken! });
    const headers: Record<string, string> = { 'content-type': 'application/x-www-form-urlencoded', accept: 'application/json' };
    if (o.clientAuth === 'basic') headers.authorization = `Basic ${Buffer.from(`${o.clientId}:${o.clientSecret}`).toString('base64')}`;
    else {
      form.set('client_id', o.clientId);
      form.set('client_secret', o.clientSecret);
    }
    if (o.scope) form.set('scope', o.scope);
    const res = await this.opts.http!.request({ method: 'POST', url: o.tokenUrl, headers, body: form.toString() });
    if (res.status !== 200) {
      ctx.logger.warn('git oauth refresh failed', { provider: this.provider, status: res.status });
      throw new GitHostApiError(this.provider, res.status, 'refresh oauth token');
    }
    const body = JSON.parse(decoder.decode(res.body)) as { access_token?: unknown; refresh_token?: unknown; expires_in?: unknown };
    if (typeof body.access_token !== 'string' || !body.access_token) throw new GitCredentialError(this.provider, 'malformed refresh response');
    const next: GitCredential = {
      kind: 'oauth',
      accessToken: body.access_token,
      // Providers that rotate refresh tokens (GitLab, Gitea) return a new one; others keep the old.
      refreshToken: typeof body.refresh_token === 'string' && body.refresh_token ? body.refresh_token : cred.refreshToken!,
      ...(typeof body.expires_in === 'number' ? { expiresAt: new Date(this.clock.now().getTime() + body.expires_in * 1000).toISOString() } : {}),
    };
    await this.opts.secrets.put(ctx.tenantId, c.secretRef, serializeCredential(next));
    ctx.logger.info('git oauth token refreshed', { provider: this.provider, connection_id: c.id });
    return next;
  }
}
