import type { Clock, CommitStatus, GitConnection, GitHostClient, HttpClient, RemoteRepo, SecretStore, TenantContext } from '@cvecatcher/contracts';
import { GitHubApiError, mintReadOnlyInstallationToken, type GitHubAppClient } from '../github/index.js';
import { combineStatus, type PullRequestSummary, type RepoTeam } from './base.js';
import { parseCredential } from './credentials.js';
import { GitHostApiError } from './errors.js';
import type { GitFileCheckout } from './git.js';
import { assertFilePath, assertPrNumber, assertRef, assertRepoName, cmp } from './validate.js';

export interface GitHubHostClientOptions {
  /** The existing App client: every repo call delegates to it (auth, rate limits, checkouts). */
  app: GitHubAppClient;
  http: HttpClient;
  /** For `token`/`oauth` GitHub connections (listRepos with a user token). */
  secrets: SecretStore;
  clock?: Clock;
  /** Default https://api.github.com (GHES: https://ghe.example.com/api/v3). Must match the App client's. */
  apiBaseUrl?: string;
  userAgent?: string;
  /** listRepos: stop after this many pages. Default 100. */
  maxPages?: number;
}

const decoder = new TextDecoder();
const systemClock: Clock = { now: () => new Date() };

type GhRepo = { full_name: string; default_branch?: string; private?: boolean; archived?: boolean; html_url: string };

/**
 * GitHostClient for GitHub: a thin adapter over GitHubAppClient (src/github is not changed). Contents, checkouts,
 * compare, teams, merge and PR reads delegate to it; listRepos (per installation), openPullRequest and commitStatus are
 * added here. A connection's `account` is the App installation id (`auth: 'app'`), or anything for `token`/`oauth`
 * connections, whose listRepos uses the stored user token.
 */
export class GitHubHostClient implements GitHostClient {
  readonly key = 'github' as const;
  private readonly api: string;
  private readonly clock: Clock;
  private readonly installTokens = new Map<string, { token: string; expiresAt: number }>();

  constructor(private readonly opts: GitHubHostClientOptions) {
    this.api = (opts.apiBaseUrl ?? 'https://api.github.com').replace(/\/+$/, '');
    this.clock = opts.clock ?? systemClock;
  }

  async readFile(ctx: TenantContext, repo: string, path: string, ref?: string): Promise<string | null> {
    assertRepoName(repo);
    if (ref !== undefined) assertRef(ref);
    // GitHubAppClient encodes segments but does not reject '..' (fetch would normalise it away): validate first.
    return this.opts.app.readFile(ctx, repo, assertFilePath(path), ref);
  }

  checkout(ctx: TenantContext, repo: string, ref: string) {
    return this.opts.app.checkout(ctx, repo, ref);
  }

  checkoutFiles(ctx: TenantContext, repo: string, ref: string, match: (path: string) => boolean): Promise<GitFileCheckout> {
    return this.opts.app.checkoutFiles(ctx, repo, ref, match);
  }

  changedPaths(ctx: TenantContext, repo: string, base: string, head: string): Promise<string[] | null> {
    return this.opts.app.changedPaths(ctx, repo, base, head);
  }

  listRepoTeams(ctx: TenantContext, repo: string): Promise<RepoTeam[]> {
    return this.opts.app.listRepoTeams(ctx, repo);
  }

  mergePullRequest(ctx: TenantContext, repo: string, prNumber: number, method: 'squash' | 'merge'): Promise<void> {
    return this.opts.app.mergePullRequest(ctx, repo, prNumber, method);
  }

  async getPullRequest(ctx: TenantContext, repo: string, prNumber: number): Promise<PullRequestSummary | null> {
    const pr = await this.opts.app.getPullRequest(ctx, repo, prNumber);
    return pr ? { number: pr.number, body: pr.body, headRef: pr.headRef, merged: pr.merged } : null;
  }

  async openPullRequest(ctx: TenantContext, repo: string, pr: { base: string; head: string; title: string; body: string }): Promise<{ number: number; url: string }> {
    assertRepoName(repo);
    assertRef(pr.base);
    assertRef(pr.head);
    const token = await this.opts.app.installationToken(ctx.tenantId);
    const res = await this.request('POST', `/repos/${repo}/pulls`, `token ${token}`, { base: pr.base, head: pr.head, title: pr.title, body: pr.body });
    if (res.status !== 201 && res.status !== 200) throw new GitHostApiError('github', res.status, 'open pull request');
    const body = JSON.parse(decoder.decode(res.body)) as { number: number; html_url: string };
    ctx.logger.info('pull request opened', { provider: 'github', repo, prNumber: body.number });
    return { number: body.number, url: body.html_url };
  }

  /** Combined commit statuses plus check runs. */
  async commitStatus(ctx: TenantContext, repo: string, ref: string): Promise<CommitStatus> {
    assertRepoName(repo);
    assertRef(ref);
    const auth = `token ${await this.opts.app.installationToken(ctx.tenantId)}`;
    const r = encodeURIComponent(ref);
    const st = await this.request('GET', `/repos/${repo}/commits/${r}/status?per_page=100`, auth);
    if (st.status !== 200) throw new GitHostApiError('github', st.status, 'commit status');
    const runs = await this.request('GET', `/repos/${repo}/commits/${r}/check-runs?per_page=100`, auth);
    if (runs.status !== 200) throw new GitHostApiError('github', runs.status, 'check runs');
    const checks: CommitStatus['checks'] = [];
    for (const s of (JSON.parse(decoder.decode(st.body)) as { statuses?: { context: string; state: string }[] }).statuses ?? []) {
      checks.push({ name: s.context, state: s.state === 'success' ? 'success' : s.state === 'pending' ? 'pending' : 'failure' });
    }
    for (const c of (JSON.parse(decoder.decode(runs.body)) as { check_runs?: { name: string; status: string; conclusion: string | null }[] }).check_runs ?? []) {
      const ok = c.conclusion === 'success' || c.conclusion === 'neutral' || c.conclusion === 'skipped';
      checks.push({ name: c.name, state: c.status !== 'completed' ? 'pending' : ok ? 'success' : 'failure' });
    }
    ctx.logger.debug('git host api call', { provider: 'github', operation: 'commit status', checks: checks.length });
    return combineStatus(checks);
  }

  async listRepos(ctx: TenantContext, connection: GitConnection): Promise<RemoteRepo[]> {
    const out = new Map<string, RemoteRepo>();
    const add = (r: GhRepo) => out.set(r.full_name, {
      provider: 'github', fullName: r.full_name, defaultBranch: r.default_branch ?? 'main', private: r.private === true, archived: r.archived === true, webUrl: r.html_url,
    });
    const maxPages = this.opts.maxPages ?? 100;
    if (connection.auth === 'app') {
      const auth = `token ${await this.installationTokenFor(connection.account)}`;
      for (let page = 1; page <= maxPages; page++) {
        const res = await this.request('GET', `/installation/repositories?per_page=100&page=${page}`, auth);
        if (res.status !== 200) throw new GitHostApiError('github', res.status, 'list repos');
        const items = (JSON.parse(decoder.decode(res.body)) as { repositories?: GhRepo[] }).repositories ?? [];
        items.forEach(add);
        if (items.length < 100) break;
      }
    } else {
      const raw = await this.opts.secrets.get(ctx.tenantId, connection.secretRef);
      if (raw === null) throw new GitHostApiError('github', 401, 'list repos (credential missing)');
      const cred = parseCredential('github', raw);
      const token = cred.kind === 'token' ? cred.token : cred.kind === 'oauth' ? cred.accessToken : null;
      if (!token) throw new Error('github: this connection credential cannot list repositories');
      for (let page = 1; page <= maxPages; page++) {
        const res = await this.request('GET', `/user/repos?per_page=100&page=${page}&sort=full_name&affiliation=owner,collaborator,organization_member`, `Bearer ${token}`);
        if (res.status !== 200) throw new GitHostApiError('github', res.status, 'list repos');
        const items = JSON.parse(decoder.decode(res.body)) as GhRepo[];
        items.forEach(add);
        if (items.length < 100) break;
      }
    }
    ctx.logger.info('git repos listed', { provider: 'github', repos: out.size });
    return [...out.values()].sort((a, b) => cmp(a.fullName, b.fullName));
  }

  /** Installation token of one connection's installation (the App client's cache is per tenant). */
  private async installationTokenFor(installationId: string): Promise<string> {
    if (!/^\d+$/.test(installationId)) throw new Error('invalid installation id');
    const now = this.clock.now().getTime();
    const hit = this.installTokens.get(installationId);
    if (hit && hit.expiresAt - 5 * 60_000 > now) return hit.token;
    // Read-only permissions in the request body (shared with GitHubAppClient).
    let minted: { token: string; expiresAt: number };
    try {
      minted = await mintReadOnlyInstallationToken({
        http: this.opts.http, api: this.api, installationId, jwt: this.opts.app.appJwt(),
        headers: (authorization) => ({
          accept: 'application/vnd.github+json', authorization, 'x-github-api-version': '2022-11-28', 'content-type': 'application/json',
          ...(this.opts.userAgent ? { 'user-agent': this.opts.userAgent } : {}),
        }),
      });
    } catch (e) {
      if (e instanceof GitHubApiError) throw new GitHostApiError('github', e.status, 'create installation token');
      throw e;
    }
    this.installTokens.set(installationId, minted);
    return minted.token;
  }

  private request(method: 'GET' | 'POST', path: string, authorization: string, body?: unknown) {
    return this.opts.http.request({
      method, url: `${this.api}${path}`,
      headers: {
        accept: 'application/vnd.github+json', authorization, 'x-github-api-version': '2022-11-28',
        ...(body !== undefined ? { 'content-type': 'application/json' } : {}),
        ...(this.opts.userAgent ? { 'user-agent': this.opts.userAgent } : {}),
      },
      ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
    });
  }
}
