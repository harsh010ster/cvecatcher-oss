import type { CommitStatus, GitConnection, RemoteRepo, TenantContext } from '@cvecatcher/contracts';
import { RestGitHostClient, basicAuth, bearerSecret, combineStatus, type GitHostClientOptions, type PullRequestSummary, type RepoTeam, type TreeEntry } from './base.js';
import type { GitCredential } from './credentials.js';
import { assertPrNumber, assertRef, assertRepoName, cmp, encodePath, SHA_RE, ZERO_SHA } from './validate.js';

export interface GiteaClientOptions extends GitHostClientOptions {
  /** Default https://gitea.com; a connection's `host` (Forgejo, Codeberg https://codeberg.org, self-hosted) wins. */
  baseUrl?: string;
}

type GtRepo = { full_name: string; default_branch?: string; private?: boolean; archived?: boolean; html_url: string };

/**
 * Gitea, Forgejo and Codeberg (REST v1; Forgejo keeps the same API). `repo` is "owner/name". Connection `account`: an
 * organisation, or "*" for every repository the token can see.
 */
export class GiteaClient extends RestGitHostClient {
  readonly key = 'gitea' as const;

  constructor(private readonly gt: GiteaClientOptions) {
    super(gt);
  }

  private host(c: GitConnection): string {
    return (c.host ?? this.gt.baseUrl ?? 'https://gitea.com').replace(/\/+$/, '');
  }
  protected apiBase(c: GitConnection): string {
    return `${this.host(c)}/api/v1`;
  }
  protected cloneUrl(c: GitConnection, repo: string): string {
    return `${this.host(c)}/${repo}.git`;
  }
  protected repoParts(repo: string): string[] {
    return assertRepoName(repo, 2, 2);
  }
  protected authorization(cred: GitCredential): string {
    if (cred.kind === 'basic') return basicAuth(cred.username, cred.password);
    return cred.kind === 'oauth' ? `Bearer ${cred.accessToken}` : `token ${bearerSecret(this.key, cred)}`;
  }
  protected gitAuthorization(cred: GitCredential): string {
    return cred.kind === 'basic' ? basicAuth(cred.username, cred.password) : basicAuth('oauth2', bearerSecret(this.key, cred));
  }

  private repoUrl(c: GitConnection, repo: string): string {
    return `${this.apiBase(c)}/repos/${encodePath(repo)}`;
  }

  async readFile(ctx: TenantContext, repo: string, path: string, ref?: string): Promise<string | null> {
    const file = this.validateReadArgs(repo, path, ref);
    const c = await this.connection(ctx, repo);
    const q = ref ? `?ref=${encodeURIComponent(ref)}` : '';
    const res = await this.call(ctx, c, 'GET', `${this.repoUrl(c, repo)}/contents/${encodePath(file)}${q}`, 'read file');
    if (res.status === 404) return null;
    this.expect(res, 'read file');
    const json = this.json<unknown>(res);
    if (Array.isArray(json) || typeof json !== 'object' || json === null) return null;
    const f = json as { type?: string; encoding?: string | null; content?: string | null };
    if (f.type !== 'file') return null;
    if (f.encoding === 'base64' && typeof f.content === 'string') return Buffer.from(f.content, 'base64').toString('utf8');
    throw new Error('Gitea returned file contents in an unsupported encoding');
  }

  protected async resolveCommit(ctx: TenantContext, c: GitConnection, repo: string, ref: string): Promise<string> {
    const res = await this.call(ctx, c, 'GET', `${this.repoUrl(c, repo)}/commits?sha=${encodeURIComponent(ref)}&limit=1&stat=false&verification=false&files=false`, 'resolve ref');
    this.expect(res, 'resolve ref');
    const sha = String(this.json<{ sha?: unknown }[]>(res)[0]?.sha ?? '').toLowerCase();
    if (!SHA_RE.test(sha)) throw new Error('Gitea returned a malformed commit sha');
    return sha;
  }

  protected async listTree(ctx: TenantContext, c: GitConnection, repo: string, commit: string): Promise<{ entries: TreeEntry[]; truncated: boolean }> {
    const entries: TreeEntry[] = [];
    for (let page = 1; page <= (this.opts.maxPages ?? 100); page++) {
      const res = await this.call(ctx, c, 'GET', `${this.repoUrl(c, repo)}/git/trees/${commit}?recursive=true&per_page=1000&page=${page}`, 'list tree');
      this.expect(res, 'list tree');
      const body = this.json<{ truncated?: boolean; tree?: { path: string; mode: string; type: string; sha: string; size?: number }[] }>(res);
      for (const e of body.tree ?? []) {
        if (e.type !== 'blob' && e.type !== 'tree' && e.type !== 'commit') continue;
        entries.push({ path: e.path, mode: e.mode, type: e.type, sha: e.sha, ...(typeof e.size === 'number' && e.type === 'blob' ? { size: e.size } : {}) });
      }
      // Gitea pages a recursive tree and sets `truncated` while more pages follow.
      if (body.truncated !== true) return { entries, truncated: false };
    }
    return { entries, truncated: true };
  }

  protected async fetchBlob(ctx: TenantContext, c: GitConnection, repo: string, _commit: string, e: TreeEntry): Promise<Uint8Array> {
    const res = await this.call(ctx, c, 'GET', `${this.repoUrl(c, repo)}/git/blobs/${e.sha}`, 'read blob');
    this.expect(res, 'read blob');
    const blob = this.json<{ encoding?: string; content?: string }>(res);
    if (blob.encoding !== 'base64' || typeof blob.content !== 'string') throw new Error('Gitea returned a blob in an unsupported encoding');
    return new Uint8Array(Buffer.from(blob.content, 'base64'));
  }

  async changedPaths(ctx: TenantContext, repo: string, base: string, head: string): Promise<string[] | null> {
    this.repoParts(repo);
    assertRef(base);
    assertRef(head);
    if (ZERO_SHA.test(base) || ZERO_SHA.test(head)) return null;
    const c = await this.connection(ctx, repo);
    // base must be an ancestor of head: nothing in base that head lacks.
    const back = await this.call(ctx, c, 'GET', `${this.repoUrl(c, repo)}/compare/${encodeURIComponent(head)}...${encodeURIComponent(base)}`, 'compare commits');
    if (back.status === 404 || back.status === 422) return null;
    this.expect(back, 'compare commits');
    if ((this.json<{ total_commits?: number }>(back).total_commits ?? -1) !== 0) return null;
    const res = await this.call(ctx, c, 'GET', `${this.repoUrl(c, repo)}/compare/${encodeURIComponent(base)}...${encodeURIComponent(head)}`, 'compare commits');
    if (res.status === 404 || res.status === 422) return null;
    this.expect(res, 'compare commits');
    const body = this.json<{ total_commits?: number; commits?: { files?: { filename?: string }[] | null }[] }>(res);
    const commits = body.commits ?? [];
    if (typeof body.total_commits !== 'number' || commits.length < body.total_commits) return null; // capped list
    const out = new Set<string>();
    for (const cm of commits) {
      if (!Array.isArray(cm.files)) return null; // server too old to list files
      for (const f of cm.files) if (typeof f.filename === 'string') out.add(f.filename);
    }
    return [...out].sort(cmp);
  }

  async listRepos(ctx: TenantContext, connection: GitConnection): Promise<RemoteRepo[]> {
    const base = this.apiBase(connection);
    const all = connection.account === '*' || connection.account === '';
    const pageUrl = (p: number) => (all ? `${base}/user/repos?limit=50&page=${p}` : `${base}/orgs/${encodeURIComponent(connection.account)}/repos?limit=50&page=${p}`);
    return this.collectRepos(async (cursor) => {
      const page = cursor ? Number(cursor) : 1;
      const res = await this.call(ctx, connection, 'GET', pageUrl(page), 'list repos');
      this.expect(res, 'list repos');
      const items = this.json<GtRepo[]>(res);
      const repos = items.map((r): RemoteRepo => ({
        provider: 'gitea', fullName: r.full_name, defaultBranch: r.default_branch ?? 'main', private: r.private === true, archived: r.archived === true, webUrl: r.html_url,
      }));
      return { repos, next: items.length < 50 ? null : String(page + 1) };
    });
  }

  async listRepoTeams(ctx: TenantContext, repo: string): Promise<RepoTeam[]> {
    this.repoParts(repo);
    const c = await this.connection(ctx, repo);
    const res = await this.call(ctx, c, 'GET', `${this.repoUrl(c, repo)}/teams`, 'list repo teams');
    if (res.status === 404 || res.status === 403) return []; // user-owned repositories have no teams
    this.expect(res, 'list repo teams');
    return this.json<{ name: string; permission?: string }[]>(res)
      .map((t): RepoTeam => ({ slug: t.name, permission: t.permission === 'owner' || t.permission === 'admin' ? 'admin' : t.permission === 'write' ? 'push' : 'pull' }))
      .sort((a, b) => cmp(a.slug, b.slug));
  }

  async openPullRequest(ctx: TenantContext, repo: string, pr: { base: string; head: string; title: string; body: string }): Promise<{ number: number; url: string }> {
    this.repoParts(repo);
    assertRef(pr.base);
    assertRef(pr.head);
    const c = await this.connection(ctx, repo);
    const res = await this.call(ctx, c, 'POST', `${this.repoUrl(c, repo)}/pulls`, 'open pull request', { body: { base: pr.base, head: pr.head, title: pr.title, body: pr.body } });
    this.expect(res, 'open pull request', [200, 201]);
    const body = this.json<{ number: number; html_url: string }>(res);
    ctx.logger.info('pull request opened', { provider: this.key, repo, prNumber: body.number });
    return { number: body.number, url: body.html_url };
  }

  async mergePullRequest(ctx: TenantContext, repo: string, prNumber: number, method: 'squash' | 'merge'): Promise<void> {
    this.repoParts(repo);
    assertPrNumber(prNumber);
    const c = await this.connection(ctx, repo);
    const res = await this.call(ctx, c, 'POST', `${this.repoUrl(c, repo)}/pulls/${prNumber}/merge`, 'merge pull request', { body: { Do: method, delete_branch_after_merge: true } });
    this.expect(res, 'merge pull request', [200, 204]);
    ctx.logger.info('pull request merged', { provider: this.key, repo, prNumber, method });
  }

  async getPullRequest(ctx: TenantContext, repo: string, prNumber: number): Promise<PullRequestSummary | null> {
    this.repoParts(repo);
    assertPrNumber(prNumber);
    const c = await this.connection(ctx, repo);
    const res = await this.call(ctx, c, 'GET', `${this.repoUrl(c, repo)}/pulls/${prNumber}`, 'get pull request');
    if (res.status === 404) return null;
    this.expect(res, 'get pull request');
    const pr = this.json<{ number: number; body?: string | null; head: { ref: string }; merged?: boolean }>(res);
    return { number: pr.number, body: pr.body ?? '', headRef: pr.head.ref, merged: pr.merged === true };
  }

  async commitStatus(ctx: TenantContext, repo: string, ref: string): Promise<CommitStatus> {
    this.repoParts(repo);
    assertRef(ref);
    const c = await this.connection(ctx, repo);
    const res = await this.call(ctx, c, 'GET', `${this.repoUrl(c, repo)}/commits/${encodeURIComponent(ref)}/status`, 'commit status');
    this.expect(res, 'commit status');
    const body = this.json<{ statuses?: { context?: string; status?: string }[] | null }>(res);
    return combineStatus((body.statuses ?? []).map((s) => ({
      name: s.context ?? 'status',
      state: s.status === 'success' ? 'success' : s.status === 'failure' || s.status === 'error' ? 'failure' : s.status === 'warning' ? 'success' : 'pending',
    })));
  }
}
