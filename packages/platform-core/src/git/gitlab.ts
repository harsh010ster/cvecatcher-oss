import type { CommitStatus, GitConnection, RemoteRepo, TenantContext } from '@cvecatcher/contracts';
import { RestGitHostClient, basicAuth, bearerSecret, combineStatus, type GitHostClientOptions, type PullRequestSummary, type RepoTeam, type TreeEntry } from './base.js';
import type { GitCredential } from './credentials.js';
import { GitHostApiError } from './errors.js';
import { assertPrNumber, assertRef, assertRepoName, cmp, SHA_RE, ZERO_SHA } from './validate.js';

export interface GitLabClientOptions extends GitHostClientOptions {
  /** Default https://gitlab.com; a connection's `host` (self-managed) wins. */
  baseUrl?: string;
}

type GlProject = {
  path_with_namespace: string; default_branch?: string | null; visibility?: string; archived?: boolean; web_url: string;
  namespace?: { kind?: string; full_path?: string };
  shared_with_groups?: { group_full_path: string; group_access_level: number }[];
};

/**
 * GitLab.com and self-managed GitLab (REST v4). `repo` is the project's full path ("group/sub/name").
 * Connection `account`: a group path (lists that group's projects incl. subgroups) or "*" (every project the token is a
 * member of). Merge requests stand in for pull requests (number = MR iid).
 */
export class GitLabClient extends RestGitHostClient {
  readonly key = 'gitlab' as const;

  constructor(private readonly gl: GitLabClientOptions) {
    super(gl);
  }

  private host(c: GitConnection): string {
    return (c.host ?? this.gl.baseUrl ?? 'https://gitlab.com').replace(/\/+$/, '');
  }
  protected apiBase(c: GitConnection): string {
    return `${this.host(c)}/api/v4`;
  }
  protected cloneUrl(c: GitConnection, repo: string): string {
    return `${this.host(c)}/${repo}.git`;
  }
  protected repoParts(repo: string): string[] {
    return assertRepoName(repo, 2, 20);
  }
  protected authorization(cred: GitCredential): string {
    return `Bearer ${bearerSecret(this.key, cred)}`;
  }
  protected gitAuthorization(cred: GitCredential): string {
    return basicAuth('oauth2', bearerSecret(this.key, cred));
  }

  private project(c: GitConnection, repo: string): string {
    return `${this.apiBase(c)}/projects/${encodeURIComponent(repo)}`;
  }

  private async getProject(ctx: TenantContext, c: GitConnection, repo: string): Promise<GlProject | null> {
    const res = await this.call(ctx, c, 'GET', this.project(c, repo), 'get project');
    if (res.status === 404) return null;
    this.expect(res, 'get project');
    return this.json<GlProject>(res);
  }

  async readFile(ctx: TenantContext, repo: string, path: string, ref?: string): Promise<string | null> {
    const file = this.validateReadArgs(repo, path, ref);
    const c = await this.connection(ctx, repo);
    let r = ref;
    if (r === undefined) {
      const p = await this.getProject(ctx, c, repo);
      if (!p?.default_branch) return null;
      r = p.default_branch;
    }
    const res = await this.call(ctx, c, 'GET', `${this.project(c, repo)}/repository/files/${encodeURIComponent(file)}?ref=${encodeURIComponent(r)}`, 'read file');
    if (res.status === 404) return null;
    this.expect(res, 'read file');
    const body = this.json<{ encoding?: string; content?: string }>(res);
    if (body.encoding === 'base64' && typeof body.content === 'string') return Buffer.from(body.content, 'base64').toString('utf8');
    if (typeof body.content === 'string') return body.content;
    throw new Error('GitLab returned file contents in an unsupported encoding');
  }

  protected async resolveCommit(ctx: TenantContext, c: GitConnection, repo: string, ref: string): Promise<string> {
    const res = await this.call(ctx, c, 'GET', `${this.project(c, repo)}/repository/commits/${encodeURIComponent(ref)}`, 'resolve ref');
    this.expect(res, 'resolve ref');
    const id = String(this.json<{ id?: unknown }>(res).id ?? '').toLowerCase();
    if (!SHA_RE.test(id)) throw new Error('GitLab returned a malformed commit sha');
    return id;
  }

  protected async listTree(ctx: TenantContext, c: GitConnection, repo: string, commit: string): Promise<{ entries: TreeEntry[]; truncated: boolean }> {
    const entries: TreeEntry[] = [];
    const maxPages = this.opts.maxPages ?? 100;
    for (let page = 1; page <= maxPages; page++) {
      const res = await this.call(ctx, c, 'GET', `${this.project(c, repo)}/repository/tree?ref=${commit}&recursive=true&per_page=100&page=${page}`, 'list tree');
      this.expect(res, 'list tree');
      for (const e of this.json<{ id: string; type: string; path: string; mode: string }[]>(res)) {
        if (e.type !== 'blob' && e.type !== 'tree' && e.type !== 'commit') continue;
        entries.push({ path: e.path, mode: e.mode, type: e.type, sha: e.id });
      }
      const next = res.headers['x-next-page'];
      if (!next) return { entries, truncated: false };
    }
    return { entries, truncated: true };
  }

  protected async fetchBlob(ctx: TenantContext, c: GitConnection, repo: string, _commit: string, e: TreeEntry): Promise<Uint8Array> {
    const res = await this.call(ctx, c, 'GET', `${this.project(c, repo)}/repository/blobs/${e.sha}/raw`, 'read blob', { accept: '*/*' });
    this.expect(res, 'read blob');
    return res.body;
  }

  async changedPaths(ctx: TenantContext, repo: string, base: string, head: string): Promise<string[] | null> {
    this.repoParts(repo);
    assertRef(base);
    assertRef(head);
    if (ZERO_SHA.test(base) || ZERO_SHA.test(head)) return null;
    const c = await this.connection(ctx, repo);
    // A push on top keeps base as the merge base; anything else is a rewrite (force push): the caller rescans fully.
    const mb = await this.call(ctx, c, 'GET', `${this.project(c, repo)}/repository/merge_base?refs[]=${encodeURIComponent(base)}&refs[]=${encodeURIComponent(head)}`, 'merge base');
    if (mb.status === 404 || mb.status === 400) return null;
    this.expect(mb, 'merge base');
    if (String(this.json<{ id?: unknown }>(mb).id ?? '').toLowerCase() !== base.toLowerCase()) return null;
    const res = await this.call(ctx, c, 'GET', `${this.project(c, repo)}/repository/compare?from=${encodeURIComponent(base)}&to=${encodeURIComponent(head)}&straight=true`, 'compare commits');
    if (res.status === 404 || res.status === 422) return null;
    this.expect(res, 'compare commits');
    const body = this.json<{ compare_timeout?: boolean; diffs?: { old_path?: string; new_path?: string }[] }>(res);
    const diffs = body.diffs ?? [];
    if (body.compare_timeout === true || diffs.length >= 1000) return null; // GitLab caps diffs (max_files 1000)
    const out = new Set<string>();
    for (const d of diffs) {
      if (typeof d.new_path === 'string') out.add(d.new_path);
      if (typeof d.old_path === 'string') out.add(d.old_path);
    }
    return [...out].sort(cmp);
  }

  async listRepos(ctx: TenantContext, connection: GitConnection): Promise<RemoteRepo[]> {
    const base = this.apiBase(connection);
    const all = connection.account === '*' || connection.account === '';
    const first = all
      ? `${base}/projects?membership=true&simple=false&order_by=path&sort=asc&per_page=100&page=1`
      : `${base}/groups/${encodeURIComponent(connection.account)}/projects?include_subgroups=true&order_by=path&sort=asc&per_page=100&page=1`;
    return this.collectRepos(async (cursor) => {
      const url = cursor ?? first;
      const res = await this.call(ctx, connection, 'GET', url, 'list repos');
      this.expect(res, 'list repos');
      const repos = this.json<GlProject[]>(res).map((p): RemoteRepo => ({
        provider: 'gitlab', fullName: p.path_with_namespace, defaultBranch: p.default_branch ?? 'main',
        private: p.visibility !== 'public', archived: p.archived === true, webUrl: p.web_url,
      }));
      const nextPage = res.headers['x-next-page'];
      return { repos, next: nextPage ? url.replace(/([?&]page=)\d+/, `$1${Number(nextPage)}`) : null };
    });
  }

  async listRepoTeams(ctx: TenantContext, repo: string): Promise<RepoTeam[]> {
    this.repoParts(repo);
    const c = await this.connection(ctx, repo);
    const p = await this.getProject(ctx, c, repo);
    if (!p) return [];
    const out = new Map<string, RepoTeam['permission']>();
    // The owning group (and its members) administer the project; groups it is shared with get their access level.
    if (p.namespace?.kind === 'group' && p.namespace.full_path) out.set(p.namespace.full_path, 'admin');
    for (const g of p.shared_with_groups ?? []) if (!out.has(g.group_full_path)) out.set(g.group_full_path, gitlabPermission(g.group_access_level));
    return [...out.entries()].map(([slug, permission]) => ({ slug, permission })).sort((a, b) => cmp(a.slug, b.slug));
  }

  async openPullRequest(ctx: TenantContext, repo: string, pr: { base: string; head: string; title: string; body: string }): Promise<{ number: number; url: string }> {
    this.repoParts(repo);
    assertRef(pr.base);
    assertRef(pr.head);
    const c = await this.connection(ctx, repo);
    const res = await this.call(ctx, c, 'POST', `${this.project(c, repo)}/merge_requests`, 'open merge request', {
      body: { source_branch: pr.head, target_branch: pr.base, title: pr.title, description: pr.body, remove_source_branch: true },
    });
    this.expect(res, 'open merge request', [200, 201]);
    const mr = this.json<{ iid: number; web_url: string }>(res);
    ctx.logger.info('merge request opened', { provider: this.key, repo, prNumber: mr.iid });
    return { number: mr.iid, url: mr.web_url };
  }

  async mergePullRequest(ctx: TenantContext, repo: string, prNumber: number, method: 'squash' | 'merge'): Promise<void> {
    this.repoParts(repo);
    assertPrNumber(prNumber);
    const c = await this.connection(ctx, repo);
    const res = await this.call(ctx, c, 'PUT', `${this.project(c, repo)}/merge_requests/${prNumber}/merge`, 'merge merge request', { body: { squash: method === 'squash' } });
    this.expect(res, 'merge merge request');
    ctx.logger.info('pull request merged', { provider: this.key, repo, prNumber, method });
  }

  async getPullRequest(ctx: TenantContext, repo: string, prNumber: number): Promise<PullRequestSummary | null> {
    this.repoParts(repo);
    assertPrNumber(prNumber);
    const c = await this.connection(ctx, repo);
    const res = await this.call(ctx, c, 'GET', `${this.project(c, repo)}/merge_requests/${prNumber}`, 'get merge request');
    if (res.status === 404) return null;
    this.expect(res, 'get merge request');
    const mr = this.json<{ iid: number; description?: string | null; source_branch: string; state: string }>(res);
    return { number: mr.iid, body: mr.description ?? '', headRef: mr.source_branch, merged: mr.state === 'merged' };
  }

  async commitStatus(ctx: TenantContext, repo: string, ref: string): Promise<CommitStatus> {
    this.repoParts(repo);
    assertRef(ref);
    const c = await this.connection(ctx, repo);
    const sha = SHA_RE.test(ref) ? ref : await this.resolveCommit(ctx, c, repo, ref);
    const res = await this.call(ctx, c, 'GET', `${this.project(c, repo)}/repository/commits/${sha}/statuses?per_page=100`, 'commit status');
    if (res.status === 404) throw new GitHostApiError(this.key, 404, 'commit status');
    this.expect(res, 'commit status');
    // Newest first: keep the latest status per name.
    const latest = new Map<string, CommitStatus['checks'][number]['state']>();
    for (const s of this.json<{ name: string; status: string }[]>(res)) {
      if (latest.has(s.name)) continue;
      const st = s.status === 'success' || s.status === 'skipped' ? 'success' : s.status === 'failed' || s.status === 'canceled' ? 'failure' : 'pending';
      latest.set(s.name, st);
    }
    return combineStatus([...latest.entries()].map(([name, state]) => ({ name, state })));
  }
}

function gitlabPermission(level: number): RepoTeam['permission'] {
  if (level >= 50) return 'admin';
  if (level >= 40) return 'maintain';
  if (level >= 30) return 'push';
  return 'pull';
}
