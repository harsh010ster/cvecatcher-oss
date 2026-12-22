import type { CommitStatus, GitConnection, RemoteRepo, TenantContext } from '@cvecatcher/contracts';
import { RestGitHostClient, basicAuth, bearerSecret, combineStatus, type GitHostClientOptions, type PullRequestSummary, type RepoTeam, type TreeEntry } from './base.js';
import type { GitCredential } from './credentials.js';
import { assertPrNumber, assertRef, assertRepoName, cmp, encodePath, SHA_RE, ZERO_SHA } from './validate.js';

export interface BitbucketClientOptions extends GitHostClientOptions {
  /** Default https://api.bitbucket.org/2.0. */
  apiBaseUrl?: string;
  /** Default https://bitbucket.org (clone URLs). */
  gitBaseUrl?: string;
}

type BbPage<T> = { values?: T[]; next?: string };
type BbRepo = { full_name: string; is_private?: boolean; mainbranch?: { name?: string } | null; links?: { html?: { href?: string } } };

/**
 * Bitbucket Cloud (REST 2.0). `repo` is "workspace/slug". Connection `account`: the workspace slug, or "*" for every
 * repository the credential is a member of. Credentials: access token / OAuth (Bearer) or username + app password
 * (Basic). Bitbucket's tree listing has no blob ids, so checkoutFiles fetches by path and reports the git sha1 of the
 * content it got. Bitbucket Data Center is not supported (different API); see the README.
 */
export class BitbucketClient extends RestGitHostClient {
  readonly key = 'bitbucket' as const;
  private readonly api: string;
  private readonly gitBase: string;

  constructor(opts: BitbucketClientOptions) {
    super(opts);
    this.api = (opts.apiBaseUrl ?? 'https://api.bitbucket.org/2.0').replace(/\/+$/, '');
    this.gitBase = (opts.gitBaseUrl ?? 'https://bitbucket.org').replace(/\/+$/, '');
  }

  protected apiBase(): string {
    return this.api;
  }
  protected cloneUrl(_c: GitConnection, repo: string): string {
    return `${this.gitBase}/${repo}.git`;
  }
  protected repoParts(repo: string): string[] {
    return assertRepoName(repo, 2, 2);
  }
  protected authorization(cred: GitCredential): string {
    return cred.kind === 'basic' ? basicAuth(cred.username, cred.password) : `Bearer ${bearerSecret(this.key, cred)}`;
  }
  protected gitAuthorization(cred: GitCredential): string {
    return cred.kind === 'basic' ? basicAuth(cred.username, cred.password) : basicAuth('x-token-auth', bearerSecret(this.key, cred));
  }

  private repoUrl(repo: string): string {
    return `${this.api}/repositories/${encodePath(repo)}`;
  }

  private async mainBranch(ctx: TenantContext, c: GitConnection, repo: string): Promise<string | null> {
    const res = await this.call(ctx, c, 'GET', this.repoUrl(repo), 'get repo');
    if (res.status === 404) return null;
    this.expect(res, 'get repo');
    return this.json<BbRepo>(res).mainbranch?.name ?? null;
  }

  async readFile(ctx: TenantContext, repo: string, path: string, ref?: string): Promise<string | null> {
    const file = this.validateReadArgs(repo, path, ref);
    const c = await this.connection(ctx, repo);
    const r = ref ?? (await this.mainBranch(ctx, c, repo));
    if (!r) return null;
    const res = await this.call(ctx, c, 'GET', `${this.repoUrl(repo)}/src/${encodeURIComponent(r)}/${encodePath(file)}`, 'read file', { accept: '*/*' });
    if (res.status === 404) return null;
    this.expect(res, 'read file');
    const text = this.text(res);
    // A directory comes back as a JSON listing.
    if ((res.headers['content-type'] ?? '').includes('application/json') && isDirectoryListing(text)) return null;
    return text;
  }

  protected async resolveCommit(ctx: TenantContext, c: GitConnection, repo: string, ref: string): Promise<string> {
    const res = await this.call(ctx, c, 'GET', `${this.repoUrl(repo)}/commit/${encodeURIComponent(ref)}`, 'resolve ref');
    this.expect(res, 'resolve ref');
    const hash = String(this.json<{ hash?: unknown }>(res).hash ?? '').toLowerCase();
    if (!SHA_RE.test(hash)) throw new Error('Bitbucket returned a malformed commit sha');
    return hash;
  }

  protected async listTree(ctx: TenantContext, c: GitConnection, repo: string, commit: string): Promise<{ entries: TreeEntry[]; truncated: boolean }> {
    const entries: TreeEntry[] = [];
    let url: string | undefined = `${this.repoUrl(repo)}/src/${commit}/?max_depth=100&pagelen=100`;
    for (let page = 0; url && page < (this.opts.maxPages ?? 100) * 10; page++) {
      const res = await this.call(ctx, c, 'GET', url, 'list tree');
      this.expect(res, 'list tree');
      const body = this.json<BbPage<{ type: string; path: string; size?: number; attributes?: string[] }>>(res);
      for (const e of body.values ?? []) {
        if (e.type !== 'commit_file') continue;
        const attrs = e.attributes ?? [];
        if (attrs.includes('subrepository')) entries.push({ path: e.path, mode: '160000', type: 'commit' });
        else entries.push({ path: e.path, mode: attrs.includes('link') ? '120000' : attrs.includes('executable') ? '100755' : '100644', type: 'blob', ...(typeof e.size === 'number' ? { size: e.size } : {}) });
      }
      url = body.next;
    }
    return { entries, truncated: url !== undefined };
  }

  protected async fetchBlob(ctx: TenantContext, c: GitConnection, repo: string, commit: string, e: TreeEntry): Promise<Uint8Array> {
    const res = await this.call(ctx, c, 'GET', `${this.repoUrl(repo)}/src/${commit}/${encodePath(e.path)}`, 'read blob', { accept: '*/*' });
    this.expect(res, 'read blob');
    return res.body;
  }

  async changedPaths(ctx: TenantContext, repo: string, base: string, head: string): Promise<string[] | null> {
    this.repoParts(repo);
    assertRef(base);
    assertRef(head);
    if (ZERO_SHA.test(base) || ZERO_SHA.test(head)) return null;
    const c = await this.connection(ctx, repo);
    const mb = await this.call(ctx, c, 'GET', `${this.repoUrl(repo)}/merge-base/${encodeURIComponent(head)}..${encodeURIComponent(base)}`, 'merge base');
    if (mb.status === 404) return null;
    this.expect(mb, 'merge base');
    if (String(this.json<{ hash?: unknown }>(mb).hash ?? '').toLowerCase() !== base.toLowerCase()) return null; // force push
    const out = new Set<string>();
    let url: string | undefined = `${this.repoUrl(repo)}/diffstat/${encodeURIComponent(head)}..${encodeURIComponent(base)}?topic=false&pagelen=500`;
    for (let page = 0; url; page++) {
      if (page >= 4) return null; // more than ~2000 changed files: rescan fully
      const res = await this.call(ctx, c, 'GET', url, 'compare commits');
      if (res.status === 404) return null;
      this.expect(res, 'compare commits');
      const body = this.json<BbPage<{ old?: { path?: string } | null; new?: { path?: string } | null }>>(res);
      for (const d of body.values ?? []) {
        if (d.new?.path) out.add(d.new.path);
        if (d.old?.path) out.add(d.old.path);
      }
      url = body.next;
    }
    return [...out].sort(cmp);
  }

  async listRepos(ctx: TenantContext, connection: GitConnection): Promise<RemoteRepo[]> {
    const all = connection.account === '*' || connection.account === '';
    const first = all
      ? `${this.api}/repositories?role=member&sort=full_name&pagelen=100`
      : `${this.api}/repositories/${encodeURIComponent(connection.account)}?sort=full_name&pagelen=100`;
    return this.collectRepos(async (cursor) => {
      const res = await this.call(ctx, connection, 'GET', cursor ?? first, 'list repos');
      this.expect(res, 'list repos');
      const body = this.json<BbPage<BbRepo>>(res);
      const repos = (body.values ?? []).map((r): RemoteRepo => ({
        provider: 'bitbucket', fullName: r.full_name, defaultBranch: r.mainbranch?.name ?? 'main', private: r.is_private !== false,
        archived: false, webUrl: r.links?.html?.href ?? `${this.gitBase}/${r.full_name}`,
      }));
      return { repos, next: body.next ?? null };
    });
  }

  async listRepoTeams(ctx: TenantContext, repo: string): Promise<RepoTeam[]> {
    this.repoParts(repo);
    const c = await this.connection(ctx, repo);
    const out: RepoTeam[] = [];
    let url: string | undefined = `${this.repoUrl(repo)}/permissions-config/groups?pagelen=100`;
    for (let page = 0; url && page < 50; page++) {
      const res = await this.call(ctx, c, 'GET', url, 'list repo teams');
      // Reading group permissions needs repository admin; without it the host has nothing to tell us.
      if (res.status === 403 || res.status === 404) return [];
      this.expect(res, 'list repo teams');
      const body = this.json<BbPage<{ permission: string; group: { slug: string } }>>(res);
      for (const g of body.values ?? []) out.push({ slug: g.group.slug, permission: g.permission === 'admin' ? 'admin' : g.permission === 'write' ? 'push' : 'pull' });
      url = body.next;
    }
    return out.sort((a, b) => cmp(a.slug, b.slug));
  }

  async openPullRequest(ctx: TenantContext, repo: string, pr: { base: string; head: string; title: string; body: string }): Promise<{ number: number; url: string }> {
    this.repoParts(repo);
    assertRef(pr.base);
    assertRef(pr.head);
    const c = await this.connection(ctx, repo);
    const res = await this.call(ctx, c, 'POST', `${this.repoUrl(repo)}/pullrequests`, 'open pull request', {
      body: { title: pr.title, description: pr.body, source: { branch: { name: pr.head } }, destination: { branch: { name: pr.base } }, close_source_branch: true },
    });
    this.expect(res, 'open pull request', [200, 201]);
    const body = this.json<{ id: number; links?: { html?: { href?: string } } }>(res);
    ctx.logger.info('pull request opened', { provider: this.key, repo, prNumber: body.id });
    return { number: body.id, url: body.links?.html?.href ?? `${this.gitBase}/${repo}/pull-requests/${body.id}` };
  }

  async mergePullRequest(ctx: TenantContext, repo: string, prNumber: number, method: 'squash' | 'merge'): Promise<void> {
    this.repoParts(repo);
    assertPrNumber(prNumber);
    const c = await this.connection(ctx, repo);
    const res = await this.call(ctx, c, 'POST', `${this.repoUrl(repo)}/pullrequests/${prNumber}/merge`, 'merge pull request', {
      body: { merge_strategy: method === 'squash' ? 'squash' : 'merge_commit' },
    });
    this.expect(res, 'merge pull request');
    ctx.logger.info('pull request merged', { provider: this.key, repo, prNumber, method });
  }

  async getPullRequest(ctx: TenantContext, repo: string, prNumber: number): Promise<PullRequestSummary | null> {
    this.repoParts(repo);
    assertPrNumber(prNumber);
    const c = await this.connection(ctx, repo);
    const res = await this.call(ctx, c, 'GET', `${this.repoUrl(repo)}/pullrequests/${prNumber}`, 'get pull request');
    if (res.status === 404) return null;
    this.expect(res, 'get pull request');
    const pr = this.json<{ id: number; description?: string | null; state: string; source: { branch: { name: string } } }>(res);
    return { number: pr.id, body: pr.description ?? '', headRef: pr.source.branch.name, merged: pr.state === 'MERGED' };
  }

  async commitStatus(ctx: TenantContext, repo: string, ref: string): Promise<CommitStatus> {
    this.repoParts(repo);
    assertRef(ref);
    const c = await this.connection(ctx, repo);
    const sha = SHA_RE.test(ref) ? ref : await this.resolveCommit(ctx, c, repo, ref);
    const res = await this.call(ctx, c, 'GET', `${this.repoUrl(repo)}/commit/${sha}/statuses?pagelen=100`, 'commit status');
    this.expect(res, 'commit status');
    const checks = (this.json<BbPage<{ key?: string; name?: string; state: string }>>(res).values ?? []).map((s) => ({
      name: s.name ?? s.key ?? 'status',
      state: s.state === 'SUCCESSFUL' ? ('success' as const) : s.state === 'FAILED' || s.state === 'STOPPED' ? ('failure' as const) : ('pending' as const),
    }));
    return combineStatus(checks);
  }
}

function isDirectoryListing(text: string): boolean {
  try {
    const v = JSON.parse(text) as { values?: unknown; pagelen?: unknown };
    return Array.isArray(v.values) && typeof v.pagelen === 'number';
  } catch {
    return false;
  }
}
