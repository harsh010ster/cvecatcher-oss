import type { CommitStatus, GitConnection, RemoteRepo, TenantContext } from '@cvecatcher/contracts';
import { RestGitHostClient, basicAuth, combineStatus, type GitHostClientOptions, type PullRequestSummary, type RepoTeam, type TreeEntry } from './base.js';
import type { GitCredential } from './credentials.js';
import { assertPrNumber, assertRef, assertRepoName, cmp, SHA_RE, ZERO_SHA } from './validate.js';

export interface AzureDevOpsClientOptions extends GitHostClientOptions {
  /** Default https://dev.azure.com; a connection's `host` (Azure DevOps Server collection URL) wins. */
  baseUrl?: string;
}

const V = 'api-version=7.1';
/** Azure DevOps caps a PR description at 4000 characters. */
const MAX_PR_DESCRIPTION = 4000;

type AdoRepo = { name: string; defaultBranch?: string; isDisabled?: boolean; webUrl?: string; project: { name: string; visibility?: string } };

/**
 * Azure DevOps Services (and Server via `host`), Git REST 7.1. `repo` is "org/project/repo". Connection `account`: the
 * organisation. Credentials: PAT (`token`, sent as Basic with an empty user), Entra ID OAuth (`oauth`, Bearer), or
 * `basic`. listRepoTeams returns the project's teams (Azure DevOps grants repository access per project) as `push`.
 */
export class AzureDevOpsClient extends RestGitHostClient {
  readonly key = 'azure-devops' as const;

  constructor(private readonly ado: AzureDevOpsClientOptions) {
    super(ado);
  }

  private host(c: GitConnection): string {
    return (c.host ?? this.ado.baseUrl ?? 'https://dev.azure.com').replace(/\/+$/, '');
  }
  protected apiBase(c: GitConnection): string {
    return this.host(c);
  }
  protected cloneUrl(c: GitConnection, repo: string): string {
    const [org, project, name] = this.repoParts(repo) as [string, string, string];
    return `${this.host(c)}/${encodeURIComponent(org)}/${encodeURIComponent(project)}/_git/${encodeURIComponent(name)}`;
  }
  protected repoParts(repo: string): string[] {
    return assertRepoName(repo, 3, 3);
  }
  protected authorization(cred: GitCredential): string {
    switch (cred.kind) {
      case 'token': return basicAuth('', cred.token);
      case 'oauth': return `Bearer ${cred.accessToken}`;
      case 'basic': return basicAuth(cred.username, cred.password);
      default: throw new Error('azure-devops: a deploy key cannot authenticate REST calls');
    }
  }
  protected gitAuthorization(cred: GitCredential): string {
    return this.authorization(cred);
  }

  private repoApi(c: GitConnection, repo: string): string {
    const [org, project, name] = this.repoParts(repo) as [string, string, string];
    return `${this.host(c)}/${encodeURIComponent(org)}/${encodeURIComponent(project)}/_apis/git/repositories/${encodeURIComponent(name)}`;
  }

  async readFile(ctx: TenantContext, repo: string, path: string, ref?: string): Promise<string | null> {
    const file = this.validateReadArgs(repo, path, ref);
    const c = await this.connection(ctx, repo);
    const version = ref === undefined ? '' : `&versionDescriptor.version=${encodeURIComponent(ref.replace(/^refs\/(heads|tags)\//, ''))}&versionDescriptor.versionType=${versionType(ref)}`;
    const res = await this.call(ctx, c, 'GET', `${this.repoApi(c, repo)}/items?path=${encodeURIComponent(`/${file}`)}&includeContent=true${version}&${V}`, 'read file');
    if (res.status === 404) return null;
    this.expect(res, 'read file');
    const item = this.json<{ gitObjectType?: string; isFolder?: boolean; content?: string }>(res);
    if (item.isFolder === true || item.gitObjectType !== 'blob') return null;
    return item.content ?? '';
  }

  protected async resolveCommit(ctx: TenantContext, c: GitConnection, repo: string, ref: string): Promise<string> {
    if (SHA_RE.test(ref)) return ref;
    const name = ref.replace(/^refs\//, '');
    const candidates = name.startsWith('heads/') || name.startsWith('tags/') ? [name] : [`heads/${name}`, `tags/${name}`];
    for (const filter of candidates) {
      const res = await this.call(ctx, c, 'GET', `${this.repoApi(c, repo)}/refs?filter=${encodeURIComponent(filter)}&peelTags=true&${V}`, 'resolve ref');
      this.expect(res, 'resolve ref');
      const hit = (this.json<{ value?: { name: string; objectId: string; peeledObjectId?: string }[] }>(res).value ?? []).find((r) => r.name === `refs/${filter}`);
      const sha = (hit?.peeledObjectId ?? hit?.objectId ?? '').toLowerCase();
      if (SHA_RE.test(sha)) return sha;
    }
    throw new Error('azure-devops: ref not found');
  }

  protected async listTree(ctx: TenantContext, c: GitConnection, repo: string, commit: string): Promise<{ entries: TreeEntry[]; truncated: boolean }> {
    const cr = await this.call(ctx, c, 'GET', `${this.repoApi(c, repo)}/commits/${commit}?${V}`, 'get commit');
    this.expect(cr, 'get commit');
    const treeId = String(this.json<{ treeId?: unknown }>(cr).treeId ?? '').toLowerCase();
    if (!SHA_RE.test(treeId)) throw new Error('azure-devops returned a malformed tree id');
    const res = await this.call(ctx, c, 'GET', `${this.repoApi(c, repo)}/trees/${treeId}?recursive=true&${V}`, 'list tree');
    this.expect(res, 'list tree');
    const body = this.json<{ treeEntries?: { relativePath: string; mode: string; gitObjectType: string; objectId: string; size?: number }[] }>(res);
    const entries: TreeEntry[] = [];
    for (const e of body.treeEntries ?? []) {
      if (e.gitObjectType !== 'blob' && e.gitObjectType !== 'tree' && e.gitObjectType !== 'commit') continue;
      entries.push({ path: e.relativePath, mode: e.mode, type: e.gitObjectType, sha: e.objectId.toLowerCase(), ...(typeof e.size === 'number' ? { size: e.size } : {}) });
    }
    return { entries, truncated: false };
  }

  protected async fetchBlob(ctx: TenantContext, c: GitConnection, repo: string, _commit: string, e: TreeEntry): Promise<Uint8Array> {
    const res = await this.call(ctx, c, 'GET', `${this.repoApi(c, repo)}/blobs/${e.sha}?$format=octetstream&${V}`, 'read blob', { accept: 'application/octet-stream' });
    this.expect(res, 'read blob');
    return res.body;
  }

  async changedPaths(ctx: TenantContext, repo: string, base: string, head: string): Promise<string[] | null> {
    this.repoParts(repo);
    assertRef(base);
    assertRef(head);
    if (ZERO_SHA.test(base) || ZERO_SHA.test(head) || !SHA_RE.test(base) || !SHA_RE.test(head)) return null;
    const c = await this.connection(ctx, repo);
    const res = await this.call(ctx, c, 'GET',
      `${this.repoApi(c, repo)}/diffs/commits?baseVersion=${base}&baseVersionType=commit&targetVersion=${head}&targetVersionType=commit&diffCommonCommit=false&$top=2000&${V}`,
      'compare commits');
    if (res.status === 404 || res.status === 400) return null;
    this.expect(res, 'compare commits');
    const body = this.json<{ commonCommit?: string; allChangesIncluded?: boolean; changes?: { item?: { path?: string; gitObjectType?: string; isFolder?: boolean }; sourceServerItem?: string }[] }>(res);
    if ((body.commonCommit ?? '').toLowerCase() !== base.toLowerCase()) return null; // not a push on top (force push)
    if (body.allChangesIncluded === false) return null;
    const out = new Set<string>();
    for (const ch of body.changes ?? []) {
      if (ch.item?.isFolder === true || (ch.item?.gitObjectType && ch.item.gitObjectType !== 'blob')) continue;
      if (ch.item?.path) out.add(ch.item.path.replace(/^\/+/, ''));
      if (ch.sourceServerItem) out.add(ch.sourceServerItem.replace(/^\/+/, ''));
    }
    return [...out].sort(cmp);
  }

  async listRepos(ctx: TenantContext, connection: GitConnection): Promise<RemoteRepo[]> {
    if (!connection.account || connection.account.includes('/')) throw new Error('azure-devops connection account must be the organisation');
    const org = connection.account;
    const first = `${this.host(connection)}/${encodeURIComponent(org)}/_apis/git/repositories?${V}`;
    return this.collectRepos(async (cursor) => {
      const res = await this.call(ctx, connection, 'GET', cursor ? `${first}&continuationToken=${encodeURIComponent(cursor)}` : first, 'list repos');
      this.expect(res, 'list repos');
      const repos = (this.json<{ value?: AdoRepo[] }>(res).value ?? []).map((r): RemoteRepo => ({
        provider: 'azure-devops', fullName: `${org}/${r.project.name}/${r.name}`,
        defaultBranch: (r.defaultBranch ?? 'refs/heads/main').replace(/^refs\/heads\//, ''),
        private: r.project.visibility !== 'public', archived: r.isDisabled === true,
        webUrl: r.webUrl ?? `${this.host(connection)}/${encodeURIComponent(org)}/${encodeURIComponent(r.project.name)}/_git/${encodeURIComponent(r.name)}`,
      }));
      return { repos, next: res.headers['x-ms-continuationtoken'] ?? null };
    });
  }

  async listRepoTeams(ctx: TenantContext, repo: string): Promise<RepoTeam[]> {
    const [org, project] = this.repoParts(repo) as [string, string, string];
    const c = await this.connection(ctx, repo);
    const out: RepoTeam[] = [];
    for (let skip = 0; skip < 5000; skip += 100) {
      const res = await this.call(ctx, c, 'GET', `${this.host(c)}/${encodeURIComponent(org)}/_apis/projects/${encodeURIComponent(project)}/teams?$top=100&$skip=${skip}&api-version=7.1-preview.3`, 'list repo teams');
      if (res.status === 403 || res.status === 404) return [];
      this.expect(res, 'list repo teams');
      const teams = this.json<{ value?: { name: string }[] }>(res).value ?? [];
      for (const t of teams) out.push({ slug: t.name, permission: 'push' });
      if (teams.length < 100) break;
    }
    return out.sort((a, b) => cmp(a.slug, b.slug));
  }

  async openPullRequest(ctx: TenantContext, repo: string, pr: { base: string; head: string; title: string; body: string }): Promise<{ number: number; url: string }> {
    const [org, project, name] = this.repoParts(repo) as [string, string, string];
    assertRef(pr.base);
    assertRef(pr.head);
    const c = await this.connection(ctx, repo);
    const res = await this.call(ctx, c, 'POST', `${this.repoApi(c, repo)}/pullrequests?${V}`, 'open pull request', {
      body: { sourceRefName: `refs/heads/${pr.head}`, targetRefName: `refs/heads/${pr.base}`, title: pr.title, description: pr.body.slice(0, MAX_PR_DESCRIPTION) },
    });
    this.expect(res, 'open pull request', [200, 201]);
    const id = this.json<{ pullRequestId: number }>(res).pullRequestId;
    ctx.logger.info('pull request opened', { provider: this.key, repo, prNumber: id });
    return { number: id, url: `${this.host(c)}/${encodeURIComponent(org)}/${encodeURIComponent(project)}/_git/${encodeURIComponent(name)}/pullrequest/${id}` };
  }

  async mergePullRequest(ctx: TenantContext, repo: string, prNumber: number, method: 'squash' | 'merge'): Promise<void> {
    this.repoParts(repo);
    assertPrNumber(prNumber);
    const c = await this.connection(ctx, repo);
    const get = await this.call(ctx, c, 'GET', `${this.repoApi(c, repo)}/pullrequests/${prNumber}?${V}`, 'get pull request');
    this.expect(get, 'get pull request');
    const commitId = this.json<{ lastMergeSourceCommit?: { commitId?: string } }>(get).lastMergeSourceCommit?.commitId;
    if (!commitId) throw new Error('azure-devops: pull request has no source commit to merge');
    const res = await this.call(ctx, c, 'PATCH', `${this.repoApi(c, repo)}/pullrequests/${prNumber}?${V}`, 'merge pull request', {
      body: { status: 'completed', lastMergeSourceCommit: { commitId }, completionOptions: { mergeStrategy: method === 'squash' ? 'squash' : 'noFastForward', deleteSourceBranch: true } },
    });
    this.expect(res, 'merge pull request');
    ctx.logger.info('pull request merged', { provider: this.key, repo, prNumber, method });
  }

  async getPullRequest(ctx: TenantContext, repo: string, prNumber: number): Promise<PullRequestSummary | null> {
    this.repoParts(repo);
    assertPrNumber(prNumber);
    const c = await this.connection(ctx, repo);
    const res = await this.call(ctx, c, 'GET', `${this.repoApi(c, repo)}/pullrequests/${prNumber}?${V}`, 'get pull request');
    if (res.status === 404) return null;
    this.expect(res, 'get pull request');
    const pr = this.json<{ pullRequestId: number; description?: string; sourceRefName: string; status: string }>(res);
    return { number: pr.pullRequestId, body: pr.description ?? '', headRef: pr.sourceRefName.replace(/^refs\/heads\//, ''), merged: pr.status === 'completed' };
  }

  async commitStatus(ctx: TenantContext, repo: string, ref: string): Promise<CommitStatus> {
    this.repoParts(repo);
    assertRef(ref);
    const c = await this.connection(ctx, repo);
    const sha = await this.resolveCommit(ctx, c, repo, ref);
    const res = await this.call(ctx, c, 'GET', `${this.repoApi(c, repo)}/commits/${sha}/statuses?latestOnly=true&${V}`, 'commit status');
    this.expect(res, 'commit status');
    const checks: CommitStatus['checks'] = [];
    for (const s of this.json<{ value?: { state: string; context?: { name?: string; genre?: string } }[] }>(res).value ?? []) {
      if (s.state === 'notApplicable') continue;
      const name = [s.context?.genre, s.context?.name].filter(Boolean).join('/') || 'status';
      checks.push({ name, state: s.state === 'succeeded' ? 'success' : s.state === 'failed' || s.state === 'error' ? 'failure' : 'pending' });
    }
    return combineStatus(checks);
  }
}

function versionType(ref: string): 'commit' | 'branch' | 'tag' {
  if (SHA_RE.test(ref)) return 'commit';
  return ref.startsWith('refs/tags/') ? 'tag' : 'branch';
}
