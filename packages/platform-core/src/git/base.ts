import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type {
  Clock, CommandRunner, CommitStatus, GitConnection, GitConnectionStore, GitHostClient, GitProviderKey, HttpClient, RemoteRepo, SecretStore, TenantContext,
} from '@cvecatcher/contracts';
import { DEFAULT_MAX_API_FILES, DEFAULT_MAX_CHECKOUT_BYTES, DEFAULT_MAX_FILE_BYTES, classifyEntry, gitBlobSha1, mapLimit, writeRepoFile, type FileCheckoutSkip } from '../github/files.js';
import { GitConnectionResolver, type GitConnectionBinding, type GitCredential, type OAuthClientConfig } from './credentials.js';
import { GitHostApiError } from './errors.js';
import { gitAuthEnv, gitCheckoutFiles, gitShallowCheckout, parseGitUrl, type GitFileCheckout } from './git.js';
import { assertFilePath, assertRef, cmp, once } from './validate.js';

/** Dependencies every Git host client gets (wired once in apps/worker). */
export interface GitHostClientOptions {
  http: HttpClient;
  commands: CommandRunner;
  secrets: SecretStore;
  connections: GitConnectionStore;
  clock?: Clock;
  /** OAuth app of this provider, for refreshing `oauth` connections. */
  oauth?: OAuthClientConfig;
  /** Parent dir for checkouts. Default os.tmpdir(). */
  checkoutRoot?: string;
  /** checkoutFiles: skip (and report) matching files larger than this. Default 20 MB (as GitHub). */
  maxFileBytes?: number;
  /** checkoutFiles: fail when the matching files add up to more than this. Default 512 MB (as GitHub). */
  maxCheckoutBytes?: number;
  /** checkoutFiles: above this many matching files, use a blob-less partial clone. Default as GitHub. */
  maxApiFiles?: number;
  /** checkoutFiles: blob requests in flight. Default 8. */
  blobConcurrency?: number;
  /** listRepos: stop after this many pages (safety cap). Default 100. */
  maxPages?: number;
  userAgent?: string;
}

/** One file of a host's tree listing. `sha` is the git blob id when the host gives one (Bitbucket does not). */
export interface TreeEntry {
  path: string;
  mode: string;
  type: 'blob' | 'tree' | 'commit';
  sha?: string;
  size?: number;
}

export type PullRequestSummary = { number: number; body: string; headRef: string; merged: boolean };
export type RepoTeam = { slug: string; permission: 'admin' | 'maintain' | 'push' | 'pull' };

export interface HostResponse {
  status: number;
  headers: Record<string, string>;
  body: Uint8Array;
}

const decoder = new TextDecoder();

/**
 * Shared machinery of the REST hosts (GitLab, Bitbucket, Azure DevOps, Gitea): connection + credential resolution,
 * one authenticated call with an OAuth refresh-and-retry on 401, the tree + blob checkout with GitHub's caps and
 * skipped list, and a partial-clone fallback through git for large file sets.
 * A client can be bound to a target's connection/host (`bind`), which GitHostRegistry.forTarget does.
 */
export abstract class RestGitHostClient implements GitHostClient {
  abstract readonly key: GitProviderKey;
  protected binding: GitConnectionBinding = {};
  protected readonly root: string;
  private resolverInstance?: GitConnectionResolver;

  constructor(protected readonly opts: GitHostClientOptions) {
    this.root = opts.checkoutRoot ?? tmpdir();
  }

  /** A view of this client that reads through one connection / host. Shares caches with the original. */
  bind(binding: GitConnectionBinding): this {
    const b: GitConnectionBinding = {};
    if (binding.connectionId) b.connectionId = binding.connectionId;
    if (binding.host) b.host = binding.host;
    return Object.assign(Object.create(Object.getPrototypeOf(this) as object) as this, this, { binding: b });
  }

  protected get resolver(): GitConnectionResolver {
    return (this.resolverInstance ??= new GitConnectionResolver({
      provider: this.key, connections: this.opts.connections, secrets: this.opts.secrets, http: this.opts.http,
      ...(this.opts.clock ? { clock: this.opts.clock } : {}), ...(this.opts.oauth ? { oauth: this.opts.oauth } : {}),
    }));
  }

  protected connection(ctx: TenantContext, repo?: string): Promise<GitConnection> {
    return this.resolver.connection(ctx, this.binding, repo);
  }

  /** Validates a repo name for this host and returns its segments. */
  protected abstract repoParts(repo: string): string[];
  /** REST API base for a connection (no trailing slash). */
  protected abstract apiBase(c: GitConnection): string;
  /** HTTPS clone URL of a repo on a connection. */
  protected abstract cloneUrl(c: GitConnection, repo: string): string;
  /** Authorization header value for REST calls. */
  protected abstract authorization(cred: GitCredential): string;
  /** Authorization header value for git over HTTPS (usually Basic). */
  protected abstract gitAuthorization(cred: GitCredential): string;

  /** One authenticated call. Retries once after refreshing an OAuth token on 401. */
  protected async call(
    ctx: TenantContext, c: GitConnection, method: 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE', url: string, operation: string,
    opts: { body?: unknown; accept?: string } = {},
  ): Promise<HostResponse> {
    this.assertSameOrigin(c, url);
    let cred = await this.resolver.credential(ctx, c);
    for (let attempt = 0; ; attempt++) {
      const res = await this.opts.http.request({
        method, url,
        headers: {
          accept: opts.accept ?? 'application/json',
          authorization: this.authorization(cred),
          ...(opts.body !== undefined ? { 'content-type': 'application/json' } : {}),
          ...(this.opts.userAgent ? { 'user-agent': this.opts.userAgent } : {}),
        },
        ...(opts.body !== undefined ? { body: JSON.stringify(opts.body) } : {}),
      });
      ctx.logger.debug('git host api call', { provider: this.key, operation, status: res.status });
      if (res.status === 401 && attempt === 0 && cred.kind === 'oauth' && cred.refreshToken && this.opts.oauth) {
        cred = await this.resolver.credential(ctx, c, true);
        continue;
      }
      return res;
    }
  }

  /** A follow-up URL from a response (pagination `next`) must stay on the API origin: the token never leaves it. */
  protected assertSameOrigin(c: GitConnection, url: string): void {
    if (new URL(url).origin !== new URL(this.apiBase(c)).origin) throw new Error(`${this.key}: refusing to send credentials to another origin`);
  }

  protected json<T>(res: HostResponse): T {
    return JSON.parse(decoder.decode(res.body)) as T;
  }

  protected text(res: HostResponse): string {
    return decoder.decode(res.body);
  }

  protected expect(res: HostResponse, operation: string, ok: number[] = [200]): void {
    if (!ok.includes(res.status)) throw new GitHostApiError(this.key, res.status, operation);
  }

  // ------------------------------------------------------------------ contract

  abstract readFile(ctx: TenantContext, repo: string, path: string, ref?: string): Promise<string | null>;
  abstract listRepos(ctx: TenantContext, connection: GitConnection): Promise<RemoteRepo[]>;
  abstract listRepoTeams(ctx: TenantContext, repo: string): Promise<RepoTeam[]>;
  abstract changedPaths(ctx: TenantContext, repo: string, base: string, head: string): Promise<string[] | null>;
  abstract openPullRequest(ctx: TenantContext, repo: string, pr: { base: string; head: string; title: string; body: string }): Promise<{ number: number; url: string }>;
  abstract mergePullRequest(ctx: TenantContext, repo: string, prNumber: number, method: 'squash' | 'merge'): Promise<void>;
  abstract getPullRequest(ctx: TenantContext, repo: string, prNumber: number): Promise<PullRequestSummary | null>;
  abstract commitStatus(ctx: TenantContext, repo: string, ref: string): Promise<CommitStatus>;

  /** Commit sha a ref resolves to. */
  protected abstract resolveCommit(ctx: TenantContext, c: GitConnection, repo: string, ref: string): Promise<string>;
  /** Full recursive tree of a commit; `truncated` when the host capped the listing. */
  protected abstract listTree(ctx: TenantContext, c: GitConnection, repo: string, commit: string): Promise<{ entries: TreeEntry[]; truncated: boolean }>;
  /** Raw content of one file of the tree. */
  protected abstract fetchBlob(ctx: TenantContext, c: GitConnection, repo: string, commit: string, entry: TreeEntry): Promise<Uint8Array>;

  protected validateReadArgs(repo: string, path: string, ref?: string): string {
    this.repoParts(repo);
    if (ref !== undefined) assertRef(ref);
    return assertFilePath(path);
  }

  async checkout(ctx: TenantContext, repo: string, ref: string): Promise<{ path: string; cleanup(): Promise<void> }> {
    this.repoParts(repo);
    assertRef(ref);
    const c = await this.connection(ctx, repo);
    const cred = await this.resolver.credential(ctx, c);
    const url = parseGitUrl(this.cloneUrl(c, repo), { allowPrivateHosts: true });
    const auth = await gitAuthEnv(url, cred, this.gitAuthorization(cred), this.root, ctx.logger);
    try {
      return await gitShallowCheckout({ commands: this.opts.commands, logger: ctx.logger, label: repo, url: url.url, ref, env: auth.env, root: this.root });
    } finally {
      await auth.cleanup();
    }
  }

  /**
   * A temp dir with ONLY the files matching `match` at the commit `ref` resolves to: tree listing, then one blob request
   * per distinct blob (bounded concurrency), each written straight to disk. Symlinks, unsafe paths and files over
   * `maxFileBytes` are skipped and reported; more than `maxCheckoutBytes` in total fails. A truncated listing or more
   * than `maxApiFiles` matches switches to a blob-less partial clone. Logs counts only.
   */
  async checkoutFiles(ctx: TenantContext, repo: string, ref: string, match: (path: string) => boolean): Promise<GitFileCheckout> {
    this.repoParts(repo);
    assertRef(ref);
    const c = await this.connection(ctx, repo);
    const commit = await this.resolveCommit(ctx, c, repo, ref);
    const { entries, truncated } = await this.listTree(ctx, c, repo, commit);
    const wanted = entries.filter((e) => classifyEntry(e, match) !== 'ignore');
    const maxFile = this.opts.maxFileBytes ?? DEFAULT_MAX_FILE_BYTES;
    const maxTotal = this.opts.maxCheckoutBytes ?? DEFAULT_MAX_CHECKOUT_BYTES;
    if (truncated || wanted.length > (this.opts.maxApiFiles ?? DEFAULT_MAX_API_FILES)) {
      ctx.logger.info('dependency files: using a partial clone', { provider: this.key, repo, truncated, matched: truncated ? undefined : wanted.length });
      const cred = await this.resolver.credential(ctx, c);
      const url = parseGitUrl(this.cloneUrl(c, repo), { allowPrivateHosts: true });
      const auth = await gitAuthEnv(url, cred, this.gitAuthorization(cred), this.root, ctx.logger);
      try {
        return await gitCheckoutFiles({ commands: this.opts.commands, logger: ctx.logger, label: repo, url: url.url, ref: commit, env: auth.env, root: this.root, maxFileBytes: maxFile, maxCheckoutBytes: maxTotal }, match);
      } finally {
        await auth.cleanup();
      }
    }
    const dir = await mkdtemp(join(this.root, 'vc-files-'));
    const cleanup = once(() => rm(dir, { recursive: true, force: true }));
    try {
      const skipped: FileCheckoutSkip[] = [];
      const write: TreeEntry[] = [];
      for (const e of wanted) {
        const cls = classifyEntry(e, match);
        if (cls !== 'write') skipped.push({ path: e.path, reason: cls as FileCheckoutSkip['reason'] });
        else if (typeof e.size === 'number' && e.size > maxFile) skipped.push({ path: e.path, reason: 'too-large' });
        else write.push(e);
      }
      if (write.reduce((n, f) => n + (f.size ?? 0), 0) > maxTotal) throw new Error(`dependency files of ${repo} exceed the checkout size cap`);
      // Same blob sha: fetched once, written at every path. Hosts without blob ids fetch per path.
      const groups = new Map<string, TreeEntry[]>();
      for (const f of write) {
        const k = f.sha ?? `path:${f.path}`;
        groups.set(k, [...(groups.get(k) ?? []), f]);
      }
      const results = new Map<string, { sha: string; size: number }>();
      let bytes = 0;
      await mapLimit([...groups.keys()].sort(), this.opts.blobConcurrency ?? 8, async (k) => {
        const group = groups.get(k)!;
        const content = await this.fetchBlob(ctx, c, repo, commit, group[0]!);
        const actual = gitBlobSha1(content);
        const declared = group[0]!.sha;
        if (declared && declared.length === 40 && declared !== actual) throw new Error(`${this.key} returned blob content that does not match its sha`);
        if (content.byteLength > maxFile) {
          for (const g of group) skipped.push({ path: g.path, reason: 'too-large' });
          return;
        }
        bytes += content.byteLength;
        if (bytes > maxTotal) throw new Error(`dependency files of ${repo} exceed the checkout size cap`);
        for (const g of group) {
          await writeRepoFile(dir, g.path, content);
          results.set(g.path, { sha: declared ?? actual, size: content.byteLength });
        }
      });
      const files = [...results.entries()].map(([path, r]) => ({ path, blobSha: r.sha, size: r.size })).sort((a, b) => cmp(a.path, b.path));
      ctx.logger.info('dependency files checked out', { provider: this.key, repo, via: 'api', files: files.length, blobs: groups.size, bytes, skipped: skipped.length });
      return { path: dir, commit, files, skipped: skipped.sort((a, b) => cmp(a.path, b.path)), via: 'api', cleanup };
    } catch (e) {
      await cleanup();
      throw e;
    }
  }

  /** Walks pages until `fetchPage` returns no `next` (or the page cap); sorted by fullName. */
  protected async collectRepos(fetchPage: (cursor: string | null) => Promise<{ repos: RemoteRepo[]; next: string | null }>): Promise<RemoteRepo[]> {
    const out = new Map<string, RemoteRepo>();
    let cursor: string | null = null;
    for (let page = 0; page < (this.opts.maxPages ?? 100); page++) {
      const r = await fetchPage(cursor);
      for (const repo of r.repos) out.set(repo.fullName, repo);
      if (!r.next) break;
      cursor = r.next;
    }
    return [...out.values()].sort((a, b) => cmp(a.fullName, b.fullName));
  }
}

/** Combines a host's individual checks into the contract's CommitStatus. */
export function combineStatus(checks: CommitStatus['checks']): CommitStatus {
  const sorted = [...checks].sort((a, b) => cmp(a.name, b.name));
  if (sorted.length === 0) return { state: 'none', checks: [] };
  const state = sorted.some((c) => c.state === 'failure') ? 'failure' : sorted.some((c) => c.state === 'pending') ? 'pending' : 'success';
  return { state, checks: sorted };
}

export const basicAuth = (user: string, password: string) => `Basic ${Buffer.from(`${user}:${password}`).toString('base64')}`;

/** Secret of a token-like credential (token / oauth access token); throws for basic and ssh. */
export function bearerSecret(provider: GitProviderKey, cred: GitCredential): string {
  if (cred.kind === 'token') return cred.token;
  if (cred.kind === 'oauth') return cred.accessToken;
  throw new Error(`${provider}: this connection's credential cannot authenticate REST calls`);
}
