import { mkdtemp, rm, stat } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { Clock, CommandRunner, GitHubClient, HttpClient, RepoFileEntry, TenantContext, TenantId } from '@cvecatcher/contracts';
import { createAppJwt } from './jwt.js';
import type { GitHubInstallationLocator } from './installations.js';
import { GitHubRateLimiter, type GitHubRateLimiterOptions } from './rate-limit.js';
import {
  DEFAULT_MAX_API_FILES, DEFAULT_MAX_CHECKOUT_BYTES, DEFAULT_MAX_FILE_BYTES, classifyEntry, gitBlobSha1, isSafeRepoPath, mapLimit, parseLsTreeZ, writeRepoFile,
  type FileCheckoutSkip,
} from './files.js';

export interface GitHubAppClientOptions {
  appId: string;
  /** PEM private key of the GitHub App. Load it from a secret manager; never log it. */
  privateKeyPem: string;
  http: HttpClient;
  commands: CommandRunner;
  installations: GitHubInstallationLocator;
  clock?: Clock;
  /** Default https://api.github.com (GHES: https://ghe.example.com/api/v3). */
  apiBaseUrl?: string;
  /** Default https://github.com; used for git clone URLs. */
  gitBaseUrl?: string;
  /** Parent dir for checkouts. Default os.tmpdir(). */
  checkoutRoot?: string;
  /** Refresh installation tokens this long before they expire. Default 5 minutes. */
  tokenRefreshMarginMs?: number;
  userAgent?: string;
  /** Per-installation REST budget (token bucket + GitHub's rate-limit headers). Clock defaults to `clock`. */
  rateLimit?: Omit<GitHubRateLimiterOptions, 'clock'>;
  /** checkoutFiles: skip (and report) matching files larger than this. Default 20 MB. */
  maxFileBytes?: number;
  /** checkoutFiles: fail when the matching files add up to more than this. Default 512 MB. */
  maxCheckoutBytes?: number;
  /** checkoutFiles: above this many matching files, use a blob-less partial clone. Default 300. */
  maxApiFiles?: number;
  /** checkoutFiles: blob requests in flight. Default 8. */
  blobConcurrency?: number;
}

/** Result of GitHubAppClient.checkoutFiles: the contract's shape plus what was matched but not written. */
export interface FileCheckout {
  path: string;
  commit: string;
  files: RepoFileEntry[];
  /** Matching paths not written (too large, symlink, unsafe path), sorted. Never silently dropped. */
  skipped: FileCheckoutSkip[];
  /** How the files were fetched (for metrics). */
  via: 'api' | 'partial-clone';
  cleanup(): Promise<void>;
}

export type RepoTeamPermission = 'admin' | 'maintain' | 'push' | 'pull';

export interface PullRequestInfo {
  number: number;
  body: string;
  headRef: string;
  merged: boolean;
  htmlUrl: string;
}

export class GitHubApiError extends Error {
  constructor(readonly status: number, readonly operation: string) {
    super(`GitHub API ${operation} failed with HTTP ${status}`);
    this.name = 'GitHubApiError';
  }
}

export class GitHubNotInstalledError extends Error {
  constructor(readonly tenantId: TenantId) {
    super('GitHub App is not installed for this tenant');
    this.name = 'GitHubNotInstalledError';
  }
}

/**
 * WP-141 (launch promise "we never write to your repository"): every installation token is minted with read-only
 * permissions, whatever the App or the installation was granted. `members: read` lets CODEOWNERS teams resolve; it is an
 * organization permission, so on a personal account (which cannot grant it) GitHub answers 422 and the token is minted
 * again with the repository permissions only.
 */
export const READ_ONLY_TOKEN_PERMISSIONS: Readonly<Record<string, 'read'>> = Object.freeze({ contents: 'read', metadata: 'read', members: 'read' });
/** The fallback when the installation has no `members` permission (personal accounts). Still read-only. */
export const REPOSITORY_READ_TOKEN_PERMISSIONS: Readonly<Record<string, 'read'>> = Object.freeze({ contents: 'read', metadata: 'read' });

/** POST /app/installations/:id/access_tokens with read-only permissions (shared by GitHubAppClient and GitHubHostClient). */
export async function mintReadOnlyInstallationToken(o: {
  http: HttpClient; api: string; installationId: string; jwt: string; headers(authorization: string): Record<string, string>;
}): Promise<{ token: string; expiresAt: number }> {
  if (!/^\d+$/.test(o.installationId)) throw new Error('invalid installation id');
  const mint = (permissions: Readonly<Record<string, 'read'>>) => o.http.request({
    method: 'POST',
    url: `${o.api}/app/installations/${o.installationId}/access_tokens`,
    headers: o.headers(`Bearer ${o.jwt}`),
    body: JSON.stringify({ permissions }),
  });
  let res = await mint(READ_ONLY_TOKEN_PERMISSIONS);
  if (res.status === 422) res = await mint(REPOSITORY_READ_TOKEN_PERMISSIONS);
  if (res.status !== 201 && res.status !== 200) throw new GitHubApiError(res.status, 'create installation token');
  const body = JSON.parse(decoder.decode(res.body)) as { token?: unknown; expires_at?: unknown };
  if (typeof body.token !== 'string' || typeof body.expires_at !== 'string') throw new Error('GitHub returned a malformed installation token response');
  return { token: body.token, expiresAt: Date.parse(body.expires_at) };
}

const REPO_RE = /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/;
// Branch, tag or commit sha. No leading '-' (option injection), no whitespace/control chars, no '..'.
const REF_RE = /^(?!-)(?!.*\.\.)[A-Za-z0-9._\/+@-]+$/;

function assertRepo(repo: string): void {
  if (!REPO_RE.test(repo) || repo.split('/').some((p) => p === '.' || p === '..')) throw new Error('invalid repository name; expected "owner/name"');
}
function assertRef(ref: string): void {
  if (!REF_RE.test(ref)) throw new Error('invalid git ref');
}
const encodePath = (path: string) => path.replace(/^\/+/, '').split('/').map(encodeURIComponent).join('/');
const decoder = new TextDecoder();
const systemClock: Clock = { now: () => new Date() };

/**
 * The one GitHub client for every package: GitHub App auth (RS256 JWT -> cached installation tokens),
 * REST calls through the injected HttpClient and shallow clones through the injected CommandRunner.
 * Tokens are never logged and never passed on a command line (they go to git through env-based config).
 */
export class GitHubAppClient implements GitHubClient {
  private readonly api: string;
  private readonly git: string;
  private readonly clock: Clock;
  private readonly margin: number;
  private readonly tokens = new Map<string, Promise<{ token: string; expiresAt: number }>>();
  private readonly limiter: GitHubRateLimiter;

  constructor(private readonly opts: GitHubAppClientOptions) {
    this.api = (opts.apiBaseUrl ?? 'https://api.github.com').replace(/\/+$/, '');
    this.git = (opts.gitBaseUrl ?? 'https://github.com').replace(/\/+$/, '');
    this.clock = opts.clock ?? systemClock;
    this.margin = opts.tokenRefreshMarginMs ?? 5 * 60_000;
    this.limiter = new GitHubRateLimiter({ ...opts.rateLimit, clock: this.clock });
  }

  /** App-level JWT (for /app endpoints). */
  appJwt(): string {
    return createAppJwt(this.opts.appId, this.opts.privateKeyPem, this.clock.now());
  }

  /** Short-lived installation token for the tenant, cached until shortly before expiry. */
  async installationToken(tenantId: TenantId): Promise<string> {
    return (await this.auth(tenantId)).token;
  }

  private async auth(tenantId: TenantId): Promise<{ installationId: string; token: string }> {
    const installationId = await this.opts.installations.installationId(tenantId);
    if (!installationId) throw new GitHubNotInstalledError(tenantId);
    return { installationId, token: await this.tokenOf(tenantId, installationId) };
  }

  private async tokenOf(tenantId: TenantId, installationId: string): Promise<string> {
    const now = this.clock.now().getTime();
    const cached = this.tokens.get(installationId);
    if (cached) {
      try {
        const t = await cached;
        if (t.expiresAt - this.margin > now) return t.token;
      } catch {
        /* failed fetch: fall through and retry */
      }
      if (this.tokens.get(installationId) !== cached) return this.tokenOf(tenantId, installationId);
    }
    const pending = this.fetchInstallationToken(installationId);
    this.tokens.set(installationId, pending);
    try {
      return (await pending).token;
    } catch (e) {
      if (this.tokens.get(installationId) === pending) this.tokens.delete(installationId);
      throw e;
    }
  }

  private async fetchInstallationToken(installationId: string): Promise<{ token: string; expiresAt: number }> {
    return mintReadOnlyInstallationToken({
      http: this.opts.http, api: this.api, installationId, jwt: this.appJwt(), headers: (auth) => ({ ...this.headers(auth), 'content-type': 'application/json' }),
    });
  }

  private headers(authorization: string, accept = 'application/vnd.github+json'): Record<string, string> {
    return {
      accept,
      authorization,
      'x-github-api-version': '2022-11-28',
      ...(this.opts.userAgent ? { 'user-agent': this.opts.userAgent } : {}),
    };
  }

  /**
   * One REST call of the tenant's installation, through the per-installation rate limiter. A rate-limited response
   * (403/429 with retry-after, or remaining 0) waits and retries up to 3 times.
   */
  private async call(ctx: TenantContext, method: 'GET' | 'PUT', path: string, operation: string, body?: unknown, accept?: string) {
    for (let attempt = 0; ; attempt++) {
      const { installationId, token } = await this.auth(ctx.tenantId);
      await this.limiter.acquire(installationId);
      const res = await this.opts.http.request({
        method,
        url: `${this.api}${path}`,
        headers: { ...this.headers(`token ${token}`, accept), ...(body !== undefined ? { 'content-type': 'application/json' } : {}) },
        ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
      });
      const wait = this.limiter.observe(installationId, res);
      ctx.logger.debug('github api call', { operation, status: res.status, ...(wait !== null ? { rate_limited_wait_ms: wait } : {}) });
      if (wait === null || attempt >= 3) return res;
      ctx.logger.warn('github rate limit hit; waiting', { operation, wait_ms: wait, attempt: attempt + 1 });
    }
  }

  async readFile(ctx: TenantContext, repo: string, path: string, ref?: string): Promise<string | null> {
    // WP-90 finding: `..` segments survive encodeURIComponent and fetch would normalise them into another repo's URL.
    if (!isSafeRepoPath(path.replace(/^\/+/, ''))) throw new Error('invalid repository file path');
    assertRepo(repo);
    if (ref !== undefined) assertRef(ref);
    const q = ref ? `?ref=${encodeURIComponent(ref)}` : '';
    const res = await this.call(ctx, 'GET', `/repos/${repo}/contents/${encodePath(path)}${q}`, 'read file');
    if (res.status === 404) return null;
    if (res.status !== 200) throw new GitHubApiError(res.status, 'read file');
    const json = JSON.parse(decoder.decode(res.body)) as unknown;
    if (Array.isArray(json) || typeof json !== 'object' || json === null) return null; // a directory
    const file = json as { type?: string; encoding?: string; content?: string; sha?: string };
    if (file.type !== 'file') return null;
    if (file.encoding === 'base64' && typeof file.content === 'string') return Buffer.from(file.content, 'base64').toString('utf8');
    // Files > 1 MB come back with encoding "none": fetch the raw blob instead.
    if (typeof file.sha === 'string' && /^[0-9a-f]{40,64}$/.test(file.sha)) {
      const blob = await this.call(ctx, 'GET', `/repos/${repo}/git/blobs/${file.sha}`, 'read blob', undefined, 'application/vnd.github.raw+json');
      if (blob.status !== 200) throw new GitHubApiError(blob.status, 'read blob');
      return decoder.decode(blob.body);
    }
    throw new Error('GitHub returned file contents in an unsupported encoding');
  }

  async listRepoTeams(ctx: TenantContext, repo: string): Promise<{ slug: string; permission: RepoTeamPermission }[]> {
    assertRepo(repo);
    const out: { slug: string; permission: RepoTeamPermission }[] = [];
    for (let page = 1; page <= 50; page++) {
      const res = await this.call(ctx, 'GET', `/repos/${repo}/teams?per_page=100&page=${page}`, 'list repo teams');
      if (res.status !== 200) throw new GitHubApiError(res.status, 'list repo teams');
      const items = JSON.parse(decoder.decode(res.body)) as { slug: string; permission: string }[];
      for (const t of items) out.push({ slug: t.slug, permission: normalizePermission(t.permission) });
      if (items.length < 100) break;
    }
    return out.sort((a, b) => a.slug.localeCompare(b.slug));
  }

  async mergePullRequest(ctx: TenantContext, repo: string, prNumber: number, method: 'squash' | 'merge'): Promise<void> {
    assertRepo(repo);
    if (!Number.isInteger(prNumber) || prNumber <= 0) throw new Error('invalid pull request number');
    const res = await this.call(ctx, 'PUT', `/repos/${repo}/pulls/${prNumber}/merge`, 'merge pull request', { merge_method: method });
    if (res.status !== 200) throw new GitHubApiError(res.status, 'merge pull request');
    ctx.logger.info('pull request merged', { repo, prNumber, method });
  }

  /** Extra (not in the GitHubClient contract): used by webhook-bridge to read a PR's finding marker. */
  async getPullRequest(ctx: TenantContext, repo: string, prNumber: number): Promise<PullRequestInfo | null> {
    assertRepo(repo);
    if (!Number.isInteger(prNumber) || prNumber <= 0) throw new Error('invalid pull request number');
    const res = await this.call(ctx, 'GET', `/repos/${repo}/pulls/${prNumber}`, 'get pull request');
    if (res.status === 404) return null;
    if (res.status !== 200) throw new GitHubApiError(res.status, 'get pull request');
    const pr = JSON.parse(decoder.decode(res.body)) as { number: number; body: string | null; head: { ref: string }; merged?: boolean; html_url: string };
    return { number: pr.number, body: pr.body ?? '', headRef: pr.head.ref, merged: pr.merged === true, htmlUrl: pr.html_url };
  }

  /** git env carrying the installation token (an http.extraheader), never argv or the remote URL. */
  private gitEnv(token: string): Record<string, string> {
    return {
      GIT_TERMINAL_PROMPT: '0',
      GIT_CONFIG_NOSYSTEM: '1',
      GIT_CONFIG_COUNT: '1',
      GIT_CONFIG_KEY_0: `http.${this.git}/.extraheader`,
      GIT_CONFIG_VALUE_0: `AUTHORIZATION: basic ${Buffer.from(`x-access-token:${token}`).toString('base64')}`,
    };
  }

  private json<T>(res: { body: Uint8Array }): T {
    return JSON.parse(decoder.decode(res.body)) as T;
  }

  /** Commit SHA `ref` (branch, tag or sha) resolves to. */
  async resolveCommit(ctx: TenantContext, repo: string, ref: string): Promise<string> {
    assertRepo(repo);
    assertRef(ref);
    const res = await this.call(ctx, 'GET', `/repos/${repo}/commits/${encodeURIComponent(ref)}`, 'resolve ref', undefined, 'application/vnd.github.sha');
    if (res.status !== 200) throw new GitHubApiError(res.status, 'resolve ref');
    const sha = decoder.decode(res.body).trim().toLowerCase();
    if (!SHA_RE.test(sha)) throw new Error('GitHub returned a malformed commit sha');
    return sha;
  }

  /**
   * contracts v0.6: a fresh temp dir holding ONLY the files whose path satisfies `match`, at the commit `ref` resolves
   * to. Tree API + one blob request per distinct blob (bounded concurrency, rate limited); when the tree listing is
   * truncated or more than `maxApiFiles` files match, a blob-less partial clone that checks out only those paths.
   * No other file content is ever downloaded. Symlinks, unsafe paths and oversized files are skipped and reported in
   * `skipped`. Logs counts only, never paths.
   */
  async checkoutFiles(ctx: TenantContext, repo: string, ref: string, match: (path: string) => boolean): Promise<FileCheckout> {
    assertRepo(repo);
    assertRef(ref);
    const commit = await this.resolveCommit(ctx, repo, ref);
    const treeRes = await this.call(ctx, 'GET', `/repos/${repo}/git/trees/${commit}?recursive=1`, 'list tree');
    if (treeRes.status !== 200) throw new GitHubApiError(treeRes.status, 'list tree');
    const tree = this.json<{ truncated?: boolean; tree?: { path: string; mode: string; type: string; sha: string; size?: number }[] }>(treeRes);
    const maxApiFiles = this.opts.maxApiFiles ?? DEFAULT_MAX_API_FILES;
    const entries = (tree.tree ?? []).filter((e) => typeof e.path === 'string' && typeof e.sha === 'string' && SHA_RE.test(e.sha));
    const wanted = entries.filter((e) => classifyEntry(e, match) !== 'ignore');
    if (tree.truncated === true || wanted.length > maxApiFiles) {
      ctx.logger.info('dependency files: using a partial clone', { repo, truncated: tree.truncated === true, matched: tree.truncated ? undefined : wanted.length });
      return this.checkoutFilesByPartialClone(ctx, repo, commit, match);
    }
    const dir = await mkdtemp(join(this.opts.checkoutRoot ?? tmpdir(), 'vc-files-'));
    const cleanup = once(() => rm(dir, { recursive: true, force: true }));
    try {
      const maxFile = this.opts.maxFileBytes ?? DEFAULT_MAX_FILE_BYTES;
      const skipped: FileCheckoutSkip[] = [];
      const write: { path: string; sha: string; size?: number }[] = [];
      for (const e of wanted) {
        const c = classifyEntry(e, match);
        if (c !== 'write') skipped.push({ path: e.path, reason: c as FileCheckoutSkip['reason'] });
        else if (typeof e.size === 'number' && e.size > maxFile) skipped.push({ path: e.path, reason: 'too-large' });
        else write.push({ path: e.path, sha: e.sha, ...(typeof e.size === 'number' ? { size: e.size } : {}) });
      }
      const total = write.reduce((n, f) => n + (f.size ?? 0), 0);
      if (total > (this.opts.maxCheckoutBytes ?? DEFAULT_MAX_CHECKOUT_BYTES)) throw new Error(`dependency files of ${repo} exceed the checkout size cap`);
      // Identical content (same blob sha) is fetched once and written at every path, straight to disk.
      const pathsBySha = new Map<string, string[]>();
      for (const f of write) pathsBySha.set(f.sha, [...(pathsBySha.get(f.sha) ?? []), f.path]);
      const sizes = new Map<string, number>();
      let bytes = 0;
      await mapLimit([...pathsBySha.keys()].sort(), this.opts.blobConcurrency ?? 8, async (sha) => {
        const content = await this.fetchBlob(ctx, repo, sha);
        if (content.byteLength > maxFile) throw new Error(`a dependency file of ${repo} exceeds the per-file size cap`);
        bytes += content.byteLength;
        if (bytes > (this.opts.maxCheckoutBytes ?? DEFAULT_MAX_CHECKOUT_BYTES)) throw new Error(`dependency files of ${repo} exceed the checkout size cap`);
        sizes.set(sha, content.byteLength);
        for (const p of pathsBySha.get(sha)!) await writeRepoFile(dir, p, content);
      });
      const files = write.map((f) => ({ path: f.path, blobSha: f.sha, size: sizes.get(f.sha)! })).sort((a, b) => cmp(a.path, b.path));
      ctx.logger.info('dependency files checked out', { repo, via: 'api', files: files.length, blobs: pathsBySha.size, bytes, skipped: skipped.length });
      return { path: dir, commit, files, skipped: skipped.sort((a, b) => cmp(a.path, b.path)), via: 'api', cleanup };
    } catch (e) {
      await cleanup();
      throw e;
    }
  }

  private async fetchBlob(ctx: TenantContext, repo: string, sha: string): Promise<Uint8Array> {
    const res = await this.call(ctx, 'GET', `/repos/${repo}/git/blobs/${sha}`, 'read blob');
    if (res.status !== 200) throw new GitHubApiError(res.status, 'read blob');
    const blob = this.json<{ encoding?: string; content?: string }>(res);
    if (blob.encoding !== 'base64' || typeof blob.content !== 'string') throw new Error('GitHub returned a blob in an unsupported encoding');
    const content = new Uint8Array(Buffer.from(blob.content, 'base64'));
    if (sha.length === 40 && gitBlobSha1(content) !== sha) throw new Error('GitHub returned blob content that does not match its sha');
    return content;
  }

  /**
   * Blob-less partial clone of one commit (trees only), then `git checkout <commit> -- <paths>` of the matching paths,
   * so git downloads exactly those blobs. The git directory lives outside the returned directory and is removed before
   * returning: the caller sees only the matching files.
   */
  private async checkoutFilesByPartialClone(ctx: TenantContext, repo: string, commit: string, match: (path: string) => boolean): Promise<FileCheckout> {
    const { token } = await this.auth(ctx.tenantId);
    const root = this.opts.checkoutRoot ?? tmpdir();
    const dir = await mkdtemp(join(root, 'vc-files-'));
    const gitDir = await mkdtemp(join(root, 'vc-gitdir-'));
    const cleanup = once(() => rm(dir, { recursive: true, force: true }));
    // GIT_DIR / GIT_WORK_TREE keep the temp paths out of argv; GIT_LITERAL_PATHSPECS makes every path literal (no
    // pathspec magic or globbing from a repository-controlled file name).
    const env = { ...this.gitEnv(token), GIT_DIR: gitDir, GIT_WORK_TREE: dir, GIT_LITERAL_PATHSPECS: '1' };
    const git = async (step: string, args: string[]) => {
      const r = await this.opts.commands.run({ bin: 'git', args, cwd: dir, env, timeoutMs: 10 * 60_000 });
      if (r.exitCode !== 0) {
        ctx.logger.warn('git partial clone step failed', { repo, step, exitCode: r.exitCode }); // stderr may echo content or URLs
        throw new Error(`partial clone of ${repo} failed at ${step} (exit ${r.exitCode})`);
      }
      return r.stdout;
    };
    try {
      await git('init', ['init', '-q']);
      await git('remote', ['remote', 'add', 'origin', `${this.git}/${repo}.git`]);
      await git('fetch', ['fetch', '-q', '--filter=blob:none', '--depth', '1', '--no-tags', 'origin', commit]);
      const entries = parseLsTreeZ(await git('ls-tree', ['ls-tree', '-r', '-z', '--full-tree', commit]));
      const skipped: FileCheckoutSkip[] = [];
      const write: { path: string; sha: string }[] = [];
      for (const e of entries) {
        const c = classifyEntry(e, match);
        if (c === 'write') write.push({ path: e.path, sha: e.sha });
        else if (c !== 'ignore') skipped.push({ path: e.path, reason: c });
      }
      write.sort((a, b) => cmp(a.path, b.path));
      // Prefetch the wanted blobs in a few fetches: a plain checkout would lazily fetch them one round trip per blob
      // (measured: 47 files took 16 s that way, 0.4 s prefetched).
      const oids = [...new Set(write.map((f) => f.sha))].sort();
      for (let i = 0; i < oids.length; i += PREFETCH_BATCH) {
        await git('prefetch', [
          '-c', 'fetch.negotiationAlgorithm=noop', 'fetch', '-q', '--no-tags', '--no-write-fetch-head', '--recurse-submodules=no', '--filter=blob:none', 'origin',
          ...oids.slice(i, i + PREFETCH_BATCH),
        ]);
      }
      for (let i = 0; i < write.length; i += CHECKOUT_BATCH) {
        await git('checkout', ['checkout', '-q', commit, '--', ...write.slice(i, i + CHECKOUT_BATCH).map((f) => f.path)]);
      }
      await rm(gitDir, { recursive: true, force: true });
      const maxFile = this.opts.maxFileBytes ?? DEFAULT_MAX_FILE_BYTES;
      const files: RepoFileEntry[] = [];
      let bytes = 0;
      for (const f of write) {
        const full = join(dir, f.path);
        const st = await stat(full).catch(() => null);
        if (!st?.isFile()) throw new Error(`partial clone of ${repo} did not produce an expected file`);
        if (st.size > maxFile) {
          await rm(full, { force: true });
          skipped.push({ path: f.path, reason: 'too-large' });
          continue;
        }
        bytes += st.size;
        files.push({ path: f.path, blobSha: f.sha, size: st.size });
      }
      if (bytes > (this.opts.maxCheckoutBytes ?? DEFAULT_MAX_CHECKOUT_BYTES)) throw new Error(`dependency files of ${repo} exceed the checkout size cap`);
      ctx.logger.info('dependency files checked out', { repo, via: 'partial-clone', files: files.length, bytes, skipped: skipped.length });
      return { path: dir, commit, files, skipped: skipped.sort((a, b) => cmp(a.path, b.path)), via: 'partial-clone', cleanup };
    } catch (e) {
      await cleanup();
      throw e;
    } finally {
      await rm(gitDir, { recursive: true, force: true });
    }
  }

  /**
   * contracts v0.6: paths changed from `base` to `head` (compare API), including the old path of a rename. null when
   * GitHub cannot say exactly: a new branch (base all zeros), a force push (404/422, or head not ahead of base) or a
   * compare whose file list is capped (300 files).
   */
  async changedPaths(ctx: TenantContext, repo: string, base: string, head: string): Promise<string[] | null> {
    assertRepo(repo);
    assertRef(base);
    assertRef(head);
    if (ZERO_SHA.test(base) || ZERO_SHA.test(head)) return null;
    // per_page=1: the commit list is paginated and not needed; the file list comes with the first page.
    const res = await this.call(ctx, 'GET', `/repos/${repo}/compare/${encodeURIComponent(base)}...${encodeURIComponent(head)}?per_page=1`, 'compare commits');
    if (res.status === 404 || res.status === 422) return null;
    if (res.status !== 200) throw new GitHubApiError(res.status, 'compare commits');
    const body = this.json<{ status?: string; files?: { filename?: string; previous_filename?: string }[] }>(res);
    if (body.status !== 'ahead' && body.status !== 'identical') return null; // diverged / behind: a rewrite, not a push on top
    const files = body.files ?? [];
    if (files.length >= 300) return null;
    const out = new Set<string>();
    for (const f of files) {
      if (typeof f.filename === 'string') out.add(f.filename);
      if (typeof f.previous_filename === 'string') out.add(f.previous_filename);
    }
    return [...out].sort(cmp);
  }

  /**
   * Shallow clone of `repo` at `ref` (branch, tag or sha) into a fresh temp dir.
   * The token reaches git via GIT_CONFIG_* env (an http.extraHeader), never argv or the remote URL.
   */
  async checkout(ctx: TenantContext, repo: string, ref: string): Promise<{ path: string; cleanup(): Promise<void> }> {
    assertRepo(repo);
    assertRef(ref);
    const token = await this.installationToken(ctx.tenantId);
    const dir = await mkdtemp(join(this.opts.checkoutRoot ?? tmpdir(), 'vc-checkout-'));
    let cleaned = false;
    const cleanup = async () => {
      if (cleaned) return;
      cleaned = true;
      await rm(dir, { recursive: true, force: true });
    };
    const env = this.gitEnv(token);
    const steps: string[][] = [
      ['init', '-q', dir],
      ['-C', dir, 'remote', 'add', 'origin', `${this.git}/${repo}.git`],
      ['-C', dir, 'fetch', '-q', '--depth', '1', '--no-tags', 'origin', ref],
      ['-C', dir, 'checkout', '-q', '--detach', 'FETCH_HEAD'],
    ];
    try {
      for (const args of steps) {
        const r = await this.opts.commands.run({ bin: 'git', args, env, timeoutMs: 10 * 60_000 });
        if (r.exitCode !== 0) {
          // stderr is not logged: it may echo repository content or URLs.
          ctx.logger.warn('git checkout step failed', { repo, step: args.find((a) => !a.startsWith('-') && a !== dir), exitCode: r.exitCode });
          throw new Error(`git checkout of ${repo} failed (exit ${r.exitCode})`);
        }
      }
    } catch (e) {
      await cleanup();
      throw e;
    }
    ctx.logger.info('repository checked out', { repo });
    return { path: dir, cleanup };
  }
}

const ZERO_SHA = /^0+$/;
const cmp = (a: string, b: string) => (a < b ? -1 : a > b ? 1 : 0);
function once(fn: () => Promise<void>): () => Promise<void> {
  let p: Promise<void> | undefined;
  return () => (p ??= fn());
}
const SHA_RE = /^[0-9a-f]{40}([0-9a-f]{24})?$/;
/** Paths per `git checkout <commit> -- <paths>` call (argv stays far below ARG_MAX). */
const CHECKOUT_BATCH = 200;
/** Blob ids per prefetch (41 bytes each in argv). */
const PREFETCH_BATCH = 1000;

function normalizePermission(p: string): RepoTeamPermission {
  switch (p) {
    case 'admin':
    case 'maintain':
    case 'push':
      return p;
    default:
      return 'pull'; // 'pull', 'triage' and custom roles map to read access
  }
}
