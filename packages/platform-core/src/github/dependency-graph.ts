/**
 * SBOMs that GitHub already has for a repository, read through the GitHub App (no customer action, no
 * customer CI minutes):
 *
 *   - GET /repos/{owner}/{repo}/dependency-graph/sbom: GitHub's dependency-graph export (SPDX 2.3 JSON, computed by
 *     GitHub). 403 / 404 when the dependency graph is disabled for the repository, the repository is not visible to the
 *     installation, or the App lacks the permission: reported as a typed `unavailable` result, never an error.
 *   - GET /repos/{owner}/{repo}/releases (newest first) and GET /repos/{owner}/{repo}/releases/assets/{id}: SBOM files
 *     attached to recent releases (*.cdx.json, *.spdx.json, bom.json, sbom*.json, ...), downloaded size-capped.
 *
 * App permission: "Contents: read" (repository) covers all three endpoints (GitHub REST docs, "Fine-grained access
 * tokens" sections of "Export a software bill of materials (SBOM) for a repository" and "Releases"); the App already
 * needs it for readFile/checkoutFiles, so no new permission is requested.
 *
 * Auth: an installation token from the injected provider (GitHubAppClient.installationToken), never logged. Requests
 * go through a GitHubRateLimiter keyed by tenant. Logs carry the operation and status only.
 */
import type { Clock, HttpClient, TenantContext, TenantId } from '@cvecatcher/contracts';
import { GitHubRateLimiter, type GitHubRateLimiterOptions } from './rate-limit.js';

export interface InstallationTokenProvider {
  installationToken(tenantId: TenantId): Promise<string>;
}

export interface GitHubDependencyGraphClientOptions {
  http: HttpClient;
  auth: InstallationTokenProvider;
  /** Default https://api.github.com (GHES: https://ghe.example.com/api/v3). */
  apiBaseUrl?: string;
  userAgent?: string;
  clock?: Clock;
  rateLimit?: Omit<GitHubRateLimiterOptions, 'clock'>;
  /** Largest SBOM accepted (dependency-graph export or release asset). Default 50 MB (the upload limit). */
  maxSbomBytes?: number;
  /** Releases inspected, newest first. Default 3. */
  releases?: number;
  timeoutMs?: number;
}

export type DependencyGraphSbomResult =
  | { status: 'ok'; /** The SPDX document as JSON text. */ spdx: string; bytes: number }
  | { status: 'unavailable'; httpStatus: number; reason: 'dependency-graph-disabled-or-no-access' | 'not-found' | 'too-large' | 'malformed' };

export interface ReleaseSbomAsset {
  releaseTag: string;
  assetId: number;
  name: string;
  size: number;
}

export type ReleaseAssetDownload = { status: 'ok'; content: Uint8Array } | { status: 'unavailable'; httpStatus: number; reason: 'not-found' | 'too-large' | 'redirect-refused' };

const REPO_RE = /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/;
function assertRepo(repo: string): void {
  if (!REPO_RE.test(repo) || repo.split('/').some((p) => p === '.' || p === '..')) throw new Error('invalid repository name; expected "owner/name"');
}

/** Release asset names that are SBOMs (CycloneDX / SPDX JSON or XML conventions). */
export function isSbomAssetName(name: string): boolean {
  const n = name.toLowerCase();
  return (
    /\.(cdx|cyclonedx|spdx)\.(json|xml)$/.test(n) ||
    /(^|[._-])(sbom|bom)([._-][\w.-]*)?\.(json|xml)$/.test(n) ||
    /\.spdx$/.test(n)
  );
}

const decoder = new TextDecoder();
const systemClock: Clock = { now: () => new Date() };

function header(h: Record<string, string>, name: string): string | undefined {
  const k = Object.keys(h).find((x) => x.toLowerCase() === name);
  return k === undefined ? undefined : h[k];
}

export class GitHubDependencyGraphClient {
  private readonly api: string;
  private readonly limiter: GitHubRateLimiter;
  private readonly maxBytes: number;

  constructor(private readonly opts: GitHubDependencyGraphClientOptions) {
    this.api = (opts.apiBaseUrl ?? 'https://api.github.com').replace(/\/+$/, '');
    this.limiter = new GitHubRateLimiter({ ...opts.rateLimit, clock: opts.clock ?? systemClock });
    this.maxBytes = opts.maxSbomBytes ?? 50 * 1024 * 1024;
  }

  private async get(ctx: TenantContext, url: string, operation: string, accept = 'application/vnd.github+json', withAuth = true) {
    for (let attempt = 0; ; attempt++) {
      const headers: Record<string, string> = { accept, 'x-github-api-version': '2022-11-28', ...(this.opts.userAgent ? { 'user-agent': this.opts.userAgent } : {}) };
      if (withAuth) headers['authorization'] = `token ${await this.opts.auth.installationToken(ctx.tenantId)}`;
      await this.limiter.acquire(ctx.tenantId);
      const res = await this.opts.http.request({ method: 'GET', url, headers, ...(this.opts.timeoutMs ? { timeoutMs: this.opts.timeoutMs } : {}) });
      const wait = withAuth ? this.limiter.observe(ctx.tenantId, res) : null;
      ctx.logger.debug('github api call', { operation, status: res.status });
      if (wait === null || attempt >= 3) return res;
      ctx.logger.warn('github rate limit hit; waiting', { operation, wait_ms: wait, attempt: attempt + 1 });
    }
  }

  /** GitHub's dependency-graph SBOM (SPDX 2.3 JSON) of the default branch. */
  async exportSbom(ctx: TenantContext, repo: string): Promise<DependencyGraphSbomResult> {
    assertRepo(repo);
    const res = await this.get(ctx, `${this.api}/repos/${repo}/dependency-graph/sbom`, 'dependency-graph sbom');
    if (res.status === 403) return { status: 'unavailable', httpStatus: 403, reason: 'dependency-graph-disabled-or-no-access' };
    if (res.status === 404) return { status: 'unavailable', httpStatus: 404, reason: 'not-found' };
    if (res.status !== 200) throw new Error(`GitHub API dependency-graph sbom failed with HTTP ${res.status}`);
    if (res.body.byteLength > this.maxBytes + 64) return { status: 'unavailable', httpStatus: 200, reason: 'too-large' };
    let body: unknown;
    try {
      body = JSON.parse(decoder.decode(res.body));
    } catch {
      return { status: 'unavailable', httpStatus: 200, reason: 'malformed' };
    }
    const sbom = body && typeof body === 'object' ? (body as { sbom?: unknown }).sbom : undefined;
    if (!sbom || typeof sbom !== 'object' || Array.isArray(sbom)) return { status: 'unavailable', httpStatus: 200, reason: 'malformed' };
    const spdx = JSON.stringify(sbom);
    return { status: 'ok', spdx, bytes: Buffer.byteLength(spdx, 'utf8') };
  }

  /** SBOM assets of the newest releases (drafts excluded), newest release first, then by asset name. */
  async listReleaseSbomAssets(ctx: TenantContext, repo: string): Promise<ReleaseSbomAsset[]> {
    assertRepo(repo);
    const n = Math.min(Math.max(this.opts.releases ?? 3, 1), 30);
    const res = await this.get(ctx, `${this.api}/repos/${repo}/releases?per_page=${n}`, 'list releases');
    if (res.status === 404 || res.status === 403) return [];
    if (res.status !== 200) throw new Error(`GitHub API list releases failed with HTTP ${res.status}`);
    let releases: unknown;
    try {
      releases = JSON.parse(decoder.decode(res.body));
    } catch {
      return [];
    }
    if (!Array.isArray(releases)) return [];
    const out: ReleaseSbomAsset[] = [];
    for (const r of releases) {
      if (!r || typeof r !== 'object' || (r as { draft?: unknown }).draft === true) continue;
      const tag = typeof (r as { tag_name?: unknown }).tag_name === 'string' ? (r as { tag_name: string }).tag_name : '';
      const assets = (r as { assets?: unknown }).assets;
      const found: ReleaseSbomAsset[] = [];
      for (const a of Array.isArray(assets) ? assets : []) {
        const { id, name, size } = (a ?? {}) as { id?: unknown; name?: unknown; size?: unknown };
        if (typeof id !== 'number' || !Number.isSafeInteger(id) || typeof name !== 'string' || !isSbomAssetName(name)) continue;
        found.push({ releaseTag: tag, assetId: id, name, size: typeof size === 'number' ? size : 0 });
      }
      out.push(...found.sort((x, y) => (x.name < y.name ? -1 : x.name > y.name ? 1 : 0)));
    }
    return out;
  }

  /**
   * Downloads one release asset (Accept: application/octet-stream). GitHub answers 302 to its blob storage; an HTTP
   * client that does not follow redirects gets the redirect followed here, https only and WITHOUT the token.
   */
  async downloadReleaseAsset(ctx: TenantContext, repo: string, asset: Pick<ReleaseSbomAsset, 'assetId' | 'size'>): Promise<ReleaseAssetDownload> {
    assertRepo(repo);
    if (!Number.isSafeInteger(asset.assetId) || asset.assetId <= 0) throw new Error('invalid release asset id');
    if (asset.size > this.maxBytes) return { status: 'unavailable', httpStatus: 0, reason: 'too-large' };
    let res = await this.get(ctx, `${this.api}/repos/${repo}/releases/assets/${asset.assetId}`, 'download release asset', 'application/octet-stream');
    if (res.status === 301 || res.status === 302 || res.status === 307) {
      const loc = header(res.headers, 'location');
      if (!loc || !this.redirectAllowed(loc)) return { status: 'unavailable', httpStatus: res.status, reason: 'redirect-refused' };
      res = await this.get(ctx, loc, 'download release asset (redirect)', 'application/octet-stream', false);
    }
    if (res.status === 404 || res.status === 403) return { status: 'unavailable', httpStatus: res.status, reason: 'not-found' };
    if (res.status !== 200) throw new Error(`GitHub release asset download failed with HTTP ${res.status}`);
    if (res.body.byteLength > this.maxBytes) return { status: 'unavailable', httpStatus: 200, reason: 'too-large' };
    return { status: 'ok', content: res.body };
  }

  /** Redirects go to GitHub's own storage only (or the configured GitHub Enterprise host), https, default port. */
  private redirectAllowed(loc: string): boolean {
    let u: URL;
    try {
      u = new URL(loc);
    } catch {
      return false;
    }
    if (u.protocol !== 'https:' || u.port !== '' || u.username || u.password) return false;
    const host = u.hostname.toLowerCase();
    const apiHost = new URL(this.api).hostname.toLowerCase();
    return host === 'github.com' || host.endsWith('.githubusercontent.com') || host === apiHost || (apiHost !== 'api.github.com' && host.endsWith(`.${apiHost.replace(/^api\./, '')}`));
  }
}
