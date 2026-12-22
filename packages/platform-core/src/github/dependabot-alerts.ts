/**
 * Open Dependabot alerts of one repository, read through the GitHub App installation of the tenant.
 *
 * Read-only. Needs the GitHub App permission "Dependabot alerts: read" (`vulnerability_alerts: read`). An installation
 * without it gets a typed `not-permitted` result, never an exception, so a workspace that has opted in to the
 * cross-check before the owner granted the permission degrades to "cross-check unavailable".
 *
 * Only the fields the cross-check needs leave this module: package coordinates, the manifest path, the advisory ids
 * (GHSA, CVE and other identifiers) and the vulnerable range. Alert summaries, descriptions, URLs, dismissal comments
 * and user logins are dropped while parsing and never logged.
 */
import type { Clock, Ecosystem, HttpClient, TenantContext, TenantId } from '@cvecatcher/contracts';
import { GitHubApiError } from './app-client.js';
import { GitHubRateLimiter, type GitHubRateLimiterOptions } from './rate-limit.js';

/** What the alerts reader needs from the GitHub App client (GitHubAppClient satisfies it). */
export interface InstallationTokenSource {
  installationToken(tenantId: TenantId): Promise<string>;
}

export interface DependabotAlertsClientOptions {
  http: HttpClient;
  tokens: InstallationTokenSource;
  /** Default https://api.github.com (GHES: https://ghe.example.com/api/v3). */
  apiBaseUrl?: string;
  userAgent?: string;
  /** Page size, 1..100. Default 100 (GitHub's maximum). */
  perPage?: number;
  /** Stop after this many pages (a repo with more open alerts is reported as `truncated`). Default 50 (5 000 alerts). */
  maxPages?: number;
  clock?: Clock;
  /** Per-tenant REST budget. Defaults as GitHubAppClient's limiter. */
  rateLimit?: Omit<GitHubRateLimiterOptions, 'clock'>;
}

/** One open Dependabot alert, reduced to coordinates and ids. */
export interface DependabotAlert {
  /** Alert number inside the repo (stable id for the alert). */
  number: number;
  /** Our ecosystem key; null when GitHub's ecosystem has no counterpart (e.g. "actions"). */
  ecosystem: Ecosystem | null;
  /** GitHub's ecosystem string as sent ("pip", "rust", "actions", ...). */
  githubEcosystem: string;
  package: string;
  /** Repo-relative manifest path GitHub attributes the alert to (e.g. "web/package-lock.json"). */
  manifestPath: string;
  /** "runtime" | "development" | null as GitHub reports it. */
  scope: 'runtime' | 'development' | null;
  /** GHSA id of the advisory (always present on GitHub alerts). */
  ghsaId: string;
  /** Every identifier of the advisory, upper-cased, sorted: GHSA, CVE and any other (e.g. PYSEC via references is not included). */
  ids: string[];
  /** Affected range as GitHub writes it, e.g. "< 4.17.21" or ">= 2.0.0, < 2.3.1". */
  vulnerableRange: string | null;
  firstPatchedVersion: string | null;
}

export type DependabotAlertsResult =
  | { status: 'ok'; alerts: DependabotAlert[]; truncated: boolean }
  /** The installation lacks "Dependabot alerts: read" (HTTP 403 "Resource not accessible by integration"). */
  | { status: 'not-permitted' }
  /** Dependabot alerts are switched off for the repository (HTTP 403/422 "...disabled..."). */
  | { status: 'disabled' }
  /** Repository not visible to the installation (404). */
  | { status: 'not-found' };

/** GitHub's Dependabot ecosystem names -> ours. */
export const GITHUB_DEPENDABOT_ECOSYSTEMS: Readonly<Record<string, Ecosystem>> = {
  npm: 'npm', pip: 'pypi', maven: 'maven', nuget: 'nuget', composer: 'composer', rubygems: 'rubygems', go: 'go',
  rust: 'cargo', pub: 'pub', erlang: 'hex', swift: 'swift',
};

const REPO_RE = /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/;
const decoder = new TextDecoder();
const systemClock: Clock = { now: () => new Date() };
const str = (v: unknown): string | null => (typeof v === 'string' && v.length > 0 ? v : null);
const cmp = (a: string, b: string) => (a < b ? -1 : a > b ? 1 : 0);

/** Parses one alert of GET /repos/{o}/{r}/dependabot/alerts; null when it lacks the coordinates we need. */
export function parseDependabotAlert(raw: unknown): DependabotAlert | null {
  if (!raw || typeof raw !== 'object') return null;
  const a = raw as Record<string, unknown>;
  const dep = (a.dependency ?? {}) as Record<string, unknown>;
  const pkg = (dep.package ?? {}) as Record<string, unknown>;
  const adv = (a.security_advisory ?? {}) as Record<string, unknown>;
  const vuln = (a.security_vulnerability ?? {}) as Record<string, unknown>;
  const name = str(pkg.name);
  const githubEcosystem = str(pkg.ecosystem)?.toLowerCase() ?? null;
  const ghsa = str(adv.ghsa_id)?.toUpperCase() ?? null;
  if (typeof a.number !== 'number' || !name || !githubEcosystem || !ghsa) return null;
  const ids = new Set<string>([ghsa]);
  const cve = str(adv.cve_id);
  if (cve) ids.add(cve.toUpperCase());
  for (const i of Array.isArray(adv.identifiers) ? adv.identifiers : []) {
    const v = str((i as Record<string, unknown> | null)?.value);
    if (v) ids.add(v.toUpperCase());
  }
  const scope = dep.scope === 'runtime' || dep.scope === 'development' ? dep.scope : null;
  const patched = (vuln.first_patched_version ?? null) as Record<string, unknown> | null;
  return {
    number: a.number,
    ecosystem: GITHUB_DEPENDABOT_ECOSYSTEMS[githubEcosystem] ?? null,
    githubEcosystem,
    package: name,
    manifestPath: (str(dep.manifest_path) ?? '').replace(/^\.?\/+/, ''),
    scope,
    ghsaId: ghsa,
    ids: [...ids].sort(cmp),
    vulnerableRange: str(vuln.vulnerable_version_range),
    firstPatchedVersion: str(patched?.identifier),
  };
}

/** Reads GitHub's error message (only to tell "disabled" from "not permitted"; never logged or returned). */
function messageOf(body: Uint8Array): string {
  try {
    const m = (JSON.parse(decoder.decode(body)) as { message?: unknown }).message;
    return typeof m === 'string' ? m : '';
  } catch {
    return '';
  }
}

/**
 * Lists the OPEN Dependabot alerts of a repository with per_page/page pagination (stops at the first short page).
 * 403 for a missing permission -> `not-permitted`; alerts switched off -> `disabled`; 404 -> `not-found`.
 * Any other non-2xx status throws GitHubApiError (status and operation only).
 */
export class DependabotAlertsClient {
  private readonly api: string;
  private readonly perPage: number;
  private readonly maxPages: number;
  private readonly limiter: GitHubRateLimiter;

  constructor(private readonly opts: DependabotAlertsClientOptions) {
    this.api = (opts.apiBaseUrl ?? 'https://api.github.com').replace(/\/+$/, '');
    this.perPage = Math.min(100, Math.max(1, Math.trunc(opts.perPage ?? 100)));
    this.maxPages = Math.max(1, Math.trunc(opts.maxPages ?? 50));
    this.limiter = new GitHubRateLimiter({ ...opts.rateLimit, clock: opts.clock ?? systemClock });
  }

  async listOpenAlerts(ctx: TenantContext, repo: string): Promise<DependabotAlertsResult> {
    if (!REPO_RE.test(repo) || repo.split('/').some((p) => p === '.' || p === '..')) throw new Error('invalid repository name; expected "owner/name"');
    const alerts: DependabotAlert[] = [];
    let dropped = 0;
    const seen = new Set<number>();
    for (let page = 1; page <= this.maxPages; page++) {
      const res = await this.get(ctx, `/repos/${repo}/dependabot/alerts?state=open&per_page=${this.perPage}&page=${page}`);
      if (res.status === 404) return { status: 'not-found' };
      if (res.status === 403 || res.status === 422) {
        const msg = messageOf(res.body);
        if (/disabled/i.test(msg)) return { status: 'disabled' };
        // Only GitHub's "no permission" answer is not-permitted; a secondary rate limit or SAML enforcement throws.
        if (res.status === 403 && /not accessible by integration/i.test(msg)) {
          ctx.logger.info('dependabot alerts not permitted for this installation', { operation: 'list dependabot alerts' });
          return { status: 'not-permitted' };
        }
      }
      if (res.status !== 200) throw new GitHubApiError(res.status, 'list dependabot alerts');
      const body = JSON.parse(decoder.decode(res.body)) as unknown;
      if (!Array.isArray(body)) throw new Error('GitHub returned a malformed Dependabot alerts response');
      let fresh = 0;
      for (const raw of body) {
        const a = parseDependabotAlert(raw);
        if (a && seen.has(a.number)) continue;
        fresh++;
        if (a) {
          seen.add(a.number);
          alerts.push(a);
        } else dropped++;
      }
      // A page with nothing new (GitHub ignoring the legacy `page` parameter) ends the listing instead of looping.
      if (body.length < this.perPage || fresh === 0) {
        if (dropped) ctx.logger.warn('dependabot alerts without package coordinates skipped', { count: dropped });
        return { status: 'ok', alerts: sortAlerts(alerts), truncated: false };
      }
    }
    ctx.logger.warn('dependabot alerts truncated at the page limit', { max_pages: this.maxPages });
    return { status: 'ok', alerts: sortAlerts(alerts), truncated: true };
  }

  private async get(ctx: TenantContext, path: string) {
    for (let attempt = 0; ; attempt++) {
      const token = await this.opts.tokens.installationToken(ctx.tenantId);
      await this.limiter.acquire(ctx.tenantId);
      const res = await this.opts.http.request({
        method: 'GET',
        url: `${this.api}${path}`,
        headers: {
          accept: 'application/vnd.github+json',
          authorization: `token ${token}`,
          'x-github-api-version': '2022-11-28',
          ...(this.opts.userAgent ? { 'user-agent': this.opts.userAgent } : {}),
        },
      });
      const wait = this.limiter.observe(ctx.tenantId, res);
      ctx.logger.debug('github api call', { operation: 'list dependabot alerts', status: res.status });
      if (wait === null || attempt >= 3) return res;
      ctx.logger.warn('github rate limit hit; waiting', { operation: 'list dependabot alerts', wait_ms: wait, attempt: attempt + 1 });
    }
  }
}

function sortAlerts(alerts: DependabotAlert[]): DependabotAlert[] {
  return alerts.sort((a, b) => a.number - b.number);
}
