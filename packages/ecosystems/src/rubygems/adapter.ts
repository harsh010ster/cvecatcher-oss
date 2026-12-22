import type {
  EcosystemAdapter, FixCandidate, HttpClient, Logger, ManifestDeclaration, PackageVersion, VersionScheme,
} from '@cvecatcher/contracts';
import { selectMinimalSafeUpgrade, type MinimalSafeUpgradeInput } from '../maven/upgrade.js';
import { fetchGitHubReleaseNotes, parseGitHubRepo, type GitHubReleaseOptions, type GitHubRepo } from '../npm/github-releases.js';
import { getJson, isRecord, noopLogger } from '../npm/http.js';
import { cmpStr } from '../npm/upgrade.js';
import { parseRubyGemsManifest } from './manifest.js';

export interface RubyGemsAdapterOptions {
  http: HttpClient;
  /** The rubygems VersionScheme (Gem::Version ordering). */
  scheme: VersionScheme;
  /** Base URL of a rubygems.org-compatible API, default https://rubygems.org (set for a Gemstash / Artifactory mirror). */
  registryUrl?: string;
  /** Extra headers for the registry (e.g. authorization for a private gem server). Never logged. */
  registryHeaders?: Record<string, string>;
  github?: GitHubReleaseOptions;
  logger?: Logger;
  timeoutMs?: number;
}

/** One entry of GET /api/v1/versions/<name>.json (one per version *and platform*). */
export interface RubyGemsVersionJson {
  number?: string;
  platform?: string;
  prerelease?: boolean;
  created_at?: string;
  /** Not sent by rubygems.org (yanked versions are omitted), but some mirrors include it. */
  yanked?: boolean;
}

/** Subset of GET /api/v1/gems/<name>.json used to find the source repository. */
export interface RubyGemsGemJson {
  name?: string;
  source_code_uri?: string | null;
  changelog_uri?: string | null;
  homepage_uri?: string | null;
  project_uri?: string | null;
  bug_tracker_uri?: string | null;
}

/** Gem::Version#prerelease?: any letter. */
export const isGemPrerelease = (v: string): boolean => /[a-zA-Z]/.test(v);

/**
 * EcosystemAdapter for RubyGems (Bundler).
 *  - listVersions: GET {registry}/api/v1/versions/{name}.json. Platform builds of one version
 *    (ruby, java, x86_64-linux, ...) collapse into one entry with the earliest `created_at`. Yanked versions
 *    are absent from rubygems.org's answer; an explicit `yanked: true` from a mirror is kept as `yanked`.
 *  - minimalSafeUpgrade: the shared selectMinimalSafeUpgrade; pre-releases are proposed only when the current
 *    version is one or no stable fix exists.
 *  - releaseNotes: GitHub releases of the repository named in the gem's metadata (source_code_uri first).
 *  - parseManifest: Gemfile.lock and Gemfile (see manifest.ts).
 */
export class RubyGemsAdapter implements EcosystemAdapter {
  readonly key = 'rubygems' as const;
  private readonly registry: string;
  private readonly logger: Logger;

  constructor(private readonly opts: RubyGemsAdapterOptions) {
    this.registry = (opts.registryUrl ?? 'https://rubygems.org').replace(/\/+$/, '');
    this.logger = (opts.logger ?? noopLogger).child({ component: 'ecosystems.rubygems' });
  }

  parseManifest(manifestPath: string, content: string, lockfile?: { path: string; content: string }): ManifestDeclaration[] {
    return parseRubyGemsManifest(manifestPath, content, lockfile);
  }

  private get<T>(path: string): Promise<T | null> {
    return getJson<T>(this.opts.http, `${this.registry}${path}`, {
      registry: 'rubygems', headers: this.opts.registryHeaders, timeoutMs: this.opts.timeoutMs,
    });
  }

  async listVersions(packageName: string): Promise<PackageVersion[]> {
    const doc = await this.get<unknown>(`/api/v1/versions/${encodeURIComponent(packageName)}.json`);
    if (!Array.isArray(doc)) return [];
    const byVersion = new Map<string, PackageVersion>();
    for (const e of doc.filter(isRecord) as RubyGemsVersionJson[]) {
      if (typeof e.number !== 'string' || e.number === '') continue;
      const prev = byVersion.get(e.number) ?? { version: e.number };
      const t = typeof e.created_at === 'string' ? e.created_at : undefined;
      if (t && (!prev.publishedAt || t < prev.publishedAt)) prev.publishedAt = t;
      // A version is yanked only when every platform build of it is yanked.
      const yanked = e.yanked === true;
      if (!byVersion.has(e.number)) { if (yanked) prev.yanked = true; } else if (!yanked) delete prev.yanked;
      byVersion.set(e.number, prev);
    }
    const scheme = this.opts.scheme;
    const all = [...byVersion.values()];
    const valid = all.filter((v) => scheme.isValid(v.version)).sort((a, b) => scheme.compare(a.version, b.version) || cmpStr(a.version, b.version));
    const invalid = all.filter((v) => !scheme.isValid(v.version)).sort((a, b) => cmpStr(a.version, b.version));
    return [...valid, ...invalid];
  }

  /** GitHub repository from the gem metadata: source_code_uri, changelog_uri, homepage_uri, then the others. */
  async sourceRepository(packageName: string): Promise<GitHubRepo | null> {
    const doc = await this.get<RubyGemsGemJson>(`/api/v1/gems/${encodeURIComponent(packageName)}.json`);
    if (!isRecord(doc)) return null;
    for (const k of ['source_code_uri', 'changelog_uri', 'homepage_uri', 'bug_tracker_uri', 'project_uri'] as const) {
      const u = doc[k];
      const r = typeof u === 'string' ? parseGitHubRepo(u) : null;
      if (r) return r;
    }
    return null;
  }

  async releaseNotes(packageName: string, from: string, to: string): Promise<string> {
    let repo: GitHubRepo | null;
    try {
      repo = await this.sourceRepository(packageName);
    } catch (e) {
      this.logger.warn('rubygems metadata unavailable for release notes', { package: packageName, error: e instanceof Error ? e.name : 'unknown' });
      return '';
    }
    if (!repo) return '';
    return fetchGitHubReleaseNotes(this.opts.http, this.opts.scheme, this.logger, { repo, packageName, from, to }, this.opts.github);
  }

  async minimalSafeUpgrade(input: MinimalSafeUpgradeInput): Promise<FixCandidate | null> {
    const versions = await this.listVersions(input.packageName);
    return selectMinimalSafeUpgrade({ ecosystem: 'rubygems', scheme: this.opts.scheme, isPrerelease: isGemPrerelease }, versions, input);
  }
}
