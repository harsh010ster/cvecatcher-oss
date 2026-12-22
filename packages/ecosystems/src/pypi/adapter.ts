import type {
  EcosystemAdapter, FixCandidate, HttpClient, Logger, ManifestDeclaration, PackageVersion, VersionScheme,
} from '@cvecatcher/contracts';
import { fetchGitHubReleaseNotes, parseGitHubRepo, type GitHubReleaseOptions, type GitHubRepo } from '../npm/github-releases.js';
import { getJson, isRecord, noopLogger } from '../npm/http.js';
import { computeMinimalSafeUpgrade, sortPackageVersions, type MinimalSafeUpgradeInput } from '../npm/upgrade.js';
import { normalizePypiName, parsePypiManifest, parsePypiManifestWithFiles } from './manifest.js';
import { parsePypiLockfile, PYPI_LOCKFILE_NAMES } from './lockfiles.js';
import { pypiCoverageGaps } from './gaps.js';
import type { LockfileDeclaration, ManifestFiles } from '../npm/lockfiles.js';

export interface PypiAdapterOptions {
  /** Base URL of the PyPI JSON API, default https://pypi.org/pypi (set for a mirror such as devpi). */
  indexUrl?: string;
  /** Extra headers for the index (e.g. authorization for a private index). Never logged. */
  indexHeaders?: Record<string, string>;
  github?: GitHubReleaseOptions;
  logger?: Logger;
  timeoutMs?: number;
}

/** Subset of GET /pypi/<name>/json that the adapter reads. */
export interface PypiProjectJson {
  info?: { name?: string; home_page?: string | null; project_urls?: Record<string, string> | null };
  releases?: Record<string, { upload_time_iso_8601?: string; upload_time?: string; yanked?: boolean }[]>;
}

/** project_urls keys checked first (in this order) when looking for the source repository. */
const SOURCE_KEYS = ['source', 'source code', 'sourcecode', 'repository', 'code', 'github', 'homepage', 'home'];

/**
 * EcosystemAdapter for PyPI. Metadata comes from GET {index}/{name}/json (releases with per-file `yanked`
 * flags, upload times, project_urls). A release is yanked when every file of it is yanked (PEP 592).
 */
export class PypiAdapter implements EcosystemAdapter {
  readonly key = 'pypi' as const;
  private readonly index: string;
  private readonly logger: Logger;

  constructor(
    private readonly http: HttpClient,
    private readonly scheme: VersionScheme,
    private readonly options: PypiAdapterOptions = {},
  ) {
    this.index = (options.indexUrl ?? 'https://pypi.org/pypi').replace(/\/+$/, '');
    this.logger = (options.logger ?? noopLogger).child({ component: 'ecosystems.pypi' });
  }

  /** Lockfile file names parsePypiLockfile understands (matched on the basename). */
  readonly lockfileNames: ReadonlySet<string> = PYPI_LOCKFILE_NAMES;

  /**
   * Every package of a lockfile with direct flags per importer, workspace attribution, scope and provenance.
   * `files` gives read-only access to sibling manifests. Used by inventory reconcile as an authoritative source.
   */
  parseLockfile(lockfilePath: string, content: string, files?: ManifestFiles): LockfileDeclaration[] {
    return parsePypiLockfile(lockfilePath, content, files);
  }

  parseManifest(manifestPath: string, content: string, lockfile?: { path: string; content: string }): ManifestDeclaration[] {
    return parsePypiManifest(manifestPath, content, lockfile);
  }

  /**
   * ParseManifest with read-only repository access, so requirements files follow `-c` constraints and
   * non-requirements `-r` includes, and pylock.toml reads its sibling Pipfile / pyproject.toml.
   * Reconcile should prefer this over parseManifest when present (see the WP-45 PR, Integrator wiring).
   */
  parseManifestWithFiles(manifestPath: string, content: string, files?: ManifestFiles): ManifestDeclaration[] {
    this.lastFiles = files ? { manifestPath, content, files } : undefined;
    return parsePypiManifestWithFiles(manifestPath, content, files);
  }

  /**
   * What this requirements file or lockfile declares that cannot be checked (ranges, VCS/URL, local and
   * editable projects, unreadable -r/-c files, non-registry lockfile packages), as coverage-gap lines, so reader-first
   * inventory is never silent. Reconcile calls this right after parseManifestWithFiles for the same file; the repository
   * access given there is reused, so `-c` constraints resolve ranges exactly as the parser did.
   */
  coverageGaps(manifestPath: string, content: string): string[] {
    const last = this.lastFiles;
    const files = last && last.manifestPath === manifestPath && last.content === content ? last.files : undefined;
    return pypiCoverageGaps(manifestPath, content, files);
  }

  /** Repository access of the latest parseManifestWithFiles call (see coverageGaps). */
  private lastFiles: { manifestPath: string; content: string; files: ManifestFiles } | undefined;

  /** null when the project does not exist. */
  async project(name: string): Promise<PypiProjectJson | null> {
    return getJson<PypiProjectJson>(this.http, `${this.index}/${encodeURIComponent(normalizePypiName(name))}/json`, {
      registry: 'pypi', headers: this.options.indexHeaders, timeoutMs: this.options.timeoutMs,
    });
  }

  async listVersions(packageName: string): Promise<PackageVersion[]> {
    const doc = await this.project(packageName);
    if (!doc || !isRecord(doc.releases)) return [];
    const out: PackageVersion[] = Object.entries(doc.releases).map(([version, files]) => {
      const v: PackageVersion = { version };
      const list = Array.isArray(files) ? files.filter(isRecord) : [];
      const times = list
        .map((f) => (typeof f.upload_time_iso_8601 === 'string' ? f.upload_time_iso_8601 : typeof f.upload_time === 'string' ? `${f.upload_time}Z` : null))
        .filter((t): t is string => t !== null)
        .sort();
      if (times[0]) v.publishedAt = times[0];
      if (list.length > 0 && list.every((f) => f.yanked === true)) v.yanked = true;
      return v;
    });
    return sortPackageVersions(this.scheme, out);
  }

  /** GitHub repository from project_urls (Source/Repository/... first) or home_page. */
  async sourceRepository(packageName: string): Promise<GitHubRepo | null> {
    const doc = await this.project(packageName);
    const info = doc?.info;
    if (!info) return null;
    const urls = isRecord(info.project_urls) ? Object.entries(info.project_urls).filter((e): e is [string, string] => typeof e[1] === 'string') : [];
    const rank = (k: string) => { const i = SOURCE_KEYS.indexOf(k.trim().toLowerCase()); return i < 0 ? SOURCE_KEYS.length : i; };
    urls.sort((a, b) => rank(a[0]) - rank(b[0]) || (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0));
    for (const [, u] of urls) {
      const r = parseGitHubRepo(u);
      if (r) return r;
    }
    return parseGitHubRepo(info.home_page ?? null);
  }

  async releaseNotes(packageName: string, from: string, to: string): Promise<string> {
    let repo: GitHubRepo | null;
    try {
      repo = await this.sourceRepository(packageName);
    } catch (e) {
      this.logger.warn('pypi metadata unavailable for release notes', { package: packageName, error: e instanceof Error ? e.name : 'unknown' });
      return '';
    }
    if (!repo) return '';
    return fetchGitHubReleaseNotes(this.http, this.scheme, this.logger, { repo, packageName: normalizePypiName(packageName), from, to }, this.options.github);
  }

  async minimalSafeUpgrade(input: MinimalSafeUpgradeInput): Promise<FixCandidate | null> {
    const versions = await this.listVersions(input.packageName);
    return computeMinimalSafeUpgrade(this.scheme, versions, input, (r, name) =>
      r.packageName !== undefined && normalizePypiName(r.packageName) === normalizePypiName(name) && (r.ecosystem === undefined || r.ecosystem === 'pypi'));
  }
}
