import type {
  EcosystemAdapter, FixCandidate, HttpClient, Logger, ManifestDeclaration, PackageVersion, VersionScheme,
} from '@cvecatcher/contracts';
import { fetchGitHubReleaseNotes, parseGitHubRepo, type GitHubReleaseOptions, type GitHubRepo } from './github-releases.js';
import { getJson, isRecord, noopLogger } from './http.js';
import { parseNpmManifest } from './manifest.js';
import { computeMinimalSafeUpgrade, sortPackageVersions, type MinimalSafeUpgradeInput } from './upgrade.js';
import { parseNpmLockfile, NPM_LOCKFILE_NAMES, type LockfileDeclaration, type ManifestFiles } from './lockfiles.js';

export interface NpmAdapterOptions {
  /** Registry base URL, default https://registry.npmjs.org (set for a mirror / Artifactory). */
  registryUrl?: string;
  /** Extra headers for the registry (e.g. authorization for a private registry). Never logged. */
  registryHeaders?: Record<string, string>;
  github?: GitHubReleaseOptions;
  logger?: Logger;
  timeoutMs?: number;
}

/** Subset of the npm "packument" (GET /<name>) that the adapter reads. */
export interface NpmPackument {
  name?: string;
  versions?: Record<string, { deprecated?: unknown; repository?: unknown }>;
  time?: Record<string, string>;
  repository?: unknown;
}

/** URL path for a package name: "@scope/name" -> "@scope%2Fname". */
export function npmPackagePath(name: string): string {
  return name.startsWith('@') ? `@${encodeURIComponent(name.slice(1))}` : encodeURIComponent(name);
}

function repositoryUrl(repo: unknown): string | null {
  if (typeof repo === 'string') return repo;
  if (isRecord(repo) && typeof repo.url === 'string') return repo.url;
  return null;
}

/**
 * EcosystemAdapter for npm. Registry metadata comes from GET {registry}/{name} (full packument: versions,
 * time, deprecated, repository). Version semantics are delegated to the injected VersionScheme.
 */
export class NpmAdapter implements EcosystemAdapter {
  readonly key = 'npm' as const;
  private readonly registry: string;
  private readonly logger: Logger;

  constructor(
    private readonly http: HttpClient,
    private readonly scheme: VersionScheme,
    private readonly options: NpmAdapterOptions = {},
  ) {
    this.registry = (options.registryUrl ?? 'https://registry.npmjs.org').replace(/\/+$/, '');
    this.logger = (options.logger ?? noopLogger).child({ component: 'ecosystems.npm' });
  }

  /** Lockfile file names parseNpmLockfile understands (matched on the basename). */
  readonly lockfileNames: ReadonlySet<string> = NPM_LOCKFILE_NAMES;

  /**
   * Every package of a lockfile with direct flags per importer, workspace attribution, scope and provenance.
   * `files` gives read-only access to sibling manifests. Used by inventory reconcile as an authoritative source.
   * Also deno.lock, multi-document pnpm-lock.yaml and the binary bun.lockb (pass its bytes, or a latin1 string).
   */
  parseLockfile(lockfilePath: string, content: string | Uint8Array, files?: ManifestFiles): LockfileDeclaration[] {
    return parseNpmLockfile(lockfilePath, content, files);
  }

  parseManifest(manifestPath: string, content: string, lockfile?: { path: string; content: string }): ManifestDeclaration[] {
    return parseNpmManifest(manifestPath, content, lockfile);
  }

  /** null when the package does not exist. */
  async packument(name: string): Promise<NpmPackument | null> {
    return getJson<NpmPackument>(this.http, `${this.registry}/${npmPackagePath(name)}`, {
      registry: 'npm', headers: this.options.registryHeaders, timeoutMs: this.options.timeoutMs,
    });
  }

  async listVersions(packageName: string): Promise<PackageVersion[]> {
    const doc = await this.packument(packageName);
    if (!doc || !isRecord(doc.versions)) return [];
    const time = isRecord(doc.time) ? doc.time : {};
    const out: PackageVersion[] = Object.entries(doc.versions).map(([version, meta]) => {
      const v: PackageVersion = { version };
      const t = time[version];
      if (typeof t === 'string') v.publishedAt = t;
      // npm marks deprecation with a non-empty message string.
      if (isRecord(meta) && typeof meta.deprecated === 'string' && meta.deprecated !== '') v.deprecated = true;
      // Unpublished versions disappear from `versions`, so nothing on npm is "yanked" in the PyPI sense.
      return v;
    });
    return sortPackageVersions(this.scheme, out);
  }

  /** GitHub repository of the package (from the target version's metadata, else the top-level field). */
  async sourceRepository(packageName: string, version?: string): Promise<GitHubRepo | null> {
    const doc = await this.packument(packageName);
    if (!doc) return null;
    const perVersion = version && isRecord(doc.versions) ? repositoryUrl(doc.versions[version]?.repository) : null;
    return parseGitHubRepo(perVersion, { allowShorthand: true }) ?? parseGitHubRepo(repositoryUrl(doc.repository), { allowShorthand: true });
  }

  async releaseNotes(packageName: string, from: string, to: string): Promise<string> {
    let repo: GitHubRepo | null;
    try {
      repo = await this.sourceRepository(packageName, to);
    } catch (e) {
      this.logger.warn('npm metadata unavailable for release notes', { package: packageName, error: e instanceof Error ? e.name : 'unknown' });
      return '';
    }
    if (!repo) return '';
    return fetchGitHubReleaseNotes(this.http, this.scheme, this.logger, { repo, packageName, from, to }, this.options.github);
  }

  async minimalSafeUpgrade(input: MinimalSafeUpgradeInput): Promise<FixCandidate | null> {
    const versions = await this.listVersions(input.packageName);
    return computeMinimalSafeUpgrade(this.scheme, versions, input, (r, name) =>
      r.packageName === name && (r.ecosystem === undefined || r.ecosystem === 'npm'));
  }
}
