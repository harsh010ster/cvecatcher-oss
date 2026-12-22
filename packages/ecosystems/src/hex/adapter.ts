import { basename, dirname, posix } from 'node:path';
import type {
  EcosystemAdapter, FixCandidate, HttpClient, Logger, PackageVersion, VersionScheme,
} from '@cvecatcher/contracts';
import { fetchGitHubReleaseNotes, parseGitHubRepo, type GitHubReleaseOptions, type GitHubRepo } from '../npm/github-releases.js';
import { getJson, isRecord, noopLogger } from '../npm/http.js';
import { sortPackageVersions } from '../npm/upgrade.js';
import { selectMinimalSafeUpgrade, type MinimalSafeUpgradeInput } from '../maven/upgrade.js';
import { mixLockCoverageGaps, parseHexManifest, parseMixProject, type HexManifestDeclaration } from './manifest.js';
import type { ManifestFiles } from '../npm/lockfiles.js';

export const HEX_API = 'https://hex.pm/api';

export interface HexAdapterOptions {
  http: HttpClient;
  /** Elixir `Version` ordering (HexVersionScheme from @cvecatcher/matching). */
  scheme: VersionScheme;
  logger?: Logger;
  /** Hex API base URL, default https://hex.pm/api (a self-hosted mirror serving the same JSON also works). */
  apiUrl?: string;
  /** Extra headers (e.g. `authorization` with a Hex API key for a private organization). Never logged. */
  headers?: Record<string, string>;
  github?: GitHubReleaseOptions;
  timeoutMs?: number;
}

/** Subset of GET /api/packages/<name> that the adapter reads. */
export interface HexPackageJson {
  name?: string;
  releases?: { version?: string; inserted_at?: string }[];
  /** version -> { reason: "security" | "deprecated" | "invalid" | "renamed" | "other", message } */
  retirements?: Record<string, { reason?: string; message?: string }>;
  meta?: { links?: Record<string, string> };
}

/** Hex package names: lower-case letters, digits and underscores, starting with a letter. */
const HEX_NAME = /^[a-z][a-z0-9_]*$/;

/** meta.links keys checked first (case-insensitive) when looking for the source repository. */
const SOURCE_KEYS = ['github', 'source', 'repository', 'source code', 'code', 'homepage'];

const isPrerelease = (v: string) => /^\d+\.\d+\.\d+-/.test(v.trim());

/**
 * EcosystemAdapter for Hex (Elixir/Erlang). Metadata comes from GET {api}/packages/{name}: `releases` (version,
 * inserted_at) and `retirements`. A retired release (`mix hex.retire`: security, invalid, deprecated, renamed, other)
 * is reported as yanked, so it is never proposed as an upgrade target.
 */
export class HexAdapter implements EcosystemAdapter {
  readonly key = 'hex' as const;
  private readonly api: string;
  private readonly logger: Logger;

  constructor(private readonly opts: HexAdapterOptions) {
    this.api = (opts.apiUrl ?? HEX_API).replace(/\/+$/, '');
    this.logger = (opts.logger ?? noopLogger).child({ component: 'ecosystems.hex' });
  }

  parseManifest(manifestPath: string, content: string, lockfile?: { path: string; content: string }): HexManifestDeclaration[] {
    return parseHexManifest(manifestPath, content, lockfile);
  }

  /**
   * Reconcile entry point: a mix.lock is read together with its project's mix.exs and, for an umbrella, every
   * apps/<app>/mix.exs, so direct deps and dev/test scope are known (D8 plausible N2: mix.lock alone made every
   * package look direct through cdxgen's guess). Without mix.exs files this is parseManifest.
   */
  parseManifestWithFiles(manifestPath: string, content: string, files?: ManifestFiles): HexManifestDeclaration[] {
    if (!files || basename(manifestPath) !== 'mix.lock') return this.parseManifest(manifestPath, content);
    const dir = dirname(manifestPath) === '.' ? '' : dirname(manifestPath);
    const rel = (...p: string[]) => posix.join(...(dir ? [dir] : []), ...p);
    const manifests: { path: string; content: string }[] = [];
    const root = files.read(rel('mix.exs'));
    if (root !== undefined) manifests.push({ path: rel('mix.exs'), content: root });
    for (const app of files.listDirs(rel('apps')).sort()) {
      const c = files.read(rel('apps', app, 'mix.exs'));
      if (c !== undefined) manifests.push({ path: rel('apps', app, 'mix.exs'), content: c });
    }
    return manifests.length ? parseMixProject({ path: manifestPath, content }, manifests) : this.parseManifest(manifestPath, content);
  }

  /** Coverage gaps of a mix.lock (git / private / unsupported-source deps that can never be version-matched). */
  coverageGaps(manifestPath: string, content: string): string[] {
    return basename(manifestPath) === 'mix.lock' ? mixLockCoverageGaps(manifestPath, content) : [];
  }

  /** null when the package does not exist (or the name is not a Hex package name). */
  async package(name: string): Promise<HexPackageJson | null> {
    if (!HEX_NAME.test(name)) return null;
    return getJson<HexPackageJson>(this.opts.http, `${this.api}/packages/${name}`, {
      registry: 'hex', headers: this.opts.headers, timeoutMs: this.opts.timeoutMs,
    });
  }

  async listVersions(packageName: string): Promise<PackageVersion[]> {
    const doc = await this.package(packageName);
    if (!doc || !Array.isArray(doc.releases)) return [];
    const retired = isRecord(doc.retirements) ? doc.retirements : {};
    const seen = new Set<string>();
    const out: PackageVersion[] = [];
    for (const r of doc.releases) {
      if (!isRecord(r) || typeof r.version !== 'string' || seen.has(r.version)) continue;
      seen.add(r.version);
      const v: PackageVersion = { version: r.version };
      if (typeof r.inserted_at === 'string') v.publishedAt = r.inserted_at;
      const ret = retired[r.version];
      if (isRecord(ret)) {
        v.yanked = true;
        if (ret.reason === 'deprecated' || ret.reason === 'renamed') v.deprecated = true;
      }
      out.push(v);
    }
    return sortPackageVersions(this.opts.scheme, out);
  }

  /** GitHub repository from meta.links (GitHub, Source, Repository, ... first). */
  async sourceRepository(packageName: string): Promise<GitHubRepo | null> {
    const doc = await this.package(packageName);
    const links = isRecord(doc?.meta?.links) ? Object.entries(doc!.meta!.links!).filter((e): e is [string, string] => typeof e[1] === 'string') : [];
    const rank = (k: string) => { const i = SOURCE_KEYS.indexOf(k.trim().toLowerCase()); return i < 0 ? SOURCE_KEYS.length : i; };
    links.sort((a, b) => rank(a[0]) - rank(b[0]) || (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0));
    for (const [, u] of links) {
      const r = parseGitHubRepo(u);
      if (r) return r;
    }
    return null;
  }

  async releaseNotes(packageName: string, from: string, to: string): Promise<string> {
    let repo: GitHubRepo | null;
    try {
      repo = await this.sourceRepository(packageName);
    } catch (e) {
      this.logger.warn('hex metadata unavailable for release notes', { package: packageName, error: e instanceof Error ? e.name : 'unknown' });
      return '';
    }
    if (!repo) return '';
    return fetchGitHubReleaseNotes(this.opts.http, this.opts.scheme, this.logger, { repo, packageName, from, to }, this.opts.github);
  }

  /**
   * Shared selectMinimalSafeUpgrade: retired releases are skipped, pre-releases are only proposed when the current
   * version is a pre-release or no stable fix exists, and `constraint` is an Elixir requirement ("~> 2.5").
   */
  async minimalSafeUpgrade(input: MinimalSafeUpgradeInput): Promise<FixCandidate | null> {
    const versions = await this.listVersions(input.packageName);
    return selectMinimalSafeUpgrade({ ecosystem: 'hex', scheme: this.opts.scheme, isPrerelease }, versions, input);
  }
}
