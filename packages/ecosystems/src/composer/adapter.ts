import type {
  EcosystemAdapter, FixCandidate, HttpClient, Logger, ManifestDeclaration, PackageVersion, VersionScheme,
} from '@cvecatcher/contracts';
import { selectMinimalSafeUpgrade, type MinimalSafeUpgradeInput } from '../maven/upgrade.js';
import { fetchGitHubReleaseNotes, parseGitHubRepo, type GitHubReleaseOptions, type GitHubRepo } from '../npm/github-releases.js';
import { getJson, isRecord, noopLogger } from '../npm/http.js';
import { sortPackageVersions } from '../npm/upgrade.js';
import { normalizeComposerName, parseComposerManifest } from './manifest.js';
import type { ManifestFiles } from '../npm/lockfiles.js';

export const PACKAGIST_REPO = 'https://repo.packagist.org';

export interface ComposerAdapterOptions {
  http: HttpClient;
  /** The composer VersionScheme (handles the "v" prefix and stabilities). */
  scheme: VersionScheme;
  logger?: Logger;
  /** Composer v2 repository base serving /p2/<vendor>/<name>.json (Packagist by default; Private Packagist, Satis, a mirror). */
  repoUrl?: string;
  /** Extra headers for the repository (e.g. authorization for Private Packagist). Never logged. */
  repoHeaders?: Record<string, string>;
  github?: GitHubReleaseOptions;
  timeoutMs?: number;
}

/** One expanded entry of a Composer v2 metadata document (only the fields the adapter reads are typed). */
export interface ComposerVersionEntry {
  version?: unknown;
  version_normalized?: unknown;
  time?: unknown;
  source?: unknown;
  abandoned?: unknown;
  [key: string]: unknown;
}

/**
 * Composer\MetadataMinifier::expand. In "composer/2.0" minified documents every entry only lists the keys that differ
 * from the previous (expanded) entry, and the value "__unset" removes a key. Non-minified documents pass through.
 */
export function expandComposerMetadata(entries: readonly unknown[], minified: boolean): ComposerVersionEntry[] {
  if (!minified) return entries.filter(isRecord) as ComposerVersionEntry[];
  const out: ComposerVersionEntry[] = [];
  let prev: ComposerVersionEntry = {};
  for (const e of entries) {
    if (!isRecord(e)) continue;
    const cur: ComposerVersionEntry = { ...prev };
    for (const [k, v] of Object.entries(e)) {
      if (v === '__unset') delete cur[k];
      else cur[k] = v;
    }
    out.push(cur);
    prev = cur;
  }
  return out;
}

/** Branch versions ("dev-master", "2.x-dev", "1.0.x-dev"): never offered as an upgrade. */
export const isComposerBranchVersion = (v: string): boolean => {
  const s = v.trim();
  return /^dev-/i.test(s) || s === 'master' || s === 'trunk' || s === 'default' || /(^|\.)[xX*](\.[xX*])*[.-]?dev$/.test(s);
};

/** Non-stable Composer versions: dev, alpha/a, beta/b, RC (patch/pl/p releases are stable). */
export const isComposerPrerelease = (v: string): boolean => {
  const s = v.trim().replace(/\+.*$/, '').replace(/@\w+$/, '');
  if (isComposerBranchVersion(s) || /[.-]?dev$/i.test(s)) return true;
  return /\d[._-]?(alpha|a|beta|b|rc)([.-]?\d+)*$/i.test(s);
};

function isoTime(t: unknown): string | undefined {
  if (typeof t !== 'string' || t === '') return undefined;
  const d = new Date(t);
  return Number.isNaN(d.getTime()) ? undefined : d.toISOString();
}

/**
 * EcosystemAdapter for Composer / Packagist.
 * - listVersions: GET {repo}/p2/<vendor>/<name>.json (Composer v2 metadata, minified). Tagged releases only: the
 *   `~dev` document with branches is never fetched, and branch versions in the main document are skipped.
 *   An abandoned package marks every version `deprecated`. Unknown packages give [].
 * - minimalSafeUpgrade: the shared selectMinimalSafeUpgrade (ecosystem-filtered ranges, case-insensitive names,
 *   stable versions preferred unless the current version is itself a pre-release); the registry spelling ("v9.52.17")
 *   is returned as Packagist publishes it.
 * - releaseNotes: GitHub releases of the target version's `source.url` (best effort, "" otherwise).
 * - parseManifest: composer.json and/or composer.lock (see parseComposerManifest).
 */
export class ComposerAdapter implements EcosystemAdapter {
  readonly key = 'composer' as const;
  private readonly repo: string;
  private readonly logger: Logger;

  constructor(private readonly opts: ComposerAdapterOptions) {
    this.repo = (opts.repoUrl ?? PACKAGIST_REPO).replace(/\/+$/, '');
    this.logger = (opts.logger ?? noopLogger).child({ component: 'ecosystems.composer' });
  }

  parseManifest(manifestPath: string, content: string, lockfile?: { path: string; content: string }): ManifestDeclaration[] {
    return parseComposerManifest(manifestPath, content, lockfile);
  }

  /**
   * composer.lock with its sibling composer.json (when readable): `direct` comes from the root's require/require-dev
   * instead of the lock-only guess (dogfood monica: guzzlehttp/guzzle is required by the root AND by laravel, so the
   * lock alone calls it transitive). Declarations stay attributed to the lockfile.
   */
  parseManifestWithFiles(manifestPath: string, content: string, files?: ManifestFiles): ManifestDeclaration[] {
    const slash = manifestPath.lastIndexOf('/');
    const base = manifestPath.slice(slash + 1).toLowerCase();
    const json = base === 'composer.lock' ? files?.read(`${manifestPath.slice(0, slash + 1)}composer.json`) : undefined;
    if (json === undefined) return parseComposerManifest(manifestPath, content);
    const jsonPath = `${manifestPath.slice(0, slash + 1)}composer.json`;
    let decls: ManifestDeclaration[];
    try {
      decls = parseComposerManifest(jsonPath, json, { path: manifestPath, content });
    } catch {
      return parseComposerManifest(manifestPath, content);
    }
    // Locked packages only: a require without a lock entry (platform-specific, not installed) has no version here.
    return decls.filter((d) => d.resolved !== undefined).map((d) => ({ ...d, manifestPath }));
  }

  /** Expanded metadata entries for a package (newest first, as served); null when the package does not exist. */
  async metadata(packageName: string): Promise<ComposerVersionEntry[] | null> {
    const name = normalizeComposerName(packageName);
    if (!name) {
      this.logger.debug('composer: not a Packagist package name', { package: packageName });
      return null;
    }
    const doc = await getJson<{ minified?: unknown; packages?: unknown }>(this.opts.http, `${this.repo}/p2/${name}.json`, {
      registry: 'packagist', headers: this.opts.repoHeaders, timeoutMs: this.opts.timeoutMs,
    });
    if (!doc || !isRecord(doc.packages)) return null;
    const key = Object.keys(doc.packages).find((k) => k.toLowerCase() === name);
    const list = key === undefined ? undefined : doc.packages[key];
    if (!Array.isArray(list)) return null;
    return expandComposerMetadata(list, typeof doc.minified === 'string');
  }

  async listVersions(packageName: string): Promise<PackageVersion[]> {
    const entries = await this.metadata(packageName);
    if (!entries) return [];
    const abandoned = entries.some((e) => e.abandoned === true || (typeof e.abandoned === 'string'));
    const seen = new Set<string>();
    const out: PackageVersion[] = [];
    for (const e of entries) {
      if (typeof e.version !== 'string') continue;
      const version = e.version.trim();
      if (version === '' || seen.has(version) || isComposerBranchVersion(version)) continue;
      seen.add(version);
      const v: PackageVersion = { version };
      const t = isoTime(e.time);
      if (t) v.publishedAt = t;
      if (abandoned) v.deprecated = true;
      out.push(v);
    }
    return sortPackageVersions(this.opts.scheme, out);
  }

  /** The package's replacement when Packagist marks it abandoned (true when abandoned without one), else false. */
  async abandoned(packageName: string): Promise<string | boolean> {
    const entries = await this.metadata(packageName);
    for (const e of entries ?? []) {
      if (typeof e.abandoned === 'string' && e.abandoned !== '') return e.abandoned;
      if (e.abandoned === true) return true;
    }
    return false;
  }

  /** GitHub repository from the `source.url` of `version` (else the newest entry). */
  async sourceRepository(packageName: string, version?: string): Promise<GitHubRepo | null> {
    const entries = await this.metadata(packageName);
    if (!entries?.length) return null;
    const pick = (version !== undefined ? entries.find((e) => e.version === version) : undefined) ?? entries[0]!;
    const url = isRecord(pick.source) && typeof pick.source.url === 'string' ? pick.source.url : null;
    return parseGitHubRepo(url);
  }

  async releaseNotes(packageName: string, from: string, to: string): Promise<string> {
    let repo: GitHubRepo | null;
    try {
      repo = await this.sourceRepository(packageName, to);
    } catch (e) {
      this.logger.warn('packagist metadata unavailable for release notes', { package: packageName, error: e instanceof Error ? e.name : 'unknown' });
      return '';
    }
    if (!repo) return '';
    return fetchGitHubReleaseNotes(this.opts.http, this.opts.scheme, this.logger, { repo, packageName, from, to }, this.opts.github);
  }

  async minimalSafeUpgrade(input: MinimalSafeUpgradeInput): Promise<FixCandidate | null> {
    const versions = await this.listVersions(input.packageName);
    return selectMinimalSafeUpgrade({
      ecosystem: 'composer',
      scheme: this.opts.scheme,
      isPrerelease: isComposerPrerelease,
      samePackage: (a, b) => a.toLowerCase() === b.toLowerCase(),
    }, versions, input);
  }
}
