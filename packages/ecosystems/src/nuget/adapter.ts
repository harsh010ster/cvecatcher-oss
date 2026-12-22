import type {
  EcosystemAdapter, FixCandidate, HttpClient, Logger, ManifestDeclaration, PackageVersion, VersionScheme,
} from '@cvecatcher/contracts';
import { fetchGitHubReleaseNotes, parseGitHubRepo, capUtf8, type GitHubReleaseOptions } from '../npm/github-releases.js';
import { noopLogger } from '../npm/http.js';
import { sortPackageVersions } from '../npm/upgrade.js';
import { selectMinimalSafeUpgrade, type MinimalSafeUpgradeInput } from '../maven/upgrade.js';
import { local, parseXml, type XmlElement } from '../maven/xml.js';
import { normalizeNuGetId, parseNuGetManifest } from './manifest.js';
import { evaluateNuGetCheckout, type NuGetFile } from './project.js';
import { parseNuGetManifestWithFiles } from './files.js';
import { NO_FILES, type ManifestFiles } from '../npm/lockfiles.js';
import { NuGetRegistry, type NuGetRegistryOptions } from './registry.js';
import { NuGetGraphResolver, type ResolvedNuGetPackage } from './resolve.js';

export interface NuGetAdapterOptions extends NuGetRegistryOptions {
  http: HttpClient;
  /** The NuGet VersionScheme (packages/matching NuGetVersionScheme). */
  scheme: VersionScheme;
  logger?: Logger;
  github?: GitHubReleaseOptions;
  /** Max .nuspec documents read for one releaseNotes call (newest first). */
  maxReleaseNotes?: number;
}

/** A NuGet version is a pre-release when it has a release label (`1.0.0-beta`), regardless of metadata. */
export const isNuGetPrereleaseVersion = (v: string) => /^[^+]*-/.test(v);

/** NuGet ids are case-insensitive (dogfood 5.2: OSV spells "moq", projects write "Moq"). */
export const sameNuGetPackage = (a: string, b: string) => normalizeNuGetId(a) === normalizeNuGetId(b);

const childText = (el: XmlElement | undefined, name: string) => el?.children.find((c) => local(c.name) === name)?.text.trim() || undefined;

/**
 * EcosystemAdapter for NuGet (nuget.org V3 by default; a private feed via registrationUrl/flatContainerUrl/headers).
 *  - listVersions: registration index; unlisted versions are reported as yanked (restore never picks them for a
 *    range), deprecated ones as deprecated.
 *  - releaseNotes: <releaseNotes> from the .nuspec of the versions in (from, to], else GitHub releases of the
 *    <repository>/<projectUrl> repository.
 *  - minimalSafeUpgrade: the shared selectMinimalSafeUpgrade with the NuGet scheme, case-insensitive ids and
 *    pre-releases only when the current version is one (or no stable fix exists).
 *  - parseManifest: packages.lock.json, *.csproj/fsproj/vbproj, Directory.Packages.props / Directory.Build.*,
 *    packages.config (see manifest.ts).
 *  - resolveCheckout: static CPM-aware evaluation of all projects plus registry-based transitive resolution
 *    (never runs dotnet restore; see resolve.ts for the rules and limits).
 */
export class NuGetAdapter implements EcosystemAdapter {
  readonly key = 'nuget' as const;
  readonly registry: NuGetRegistry;
  private readonly logger: Logger;

  constructor(private readonly opts: NuGetAdapterOptions) {
    this.logger = (opts.logger ?? noopLogger).child({ component: 'ecosystems.nuget' });
    this.registry = new NuGetRegistry(opts.http, { ...opts, logger: this.logger });
  }

  parseManifest(manifestPath: string, content: string, lockfile?: { path: string; content: string }): ManifestDeclaration[] {
    return parseNuGetManifest(manifestPath, content, lockfile);
  }

  /** Gap lines of the last parseManifestWithFiles per (path, content), handed out once by coverageGaps. */
  private readonly pendingGaps = new Map<string, string[]>();

  /**
   * WP-57 (reader-first inventory): a manifest read with the checkout's other files (see files.ts): projects evaluated
   * with their Directory.Build.* / Directory.Packages.props chain and sibling packages.lock.json. Without `files`, the
   * single-file parseManifest.
   */
  parseManifestWithFiles(manifestPath: string, content: string, files?: ManifestFiles): ManifestDeclaration[] {
    if (!files) return this.parseManifest(manifestPath, content);
    const r = parseNuGetManifestWithFiles(manifestPath, content, files);
    if (r.gaps.length) this.pendingGaps.set(`${manifestPath}\0${content}`, r.gaps);
    return r.declarations;
  }

  /**
   * packages.lock.json as an authoritative lockfile (one declaration per id and resolved version, so several target
   * frameworks' versions stay separate assets). Inventory uses it once contracts' ECOSYSTEM_INFO.nuget has a `lockfiles`
   * pattern (contract-change request, WP-57); until then lock files go through parseManifestWithFiles.
   */
  parseLockfile(lockPath: string, content: string | Uint8Array, files?: ManifestFiles): ManifestDeclaration[] {
    const text = typeof content === 'string' ? content : new TextDecoder().decode(content);
    return parseNuGetManifestWithFiles(lockPath, text, files ?? NO_FILES).declarations;
  }

  /**
   * What the last parseManifestWithFiles of this manifest could not resolve without restore (floating or ranged
   * versions, unknown properties, Imports outside the checkout, lock files with several versions of one id).
   * Inventory's reconcile calls it right after parsing the same file.
   */
  coverageGaps(manifestPath: string, content: string): string[] {
    const key = `${manifestPath}\0${content}`;
    const gaps = this.pendingGaps.get(key) ?? [];
    this.pendingGaps.delete(key);
    return gaps;
  }

  async listVersions(packageName: string): Promise<PackageVersion[]> {
    const entries = await this.registry.entries(packageName);
    if (!entries) return [];
    const seen = new Set<string>();
    const out: PackageVersion[] = [];
    for (const e of entries) {
      const k = e.version.toLowerCase();
      if (seen.has(k)) continue;
      seen.add(k);
      const v: PackageVersion = { version: e.version };
      if (e.published) v.publishedAt = e.published;
      if (!e.listed) v.yanked = true;
      if (e.deprecated) v.deprecated = true;
      out.push(v);
    }
    return sortPackageVersions(this.opts.scheme, out);
  }

  async releaseNotes(packageName: string, from: string, to: string): Promise<string> {
    const s = this.opts.scheme;
    let versions: string[];
    try {
      versions = (await this.listVersions(packageName))
        .filter((v) => !v.yanked && s.isValid(v.version) && s.compare(v.version, from) > 0 && s.compare(v.version, to) <= 0)
        .map((v) => v.version);
    } catch (e) {
      this.logger.warn('nuget metadata unavailable for release notes', { package: packageName, error: e instanceof Error ? e.name : 'unknown' });
      return '';
    }
    const newestFirst = versions.reverse().slice(0, this.opts.maxReleaseNotes ?? 10);
    const parts: string[] = [];
    let repoUrl: string | undefined;
    for (const v of newestFirst) {
      let xml: string | null;
      try { xml = await this.registry.nuspec(packageName, v); } catch { xml = null; }
      if (!xml) continue;
      let metadata: XmlElement | undefined;
      try {
        const pkg = parseXml(xml).children.find((c) => local(c.name) === 'package');
        metadata = pkg?.children.find((c) => local(c.name) === 'metadata');
      } catch { continue; }
      const notes = childText(metadata, 'releaseNotes');
      if (notes) parts.push(`## ${v}\n\n${notes}`);
      const repo = metadata?.children.find((c) => local(c.name) === 'repository');
      repoUrl ??= repo?.attrs.url ?? childText(metadata, 'projectUrl');
    }
    if (parts.length) return capUtf8(parts.reverse().join('\n\n')); // oldest first, like the npm/PyPI adapters
    const repo = parseGitHubRepo(repoUrl ?? null);
    if (!repo) return '';
    return fetchGitHubReleaseNotes(this.opts.http, s, this.logger, { repo, packageName, from, to }, this.opts.github);
  }

  async minimalSafeUpgrade(input: MinimalSafeUpgradeInput): Promise<FixCandidate | null> {
    const versions = await this.listVersions(input.packageName);
    return selectMinimalSafeUpgrade(
      { ecosystem: 'nuget', scheme: this.opts.scheme, isPrerelease: isNuGetPrereleaseVersion, samePackage: sameNuGetPackage },
      versions, input,
    );
  }

  /**
   * Direct + transitive packages of a checkout's NuGet projects without running restore. `files` are the
   * repo-relative *.csproj/*.fsproj/*.vbproj, *.props, *.targets and packages.lock.json files. Projects with a
   * committed packages.lock.json are skipped (parse the lock file instead).
   */
  async resolveCheckout(files: readonly NuGetFile[]): Promise<{ packages: ResolvedNuGetPackage[]; gaps: string[] }> {
    const checkout = evaluateNuGetCheckout({ files });
    return new NuGetGraphResolver({ registry: this.registry, scheme: this.opts.scheme, logger: this.logger }).resolveCheckout(checkout);
  }
}
