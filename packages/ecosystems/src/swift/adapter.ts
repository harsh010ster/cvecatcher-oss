import type {
  EcosystemAdapter, FixCandidate, HttpClient, Logger, ManifestDeclaration, PackageVersion, VersionScheme,
} from '@cvecatcher/contracts';
import { bodyText, RegistryResponseError, selectMinimalSafeUpgrade, type MinimalSafeUpgradeInput } from '../maven/upgrade.js';
import { fetchGitHubReleaseNotes, type GitHubReleaseOptions } from '../npm/github-releases.js';
import { isFetchableIdentity, isGitRevision, sameSwiftPackage, swiftPackageIdentity, swiftTagVersion } from './identity.js';
import {
  parsePackageResolved, parseSwiftLockfileWithFiles, parseSwiftPackage, readPackageSwift, readPbxprojPackages,
  type SwiftDeclaration, type SwiftSiblingFiles,
} from './manifest.js';

/** Generic User-Agent for git smart-HTTP requests; no user or tenant data. */
export const SWIFT_USER_AGENT = 'cvecatcher-registry-client (git smart HTTP)';

export interface SwiftAdapterOptions {
  http: HttpClient;
  /** The swift VersionScheme (SwiftVersionScheme from @cvecatcher/matching). */
  scheme: VersionScheme;
  logger?: Logger;
  /**
   * URL of the ref advertisement for a package identity ("github.com/o/r"). Default
   * `https://<identity>.git/info/refs?service=git-upload-pack`. Set it to route through a mirror.
   */
  refsUrl?: (identity: string) => string;
  /** GitHub release notes (releaseNotes): API base, optional token (never logged). */
  github?: GitHubReleaseOptions;
  timeoutMs?: number;
}

/** A tag of the remote: name and the commit it points to (peeled for annotated tags). */
export interface GitTagRef {
  tag: string;
  commit: string;
}

/**
 * Parses a git smart-HTTP ref advertisement (`info/refs?service=git-upload-pack`, protocol v0/v1, pkt-line framed).
 * Returns the tags, with annotated tags peeled to their commit (`refs/tags/x^{}`), sorted by tag name.
 * Throws on a body that is not pkt-line framed (e.g. an HTML login page from a "dumb" server).
 */
export function parseGitRefAdvertisement(body: string): GitTagRef[] {
  const tags = new Map<string, string>();
  const peeled = new Map<string, string>();
  let i = 0;
  let sawLine = false;
  while (i + 4 <= body.length) {
    const hex = body.slice(i, i + 4);
    if (!/^[0-9a-f]{4}$/i.test(hex)) throw new Error('not a git ref advertisement');
    const len = parseInt(hex, 16);
    if (len === 0 || len === 1 || len === 2) { i += 4; continue; } // flush / delim / response-end
    if (len < 4 || i + len > body.length) throw new Error('truncated git ref advertisement');
    let line = body.slice(i + 4, i + len);
    i += len;
    sawLine = true;
    if (line.endsWith('\n')) line = line.slice(0, -1);
    if (line.startsWith('#')) continue;
    const nul = line.indexOf('\0');
    if (nul >= 0) line = line.slice(0, nul); // capabilities on the first ref
    const m = /^([0-9a-f]{40}|[0-9a-f]{64}) (refs\/tags\/(.+))$/.exec(line);
    if (!m) continue;
    const name = m[3]!;
    if (name.endsWith('^{}')) peeled.set(name.slice(0, -3), m[1]!);
    else tags.set(name, m[1]!);
  }
  if (!sawLine && body.trim() !== '') throw new Error('not a git ref advertisement');
  return [...tags.entries()]
    .map(([tag, sha]) => ({ tag, commit: peeled.get(tag) ?? sha }))
    .sort((a, b) => (a.tag < b.tag ? -1 : a.tag > b.tag ? 1 : 0));
}

/**
 * The versions SwiftPM would see in a list of tags: `Version(tag:)` readings ("v1.2" -> "1.2.0"), without
 * version-specific tags ("1.0.0@swift-5"). When several tags read as the same version, the one without "v" wins, as in
 * SwiftPM. Sorted ascending by `compare`, ties by spelling (deterministic).
 */
export function tagsToVersions(tags: readonly GitTagRef[], compare: (a: string, b: string) => number): { version: string; tag: string; commit: string }[] {
  const byVersion = new Map<string, { version: string; tag: string; commit: string }>();
  for (const t of tags) {
    if (t.tag.includes('@swift-')) continue;
    const version = swiftTagVersion(t.tag);
    if (!version) continue;
    const prev = byVersion.get(version);
    if (!prev || (/^[vV]/.test(prev.tag) && !/^[vV]/.test(t.tag))) byVersion.set(version, { version, tag: t.tag, commit: t.commit });
  }
  return [...byVersion.values()].sort((a, b) => compare(a.version, b.version) || (a.version < b.version ? -1 : a.version > b.version ? 1 : 0));
}

const isPrerelease = (v: string) => v.split('+', 1)[0]!.includes('-');
const MANIFEST_SWIFT = /^Package(@swift-[0-9.]+)?\.swift$/;

/**
 * SwiftPM adapter (ecosystem 'swift', OSV "SwiftURL"). Packages are named by repository identity
 * ("github.com/weichsel/ZIPFoundation"); see manifest.ts for what is read and README.md for the design.
 */
export class SwiftAdapter implements EcosystemAdapter {
  readonly key = 'swift' as const;
  constructor(private readonly opts: SwiftAdapterOptions) {}

  /**
   * - `Package.resolved` (v1..v3): every remote/registry pin, `direct: false` (a lock has no graph).
   * - `Package.swift` / `Package@swift-X.swift` (text only, never executed), optionally with its Package.resolved as
   *   `lockfile`: declared dependencies are direct; with the lock every pin is listed.
   * - `project.pbxproj` (Xcode project), optionally with the project's Package.resolved as `lockfile`.
   */
  parseManifest(manifestPath: string, content: string, lockfile?: { path: string; content: string }): ManifestDeclaration[] {
    const base = manifestPath.slice(manifestPath.lastIndexOf('/') + 1);
    if (base === 'Package.resolved') return parsePackageResolved(manifestPath, content);
    if (MANIFEST_SWIFT.test(base)) return parseSwiftPackage(manifestPath, readPackageSwift(content), lockfile);
    if (base === 'project.pbxproj') return parseSwiftPackage(manifestPath, readPbxprojPackages(content), lockfile);
    throw new Error(`swift: unsupported manifest ${base} (expected Package.resolved, Package.swift or project.pbxproj)`);
  }

  /**
   * Authoritative lockfile reading for reconcile (`ManifestAdapterLike.parseLockfile`): every pin of a Package.resolved
   * (package or Xcode project/workspace lock) on that lockfile's path, `direct` from the sibling declaring file read
   * through `files` (Package.swift, project.pbxproj, or the workspace's projects).
   */
  parseLockfile(lockfilePath: string, content: string, files?: SwiftSiblingFiles): SwiftDeclaration[] {
    return parseSwiftLockfileWithFiles(lockfilePath, content, files);
  }

  private refsUrl(identity: string): string {
    return this.opts.refsUrl ? this.opts.refsUrl(identity) : `https://${identity}.git/info/refs?service=git-upload-pack`;
  }

  /** Tags of the package's repository read as versions. */
  async listTags(packageName: string): Promise<{ version: string; tag: string; commit: string }[]> {
    const identity = swiftPackageIdentity(packageName);
    if (!isFetchableIdentity(identity)) {
      // Registry identities (scope.name) and anything that is not host/path: no public source to list from.
      this.opts.logger?.debug('swift: package has no fetchable repository identity', { package: identity.includes('/') ? 'invalid' : identity });
      return [];
    }
    const url = this.refsUrl(identity);
    const res = await this.opts.http.request({
      method: 'GET', url, headers: { 'user-agent': SWIFT_USER_AGENT, accept: 'application/x-git-upload-pack-advertisement' },
      timeoutMs: this.opts.timeoutMs ?? 30_000,
    });
    // GitHub answers 401 for a repository that does not exist (or is private) over smart HTTP.
    if (res.status === 401 || res.status === 403 || res.status === 404 || res.status === 410 || res.status === 451) {
      this.opts.logger?.debug('swift: repository not found or not public', { package: identity, status: res.status });
      return [];
    }
    if (res.status !== 200) throw new RegistryResponseError('swift', res.status, url);
    let tags: GitTagRef[];
    try {
      tags = parseGitRefAdvertisement(bodyText(res.body));
    } catch {
      this.opts.logger?.warn('swift: unreadable ref advertisement', { package: identity });
      return [];
    }
    return tagsToVersions(tags, (a, b) => this.opts.scheme.compare(a, b));
  }

  /**
   * Every tag that SwiftPM reads as a version, canonical spelling ("v1.2" -> "1.2.0"), ascending. Git has no
   * publication time or yanking, so neither is set. Unknown or private repository: [].
   */
  async listVersions(packageName: string): Promise<PackageVersion[]> {
    return (await this.listTags(packageName)).map((t) => ({ version: t.version }));
  }

  /** GitHub release notes for github.com packages (best effort, "" otherwise or on any error). */
  async releaseNotes(packageName: string, from: string, to: string): Promise<string> {
    const identity = swiftPackageIdentity(packageName);
    const m = /^github\.com\/([A-Za-z0-9_.-]+)\/([A-Za-z0-9_.-]+)$/i.exec(identity);
    if (!m) return '';
    try {
      return await fetchGitHubReleaseNotes(this.opts.http, this.opts.scheme, this.opts.logger ?? NOOP_LOGGER, {
        repo: { owner: m[1]!, repo: m[2]! }, packageName: m[2]!, from, to,
      }, this.opts.github);
    } catch {
      return '';
    }
  }

  /**
   * Shared selection (selectMinimalSafeUpgrade) over the repository's version tags: lowest version above current that
   * the advisory does not affect, preferring one inside the SwiftPM requirement and free of `otherAdvisories`.
   * Advisory names compare as normalised identities (case, scheme, `.git`, OSV aliases). A branch/commit pin
   * (current = git revision) has no version to upgrade from: null.
   */
  async minimalSafeUpgrade(input: MinimalSafeUpgradeInput): Promise<FixCandidate | null> {
    if (isGitRevision(input.currentVersion) || !this.opts.scheme.isValid(input.currentVersion)) return null;
    const versions = await this.listVersions(input.packageName);
    return selectMinimalSafeUpgrade({ ecosystem: 'swift', scheme: this.opts.scheme, isPrerelease, samePackage: sameSwiftPackage }, versions, input);
  }
}

const NOOP_LOGGER: Logger = {
  debug: () => undefined, info: () => undefined, warn: () => undefined, error: () => undefined,
  child: () => NOOP_LOGGER,
};
