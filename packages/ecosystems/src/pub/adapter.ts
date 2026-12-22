import type {
  EcosystemAdapter, FixCandidate, HttpClient, Logger, ManifestDeclaration, PackageVersion, VersionScheme,
} from '@cvecatcher/contracts';
import { bodyText, RegistryResponseError, selectMinimalSafeUpgrade, type MinimalSafeUpgradeInput } from '../maven/upgrade.js';
import {
  parsePubspecLock, parsePubspecLockAll, parsePubspecYaml, PUB_DEV_HOSTS, type PubDeclaration,
} from './manifest.js';

/** pub.dev, the public Dart/Flutter registry (hosted pub repository spec v2). Public, no token. */
export const PUB_DEV_URL = 'https://pub.dev';
/** A generic User-Agent, with no user or tenant data. */
export const PUB_USER_AGENT = 'cvecatcher-registry-client (pub hosted repository v2)';
/** The media type of the hosted pub repository API v2. */
export const PUB_API_ACCEPT = 'application/vnd.pub.v2+json';

export interface PubAdapterOptions {
  http: HttpClient;
  /** The pub VersionScheme (PubVersionScheme from @cvecatcher/matching). */
  scheme: VersionScheme;
  logger?: Logger;
  /** Hosted repository base URL (a pub.dev mirror or a private pub server). Default https://pub.dev. */
  hostedUrl?: string;
  /** Hosts that serve pub.dev's packages, for manifest parsing (default PUB_DEV_HOSTS). */
  publicHosts?: readonly string[];
  timeoutMs?: number;
}

/** Dart package names: lowercase letters, digits and underscores, not starting with a digit (validated: no path tricks). */
const PACKAGE_NAME = /^[a-zA-Z_][a-zA-Z0-9_]*$/;

/** `GET <hosted>/api/packages/<name>` response (only the fields we read). */
export interface PubPackageListing {
  name?: string;
  versions?: { version?: unknown; retracted?: unknown; published?: unknown }[];
}

/**
 * Versions of a package listing, in listing (publication) order, deduplicated. Retracted versions are flagged
 * `yanked` (pub's equivalent: the solver avoids them unless already locked).
 */
export function parsePubListing(json: unknown): PackageVersion[] {
  const versions = typeof json === 'object' && json !== null ? (json as PubPackageListing).versions : undefined;
  if (!Array.isArray(versions)) return [];
  const seen = new Set<string>();
  const out: PackageVersion[] = [];
  for (const v of versions) {
    if (typeof v !== 'object' || v === null || typeof v.version !== 'string' || seen.has(v.version)) continue;
    seen.add(v.version);
    const pv: PackageVersion = { version: v.version };
    if (typeof v.published === 'string') pv.publishedAt = v.published;
    if (v.retracted === true) pv.yanked = true;
    out.push(pv);
  }
  return out;
}

const isPrerelease = (v: string) => v.split('+', 1)[0]!.includes('-');

export class PubAdapter implements EcosystemAdapter {
  readonly key = 'pub' as const;
  /** Lockfile names parseLockfile understands (matched on the basename). */
  readonly lockfileNames: ReadonlySet<string> = new Set(['pubspec.lock']);
  private readonly hosted: string;
  constructor(private readonly opts: PubAdapterOptions) {
    this.hosted = (opts.hostedUrl ?? PUB_DEV_URL).replace(/\/+$/, '');
  }

  /**
   * pubspec.lock (pub.dev packages exact; git/path/sdk/private ones without `resolved`) or pubspec.yaml (declared
   * constraints; `lockfile` = the pubspec.lock fills `resolved`). See manifest.ts.
   */
  parseManifest(manifestPath: string, content: string, lockfile?: { path: string; content: string }): ManifestDeclaration[] {
    const base = manifestPath.slice(manifestPath.lastIndexOf('/') + 1);
    const o = { publicHosts: this.opts.publicHosts ?? PUB_DEV_HOSTS };
    if (base === 'pubspec.lock') return parsePubspecLock(manifestPath, content, o);
    if (base === 'pubspec.yaml') return parsePubspecYaml(manifestPath, content, lockfile, o);
    throw new Error(`pub: unsupported manifest ${base} (expected pubspec.yaml or pubspec.lock)`);
  }

  /**
   * Authoritative lockfile mode for inventory reconcile: every package of a pubspec.lock with `resolved`, direct flag
   * and scope; non-pub.dev packages flagged `nonRegistry` (reconcile marks them unresolved, so they are never matched).
   */
  parseLockfile(lockfilePath: string, content: string): PubDeclaration[] {
    return parsePubspecLockAll(lockfilePath, content, { publicHosts: this.opts.publicHosts ?? PUB_DEV_HOSTS });
  }

  /** All published versions, retracted ones flagged `yanked`. Unknown package: []. */
  async listVersions(name: string): Promise<PackageVersion[]> {
    if (!PACKAGE_NAME.test(name)) throw new Error(`pub: invalid package name ${JSON.stringify(name)}`);
    const url = `${this.hosted}/api/packages/${name}`;
    const res = await this.opts.http.request({
      method: 'GET', url, headers: { accept: PUB_API_ACCEPT, 'user-agent': PUB_USER_AGENT }, timeoutMs: this.opts.timeoutMs ?? 30_000,
    });
    if (res.status === 404 || res.status === 410) {
      this.opts.logger?.debug('pub: package not found', { package: name });
      return [];
    }
    if (res.status !== 200) throw new RegistryResponseError('pub', res.status, url);
    let json: unknown;
    try {
      json = JSON.parse(bodyText(res.body));
    } catch {
      throw new RegistryResponseError('pub', res.status, url);
    }
    return parsePubListing(json);
  }

  /** The listing carries no changelogs; returns "" (allowed by the contract). */
  async releaseNotes(_name: string, _from: string, _to: string): Promise<string> {
    return '';
  }

  /**
   * Shared selection (selectMinimalSafeUpgrade): lowest non-retracted version above current that the advisory does
   * not affect, preferring one inside the pubspec constraint and free of `otherAdvisories`. Pre-releases are proposed
   * only when current is a pre-release or no stable fix exists. Ordering is pub's, so "0.3.5+1" is above "0.3.5".
   */
  async minimalSafeUpgrade(input: MinimalSafeUpgradeInput): Promise<FixCandidate | null> {
    const versions = await this.listVersions(input.packageName);
    return selectMinimalSafeUpgrade({ ecosystem: 'pub', scheme: this.opts.scheme, isPrerelease }, versions, input);
  }
}
