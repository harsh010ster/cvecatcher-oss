import type {
  EcosystemAdapter, FixCandidate, HttpClient, Logger, ManifestDeclaration, PackageVersion, VersionScheme,
} from '@cvecatcher/contracts';
import { bodyText, RegistryResponseError, selectMinimalSafeUpgrade, type MinimalSafeUpgradeInput } from '../maven/upgrade.js';
import { cargoLockCoverageGaps, parseCargoLock, parseCargoToml } from './manifest.js';

/** crates.io sparse index (RFC 2789). Public, no token. */
export const CRATES_IO_SPARSE_INDEX = 'https://index.crates.io';
/** crates.io asks automated clients for a User-Agent; a generic one, with no user or tenant data. */
export const CARGO_USER_AGENT = 'cvecatcher-registry-client (crates.io sparse index)';

export interface CargoAdapterOptions {
  http: HttpClient;
  /** The cargo VersionScheme (CargoVersionScheme from @cvecatcher/matching). */
  scheme: VersionScheme;
  logger?: Logger;
  /** Sparse index base URL (a mirror, or an alternative registry's sparse index). */
  indexUrl?: string;
  timeoutMs?: number;
}

/**
 * Index path of a crate: lower-cased name; "1/a", "2/ab", "3/a/abc", "ab/cd/abcd…".
 * (https://doc.rust-lang.org/cargo/reference/registry-index.html#index-files)
 */
export function crateIndexPath(name: string): string {
  const n = name.toLowerCase();
  if (!/^[a-z][a-z0-9_-]*$/.test(n)) throw new Error(`cargo: invalid crate name ${JSON.stringify(name)}`);
  if (n.length === 1) return `1/${n}`;
  if (n.length === 2) return `2/${n}`;
  if (n.length === 3) return `3/${n[0]}/${n}`;
  return `${n.slice(0, 2)}/${n.slice(2, 4)}/${n}`;
}

/** One line of an index file (only the fields we read). */
export interface CrateIndexEntry {
  name: string;
  vers: string;
  yanked?: boolean;
  /** Publication time, present on entries published since 2025 (index format v2 + `pubtime`). */
  pubtime?: string;
}

/** Parses an index file (JSON lines). Malformed lines are skipped; versions keep index (publication) order. */
export function parseCrateIndex(text: string): PackageVersion[] {
  const seen = new Set<string>();
  const out: PackageVersion[] = [];
  for (const line of text.split('\n')) {
    if (!line.trim()) continue;
    let e: Partial<CrateIndexEntry>;
    try {
      e = JSON.parse(line) as Partial<CrateIndexEntry>;
    } catch {
      continue;
    }
    if (typeof e.vers !== 'string' || seen.has(e.vers)) continue;
    seen.add(e.vers);
    const pv: PackageVersion = { version: e.vers };
    if (typeof e.pubtime === 'string') pv.publishedAt = e.pubtime;
    if (e.yanked === true) pv.yanked = true;
    out.push(pv);
  }
  return out;
}

const isPrerelease = (v: string) => v.split('+', 1)[0]!.includes('-');
/** crates.io names are unique case-insensitively; OSV and Cargo.lock use the published spelling. */
const sameCrate = (a: string, b: string) => a.toLowerCase() === b.toLowerCase();

export class CargoAdapter implements EcosystemAdapter {
  readonly key = 'cargo' as const;
  private readonly index: string;
  constructor(private readonly opts: CargoAdapterOptions) {
    this.index = (opts.indexUrl ?? CRATES_IO_SPARSE_INDEX).replace(/\/+$/, '');
  }

  /**
   * Cargo.lock (exact crates.io packages, `direct` = dependency of a workspace member) or Cargo.toml (declared
   * requirements; `lockfile` = the workspace Cargo.lock fills `resolved`). See manifest.ts.
   */
  parseManifest(manifestPath: string, content: string, lockfile?: { path: string; content: string }): ManifestDeclaration[] {
    const base = manifestPath.slice(manifestPath.lastIndexOf('/') + 1);
    if (base === 'Cargo.lock') return parseCargoLock(manifestPath, content);
    if (base === 'Cargo.toml') return parseCargoToml(manifestPath, content, lockfile, { scheme: this.opts.scheme });
    throw new Error(`cargo: unsupported manifest ${base} (expected Cargo.toml or Cargo.lock)`);
  }

  /** Git and alternative-registry crates in a Cargo.lock: never matched, so named as coverage gaps. */
  coverageGaps(manifestPath: string, content: string): string[] {
    return manifestPath.slice(manifestPath.lastIndexOf('/') + 1) === 'Cargo.lock' ? cargoLockCoverageGaps(manifestPath, content) : [];
  }

  /** All published versions from the sparse index, yanked ones flagged. Unknown crate: []. */
  async listVersions(crate: string): Promise<PackageVersion[]> {
    const url = `${this.index}/${crateIndexPath(crate)}`;
    const res = await this.opts.http.request({
      method: 'GET', url, headers: { 'user-agent': CARGO_USER_AGENT }, timeoutMs: this.opts.timeoutMs ?? 30_000,
    });
    if (res.status === 404 || res.status === 410 || res.status === 451) {
      this.opts.logger?.debug('cargo: crate not found in index', { crate });
      return [];
    }
    if (res.status !== 200) throw new RegistryResponseError('cargo', res.status, url);
    return parseCrateIndex(bodyText(res.body));
  }

  /** The index carries no changelogs; returns "" (allowed by the contract). */
  async releaseNotes(_crate: string, _from: string, _to: string): Promise<string> {
    return '';
  }

  /**
   * Shared selection (selectMinimalSafeUpgrade): lowest non-yanked version above current that the advisory does not
   * affect, preferring one inside the Cargo requirement and free of `otherAdvisories`. Pre-releases are proposed only
   * when current is a pre-release or no stable fix exists. Returns null when no fixed version is published (e.g.
   * RustSec `unmaintained` advisories, whose remedy is replacing the crate).
   */
  async minimalSafeUpgrade(input: MinimalSafeUpgradeInput): Promise<FixCandidate | null> {
    const versions = await this.listVersions(input.packageName);
    return selectMinimalSafeUpgrade({ ecosystem: 'cargo', scheme: this.opts.scheme, isPrerelease, samePackage: sameCrate }, versions, input);
  }
}
