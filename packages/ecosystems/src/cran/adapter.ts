import type {
  EcosystemAdapter, FixCandidate, HttpClient, Logger, ManifestDeclaration, PackageVersion, VersionScheme,
} from '@cvecatcher/contracts';
import type { LockfileDeclaration, ManifestFiles } from '../npm/lockfiles.js';
import { bodyText, RegistryResponseError, selectMinimalSafeUpgrade, type MinimalSafeUpgradeInput } from '../maven/upgrade.js';
import {
  parseDescription, parsePackratLock, parseRenvLock, parseRenvLockfile, R_PACKAGE_NAME,
} from './manifest.js';

/**
 * crandb (r-hub's CouchDB mirror of every CRAN DESCRIPTION, current and archived): GET {base}/{package}/all.
 * Public, no token. Unknown packages answer 404.
 */
export const CRANDB_URL = 'https://crandb.r-pkg.org';
/** A generic User-Agent, with no user or tenant data. */
export const CRAN_USER_AGENT = 'cvecatcher-registry-client (CRAN metadata)';

export interface CranAdapterOptions {
  http: HttpClient;
  /** The CRAN VersionScheme (CranVersionScheme from @cvecatcher/matching). */
  scheme: VersionScheme;
  logger?: Logger;
  /** crandb-compatible base URL (a mirror). */
  crandbUrl?: string;
  /**
   * Default R version of the project (renv.lock `R.Version`). Fix candidates whose `Depends: R (>= x)` this R
   * version does not meet are skipped. Per call it can be overridden with `rVersion` on minimalSafeUpgrade's input.
   */
  rVersion?: string;
  timeoutMs?: number;
}

/** One CRAN release with the metadata the adapter uses. */
export interface CranRelease {
  version: string;
  publishedAt?: string;
  /** `Depends: R (...)` requirement of that release, e.g. ">= 4.1". */
  rRequirement?: string;
}

/** The subset of a crandb `/{package}/all` document the adapter reads. */
export interface CrandbPackageDoc {
  name?: string;
  latest?: string;
  archived?: boolean;
  timeline?: Record<string, string>;
  versions?: Record<string, { Version?: string; Depends?: Record<string, string> | string; 'Date/Publication'?: string }>;
}

const isRecord = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v);
const cmpStr = (a: string, b: string) => (a < b ? -1 : a > b ? 1 : 0);

/** R requirement from a crandb `Depends` (an object {pkg: "req"} in crandb, or the raw DESCRIPTION string). */
function rRequirementOf(depends: unknown): string | undefined {
  if (isRecord(depends)) {
    const r = depends.R;
    return typeof r === 'string' && r.trim() !== '*' ? r.trim() : undefined;
  }
  if (typeof depends === 'string') {
    const m = /(?:^|,)\s*R\s*\(\s*([^)]*?)\s*\)/.exec(depends);
    return m?.[1]?.replace(/^(>=|<=|==|!=|>|<)\s*/, '$1 ');
  }
  return undefined;
}

/**
 * Parses a crandb document into releases, sorted by the scheme (versions the scheme cannot read go last, by
 * spelling). Deterministic for identical input.
 */
export function parseCrandbDoc(doc: unknown, scheme: VersionScheme): CranRelease[] {
  if (!isRecord(doc)) return [];
  const d = doc as CrandbPackageDoc;
  const timeline = isRecord(d.timeline) ? d.timeline : {};
  const versions = isRecord(d.versions) ? d.versions : {};
  const names = new Set<string>([...Object.keys(versions), ...Object.keys(timeline)]);
  const out: CranRelease[] = [];
  for (const v of names) {
    const r: CranRelease = { version: v };
    const t = timeline[v];
    if (typeof t === 'string') r.publishedAt = t;
    const meta = versions[v];
    const req = isRecord(meta) ? rRequirementOf(meta.Depends) : undefined;
    if (req) r.rRequirement = req;
    out.push(r);
  }
  const valid = out.filter((r) => scheme.isValid(r.version)).sort((a, b) => scheme.compare(a.version, b.version) || cmpStr(a.version, b.version));
  const invalid = out.filter((r) => !scheme.isValid(r.version)).sort((a, b) => cmpStr(a.version, b.version));
  return [...valid, ...invalid];
}

/** URL path segment of a package; throws on names that are not R package names (no path traversal). */
export function cranPackagePath(name: string): string {
  if (!R_PACKAGE_NAME.test(name)) throw new Error(`cran: invalid package name ${JSON.stringify(name)}`);
  return name;
}

export class CranAdapter implements EcosystemAdapter {
  readonly key = 'cran' as const;
  private readonly base: string;
  constructor(private readonly opts: CranAdapterOptions) {
    this.base = (opts.crandbUrl ?? CRANDB_URL).replace(/\/+$/, '');
  }

  /** WP-31 lockfile view: file names parseLockfile understands. */
  readonly lockfileNames: ReadonlySet<string> = new Set(['renv.lock']);

  /**
   * renv.lock: CRAN entries (exact), directness from the lock graph. DESCRIPTION: direct requirements, `resolved`
   * from `lockfile` (renv.lock or packrat.lock). packrat/packrat.lock: CRAN entries (legacy). See manifest.ts.
   */
  parseManifest(manifestPath: string, content: string, lockfile?: { path: string; content: string }): ManifestDeclaration[] {
    const base = manifestPath.slice(manifestPath.lastIndexOf('/') + 1);
    if (base === 'renv.lock') return parseRenvLock(manifestPath, content);
    if (base === 'DESCRIPTION') return parseDescription(manifestPath, content, lockfile);
    if (base === 'packrat.lock') return parsePackratLock(manifestPath, content);
    throw new Error(`cran: unsupported manifest ${base} (expected renv.lock, DESCRIPTION or packrat/packrat.lock)`);
  }

  /**
   * renv.lock as an authoritative lockfile: the sibling DESCRIPTION (through `files`) decides directness and scope
   * and drops the project's own entry; GitHub & co. entries are kept with `nonRegistry` (inventory: unresolved).
   */
  parseLockfile(lockfilePath: string, content: string, files?: ManifestFiles): LockfileDeclaration[] {
    return parseRenvLockfile(lockfilePath, content, files);
  }

  /** Every CRAN release (current and archived) with publication time and R requirement. Unknown package: []. */
  async releases(packageName: string): Promise<CranRelease[]> {
    const url = `${this.base}/${encodeURIComponent(cranPackagePath(packageName))}/all`;
    const res = await this.opts.http.request({
      method: 'GET', url, headers: { 'user-agent': CRAN_USER_AGENT, accept: 'application/json' }, timeoutMs: this.opts.timeoutMs ?? 30_000,
    });
    if (res.status === 404 || res.status === 410) {
      this.opts.logger?.debug('cran: package not found', { package: packageName });
      return [];
    }
    if (res.status !== 200) throw new RegistryResponseError('cran', res.status, url);
    let doc: unknown;
    try {
      doc = JSON.parse(bodyText(res.body));
    } catch {
      throw new RegistryResponseError('cran', res.status, url);
    }
    return parseCrandbDoc(doc, this.opts.scheme);
  }

  /** All published versions in R order. CRAN has no yanking: archived versions stay installable. */
  async listVersions(packageName: string): Promise<PackageVersion[]> {
    return (await this.releases(packageName)).map((r) => (r.publishedAt ? { version: r.version, publishedAt: r.publishedAt } : { version: r.version }));
  }

  /** crandb carries no NEWS; returns "" (allowed by the contract). */
  async releaseNotes(_packageName: string, _from: string, _to: string): Promise<string> {
    return '';
  }

  /**
   * Shared selection (selectMinimalSafeUpgrade): the lowest version above current that the advisory does not
   * affect, preferring one inside the DESCRIPTION requirement and free of `otherAdvisories`. When the project's
   * R version is known (`rVersion` on the input, else the adapter option), releases that need a newer R are not
   * candidates: renv could not install them. Returns null when no installable fixed version exists.
   */
  async minimalSafeUpgrade(input: MinimalSafeUpgradeInput & { rVersion?: string }): Promise<FixCandidate | null> {
    const releases = await this.releases(input.packageName);
    const rVersion = input.rVersion ?? this.opts.rVersion;
    const installable = (r: CranRelease) => {
      if (!rVersion || !r.rRequirement) return true;
      try {
        return this.opts.scheme.satisfies(rVersion, r.rRequirement);
      } catch {
        return true; // an unreadable requirement does not hide a fix
      }
    };
    const versions: PackageVersion[] = releases.filter(installable).map((r) => ({ version: r.version }));
    if (versions.length < releases.length) {
      this.opts.logger?.debug('cran: releases skipped, they need a newer R', { package: input.packageName, skipped: releases.length - versions.length });
    }
    return selectMinimalSafeUpgrade({ ecosystem: 'cran', scheme: this.opts.scheme }, versions, input);
  }
}
