/**
 * Minimal NuGet V3 client (nuget.org by default) over the injected HttpClient:
 *  - registration index (RegistrationsBaseUrl/3.6.0, `registration5-gz-semver2`, SemVer 2 versions included):
 *    every version with `listed`, `published`, `deprecation` and its dependency groups. Pages that are not inlined
 *    (packages with many versions) are fetched by their @id.
 *  - flat container (PackageBaseAddress/3.0.0): the .nuspec of one version (release notes, repository URL).
 * Ids and versions in URLs are lower-cased, as the protocol requires. Never logs headers (private feeds put API
 * keys there). Responses are cached per instance.
 */
import type { HttpClient, Logger } from '@cvecatcher/contracts';
import { getJson, isRecord, noopLogger } from '../npm/http.js';
import { normalizeNuGetId } from './manifest.js';

export const NUGET_REGISTRATION = 'https://api.nuget.org/v3/registration5-gz-semver2';
export const NUGET_FLAT_CONTAINER = 'https://api.nuget.org/v3-flatcontainer';

export interface NuGetDependencyGroup {
  /** As published, e.g. ".NETStandard2.0", "net8.0", "" (any framework). */
  targetFramework: string;
  dependencies: { id: string; range: string }[];
}

export interface NuGetCatalogEntry {
  version: string;
  listed: boolean;
  published?: string;
  deprecated: boolean;
  dependencyGroups: NuGetDependencyGroup[];
  projectUrl?: string;
}

export interface NuGetRegistryOptions {
  registrationUrl?: string;
  flatContainerUrl?: string;
  /** Extra headers (e.g. a private feed's API key). Never logged. */
  headers?: Record<string, string>;
  timeoutMs?: number;
  logger?: Logger;
}

interface RegistrationLeaf { catalogEntry?: unknown }
interface RegistrationPage { '@id'?: string; items?: RegistrationLeaf[] }
interface RegistrationIndex { items?: RegistrationPage[] }

/** nuget.org marks unlisted packages with this publish date. */
const UNLISTED_DATE = /^1900-01-01/;

function str(v: unknown): string | undefined {
  return typeof v === 'string' && v.trim() !== '' ? v.trim() : undefined;
}

export function toCatalogEntry(raw: unknown): NuGetCatalogEntry | null {
  if (!isRecord(raw)) return null;
  const version = str(raw.version);
  if (!version) return null;
  const published = str(raw.published);
  const groups: NuGetDependencyGroup[] = [];
  for (const g of Array.isArray(raw.dependencyGroups) ? raw.dependencyGroups : []) {
    if (!isRecord(g)) continue;
    const deps = (Array.isArray(g.dependencies) ? g.dependencies : [])
      .filter(isRecord)
      .map((d) => ({ id: str(d.id) ?? '', range: str(d.range) ?? '' }))
      .filter((d) => d.id);
    groups.push({ targetFramework: str(g.targetFramework) ?? '', dependencies: deps });
  }
  const e: NuGetCatalogEntry = {
    // Registration versions can carry +metadata; the version identity is without it.
    version: version.replace(/\+.*$/, ''),
    listed: raw.listed !== false && !(published && UNLISTED_DATE.test(published)),
    deprecated: isRecord(raw.deprecation),
    dependencyGroups: groups,
  };
  if (published && !UNLISTED_DATE.test(published)) e.published = published;
  const projectUrl = str(raw.projectUrl);
  if (projectUrl) e.projectUrl = projectUrl;
  return e;
}

export class NuGetRegistry {
  private readonly registrationUrl: string;
  private readonly flatUrl: string;
  private readonly logger: Logger;
  private readonly cache = new Map<string, Promise<NuGetCatalogEntry[] | null>>();

  constructor(private readonly http: HttpClient, private readonly opts: NuGetRegistryOptions = {}) {
    this.registrationUrl = (opts.registrationUrl ?? NUGET_REGISTRATION).replace(/\/+$/, '');
    this.flatUrl = (opts.flatContainerUrl ?? NUGET_FLAT_CONTAINER).replace(/\/+$/, '');
    this.logger = (opts.logger ?? noopLogger).child({ component: 'ecosystems.nuget' });
  }

  private get<T>(url: string): Promise<T | null> {
    return getJson<T>(this.http, url, { registry: 'nuget', headers: this.opts.headers, timeoutMs: this.opts.timeoutMs });
  }

  /** All versions of a package (null when the id does not exist). Cached. */
  entries(id: string): Promise<NuGetCatalogEntry[] | null> {
    const key = normalizeNuGetId(id);
    let p = this.cache.get(key);
    if (!p) {
      p = this.load(key);
      this.cache.set(key, p);
      p.catch(() => this.cache.delete(key));
    }
    return p;
  }

  private async load(key: string): Promise<NuGetCatalogEntry[] | null> {
    const index = await this.get<RegistrationIndex>(`${this.registrationUrl}/${encodeURIComponent(key)}/index.json`);
    if (!index) return null;
    const out: NuGetCatalogEntry[] = [];
    for (const page of Array.isArray(index.items) ? index.items : []) {
      let leaves = page.items;
      if (!Array.isArray(leaves)) {
        const url = str(page['@id']);
        if (!url) continue;
        const fetched = await this.get<RegistrationPage>(url);
        leaves = fetched?.items;
        if (!Array.isArray(leaves)) {
          this.logger.warn('nuget registration page without items', { package: key });
          continue;
        }
      }
      for (const leaf of leaves) {
        const e = toCatalogEntry(isRecord(leaf) ? leaf.catalogEntry : undefined);
        if (e) out.push(e);
      }
    }
    return out;
  }

  /** The .nuspec XML of one version, or null. */
  async nuspec(id: string, version: string): Promise<string | null> {
    const k = normalizeNuGetId(id), v = version.toLowerCase();
    const res = await this.http.request({
      method: 'GET', url: `${this.flatUrl}/${encodeURIComponent(k)}/${encodeURIComponent(v)}/${encodeURIComponent(k)}.nuspec`,
      headers: { accept: 'application/xml', ...this.opts.headers }, timeoutMs: this.opts.timeoutMs ?? 30_000,
    });
    if (res.status !== 200) return null;
    return new TextDecoder().decode(res.body);
  }
}
