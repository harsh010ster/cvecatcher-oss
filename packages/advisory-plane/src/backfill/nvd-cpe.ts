/**
 * WP-130 source: NVD CPE matching for the CLI as well as the worker.
 *
 * Before, only the worker could match CPE-identified components (vendored C/C++: dogfood D8 nodejs, 0/17 through the
 * CLI): it ingests NVD incrementally by date, which a one-off CLI scan cannot afford. This importer asks NVD only for
 * the products an SBOM has (`GET /cves/2.0?virtualMatchString=cpe:2.3:a:<vendor>:<product>`), maps the CVEs with the
 * regular NVD mapper and upserts them, so `collectCandidateAdvisories` (cpe queries) and `DefaultMatcher` find them.
 *
 * WP-85 pattern: each product's answer is cached as `<cacheDir>/nvd-cpe/<vendor>__<product>.json` with `fetchedAt`;
 * older than `maxAgeMs` (or `refresh`) is re-fetched, a failed re-fetch keeps the cached answer marked stale, `offline`
 * never fetches, and a product with neither is a named gap (`advisory-source-unavailable`), never a silent "no CVEs".
 * Privacy: only public vendor/product names of identified libraries leave the machine (the same names the OSV queries
 * of the vendored reader send); never versions, paths or repository names.
 */
import { mkdir, readFile, rename, writeFile } from 'node:fs/promises';
import { dirname, join } from 'node:path';
import type { AdvisoryStore, Asset, CoverageGap, HttpClient, Logger } from '@cvecatcher/contracts';
import { NVD_CVE_API_URL, NVD_MAX_PAGE_SIZE, NvdHttpError } from '../feeds/nvd/feed.js';
import { mapNvdCve } from '../feeds/nvd/mapping.js';
import type { NvdCve, NvdCveResponse } from '../feeds/nvd/types.js';
import { noopLogger } from '../feeds/osv/common.js';
import { cpeVendorProduct } from '../store/cpe.js';
import { describeError } from './errors.js';
import type { DumpFreshness } from './osv-bulk.js';

export interface NvdCpeProduct {
  vendor: string;
  product: string;
}

export interface NvdCpeImportOptions {
  store: Pick<AdvisoryStore, 'upsert'>;
  /** Products to check (`nvdCpeProductsFor(components)`). */
  products: readonly NvdCpeProduct[];
  http?: HttpClient;
  /** Optional NVD API key (`apiKey` header, raises the rate limit). Never logged. */
  apiKey?: string;
  baseUrl?: string;
  /** Cache directory (the CLI's advisory cache). Without it nothing is cached and every run fetches. */
  cacheDir?: string;
  /** Re-fetch a cached answer older than this. Omitted: a cached answer is used whatever its age. */
  maxAgeMs?: number;
  refresh?: boolean;
  /** Never fetch: cached answers only (stale past maxAgeMs); a missing one is a failure. */
  offline?: boolean;
  /** resultsPerPage (1..2000). Default 2000. */
  pageSize?: number;
  /** Delay between requests. Default 6000 ms without a key, 600 ms with one (NVD's published limits). */
  delayMs?: number;
  sleep?: (ms: number) => Promise<void>;
  now?: () => Date;
  timeoutMs?: number;
  logger?: Logger;
}

export interface NvdCpeProductResult extends NvdCpeProduct {
  /** CVEs NVD lists for the product (rejected ones included: the store's merge handles withdrawal). */
  cves: number;
  freshness: DumpFreshness;
}

export interface NvdCpeImportResult {
  products: NvdCpeProductResult[];
  /** Products that could not be checked, sorted. */
  failed: (NvdCpeProduct & { errorClass: string })[];
  /** One `advisory-source-unavailable` gap when anything failed; empty otherwise. */
  gaps: CoverageGap[];
  upserted: number;
}

interface CacheFile {
  fetchedAt: string;
  vulnerabilities: NvdCve[];
}

const cmp = (a: string, b: string) => (a < b ? -1 : a > b ? 1 : 0);

/** The (vendor, product) pairs of CPE-identified components, sorted and de-duplicated. */
export function nvdCpeProductsFor(components: readonly Pick<Asset, 'cpe'>[]): NvdCpeProduct[] {
  const out = new Map<string, NvdCpeProduct>();
  for (const c of components) {
    const vp = c.cpe ? cpeVendorProduct(c.cpe) : null;
    if (vp) out.set(`${vp.vendor}:${vp.product}`, vp);
  }
  return [...out.entries()].sort(([a], [b]) => cmp(a, b)).map(([, v]) => v);
}

const fileSafe = (s: string) => s.replace(/[^A-Za-z0-9._-]/g, (ch) => `%${ch.charCodeAt(0).toString(16).padStart(2, '0')}`);

/** Imports NVD's CVEs for each product into the store. Never throws for a product: failures become `failed` + a gap. */
export async function importNvdByCpe(opts: NvdCpeImportOptions): Promise<NvdCpeImportResult> {
  const logger = (opts.logger ?? noopLogger).child({ component: 'nvd-cpe' });
  const now = opts.now ?? (() => new Date());
  const sleep = opts.sleep ?? ((ms: number) => new Promise<void>((r) => setTimeout(r, ms)));
  const delayMs = opts.delayMs ?? (opts.apiKey ? 600 : 6000);
  const pageSize = Math.min(NVD_MAX_PAGE_SIZE, Math.max(1, Math.floor(opts.pageSize ?? NVD_MAX_PAGE_SIZE)));
  const base = opts.baseUrl ?? NVD_CVE_API_URL;
  let requests = 0;

  const fetchAll = async (p: NvdCpeProduct): Promise<NvdCve[]> => {
    if (!opts.http) throw new Error('importNvdByCpe: no HttpClient');
    const out: NvdCve[] = [];
    for (let start = 0; ; ) {
      if (requests++ > 0 && delayMs > 0) await sleep(delayMs);
      const params = new URLSearchParams({ virtualMatchString: `cpe:2.3:a:${p.vendor}:${p.product}`, resultsPerPage: String(pageSize), startIndex: String(start) });
      const url = `${base}?${params.toString()}`;
      const headers: Record<string, string> = { accept: 'application/json' };
      if (opts.apiKey) headers.apiKey = opts.apiKey;
      const res = await opts.http.request({ method: 'GET', url, headers, timeoutMs: opts.timeoutMs ?? 60_000 });
      if (res.status < 200 || res.status >= 300) throw new NvdHttpError(res.status, url);
      const body = JSON.parse(new TextDecoder().decode(res.body)) as NvdCveResponse;
      if (!body || !Array.isArray(body.vulnerabilities) || typeof body.totalResults !== 'number') throw new SyntaxError('unexpected NVD response');
      out.push(...body.vulnerabilities.map((v) => v.cve));
      start += body.vulnerabilities.length;
      if (start >= body.totalResults || body.vulnerabilities.length === 0) return out;
    }
  };

  const result: NvdCpeImportResult = { products: [], failed: [], gaps: [], upserted: 0 };
  for (const p of [...opts.products].sort((a, b) => cmp(`${a.vendor}:${a.product}`, `${b.vendor}:${b.product}`))) {
    const path = opts.cacheDir ? join(opts.cacheDir, 'nvd-cpe', `${fileSafe(p.vendor)}__${fileSafe(p.product)}.json`) : null;
    let cached: CacheFile | null = null;
    if (path) {
      try { cached = JSON.parse(await readFile(path, 'utf8')) as CacheFile; } catch { cached = null; }
    }
    const ageMs = cached ? now().getTime() - Date.parse(cached.fetchedAt) : null;
    const wantFetch = !opts.offline && (!cached || opts.refresh === true || (opts.maxAgeMs !== undefined && ageMs !== null && ageMs > opts.maxAgeMs));
    let cves: NvdCve[] | null = cached?.vulnerabilities ?? null;
    let freshness: DumpFreshness | null = cached
      ? { fetchedAt: cached.fetchedAt, ageHours: Math.round((ageMs! / 3_600_000) * 10) / 10, stale: opts.maxAgeMs !== undefined && ageMs! > opts.maxAgeMs, origin: 'cached' }
      : null;
    if (wantFetch) {
      try {
        cves = await fetchAll(p);
        const fetchedAt = now().toISOString();
        freshness = { fetchedAt, ageHours: 0, stale: false, origin: cached ? 'refreshed' : 'downloaded' };
        if (path) {
          await mkdir(dirname(path), { recursive: true });
          const tmp = `${path}.tmp`;
          await writeFile(tmp, JSON.stringify({ fetchedAt, vulnerabilities: cves } satisfies CacheFile));
          await rename(tmp, path);
        }
      } catch (err) {
        const errorClass = describeError(err);
        logger.warn('nvd cpe lookup failed', { vendor: p.vendor, product: p.product, errorClass, cached: cached !== null });
        if (freshness) freshness = { ...freshness, stale: true, refreshError: errorClass };
        else { result.failed.push({ ...p, errorClass }); continue; }
      }
    }
    if (cves === null || freshness === null) {
      result.failed.push({ ...p, errorClass: 'offline, not cached' });
      continue;
    }
    const advisories = cves.map(mapNvdCve);
    if (advisories.length) {
      const r = await opts.store.upsert(advisories);
      result.upserted += r.inserted + r.updated;
    }
    result.products.push({ ...p, cves: advisories.length, freshness });
  }
  if (result.failed.length) {
    const names = result.failed.map((f) => `${f.vendor}:${f.product} (${f.errorClass})`);
    result.gaps.push({
      kind: 'advisory-source-unavailable', purlType: 'cpe', count: result.failed.length,
      detail: `NVD CPE: ${result.failed.length} product(s) could not be checked against NVD: ${names.slice(0, 5).join(', ')}${names.length > 5 ? ', ...' : ''}`,
    });
  }
  logger.info('nvd cpe import', { products: result.products.length, failed: result.failed.length, upserted: result.upserted });
  return result;
}
