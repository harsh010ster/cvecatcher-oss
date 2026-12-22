/**
 * One-time backfill of the advisory plane from OSV's per-ecosystem bulk dumps (`<base>/<ecosystem>/all.zip`).
 *
 * Why: the incremental feeds only see advisories modified after their cursor (30-day bootstrap), so a first scan would
 * miss older vulnerabilities. The bulk dump downloads ALL advisories, which also keeps the customer's dependency list
 * private (nothing about our packages is sent to OSV), and works air-gapped from a mirror directory.
 *
 * After import, the OSV feed cursor is set to the oldest per-ecosystem "newest modified" timestamp, so the incremental
 * feed continues without a gap (re-fetching a few records is harmless: upserts are idempotent).
 */
import { mkdir, mkdtemp, readdir, readFile, rename, rm, stat, writeFile } from 'node:fs/promises';
import { createHash } from 'node:crypto';
import { canonicalJson, ecosystemOfOsvName, normalizeEcosystemName, type Distro, type Ecosystem } from '@cvecatcher/contracts';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { Advisory, AdvisoryStore, CommandRunner, HttpClient, Logger } from '@cvecatcher/contracts';
import { OSV_BASE_URL } from '../feeds/osv/feed.js';
import { compareTimestamps, noopLogger } from '../feeds/osv/common.js';
import {
  distroNoticeKeys, isOsvDistroEcosystem, mapOsvEcosystem, mapOsvRecords, perCveCoverageKeys, type DistroCoverage, type OsvRecord,
} from '../feeds/osv/map.js';
import { normalizeDistroRelease } from './os.js';
import { describeError, OsvDumpHttpError } from './errors.js';
import { isDownloadingHttpClient } from '@cvecatcher/platform-core';

export interface OsvBulkImportOptions {
  /** OSV ecosystem names, e.g. ["npm", "PyPI", "Maven", "Go"]. Unsupported names are rejected. */
  ecosystems: string[];
  /** Skip a dump that cannot be read (recorded in result.failed) instead of failing the whole import. Default false. */
  continueOnError?: boolean;
  store: AdvisoryStore;
  /** Runs `unzip` (no shell). */
  runner: CommandRunner;
  /** Download source. Ignored for ecosystems found in mirrorDir. */
  http?: HttpClient;
  /** Air-gapped mirror: `<mirrorDir>/<ecosystem>/all.zip` (deploy/airgap layout). */
  mirrorDir?: string;
  baseUrl?: string;
  /** Advisories per store.upsert call. Default 500. */
  batchSize?: number;
  /** Skip OSV MAL-* (malicious package) records. Default false: malicious-package detection is a feature. */
  skipMalicious?: boolean;
  /**
   * Only import advisories affecting these packages (keys from packageKey(ecosystem, name)). Applied locally to the
   * downloaded dump, so nothing about our packages leaves the machine. Used by the CLI: a full npm import is ~200k
   * records (mostly MAL-*), while a single repo needs a few hundred. Omit for the worker's full shared corpus.
   */
  packageFilter?: ReadonlySet<string>;
  /** Save downloaded dumps under mirrorDir (`<mirrorDir>/<ecosystem>/all.zip`) so later runs skip the download. */
  cacheDownloads?: boolean;
  /**
   * With packageFilter and a dump in mirrorDir: keep a package-name index next to it (`all.zip.index.json`, built on
   * the first full pass, rebuilt when the zip changes) so later runs extract and parse only the records that name a
   * filtered package instead of the whole dump (npm: 233k records, 70-85 s per CLI scan). Same result either way.
   * Default true. An index that cannot be written (read-only mirror) is skipped with a warning.
   */
  useIndex?: boolean;
  /**
   * Digest (OsvBulkEcosystemResult.digest) per OSV ecosystem of an import this store already holds. When the
   * advisories selected now hash to it, nothing is upserted (`unchanged: true`): a warm CLI scan re-selected the same
   * few hundred records. The selection is buffered in memory, so only pass this together with packageFilter.
   */
  unchangedDigests?: Readonly<Record<string, string>>;
  /**
   * Keep only OS affected entries (AffectedRange.distro) of these releases, e.g. the releases an SBOM uses
   * (osvDumpsForAssets). Needed for the single-dump distros (Red Hat, Rocky Linux, AlmaLinux) and when importing a whole
   * "Debian" dump; an advisory left without affected entries is skipped. Language entries are never filtered.
   */
  distros?: readonly Distro[];
  /**
   * WP-85 freshness, for dumps cached in mirrorDir by this importer (cacheDownloads): a dump fetched longer ago than
   * this is revalidated with a conditional GET (ETag / Last-Modified stored in `all.zip.meta.json` next to the zip).
   * A 304 keeps the zip, a 200 replaces it atomically, a failure keeps the old zip and marks it stale. Omitted: a
   * cached dump is used whatever its age (the worker's mirror layout, unchanged).
   */
  maxAgeMs?: number;
  /** Revalidate every cached dump now, whatever its age. */
  refresh?: boolean;
  /** Never fetch. Cached dumps are used whatever their age (and marked stale past maxAgeMs); a missing one fails. */
  offline?: boolean;
  /** Clock for dump ages (default: the system clock). */
  now?: () => Date;
  logger?: Logger;
}

/**
 * How old the advisory data of one dump is. `fetchedAt` is when the dump was last downloaded or revalidated
 * (from all.zip.meta.json; for a dump without one, e.g. cached before WP-85 or copied into an air-gapped mirror, the
 * zip's modification time). `stale`: older than maxAgeMs after any refresh attempt.
 */
export interface DumpFreshness {
  fetchedAt: string | null;
  ageHours: number | null;
  stale: boolean;
  /** downloaded: no cached copy; cached: used as is; revalidated: 304; refreshed: replaced by a newer dump. */
  origin: 'downloaded' | 'cached' | 'revalidated' | 'refreshed';
  /** Set when a refresh was attempted and failed (error class, e.g. "HTTP 503"); the cached dump was used. */
  refreshError?: string;
}

export interface OsvBulkEcosystemResult {
  ecosystem: string;
  records: number;
  /** Records that produced at least one upserted advisory (a WP-81 notice may yield one advisory per uncovered CVE). */
  imported: number;
  skipped: number;
  newestModified: string | null;
  /**
   * sha256 of the imported advisories (canonical JSON, in import order). Equal digests mean the store received
   * exactly the same records, so callers can skip work that depends on what changed (e.g. re-applying KEV/EPSS).
   */
  digest: string;
  /** How the dump was read: every record, or only the indexed records of the filtered packages. */
  read: 'full' | 'index';
  /** True when the selection matched `unchangedDigests` and nothing was written. */
  unchanged: boolean;
  /**
   * With packageFilter: the filter keys that at least one selected advisory affects, sorted. Any other filtered
   * package has no advisory in this dump, so a caller can skip looking it up in the store.
   */
  affectedPackages?: string[];
  /**
   * WP-81, Debian/Ubuntu dumps with notices (DSA/DLA/DTSA/USN) among the records read: `kept` notices fix at least one
   * (CVE, package, release) no DEBIAN-CVE-* / UBUNTU-CVE-* record covers (before packageFilter / distros), `redundant`
   * ones are fully covered and skipped.
   */
  notices?: { kept: number; redundant: number };
  /** Age of the dump these records came from. */
  freshness?: DumpFreshness;
}

export interface OsvBulkImportResult {
  ecosystems: OsvBulkEcosystemResult[];
  /**
   * With continueOnError: dumps that could not be read (download or archive error), sorted. Empty otherwise.
   * `errorClass`: a short class of the error ("HTTP 500", "timeout", "ECONNRESET", ...).
   */
  failed: { ecosystem: string; reason: string; errorClass: string }[];
  /** Cursor written for the incremental OSV feed, or null when nothing was imported. */
  cursor: string | null;
}

/** Key for OsvBulkImportOptions.packageFilter. Package names are matched exactly as OSV spells them. */
export function packageKey(ecosystem: Ecosystem, name: string): string {
  // Names compare in the ecosystem's form (contracts v0.5): NuGet/npm/Packagist case-insensitive, PyPI PEP 503.
  return `${ecosystem}\u0000${normalizeEcosystemName(ecosystem, name)}`;
}

export async function importOsvBulk(opts: OsvBulkImportOptions): Promise<OsvBulkImportResult> {
  const logger = (opts.logger ?? noopLogger).child({ component: 'osv-bulk' });
  const batchSize = Math.max(1, opts.batchSize ?? 500);
  const baseUrl = (opts.baseUrl ?? OSV_BASE_URL).replace(/\/+$/, '');
  for (const e of opts.ecosystems) if (!mapOsvEcosystem(e)) throw new Error(`osv-bulk: unsupported OSV ecosystem "${e}"`);
  for (const e of opts.ecosystems) {
    if (e.includes(':') && isOsvDistroEcosystem(e)) {
      logger.warn('osv bulk: per-release distro dumps are frozen (October 2024); import the distro-wide dump with `distros`', { ecosystem: e });
    }
  }

  const results: OsvBulkEcosystemResult[] = [];
  const failed: OsvBulkImportResult['failed'] = [];
  for (const ecosystem of [...new Set(opts.ecosystems)].sort()) {
    const work = await mkdtemp(join(tmpdir(), `osv-${ecosystem}-`));
    try {
      const zip = await obtainZip(ecosystem, work, baseUrl, opts, logger);
      const indexPath = zip.persistent && opts.packageFilter && opts.useIndex !== false ? `${zip.path}.index.json` : null;
      let r: OsvBulkEcosystemResult | null = null;
      if (indexPath) {
        const index = await loadIndex(indexPath, zip.path);
        if (index) {
          try {
            r = await importIndexed(ecosystem, zip.path, index, join(work, 'sel'), opts, batchSize);
          } catch (err) {
            logger.warn('osv bulk index unusable; reading the whole dump', { ecosystem, error: (err as Error).message });
          }
        }
      }
      if (!r) r = await importFull(ecosystem, zip.path, join(work, 'x'), opts, batchSize, indexPath, logger);
      logger.info('osv bulk ecosystem imported', { ecosystem, records: r.records, imported: r.imported, skipped: r.skipped, read: r.read });
      results.push({ ...r, freshness: zip.freshness });
    } catch (err) {
      // One unreadable dump must not cost every other ecosystem (D8 / Wave 6): the caller reports it as a gap.
      if (!opts.continueOnError) throw err;
      const reason = (err as Error).message;
      const errorClass = describeError(err);
      logger.warn('osv bulk ecosystem not imported', { ecosystem, error: errorClass });
      failed.push({ ecosystem, reason, errorClass });
    } finally {
      await rm(work, { recursive: true, force: true });
    }
  }

  const newest = results.map((r) => r.newestModified).filter((x): x is string => x !== null);
  const cursor = newest.length ? newest.sort(compareTimestamps)[0]! : null;
  // A partial import must not advance the incremental cursor past ecosystems that were never read.
  if (cursor && !failed.length) await opts.store.setCursor('osv', cursor);
  return { ecosystems: results, failed, cursor: failed.length ? null : cursor };
}

interface ObtainedZip { path: string; persistent: boolean; freshness: DumpFreshness }

/** `<zip>.meta.json`: when the cached dump was fetched and the validators for a conditional GET. */
interface DumpMeta { fetchedAt: string; etag?: string; lastModified?: string }

async function obtainZip(ecosystem: string, work: string, baseUrl: string, opts: OsvBulkImportOptions, logger: Logger): Promise<ObtainedZip> {
  const now = (opts.now ?? (() => new Date()))();
  const url = `${baseUrl}/${encodeURIComponent(ecosystem)}/all.zip`;
  const cacheable = !!(opts.cacheDownloads && opts.mirrorDir);
  if (opts.mirrorDir) {
    const p = join(opts.mirrorDir, ecosystem, 'all.zip');
    const st = await stat(p).catch(() => null);
    if (st?.isFile()) {
      const meta = await readMeta(p);
      const fetchedAt = meta?.fetchedAt ?? new Date(Math.trunc(st.mtimeMs)).toISOString();
      const tooOld = opts.maxAgeMs !== undefined && ageMs(now, fetchedAt) > opts.maxAgeMs;
      // Only a dump this importer caches is refreshed; a mirror someone else maintains (air-gap) is used as is.
      if (cacheable && opts.http && !opts.offline && (opts.refresh || tooOld)) {
        try {
          const got = await fetchDump(opts.http, url, p, meta);
          const m: DumpMeta = got.notModified ? { ...meta, fetchedAt: now.toISOString() } : { fetchedAt: now.toISOString(), ...got.validators };
          await writeMeta(p, m, logger);
          logger.info('osv bulk dump refreshed', { ecosystem, not_modified: got.notModified });
          return { path: p, persistent: true, freshness: freshnessOf(m.fetchedAt, now, opts, got.notModified ? 'revalidated' : 'refreshed') };
        } catch (err) {
          const refreshError = describeError(err);
          logger.warn('osv bulk dump refresh failed; using the cached dump', { ecosystem, error: refreshError });
          return { path: p, persistent: true, freshness: { ...freshnessOf(fetchedAt, now, opts, 'cached'), refreshError } };
        }
      }
      return { path: p, persistent: true, freshness: freshnessOf(fetchedAt, now, opts, 'cached') };
    }
  }
  if (opts.offline) throw new Error(`osv-bulk: ${ecosystem}/all.zip is not cached and offline mode never downloads`);
  if (!opts.http) throw new Error(`osv-bulk: ${ecosystem}/all.zip not in mirror and no HttpClient given`);
  let dest = join(work, 'all.zip');
  if (cacheable) {
    const dir = join(opts.mirrorDir!, ecosystem);
    await mkdir(dir, { recursive: true });
    dest = join(dir, 'all.zip');
  }
  const got = await fetchDump(opts.http, url, dest, null);
  const fetchedAt = now.toISOString();
  if (cacheable) await writeMeta(dest, { fetchedAt, ...got.validators }, logger);
  return { path: dest, persistent: cacheable, freshness: freshnessOf(fetchedAt, now, opts, 'downloaded') };
}

/**
 * GET the dump into `dest`: streamed to disk when the client can (FetchHttpClient.download), else buffered. Either
 * way through a temp file renamed over `dest` only after a complete 200, so a partial download never replaces a good
 * cached dump. With `meta`, a conditional GET; 304 leaves `dest` as it is.
 */
async function fetchDump(http: HttpClient, url: string, dest: string, meta: DumpMeta | null): Promise<{ notModified: boolean; validators: Omit<DumpMeta, 'fetchedAt'> }> {
  const headers: Record<string, string> = {};
  if (meta?.etag) headers['if-none-match'] = meta.etag;
  if (meta?.lastModified) headers['if-modified-since'] = meta.lastModified;
  const req = { method: 'GET' as const, url, timeoutMs: 30 * 60_000, ...(Object.keys(headers).length ? { headers } : {}) };
  let status: number;
  let resHeaders: Record<string, string>;
  if (isDownloadingHttpClient(http)) {
    const res = await http.download(req, dest);
    status = res.status;
    resHeaders = res.headers;
  } else {
    const res = await http.request(req);
    status = res.status;
    resHeaders = res.headers;
    if (status === 200) {
      const tmp = `${dest}.${process.pid}.${Date.now()}.part`;
      try {
        await writeFile(tmp, res.body);
        await rename(tmp, dest);
      } catch (err) {
        await rm(tmp, { force: true });
        throw err;
      }
    }
  }
  if (status === 304 && Object.keys(headers).length) return { notModified: true, validators: {} };
  if (status !== 200) throw new OsvDumpHttpError(url, status);
  const h = (k: string) => Object.entries(resHeaders).find(([n]) => n.toLowerCase() === k)?.[1];
  const etag = h('etag');
  const lastModified = h('last-modified');
  return { notModified: false, validators: { ...(etag ? { etag } : {}), ...(lastModified ? { lastModified } : {}) } };
}

const metaPath = (zip: string) => `${zip}.meta.json`;

async function readMeta(zip: string): Promise<DumpMeta | null> {
  try {
    const m = JSON.parse(await readFile(metaPath(zip), 'utf8')) as Partial<DumpMeta>;
    return typeof m.fetchedAt === 'string' && !Number.isNaN(Date.parse(m.fetchedAt)) ? (m as DumpMeta) : null;
  } catch {
    return null;
  }
}

async function writeMeta(zip: string, meta: DumpMeta, logger: Logger): Promise<void> {
  try {
    const tmp = `${metaPath(zip)}.${process.pid}.tmp`;
    await writeFile(tmp, JSON.stringify(meta));
    await rename(tmp, metaPath(zip));
  } catch (err) {
    // Without it the zip's mtime stands in for fetchedAt (and the next refresh is unconditional).
    logger.warn('osv bulk dump metadata not written', { error: (err as Error).name });
  }
}

function ageMs(now: Date, fetchedAt: string): number {
  return Math.max(0, now.getTime() - Date.parse(fetchedAt));
}

function freshnessOf(fetchedAt: string, now: Date, opts: Pick<OsvBulkImportOptions, 'maxAgeMs'>, origin: DumpFreshness['origin']): DumpFreshness {
  const age = ageMs(now, fetchedAt);
  return { fetchedAt, ageHours: Math.round(age / 360_000) / 10, stale: opts.maxAgeMs !== undefined && age > opts.maxAgeMs, origin };
}
// ------------------------------------------------------------------------------------------- import passes

/** Folds parsed records into a result exactly like the original single pass: same order, filter and counters. */
class Importer {
  readonly r: OsvBulkEcosystemResult;
  private batch: Advisory[] = [];
  /**
   * sha256 over the canonical JSON array of the imported advisories, fed one record at a time: the same bytes as
   * sha256Hex(canonicalJson(all)), without building one string (a filtered Ubuntu import exceeds V8's max string length).
   */
  private readonly digest = createHash('sha256');
  private digested = 0;
  /** Digest that makes this import a no-op; while set, upserts are deferred to finish(). */
  private readonly skipIf: string | undefined;
  private readonly hit = new Set<string>();
  constructor(ecosystem: string, records: number, read: OsvBulkEcosystemResult['read'], private readonly opts: OsvBulkImportOptions, private readonly batchSize: number) {
    this.r = { ecosystem, records, imported: 0, skipped: 0, newestModified: null, digest: '', read, unchanged: false };
    this.skipIf = opts.unchangedDigests?.[ecosystem];
  }
  /** `covered`: the dump's per-CVE coverage, given for Debian/Ubuntu notices (WP-81, see mapOsvRecords). */
  async add(rec: OsvRecord | null, covered?: DistroCoverage): Promise<void> {
    const mapped = rec ? mapOsvRecords(rec, covered) : [];
    if (covered && rec) {
      const n = (this.r.notices ??= { kept: 0, redundant: 0 });
      if (mapped.length) n.kept++;
      else n.redundant++;
    }
    const filter = this.opts.packageFilter;
    const selected: Advisory[] = [];
    for (const m of mapped) {
      const adv = keepDistros(m, this.opts.distros);
      const keys = adv && filter ? adv.affected.flatMap((a) => (a.ecosystem && a.packageName ? [packageKey(a.ecosystem, a.packageName)] : [])).filter((k) => filter.has(k)) : [];
      if (!adv || (filter && !keys.length) || (this.opts.skipMalicious && adv.malicious)) continue;
      for (const k of keys) this.hit.add(k);
      selected.push(adv);
    }
    if (!selected.length) {
      this.r.skipped++;
      return;
    }
    this.r.imported++;
    for (const adv of selected) {
      if (!this.r.newestModified || compareTimestamps(adv.modified, this.r.newestModified) > 0) this.r.newestModified = adv.modified;
      this.batch.push(adv);
      this.digest.update(this.digested++ === 0 ? '[' : ',', 'utf8');
      this.digest.update(canonicalJson(adv), 'utf8');
      if (this.skipIf === undefined && this.batch.length >= this.batchSize) await this.flush();
    }
  }
  async finish(): Promise<OsvBulkEcosystemResult> {
    this.digest.update(this.digested === 0 ? '[]' : ']', 'utf8');
    this.r.digest = this.digest.digest('hex');
    if (this.skipIf !== undefined && this.skipIf === this.r.digest) {
      this.r.unchanged = true;
      this.batch = [];
    }
    while (this.batch.length) await this.flush();
    // Records never offered (indexed pass: they name none of the filtered packages) are skipped too.
    this.r.skipped = this.r.records - this.r.imported;
    if (this.opts.packageFilter) this.r.affectedPackages = [...this.hit].sort();
    return this.r;
  }
  private async flush(): Promise<void> {
    if (!this.batch.length) return;
    const chunk = this.batch.slice(0, this.batchSize);
    await this.opts.store.upsert(chunk);
    this.batch = this.batch.slice(chunk.length);
  }
}

/** Drops OS affected entries of other releases; null when nothing is left. */
function keepDistros(adv: Advisory | null, distros: readonly Distro[] | undefined): Advisory | null {
  if (!adv || !distros) return adv;
  const want = new Set(distros.map((d) => `${normalizeDistroRelease(d).name}\u0000${normalizeDistroRelease(d).version}`));
  const affected = adv.affected.filter((a) => !a.distro || want.has(`${a.distro.name}\u0000${a.distro.version}`));
  if (!affected.length) return null;
  return affected.length === adv.affected.length ? adv : { ...adv, affected };
}

async function readRecord(path: string): Promise<OsvRecord | null> {
  try {
    return JSON.parse(await readFile(path, 'utf8')) as OsvRecord;
  } catch {
    return null;
  }
}

async function unzip(runner: CommandRunner, args: string[], ecosystem: string): Promise<void> {
  const res = await runner.run({ bin: 'unzip', args: ['-q', '-o', ...args], timeoutMs: 30 * 60_000 });
  if (res.exitCode !== 0) throw new Error(`osv-bulk: unzip failed for ${ecosystem} (exit ${res.exitCode})`);
}

/** Every record of the dump; also (re)builds the name index when indexPath is given. */
async function importFull(
  ecosystem: string, zip: string, dir: string, opts: OsvBulkImportOptions, batchSize: number, indexPath: string | null, logger: Logger,
): Promise<OsvBulkEcosystemResult> {
  await unzip(opts.runner, [zip, '-d', dir], ecosystem);
  const files = (await readdir(dir)).filter((f) => f.endsWith('.json')).sort();
  const imp = new Importer(ecosystem, files.length, 'full', opts, batchSize);
  const byName = new Map<string, number[]>();
  const indexNames = (rec: OsvRecord | null, i: number) => {
    if (!indexPath || !rec) return;
    for (const raw of recordPackageNames(rec)) {
      // Same normalisation as packageKey (NuGet ids are case-insensitive): D8 jellyfin, 12 -> 1 findings once warm.
      const name = indexName(ecosystem, raw);
      const list = byName.get(name);
      if (!list) byName.set(name, [i]);
      else if (list.at(-1) !== i) list.push(i);
    }
  };
  // Notices are read first for the triples they fix, imported last against what the per-CVE records cover.
  const notices = noticePositions(ecosystem, files);
  const cov = new NoticeCoverage();
  for (const i of notices) cov.wantNotice(await readRecord(join(dir, files[i]!)));
  const isNotice = new Set(notices);
  for (let i = 0; i < files.length; i++) {
    if (isNotice.has(i)) continue;
    const rec = await readRecord(join(dir, files[i]!));
    indexNames(rec, i);
    cov.addPerCve(files[i]!, rec);
    await imp.add(rec);
  }
  for (const i of notices) {
    const rec = await readRecord(join(dir, files[i]!));
    indexNames(rec, i);
    await imp.add(rec, cov.covered);
  }
  if (indexPath) {
    try {
      await writeIndex(indexPath, zip, files, byName);
    } catch (err) {
      logger.warn('osv bulk index not written; later runs read the whole dump', { ecosystem, error: (err as Error).name });
    }
  }
  return imp.finish();
}

/** Only the records that name a filtered package (by package name, any ecosystem: a superset the filter narrows). */
async function importIndexed(
  ecosystem: string, zip: string, index: OsvDumpIndex, dir: string, opts: OsvBulkImportOptions, batchSize: number,
): Promise<OsvBulkEcosystemResult> {
  const byName = new Map(index.byName);
  const picked = new Set<number>();
  for (const key of opts.packageFilter ?? []) {
    for (const i of byName.get(key.slice(key.indexOf('\u0000') + 1)) ?? []) picked.add(i);
  }
  // Ascending index = the full pass's sorted file order, so upserts (and alias merges) happen in the same order.
  const files = [...picked].sort((a, b) => a - b).map((i) => index.files[i]!);
  if (files.some((f) => /[*?[\]\\]/.test(f) || f.startsWith('-'))) throw new Error('record name needs escaping for unzip');
  await mkdir(dir, { recursive: true });
  await extract(opts.runner, zip, files, dir, ecosystem);
  const imp = new Importer(ecosystem, index.records, 'index', opts, batchSize);
  // The same notice decision as the full pass. A per-CVE record covering a picked notice's (CVE, package,
  // release) names that package, so the index finds it; extract those not picked for coverage only.
  const notices = noticePositions(ecosystem, files);
  const cov = new NoticeCoverage();
  if (notices.length) {
    const names = new Set<string>();
    for (const i of notices) {
      const rec = await readRecord(join(dir, files[i]!));
      cov.wantNotice(rec);
      for (const raw of rec ? recordPackageNames(rec) : []) names.add(indexName(ecosystem, raw));
    }
    const extra = new Set<number>();
    for (const name of names) for (const i of byName.get(name) ?? []) if (!picked.has(i) && isPerCveFile(index.files[i]!)) extra.add(i);
    const extraFiles = [...extra].sort((a, b) => a - b).map((i) => index.files[i]!);
    if (extraFiles.some((f) => /[*?[\]\\]/.test(f) || f.startsWith('-'))) throw new Error('record name needs escaping for unzip');
    const extraDir = join(dir, '..', 'cov');
    await mkdir(extraDir, { recursive: true });
    await extract(opts.runner, zip, extraFiles, extraDir, ecosystem);
    for (const f of extraFiles) cov.addPerCve(f, await readRecord(join(extraDir, f)));
  }
  const isNotice = new Set(notices);
  for (let i = 0; i < files.length; i++) {
    if (isNotice.has(i)) continue;
    const rec = await readRecord(join(dir, files[i]!));
    cov.addPerCve(files[i]!, rec);
    await imp.add(rec);
  }
  for (const i of notices) await imp.add(await readRecord(join(dir, files[i]!)), cov.covered);
  return imp.finish();
}

async function extract(runner: CommandRunner, zip: string, files: readonly string[], dir: string, ecosystem: string): Promise<void> {
  for (let off = 0; off < files.length; off += UNZIP_ARGS) await unzip(runner, [zip, ...files.slice(off, off + UNZIP_ARGS), '-d', dir], ecosystem);
}

/** Index key of a raw package name: the ecosystem's comparison form (packageKey). */
function indexName(ecosystem: string, raw: string): string {
  const eco = ecosystemOfOsvName(ecosystem);
  return eco ? normalizeEcosystemName(eco, raw) : raw;
}

// ------------------------------------------------------------------------------------------- WP-81 notices

/** Debian/Ubuntu notice records by file name (confirmed by isDistroNotice when mapped). */
const NOTICE_FILE_RE = /^(?:DSA|DLA|DTSA|USN)-[^/]*\.json$/;
const PER_CVE_FILE_RE = /^(?:DEBIAN|UBUNTU)-CVE-\d{4}-\d+\.json$/;
const isPerCveFile = (f: string) => PER_CVE_FILE_RE.test(f);

/** Positions (ascending) of the notice files in a Debian/Ubuntu dump; [] for every other dump. */
function noticePositions(ecosystem: string, files: readonly string[]): number[] {
  if (!/^(Debian|Ubuntu)(:|$)/.test(ecosystem)) return [];
  const out: number[] = [];
  files.forEach((f, i) => { if (NOTICE_FILE_RE.test(f)) out.push(i); });
  return out;
}

/**
 * The (CVE, package, release) triples the dump's per-CVE records cover, restricted to the triples some notice fixes:
 * the Ubuntu per-CVE records alone list millions of triples, the notices a small fraction of them.
 */
class NoticeCoverage {
  private readonly wanted = new Set<string>();
  readonly covered = new Set<string>();
  wantNotice(rec: OsvRecord | null): void {
    if (rec) for (const k of distroNoticeKeys(rec)) this.wanted.add(k);
  }
  addPerCve(file: string, rec: OsvRecord | null): void {
    if (!rec || !this.wanted.size || !isPerCveFile(file)) return;
    for (const k of perCveCoverageKeys(rec)) if (this.wanted.has(k)) this.covered.add(k);
  }
}

/** Record names per unzip call (keeps the command line short). */
const UNZIP_ARGS = 400;

// ------------------------------------------------------------------------------------------- name index

/** `<zip>.index.json`: which dump records name which package. Bound to the zip by size + mtime. */
interface OsvDumpIndex {
  v: typeof INDEX_VERSION;
  zipSize: number;
  zipMtimeMs: number;
  /** Number of .json records in the dump. */
  records: number;
  /** Record file names in sorted order (positions are what byName refers to). */
  files: string[];
  /** [package name, ascending record positions], sorted by name. */
  byName: [string, number[]][];
}

/** 3: names are indexed in the ecosystem's comparison form (packageKey); older indexes are rebuilt. */
const INDEX_VERSION = 3;

/** Package names a raw OSV record mentions (`affected[].package.name`), whatever its ecosystem. */
function recordPackageNames(rec: OsvRecord): string[] {
  const affected = (rec as { affected?: unknown }).affected;
  if (!Array.isArray(affected)) return [];
  const out = new Set<string>();
  for (const a of affected) {
    const name = (a as { package?: { name?: unknown } } | null)?.package?.name;
    if (typeof name === 'string') out.add(name);
  }
  return [...out];
}

async function writeIndex(path: string, zip: string, files: string[], byName: Map<string, number[]>): Promise<void> {
  const st = await stat(zip);
  const index: OsvDumpIndex = {
    v: INDEX_VERSION, zipSize: st.size, zipMtimeMs: Math.trunc(st.mtimeMs), records: files.length, files,
    // Notices are read after the other records, so positions are sorted here.
    byName: [...byName.entries()].map(([n, l]) => [n, l.sort((a, b) => a - b)] as [string, number[]]).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)),
  };
  const tmp = `${path}.${process.pid}.tmp`;
  await writeFile(tmp, JSON.stringify(index));
  await rename(tmp, path);
}

/** The index for this zip, or null when missing, stale (zip replaced) or unreadable. */
async function loadIndex(path: string, zip: string): Promise<OsvDumpIndex | null> {
  try {
    const [st, raw] = await Promise.all([stat(zip), readFile(path, 'utf8')]);
    const index = JSON.parse(raw) as OsvDumpIndex;
    if (index.v !== INDEX_VERSION || index.zipSize !== st.size || index.zipMtimeMs !== Math.trunc(st.mtimeMs)) return null;
    if (!Array.isArray(index.files) || !Array.isArray(index.byName) || index.files.length !== index.records) return null;
    return index;
  } catch {
    return null;
  }
}

