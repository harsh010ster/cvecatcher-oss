/**
 * Advisory feeds that read the air-gap bundle (deploy/airgap, format cvecatcher-feeds/v1) instead of the internet.
 * - osv: `osv/<Ecosystem>/all.zip` (OSV bulk export), mapped with the WP-04 mapper.
 * - nvd: `nvd/cves-<startIndex>.json.gz` (NVD API 2.0 pages, verbatim), mapped with the WP-05 mapper.
 * - kev / epss: the WP-05 feeds over MirrorHttpClient (see createOfflineFeeds).
 * ghsa and vendor-csaf have no offline source and are not registered in air-gapped mode.
 *
 * Every bundle is a full snapshot, so cursors carry the bundle id: a new bundle (after `load.sh` moves `current`)
 * restarts ingestion from the beginning; re-reading the same finished bundle is an empty page. Upserts merge by
 * alias, so re-ingesting a snapshot is idempotent.
 */
import { readdir, readFile, stat } from 'node:fs/promises';
import { join } from 'node:path';
import { gunzipSync } from 'node:zlib';
import { EpssFeed, KevFeed, mapNvdCve, mapOsvRecord, type NvdCveResponse, type OsvRecord } from '@cvecatcher/advisory-plane';
import type { Advisory, AdvisoryFeed, AdvisoryFeedPage, AdvisorySourceKey, Logger } from '@cvecatcher/contracts';
import { epssMirrorRewrite, MIRROR_BASE_URL, MirrorHttpClient } from './mirror-http.js';
import { ZipReader } from './zip.js';

export const BUNDLE_FORMAT = 'cvecatcher-feeds/v1';
/** Feeds available in air-gapped mode, in registration order. */
export const OFFLINE_SOURCES: readonly AdvisorySourceKey[] = ['osv', 'nvd', 'kev', 'epss'];

export class FeedBundleError extends Error {
  constructor(msg: string) {
    super(`feed bundle: ${msg}`);
    this.name = 'FeedBundleError';
  }
}

/** `bundleId` from manifest.json (falls back to the directory mtime so a missing manifest still changes per load). */
export async function readBundleId(root: string): Promise<string> {
  try {
    const m = JSON.parse(await readFile(join(root, 'manifest.json'), 'utf8')) as { format?: string; bundleId?: string };
    if (m.format && m.format !== BUNDLE_FORMAT) throw new FeedBundleError(`unsupported format ${m.format}`);
    if (typeof m.bundleId === 'string' && m.bundleId) return m.bundleId;
  } catch (e) {
    if (e instanceof FeedBundleError) throw e;
  }
  return `mtime-${(await stat(root)).mtimeMs}`;
}

const byId = (a: Advisory, b: Advisory) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0);
const sameBundle = (cursor: string | null, bundleId: string) => cursor !== null && cursor.startsWith(`${bundleId}|`);
const empty = (cursor: string | null): AdvisoryFeedPage => ({ advisories: [], enrichments: [], nextCursor: cursor, hasMore: false });

/** Cursor: `<bundleId>|<nextFileIndex>` or `<bundleId>|done`. One NVD page file (<= 2000 CVEs) per call. */
export class OfflineNvdFeed implements AdvisoryFeed {
  readonly key = 'nvd' as const;
  constructor(private readonly root: string, private readonly logger?: Logger) {}

  async fetchSince(cursor: string | null): Promise<AdvisoryFeedPage> {
    const bundleId = await readBundleId(this.root);
    if (sameBundle(cursor, bundleId) && cursor!.endsWith('|done')) return empty(cursor);
    const files = (await readdir(join(this.root, 'nvd')).catch(() => [] as string[]))
      .filter((f) => /^cves-\d+\.json\.gz$/.test(f))
      .sort();
    const index = sameBundle(cursor, bundleId) ? Number(cursor!.slice(bundleId.length + 1)) : 0;
    if (!Number.isInteger(index) || index < 0) throw new FeedBundleError(`bad nvd cursor`);
    const file = files[index];
    if (!file) return empty(`${bundleId}|done`);
    const page = JSON.parse(gunzipSync(await readFile(join(this.root, 'nvd', file))).toString('utf8')) as NvdCveResponse;
    const advisories = (page.vulnerabilities ?? []).map((v) => mapNvdCve(v.cve)).sort(byId);
    const hasMore = index + 1 < files.length;
    this.logger?.info('offline nvd page', { file, count: advisories.length });
    return { advisories, enrichments: [], nextCursor: `${bundleId}|${hasMore ? index + 1 : 'done'}`, hasMore };
  }
}

/** Cursor: `<bundleId>|<ecosystemIndex>:<entryOffset>` or `<bundleId>|done`. Ecosystems in name order. */
export class OfflineOsvFeed implements AdvisoryFeed {
  readonly key = 'osv' as const;
  constructor(private readonly root: string, private readonly opts: { pageSize?: number; logger?: Logger } = {}) {}

  private async ecosystems(): Promise<string[]> {
    const dir = join(this.root, 'osv');
    const names = await readdir(dir).catch(() => [] as string[]);
    const out: string[] = [];
    for (const n of names.sort()) {
      if (await stat(join(dir, n, 'all.zip')).then((s) => s.isFile(), () => false)) out.push(n);
    }
    return out;
  }

  async fetchSince(cursor: string | null, opts?: { pageSize?: number }): Promise<AdvisoryFeedPage> {
    const bundleId = await readBundleId(this.root);
    if (sameBundle(cursor, bundleId) && cursor!.endsWith('|done')) return empty(cursor);
    let eco = 0;
    let offset = 0;
    if (sameBundle(cursor, bundleId)) {
      const m = /^(\d+):(\d+)$/.exec(cursor!.slice(bundleId.length + 1));
      if (!m) throw new FeedBundleError('bad osv cursor');
      eco = Number(m[1]);
      offset = Number(m[2]);
    }
    const ecosystems = await this.ecosystems();
    const pageSize = Math.max(1, opts?.pageSize ?? this.opts.pageSize ?? 500);
    const name = ecosystems[eco];
    if (!name) return empty(`${bundleId}|done`);
    const zip = await ZipReader.open(join(this.root, 'osv', name, 'all.zip'));
    try {
      const slice = zip.entries.filter((e) => e.name.endsWith('.json')).slice(offset, offset + pageSize);
      const advisories: Advisory[] = [];
      for (const entry of slice) {
        const adv = mapOsvRecord(JSON.parse((await zip.read(entry)).toString('utf8')) as OsvRecord);
        if (adv) advisories.push(adv);
      }
      const total = zip.entries.filter((e) => e.name.endsWith('.json')).length;
      const end = offset + slice.length;
      const next = end < total ? `${eco}:${end}` : eco + 1 < ecosystems.length ? `${eco + 1}:0` : 'done';
      this.opts.logger?.info('offline osv page', { ecosystem: name, offset, count: advisories.length });
      return { advisories: advisories.sort(byId), enrichments: [], nextCursor: `${bundleId}|${next}`, hasMore: next !== 'done' };
    } finally {
      await zip.close();
    }
  }
}

/** All feeds available offline, reading `root` (VC_FEED_MIRROR_DIR). */
export function createOfflineFeeds(root: string, logger?: Logger): AdvisoryFeed[] {
  return [
    new OfflineOsvFeed(root, logger ? { logger } : {}),
    new OfflineNvdFeed(root, logger),
    new KevFeed({ http: new MirrorHttpClient(root), url: `${MIRROR_BASE_URL}kev/known_exploited_vulnerabilities.json`, ...(logger ? { logger } : {}) }),
    new EpssFeed({ http: new MirrorHttpClient(root, epssMirrorRewrite), source: 'csv', csvBaseUrl: `${MIRROR_BASE_URL}epss`, ...(logger ? { logger } : {}) }),
  ];
}
