import type { Advisory, AdvisoryFeed, AdvisoryFeedPage, Clock, HttpClient, Logger } from '@cvecatcher/contracts';
import { compareTimestamps, mapLimit, noopLogger, systemClock, timestampKey } from './common.js';
import {
  distroNoticeKeys, isDistroNotice, isOsvDistroEcosystem, mapOsvEcosystem, mapOsvRecord, mapOsvRecords, perCveCoverageKeys, type OsvRecord,
} from './map.js';

/**
 * WP-130 (gap a): which (CVE, package, release) coverage keys (`distroCoverageKey`) a per-CVE Debian/Ubuntu record already
 * covers, typically answered from the advisory store (`storeNoticeCoverage` in ../../store). Returns the covered subset.
 */
export type NoticeCoverageLookup = (keys: readonly string[]) => Promise<ReadonlySet<string>>;

export const OSV_BASE_URL = 'https://osv-vulnerabilities.storage.googleapis.com';

export interface OsvFeedOptions {
  http: HttpClient;
  logger?: Logger;
  /** Used only to compute the bootstrap window when the cursor is null. */
  clock?: Clock;
  /** A null cursor ingests records modified in the last N days. Default 30. */
  bootstrapDays?: number;
  /** Records fetched per fetchSince call when the caller passes no pageSize. Default 100. */
  pageSize?: number;
  /** Parallel record downloads. Default 8. */
  concurrency?: number;
  baseUrl?: string;
  /**
   * OSV ecosystem names (e.g. "npm", "PyPI") to read from `<base>/<ecosystem>/modified_id.csv` instead of the
   * all-ecosystem `<base>/modified_id.csv`. Much smaller downloads; production wiring should set it to the
   * ecosystems it supports. Default: the all-ecosystem list.
   * Distro ecosystems (Debian, Ubuntu, Alpine, Red Hat, Rocky Linux, AlmaLinux) are only read when listed here:
   * they publish thousands of changes a day, so the all-ecosystem default keeps skipping them.
   */
  ecosystems?: string[];
  /**
   * WP-130 (gap a, WP-62 finding): without it, every Debian/Ubuntu notice (DSA/DLA/DTSA/USN) is skipped as redundant, so a
   * fix that no DEBIAN-CVE-* / UBUNTU-CVE-* record carries is lost on the incremental path (WP-81 fixed only the bulk
   * import). With it, a notice is kept for each (CVE, package, release) that neither the store nor a per-CVE record on the
   * same page covers, exactly like `mapOsvRecords` in the bulk import.
   */
  noticeCoverage?: NoticeCoverageLookup;
}

export interface ModifiedIdRow {
  /** Timestamp exactly as written in the CSV (this is what becomes the cursor). */
  modified: string;
  /** OSV ecosystem directory, e.g. "PyPI". */
  ecosystem: string;
  id: string;
}

/**
 * Parses modified_id.csv: one `<RFC3339 modified>,<ecosystem>/<id>` row per line, newest first.
 * Malformed lines are skipped.
 */
/**
 * `ecosystem` set: rows of a per-ecosystem file, `<modified>,<id>` (an `<ecosystem>/<id>` second field is also accepted).
 */
export function parseModifiedIdCsv(text: string, ecosystem?: string): ModifiedIdRow[] {
  const rows: ModifiedIdRow[] = [];
  for (const raw of text.split('\n')) {
    const line = raw.trim();
    if (!line) continue;
    const comma = line.indexOf(',');
    if (comma < 0) continue;
    const modified = line.slice(0, comma).trim();
    const path = line.slice(comma + 1).trim();
    const slash = path.indexOf('/');
    if (ecosystem !== undefined && slash < 0) {
      if (!path) continue;
      try { timestampKey(modified); } catch { continue; }
      rows.push({ modified, ecosystem, id: path });
      continue;
    }
    if (slash <= 0 || slash === path.length - 1) continue;
    try {
      timestampKey(modified);
    } catch {
      continue;
    }
    rows.push({ modified, ecosystem: path.slice(0, slash), id: path.slice(slash + 1) });
  }
  return rows;
}

function encodePath(segment: string): string {
  return encodeURIComponent(segment);
}

/**
 * Incremental OSV feed.
 *
 * - Reads `<base>/modified_id.csv` (all ecosystems, newest first) and keeps rows newer than the cursor
 *   (or the bootstrap window when the cursor is null) whose ecosystem we support.
 * - Processes those rows oldest-first, `pageSize` per call, and fetches `<base>/<ecosystem>/<id>.json` for each.
 * - The cursor is the newest `modified` timestamp processed. A page never splits a group of rows that share a
 *   timestamp, so "strictly newer than the cursor" cannot skip records.
 */
export class OsvFeed implements AdvisoryFeed {
  readonly key = 'osv' as const;
  private readonly http: HttpClient;
  private readonly logger: Logger;
  private readonly clock: Clock;
  private readonly bootstrapDays: number;
  private readonly pageSize: number;
  private readonly concurrency: number;
  private readonly baseUrl: string;
  private readonly ecosystems: string[] | null;
  private readonly noticeCoverage: NoticeCoverageLookup | undefined;

  constructor(opts: OsvFeedOptions) {
    this.noticeCoverage = opts.noticeCoverage;
    this.ecosystems = opts.ecosystems?.length ? [...new Set(opts.ecosystems)].sort() : null;
    this.http = opts.http;
    this.logger = (opts.logger ?? noopLogger).child({ feed: 'osv' });
    this.clock = opts.clock ?? systemClock;
    this.bootstrapDays = opts.bootstrapDays ?? 30;
    this.pageSize = opts.pageSize ?? 100;
    this.concurrency = opts.concurrency ?? 8;
    this.baseUrl = (opts.baseUrl ?? OSV_BASE_URL).replace(/\/+$/, '');
    if (!(this.bootstrapDays > 0)) throw new Error('OsvFeed: bootstrapDays must be > 0');
    if (!(this.pageSize >= 1)) throw new Error('OsvFeed: pageSize must be >= 1');
  }

  /** Exclusive lower bound for this call. */
  private threshold(cursor: string | null): string {
    if (cursor !== null) return cursor;
    return new Date(this.clock.now().getTime() - this.bootstrapDays * 86_400_000).toISOString();
  }

  /** All-ecosystem list, or the merged per-ecosystem lists, newest first. */
  private async modifiedRows(): Promise<ModifiedIdRow[]> {
    if (!this.ecosystems) {
      const csv = await this.getText(`${this.baseUrl}/modified_id.csv`);
      if (csv === null) throw new Error('OsvFeed: modified_id.csv not found');
      return parseModifiedIdCsv(csv);
    }
    const out: ModifiedIdRow[] = [];
    for (const eco of this.ecosystems) {
      const csv = await this.getText(`${this.baseUrl}/${encodePath(eco)}/modified_id.csv`);
      if (csv === null) throw new Error(`OsvFeed: ${eco}/modified_id.csv not found`);
      out.push(...parseModifiedIdCsv(csv, eco));
    }
    return out.sort((a, b) => compareTimestamps(b.modified, a.modified) || (a.ecosystem < b.ecosystem ? -1 : a.ecosystem > b.ecosystem ? 1 : 0) || (a.id < b.id ? -1 : a.id > b.id ? 1 : 0));
  }

  async fetchSince(cursor: string | null, opts?: { pageSize?: number }): Promise<AdvisoryFeedPage> {
    const pageSize = Math.max(1, Math.floor(opts?.pageSize ?? this.pageSize));
    const since = this.threshold(cursor);
    timestampKey(since); // validates the cursor

    const rows = await this.modifiedRows();

    // Rows are newest-first; stop at the first row that is not newer than the threshold.
    const pending: ModifiedIdRow[] = [];
    let skippedEcosystem = 0;
    for (const row of rows) {
      if (compareTimestamps(row.modified, since) <= 0) break;
      if (!mapOsvEcosystem(row.ecosystem) || (!this.ecosystems && isOsvDistroEcosystem(row.ecosystem))) {
        skippedEcosystem++;
        continue;
      }
      pending.push(row);
    }
    pending.sort(
      (a, b) =>
        compareTimestamps(a.modified, b.modified) ||
        (a.ecosystem < b.ecosystem ? -1 : a.ecosystem > b.ecosystem ? 1 : 0) ||
        (a.id < b.id ? -1 : a.id > b.id ? 1 : 0),
    );

    // Take pageSize rows, extended to the end of the last timestamp group.
    let end = Math.min(pageSize, pending.length);
    while (end > 0 && end < pending.length && compareTimestamps(pending[end]!.modified, pending[end - 1]!.modified) === 0) end++;
    const selected = pending.slice(0, end);

    // The same OSV id can be listed under several ecosystem directories (same JSON); fetch it once.
    const seen = new Set<string>();
    const toFetch = selected.filter((r) => (seen.has(r.id) ? false : (seen.add(r.id), true)));

    const records = await mapLimit(toFetch, this.concurrency, async (row) => {
      const text = await this.getText(`${this.baseUrl}/${encodePath(row.ecosystem)}/${encodePath(row.id)}.json`);
      if (text === null) {
        this.logger.warn('osv record missing, skipped', { osvId: row.id, ecosystem: row.ecosystem });
        return null;
      }
      return JSON.parse(text) as OsvRecord;
    });

    const present = records.filter((r): r is OsvRecord => r !== null);
    const covered = this.noticeCoverage ? await this.coveredNoticeKeys(present) : undefined;
    const advisories: Advisory[] = [];
    let noticesKept = 0;
    for (const rec of present) {
      const mapped = covered ? mapOsvRecords(rec, covered) : (() => { const a = mapOsvRecord(rec); return a ? [a] : []; })();
      if (covered && isDistroNotice(rec) && mapped.length) noticesKept++;
      if (mapped.length) advisories.push(...mapped);
      else this.logger.debug('osv record has no supported ecosystem, skipped', { osvId: rec.id });
    }

    const last = selected[selected.length - 1];
    const page: AdvisoryFeedPage = {
      advisories,
      enrichments: [],
      nextCursor: last ? last.modified : cursor,
      hasMore: selected.length < pending.length,
    };
    this.logger.info('osv page fetched', {
      cursor,
      nextCursor: page.nextCursor,
      rows: selected.length,
      remaining: pending.length - selected.length,
      advisories: advisories.length,
      skippedEcosystem,
      ...(covered ? { noticesKept } : {}),
    });
    return page;
  }

  /** Coverage keys of this page's notices covered by a per-CVE record on the page or (lookup) already stored. */
  private async coveredNoticeKeys(records: readonly OsvRecord[]): Promise<ReadonlySet<string>> {
    const covered = new Set(records.flatMap(perCveCoverageKeys));
    const wanted = [...new Set(records.flatMap(distroNoticeKeys))].filter((k) => !covered.has(k)).sort();
    if (wanted.length) for (const k of await this.noticeCoverage!(wanted)) covered.add(k);
    return covered;
  }

  /** GET returning the body as text, or null on 404. Other non-2xx statuses throw (the activity retries). */
  private async getText(url: string): Promise<string | null> {
    const res = await this.http.request({ method: 'GET', url, headers: { accept: '*/*' } });
    if (res.status === 404) return null;
    if (res.status < 200 || res.status >= 300) throw new Error(`OsvFeed: GET ${url} failed with HTTP ${res.status}`);
    return new TextDecoder().decode(res.body);
  }
}
