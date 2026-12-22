import type { AdvisoryEnrichment, AdvisoryFeed, AdvisoryFeedPage, HttpClient, Logger } from '@cvecatcher/contracts';

export const CISA_KEV_URL = 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json';
/**
 * CISA's own copy of the same catalog on GitHub (cisagov/kev-data). cisa.gov's CDN refuses some hosting providers'
 * addresses (the hosted staging server never loaded KEV), so the feed falls back to it.
 */
export const CISA_KEV_GITHUB_URL = 'https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json';

/** Subset of the CISA KEV catalog schema that the feed reads. */
export interface KevCatalog {
  title?: string;
  catalogVersion?: string;
  dateReleased: string;
  count?: number;
  vulnerabilities: KevEntry[];
}

export interface KevEntry {
  cveID: string;
  vendorProject?: string;
  product?: string;
  dateAdded: string;
  dueDate?: string;
  /** "Known" | "Unknown" */
  knownRansomwareCampaignUse?: string;
}

export interface KevFeedOptions {
  http: HttpClient;
  url?: string;
  /** Tried in order when `url` fails. Default: CISA's GitHub copy when `url` is not set, none otherwise (mirrors). */
  fallbackUrls?: readonly string[];
  logger?: Logger;
  timeoutMs?: number;
}

export class KevHttpError extends Error {
  constructor(readonly status: number) {
    super(`CISA KEV catalog returned HTTP ${status}`);
    this.name = 'KevHttpError';
  }
}

export function mapKevEntry(e: KevEntry): AdvisoryEnrichment {
  const kev: NonNullable<AdvisoryEnrichment['kev']> = { dateAdded: e.dateAdded };
  if (e.dueDate) kev.dueDate = e.dueDate;
  if (e.knownRansomwareCampaignUse !== undefined) kev.knownRansomwareUse = e.knownRansomwareCampaignUse.trim().toLowerCase() === 'known';
  return { alias: e.cveID.trim().toUpperCase(), kev };
}

/**
 * CISA Known Exploited Vulnerabilities feed (key "kev"). Emits enrichments only.
 *
 * Cursor: the catalog's `dateReleased`. If the catalog has not been re-released since the cursor, the page is
 * empty and the cursor is returned unchanged. Otherwise the whole catalog (~1-2k entries) is emitted in one page,
 * sorted by CVE id; applying KEV enrichments is idempotent, so re-emitting unchanged entries is harmless.
 */
export class KevFeed implements AdvisoryFeed {
  readonly key = 'kev' as const;
  private readonly http: HttpClient;
  private readonly url: string;
  private readonly fallbackUrls: readonly string[];
  private readonly logger: Logger | undefined;
  private readonly timeoutMs: number;

  constructor(opts: KevFeedOptions) {
    this.http = opts.http;
    this.url = opts.url ?? CISA_KEV_URL;
    this.fallbackUrls = opts.fallbackUrls ?? (opts.url === undefined ? [CISA_KEV_GITHUB_URL] : []);
    this.logger = opts.logger?.child({ feed: 'kev' });
    this.timeoutMs = opts.timeoutMs ?? 60_000;
  }

  /** The catalog from the first source that answers with a well-formed one; the first source's error otherwise. */
  private async download(): Promise<KevCatalog> {
    let first: unknown;
    for (const url of [this.url, ...this.fallbackUrls]) {
      try {
        const res = await this.http.request({ method: 'GET', url, headers: { accept: 'application/json' }, timeoutMs: this.timeoutMs });
        if (res.status < 200 || res.status >= 300) throw new KevHttpError(res.status);
        const catalog = JSON.parse(new TextDecoder().decode(res.body)) as KevCatalog;
        if (!catalog || typeof catalog.dateReleased !== 'string' || !Array.isArray(catalog.vulnerabilities)) {
          throw new Error('CISA KEV catalog has an unexpected shape');
        }
        if (url !== this.url) this.logger?.warn('kev catalog loaded from fallback source', { source: new URL(url).host, primary_error: first instanceof Error ? first.name : 'unknown' });
        return catalog;
      } catch (err) {
        first ??= err;
      }
    }
    throw first;
  }

  async fetchSince(cursor: string | null): Promise<AdvisoryFeedPage> {
    const catalog = await this.download();
    const released = catalog.dateReleased;
    if (cursor !== null && cursor === released) {
      this.logger?.info('kev catalog unchanged', { date_released: released });
      return { advisories: [], enrichments: [], nextCursor: cursor, hasMore: false };
    }
    const byAlias = new Map<string, AdvisoryEnrichment>();
    for (const e of catalog.vulnerabilities) {
      if (!e || typeof e.cveID !== 'string' || typeof e.dateAdded !== 'string') continue;
      const enr = mapKevEntry(e);
      byAlias.set(enr.alias, enr);
    }
    const enrichments = [...byAlias.values()].sort((a, b) => (a.alias < b.alias ? -1 : a.alias > b.alias ? 1 : 0));
    this.logger?.info('kev catalog fetched', { date_released: released, count: enrichments.length });
    return { advisories: [], enrichments, nextCursor: released, hasMore: false };
  }
}
