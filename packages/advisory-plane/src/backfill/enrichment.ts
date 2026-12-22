import type { AdvisoryFeed, AdvisoryStore, Logger } from '@cvecatcher/contracts';
import { noopLogger } from '../feeds/osv/common.js';
import { describeError } from './errors.js';

/**
 * Pages an enrichment-only feed (KEV, EPSS) from its stored cursor until exhausted and applies the enrichments.
 * Run after the OSV backfill: enrichments only attach to advisories already in the store.
 */
export async function backfillEnrichments(feed: AdvisoryFeed, store: AdvisoryStore, logger: Logger = noopLogger, maxPages = 10_000): Promise<{ pages: number; applied: number }> {
  let cursor = await store.getCursor(feed.key);
  let pages = 0;
  let applied = 0;
  for (; pages < maxPages; ) {
    const page = await feed.fetchSince(cursor);
    pages++;
    applied += await store.applyEnrichments(page.enrichments);
    if (page.advisories.length) await store.upsert(page.advisories);
    cursor = page.nextCursor;
    await store.setCursor(feed.key, cursor);
    if (!page.hasMore) break;
  }
  logger.info('enrichment backfill done', { feed: feed.key, pages, applied });
  return { pages, applied };
}

/** The outcome of an enrichment backfill that may fail without aborting the caller. */
export interface EnrichmentBackfillOutcome {
  /** The feed key ("kev", "epss"). */
  source: string;
  pages: number;
  applied: number;
  /** Set when the feed failed; enrichments applied before the failure stay. `errorClass` is e.g. "HTTP 503". */
  error?: { errorClass: string };
}

/**
 * BackfillEnrichments that reports a failing feed instead of throwing (a KEV/EPSS hiccup must not abort a
 * scan). The caller names it as a coverage gap. The feed's cursor is reset so the next run tries again from scratch.
 */
export async function tryBackfillEnrichments(feed: AdvisoryFeed, store: AdvisoryStore, logger: Logger = noopLogger, maxPages = 10_000): Promise<EnrichmentBackfillOutcome> {
  try {
    const r = await backfillEnrichments(feed, store, logger, maxPages);
    return { source: feed.key, ...r };
  } catch (err) {
    const errorClass = describeError(err);
    logger.warn('enrichment backfill failed; continuing without it', { feed: feed.key, error: errorClass });
    await store.setCursor(feed.key, null).catch(() => undefined);
    return { source: feed.key, pages: 0, applied: 0, error: { errorClass } };
  }
}
