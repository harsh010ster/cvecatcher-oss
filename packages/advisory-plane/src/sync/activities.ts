/**
 * Temporal activities for the advisory plane (task queue TASK_QUEUES.advisory).
 * Thin wrappers: feed -> store. Every activity is safe to retry.
 */
import type { AdvisoryActivities } from '@cvecatcher/contracts/temporal';
import type { AdvisoryFeed, AdvisorySourceKey, AdvisoryStore, FactoryRegistry, Logger } from '@cvecatcher/contracts';
import { encodeAdvisoryCursor } from '@cvecatcher/contracts';

export interface AdvisoryActivitiesDeps {
  feeds: FactoryRegistry<AdvisorySourceKey, AdvisoryFeed>;
  store: AdvisoryStore;
  logger?: Logger;
}

const noopLogger: Logger = { debug() {}, info() {}, warn() {}, error() {}, child: () => noopLogger };

export function createAdvisoryActivities(deps: AdvisoryActivitiesDeps): AdvisoryActivities {
  const { feeds, store } = deps;
  const logger = (deps.logger ?? noopLogger).child({ component: 'advisory-activities' });
  return {
    /**
     * Reads one page and persists it. Order matters for retry safety: upsert -> applyEnrichments -> setCursor.
     * A crash before setCursor re-reads the same page on retry; upsert and enrichment are idempotent.
     * cursor === null resumes from the stored cursor (null there too = from the feed's beginning); an explicit
     * cursor (the previous page's nextCursor, carried in workflow history) always wins so a retry re-reads exactly
     * the page it was asked for.
     */
    async fetchAdvisoryPage(source, cursor) {
      const feed = feeds.get(source);
      const from = cursor ?? (await store.getCursor(source));
      const page = await feed.fetchSince(from);
      const { inserted, updated } = await store.upsert(page.advisories);
      const enriched = await store.applyEnrichments(page.enrichments);
      await store.setCursor(source, page.nextCursor);
      logger.info('advisory page synced', { source, upserted: inserted + updated, inserted, enriched, hasMore: page.hasMore });
      return { upserted: inserted + updated, enriched, nextCursor: page.nextCursor, hasMore: page.hasMore };
    },

    async getAdvisory(id) {
      return (await store.get(id)) ?? (await store.findByAlias(id));
    },

    /** nextCursor is a (modified, id) keyset cursor when the page is full, else null; no rows are skipped. */
    async listAdvisoriesModifiedSince(since, limit) {
      const advisories = await store.listModifiedSince(since, limit);
      const last = advisories.at(-1);
      return { advisories, nextCursor: last && advisories.length >= limit ? encodeAdvisoryCursor(last.modified, last.id) : null };
    },

    async advisoryHeadCursor() {
      return store.headCursor();
    },
  };
}
