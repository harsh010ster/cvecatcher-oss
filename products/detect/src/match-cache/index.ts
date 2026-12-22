// Cross-tenant match cache (store on Postgres; the pure core lives in packages/matching/src/match-cache.ts).
export { PgMatchCacheStore } from './pg-store.js';
export {
  InMemoryMatchCacheStore, MATCH_CACHE_FORMAT, matchCacheKey, matchIdentityOf, matchThroughCache,
  type CachedHit, type MatchCacheEntry, type MatchCacheStore, type MatchIdentity, type MatchThroughCacheOptions, type MatchThroughCacheStats,
} from '@cvecatcher/matching';
