/**
 * MatchCacheStore on Postgres (advisory.match_cache, migration detect_0200_match_cache.sql). Public data, so
 * every access goes through db.withPublic(); there is no tenant column and no RLS. Rows hold hashes and public advisory
 * ids only (see packages/matching/src/match-cache.ts).
 */
import type { Db } from '@cvecatcher/platform-core';
import type { CachedHit, MatchCacheEntry, MatchCacheStore } from '@cvecatcher/matching';

/** Rows per INSERT / SELECT statement. */
const BATCH = 1000;

export class PgMatchCacheStore implements MatchCacheStore {
  constructor(private readonly db: Db) {}

  async getMany(keys: readonly string[], advisoryRevision: string): Promise<Map<string, MatchCacheEntry>> {
    const out = new Map<string, MatchCacheEntry>();
    if (!keys.length) return out;
    await this.db.withPublic(async (sql) => {
      for (let off = 0; off < keys.length; off += BATCH) {
        const res = await sql.query<{ key: string; advisory_revision: string; advisory_ids: string[]; range_hash: string; hits: unknown }>(
          `SELECT key, advisory_revision, advisory_ids, range_hash, hits FROM advisory.match_cache
           WHERE key = ANY($1::text[]) AND advisory_revision = $2`,
          [keys.slice(off, off + BATCH), advisoryRevision]);
        for (const r of res.rows) {
          out.set(r.key, {
            key: r.key, advisoryRevision: r.advisory_revision, advisoryIds: [...r.advisory_ids], rangeHash: r.range_hash,
            hits: (typeof r.hits === 'string' ? JSON.parse(r.hits) : r.hits) as CachedHit[],
          });
        }
      }
    });
    return out;
  }

  async putMany(entries: readonly MatchCacheEntry[]): Promise<void> {
    if (!entries.length) return;
    // Sorted by key: concurrent writers lock rows in the same order (no deadlock between two detect activities).
    const sorted = [...entries].sort((a, b) => (a.key < b.key ? -1 : a.key > b.key ? 1 : 0));
    await this.db.withPublic(async (sql) => {
      for (let off = 0; off < sorted.length; off += BATCH) {
        const batch = sorted.slice(off, off + BATCH);
        await sql.query(
          `INSERT INTO advisory.match_cache (key, advisory_revision, advisory_ids, range_hash, hits)
           SELECT k, r, COALESCE(string_to_array(NULLIF(ids, ''), chr(31)), '{}'::text[]), h, x::jsonb
           FROM unnest($1::text[], $2::text[], $3::text[], $4::text[], $5::text[]) AS t(k, r, ids, h, x)
           ON CONFLICT (key) DO UPDATE SET advisory_revision = EXCLUDED.advisory_revision, advisory_ids = EXCLUDED.advisory_ids,
             range_hash = EXCLUDED.range_hash, hits = EXCLUDED.hits`,
          [
            batch.map((e) => e.key),
            batch.map((e) => e.advisoryRevision),
            // Advisory ids never contain U+001F; a text[] of text[] cannot be passed through unnest directly.
            batch.map((e) => e.advisoryIds.join('\u001f')),
            batch.map((e) => e.rangeHash),
            batch.map((e) => JSON.stringify(e.hits)),
          ]);
      }
    });
  }

  async pruneStale(advisoryRevision: string): Promise<number> {
    return this.db.withPublic(async (sql) => {
      const res = await sql.query<{ n: number | string }>(
        `WITH d AS (DELETE FROM advisory.match_cache WHERE advisory_revision <> $1 RETURNING 1) SELECT count(*) AS n FROM d`, [advisoryRevision]);
      return Number(res.rows[0]?.n ?? 0);
    });
  }
}
