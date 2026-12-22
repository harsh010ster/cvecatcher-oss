/**
 * Storage for the shared registry cache. PgRegistryCacheStore keeps entries in `registry.http_cache`
 * (migration platform_core_0400_registry_cache.sql) with gzip-compressed bodies; InMemoryRegistryCacheStore is for
 * tests and single-process tools.
 */
import { gunzipSync, gzipSync } from 'node:zlib';
import type { Db } from '../runtime/db.js';

export interface CachedEntry {
  key: string;
  url: string;
  host: string;
  status: number;
  headers: Record<string, string>;
  body: Uint8Array;
  contentHash: string;
  etag: string | null;
  lastModified: string | null;
  fetchedAt: Date;
  changedAt: Date;
  expiresAt: Date;
  lastUsed: Date;
  hits: number;
}

export interface EvictionPolicy {
  now: Date;
  /** Entries expired longer than this are deleted (they are too old even for stale-on-error). */
  maxStaleSec: number;
  /** Total stored (compressed) bytes to keep; least recently used entries go first. */
  maxTotalBytes: number;
}

export interface RegistryCacheStore {
  get(key: string): Promise<CachedEntry | null>;
  /** Insert or replace the entry. */
  put(entry: CachedEntry): Promise<void>;
  /** A hit (bumps hits, last_used) or a 304 revalidation (also fetched_at, expires_at). */
  touch(key: string, update: { lastUsed: Date; hit?: boolean; fetchedAt?: Date; expiresAt?: Date }): Promise<void>;
  evict(policy: EvictionPolicy): Promise<{ evicted: number; totalBytes: number }>;
}

export class PgRegistryCacheStore implements RegistryCacheStore {
  constructor(private readonly db: Db) {}

  async get(key: string): Promise<CachedEntry | null> {
    const { rows } = await this.db.withPublic((sql) =>
      sql.query<{
        key: string; url: string; host: string; status: number; headers: Record<string, string>; body: Uint8Array; content_hash: string;
        etag: string | null; last_modified: string | null; fetched_at: Date | string; changed_at: Date | string; expires_at: Date | string;
        last_used: Date | string; hits: number;
      }>(
        `SELECT key, url, host, status, headers, body, content_hash, etag, last_modified, fetched_at, changed_at, expires_at, last_used, hits::float8 AS hits
           FROM registry.http_cache WHERE key = $1`,
        [key],
      ),
    );
    const r = rows[0];
    if (!r) return null;
    return {
      key: r.key,
      url: r.url,
      host: r.host,
      status: r.status,
      headers: r.headers ?? {},
      body: new Uint8Array(gunzipSync(r.body)),
      contentHash: r.content_hash,
      etag: r.etag,
      lastModified: r.last_modified,
      fetchedAt: new Date(r.fetched_at),
      changedAt: new Date(r.changed_at),
      expiresAt: new Date(r.expires_at),
      lastUsed: new Date(r.last_used),
      hits: Number(r.hits),
    };
  }

  async put(e: CachedEntry): Promise<void> {
    const body = gzipSync(e.body);
    await this.db.withPublic((sql) =>
      sql.query(
        `INSERT INTO registry.http_cache (key, url, host, status, headers, body, body_bytes, stored_bytes, content_hash, etag, last_modified, fetched_at, changed_at, expires_at, last_used, hits)
         VALUES ($1, $2, $3, $4, $5::jsonb, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16)
         ON CONFLICT (key) DO UPDATE SET url = EXCLUDED.url, host = EXCLUDED.host, status = EXCLUDED.status, headers = EXCLUDED.headers,
           body = EXCLUDED.body, body_bytes = EXCLUDED.body_bytes, stored_bytes = EXCLUDED.stored_bytes, content_hash = EXCLUDED.content_hash,
           etag = EXCLUDED.etag, last_modified = EXCLUDED.last_modified, fetched_at = EXCLUDED.fetched_at, changed_at = EXCLUDED.changed_at,
           expires_at = EXCLUDED.expires_at, last_used = EXCLUDED.last_used, hits = EXCLUDED.hits`,
        [
          e.key, e.url, e.host, e.status, JSON.stringify(e.headers), body, e.body.byteLength, body.byteLength + e.url.length + 256, e.contentHash,
          e.etag, e.lastModified, e.fetchedAt.toISOString(), e.changedAt.toISOString(), e.expiresAt.toISOString(), e.lastUsed.toISOString(), e.hits,
        ],
      ),
    );
  }

  async touch(key: string, u: { lastUsed: Date; hit?: boolean; fetchedAt?: Date; expiresAt?: Date }): Promise<void> {
    await this.db.withPublic((sql) =>
      sql.query(
        `UPDATE registry.http_cache SET last_used = GREATEST(last_used, $2::timestamptz), hits = hits + $3,
                fetched_at = COALESCE($4::timestamptz, fetched_at), expires_at = COALESCE($5::timestamptz, expires_at)
          WHERE key = $1`,
        [key, u.lastUsed.toISOString(), u.hit ? 1 : 0, u.fetchedAt?.toISOString() ?? null, u.expiresAt?.toISOString() ?? null],
      ),
    );
  }

  async evict(p: EvictionPolicy): Promise<{ evicted: number; totalBytes: number }> {
    return this.db.withPublic(async (sql) => {
      const old = await sql.query<{ key: string }>(
        `DELETE FROM registry.http_cache WHERE expires_at < $1::timestamptz - make_interval(secs => $2) RETURNING key`,
        [p.now.toISOString(), p.maxStaleSec],
      );
      // Keep the most recently used entries whose cumulative size fits; delete the rest.
      const lru = await sql.query<{ key: string }>(
        `DELETE FROM registry.http_cache WHERE key IN (
           SELECT key FROM (
             SELECT key, SUM(stored_bytes) OVER (ORDER BY last_used DESC, key COLLATE "C") AS running FROM registry.http_cache
           ) r WHERE running > $1)
         RETURNING key`,
        [p.maxTotalBytes],
      );
      const total = await sql.query<{ total: number }>(`SELECT COALESCE(SUM(stored_bytes), 0)::float8 AS total FROM registry.http_cache`);
      return { evicted: old.rows.length + lru.rows.length, totalBytes: Number(total.rows[0]?.total ?? 0) };
    });
  }
}

/** Same semantics as the Postgres store, in memory (sizes are uncompressed bytes). */
export class InMemoryRegistryCacheStore implements RegistryCacheStore {
  readonly entries = new Map<string, CachedEntry>();

  async get(key: string): Promise<CachedEntry | null> {
    const e = this.entries.get(key);
    return e ? clone(e) : null;
  }

  async put(entry: CachedEntry): Promise<void> {
    this.entries.set(entry.key, clone(entry));
  }

  async touch(key: string, u: { lastUsed: Date; hit?: boolean; fetchedAt?: Date; expiresAt?: Date }): Promise<void> {
    const e = this.entries.get(key);
    if (!e) return;
    if (u.lastUsed > e.lastUsed) e.lastUsed = u.lastUsed;
    if (u.hit) e.hits++;
    if (u.fetchedAt) e.fetchedAt = u.fetchedAt;
    if (u.expiresAt) e.expiresAt = u.expiresAt;
  }

  async evict(p: EvictionPolicy): Promise<{ evicted: number; totalBytes: number }> {
    let evicted = 0;
    const cutoff = p.now.getTime() - p.maxStaleSec * 1000;
    for (const [k, e] of this.entries) if (e.expiresAt.getTime() < cutoff) { this.entries.delete(k); evicted++; }
    const byRecency = [...this.entries.values()].sort((a, b) => b.lastUsed.getTime() - a.lastUsed.getTime() || (a.key < b.key ? -1 : 1));
    let total = 0;
    let full = false;
    for (const e of byRecency) {
      const size = e.body.byteLength + e.url.length + 256;
      if (full || total + size > p.maxTotalBytes) { full = true; this.entries.delete(e.key); evicted++; continue; }
      total += size;
    }
    return { evicted, totalBytes: total };
  }
}

function clone(e: CachedEntry): CachedEntry {
  return { ...e, headers: { ...e.headers }, body: e.body.slice(), fetchedAt: new Date(e.fetchedAt), changedAt: new Date(e.changedAt), expiresAt: new Date(e.expiresAt), lastUsed: new Date(e.lastUsed) };
}
