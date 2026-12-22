/**
 * PgAdvisoryStore: the advisory plane's normalized store in schema `advisory` (public data, no RLS).
 * All access goes through db.withPublic(); every public method runs in one transaction.
 */
import { fileURLToPath } from 'node:url';
import type {
  Advisory, AdvisoryEnrichment, AdvisorySourceKey, AdvisoryStore, Ecosystem,
} from '@cvecatcher/contracts';
import { decodeAdvisoryCursor, encodeAdvisoryCursor } from '@cvecatcher/contracts';
import type { Db, Sql } from '@cvecatcher/platform-core';
import { cpeVendorProduct } from './cpe.js';
import { compareAdvisoryIds, mergeAdvisoryRecords } from './merge.js';

/** Directory holding this package's migrations (pass to platform-core `migrate`). */
export const ADVISORY_PLANE_MIGRATIONS_DIR = fileURLToPath(new URL('../../migrations/', import.meta.url));

type AdvisoryQuery = { ecosystem: Ecosystem; packageName: string } | { cpeVendor: string; cpeProduct: string };

interface IndexRow { ecosystem: string | null; package_name: string | null; cpe_vendor: string | null; cpe_product: string | null; git_repo?: string }

/**
 * Canonical repository URL for the git_repo index (same rule as matching's `canonicalGitRepo`): https, lower case,
 * no credentials, ".git" or trailing slash. null when not a repository URL.
 */
export function canonicalRepoKey(url: string): string | null {
  let s = url.trim().replace(/^git\+/, '');
  const scp = /^[\w.-]+@([\w.-]+):(.+)$/.exec(s);
  if (scp) s = `https://${scp[1]}/${scp[2]}`;
  s = s.replace(/^(?:git|ssh|http):\/\//, 'https://');
  let u: URL;
  try { u = new URL(s); } catch { return null; }
  if (u.protocol !== 'https:' || !u.hostname) return null;
  const path = u.pathname.replace(/@[^/]*$/, '').replace(/\/+$/, '').replace(/\.git$/i, '');
  return path && path !== '/' ? `https://${u.hostname.toLowerCase()}${path.toLowerCase()}` : null;
}

/** Rows for advisory.affected_index, de-duplicated and sorted. */
export function affectedIndexRows(advisory: Advisory): IndexRow[] {
  const rows = new Map<string, IndexRow>();
  const add = (r: IndexRow) => rows.set(JSON.stringify(r), r);
  for (const r of advisory.affected) {
    if (r.ecosystem && r.packageName) add({ ecosystem: r.ecosystem, package_name: r.packageName, cpe_vendor: null, cpe_product: null });
    const vp = r.cpe ? cpeVendorProduct(r.cpe) : null;
    if (vp) add({ ecosystem: null, package_name: null, cpe_vendor: vp.vendor, cpe_product: vp.product });
    // WP-130 (c): GIT ranges keep their repository as an extra field (contract-change request).
    for (const range of r.ranges as (typeof r.ranges[number] & { repo?: string })[]) {
      const repo = range.type === 'GIT' && range.repo ? canonicalRepoKey(range.repo) : null;
      if (repo) add({ ecosystem: null, package_name: null, cpe_vendor: null, cpe_product: null, git_repo: repo });
    }
  }
  return [...rows.entries()].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)).map(([, r]) => r);
}

function parseBody(body: unknown): Advisory {
  return (typeof body === 'string' ? JSON.parse(body) : structuredClone(body)) as Advisory;
}

const UPSERT_BATCH = 500;
const ENRICH_CHUNK = 5000;

export class PgAdvisoryStore implements AdvisoryStore {
  constructor(private readonly db: Db) {}

  /**
   * Set-based upsert (dogfood: the per-record path took >25 min for npm's ~233k records).
   * Per batch: one alias lookup, one body load, alias merges resolved in memory with a union-find over
   * incoming ids/aliases and the existing records they hit, then a few multi-row writes. Semantics match folding the
   * records one by one (existing records first, best canonical id first, then incoming in order).
   */
  async upsert(advisories: Advisory[]): Promise<{ inserted: number; updated: number }> {
    if (!advisories.length) return { inserted: 0, updated: 0 };
    let inserted = 0, updated = 0;
    for (let off = 0; off < advisories.length; off += UPSERT_BATCH) {
      const r = await this.db.withPublic((sql) => this.upsertBatch(sql, advisories.slice(off, off + UPSERT_BATCH)));
      inserted += r.inserted;
      updated += r.updated;
    }
    return { inserted, updated };
  }

  private async upsertBatch(sql: Sql, batch: Advisory[]): Promise<{ inserted: number; updated: number }> {
    // 1. Existing records reachable through any incoming id/alias.
    const allIds = [...new Set(batch.flatMap((a) => [a.id, ...a.aliases]))];
    const hits = await sql.query<{ alias: string; advisory_id: string }>(
      `SELECT alias, advisory_id FROM advisory.aliases WHERE alias = ANY($1::text[])`, [allIds]);
    const existingOf = new Map(hits.rows.map((r) => [r.alias, r.advisory_id]));
    const existingIds = [...new Set(hits.rows.map((r) => r.advisory_id))];
    const bodies = existingIds.length
      ? await sql.query<{ id: string; body: unknown }>(`SELECT id, body FROM advisory.advisories WHERE id = ANY($1::text[])`, [existingIds])
      : { rows: [] };
    const existingBody = new Map(bodies.rows.map((r) => [r.id, parseBody(r.body)]));

    // 2. Union-find: incoming records sharing an id/alias, or hitting the same existing record, form one group.
    const parent = new Map<string, string>();
    const find = (x: string): string => {
      let r = x;
      while (parent.get(r) !== undefined && parent.get(r) !== r) r = parent.get(r)!;
      parent.set(x, r);
      return r;
    };
    const union = (a: string, b: string) => { const ra = find(a), rb = find(b); if (ra !== rb) parent.set(ra, rb); };
    batch.forEach((a, i) => {
      const node = `in:${i}`;
      parent.set(node, node);
      for (const id of [a.id, ...a.aliases]) {
        const idNode = `id:${id}`;
        if (!parent.has(idNode)) parent.set(idNode, idNode);
        union(node, idNode);
        const ex = existingOf.get(id);
        if (ex) {
          const exNode = `ex:${ex}`;
          if (!parent.has(exNode)) parent.set(exNode, exNode);
          union(node, exNode);
        }
      }
    });
    const groups = new Map<string, { incoming: number[]; existing: Set<string> }>();
    batch.forEach((a, i) => {
      const root = find(`in:${i}`);
      const g = groups.get(root) ?? { incoming: [], existing: new Set<string>() };
      g.incoming.push(i);
      for (const id of [a.id, ...a.aliases]) { const ex = existingOf.get(id); if (ex) g.existing.add(ex); }
      groups.set(root, g);
    });

    // 3. Fold each group exactly like the sequential path.
    let inserted = 0, updated = 0;
    const results: Advisory[] = [];
    const touched = new Set<string>();
    const stale = new Set<string>();
    for (const g of groups.values()) {
      let merged: Advisory | undefined;
      for (const id of [...g.existing].sort(compareAdvisoryIds)) {
        const rec = existingBody.get(id);
        if (rec) merged = merged ? mergeAdvisoryRecords(merged, rec) : rec;
        touched.add(id);
      }
      g.incoming.forEach((i, k) => {
        if (merged === undefined && k === 0) inserted++; else updated++;
        merged = mergeAdvisoryRecords(merged, batch[i]!);
      });
      const result = merged!;
      results.push(result);
      for (const id of g.existing) if (id !== result.id) stale.add(id);
    }

    // 4. Set-based writes.
    await sql.query(
      `INSERT INTO advisory.advisories (id, body, modified, withdrawn)
       SELECT x.id, x.body, x.modified::timestamptz, x.withdrawn::timestamptz
       FROM jsonb_to_recordset($1::jsonb) AS x(id text, body jsonb, modified text, withdrawn text)
       ON CONFLICT (id) DO UPDATE SET body = EXCLUDED.body, modified = EXCLUDED.modified, withdrawn = EXCLUDED.withdrawn`,
      [JSON.stringify(results.map((r) => ({ id: r.id, body: r, modified: r.modified, withdrawn: r.withdrawn ?? null })))]);
    const aliasRows = results.flatMap((r) => [r.id, ...r.aliases].map((alias) => ({ alias, advisory_id: r.id })));
    await sql.query(
      `INSERT INTO advisory.aliases (alias, advisory_id)
       SELECT x.alias, x.advisory_id FROM jsonb_to_recordset($1::jsonb) AS x(alias text, advisory_id text)
       ON CONFLICT (alias) DO UPDATE SET advisory_id = EXCLUDED.advisory_id`, [JSON.stringify(aliasRows)]);
    const reindex = [...new Set([...results.map((r) => r.id), ...touched])];
    await sql.query(`DELETE FROM advisory.affected_index WHERE advisory_id = ANY($1::text[])`, [reindex]);
    const idx = results.flatMap((r) => affectedIndexRows(r).map((x) => ({ advisory_id: r.id, ...x })));
    if (idx.length) {
      await sql.query(
        `INSERT INTO advisory.affected_index (advisory_id, ecosystem, package_name, cpe_vendor, cpe_product, git_repo)
         SELECT x.advisory_id, x.ecosystem, x.package_name, x.cpe_vendor, x.cpe_product, x.git_repo
         FROM jsonb_to_recordset($1::jsonb) AS x(advisory_id text, ecosystem text, package_name text, cpe_vendor text, cpe_product text, git_repo text)`,
        [JSON.stringify(idx)]);
    }
    if (stale.size) {
      // Aliases of stale records were re-pointed above (each result carries its merged aliases); drop leftovers.
      await sql.query(`DELETE FROM advisory.aliases WHERE advisory_id = ANY($1::text[])`, [[...stale]]);
      await sql.query(`DELETE FROM advisory.advisories WHERE id = ANY($1::text[])`, [[...stale]]);
    }
    return { inserted, updated };
  }

  async applyEnrichments(enrichments: AdvisoryEnrichment[]): Promise<number> {
    if (!enrichments.length) return 0;
    return this.db.withPublic(async (sql) => {
      let applied = 0;
      for (let off = 0; off < enrichments.length; off += ENRICH_CHUNK) {
        const chunk = enrichments.slice(off, off + ENRICH_CHUNK);
        const aliases = [...new Set(chunk.map((e) => e.alias))];
        const res = await sql.query<{ alias: string; advisory_id: string }>(
          `SELECT alias, advisory_id FROM advisory.aliases WHERE alias = ANY($1::text[])`, [aliases]);
        const target = new Map(res.rows.map((r) => [r.alias, r.advisory_id]));
        // Last enrichment wins per advisory and field, like the in-memory fake applying them in order.
        const patches = new Map<string, Pick<Advisory, 'kev' | 'epss'>>();
        for (const e of chunk) {
          const id = target.get(e.alias);
          if (!id) continue;
          const p = patches.get(id) ?? {};
          if (e.kev) p.kev = e.kev;
          if (e.epss) p.epss = e.epss;
          patches.set(id, p);
          applied++;
        }
        const list = [...patches.entries()].filter(([, p]) => p.kev || p.epss).map(([id, patch]) => ({ id, patch }));
        if (list.length) {
          await sql.query(
            `UPDATE advisory.advisories a SET body = a.body || x.patch
             FROM jsonb_to_recordset($1::jsonb) AS x(id text, patch jsonb) WHERE a.id = x.id`,
            [JSON.stringify(list)]);
        }
      }
      return applied;
    });
  }

  async get(id: string): Promise<Advisory | null> {
    const res = await this.db.withPublic((sql) =>
      sql.query<{ body: unknown }>(`SELECT body FROM advisory.advisories WHERE id = $1`, [id]));
    const row = res.rows[0];
    return row ? parseBody(row.body) : null;
  }

  async findByAlias(alias: string): Promise<Advisory | null> {
    const res = await this.db.withPublic((sql) =>
      sql.query<{ body: unknown }>(
        `SELECT a.body FROM advisory.aliases al JOIN advisory.advisories a ON a.id = al.advisory_id WHERE al.alias = $1`, [alias]));
    const row = res.rows[0];
    return row ? parseBody(row.body) : null;
  }

  async query(q: AdvisoryQuery): Promise<Advisory[]> {
    const [where, params] = 'ecosystem' in q
      ? q.ecosystem === 'nuget'
        ? ['i.ecosystem = $1 AND lower(i.package_name) = lower($2)', [q.ecosystem, q.packageName]]
        : ['i.ecosystem = $1 AND i.package_name = $2', [q.ecosystem, q.packageName]]
      : ['i.cpe_vendor = $1 AND i.cpe_product = $2', [q.cpeVendor.toLowerCase(), q.cpeProduct.toLowerCase()]];
    const res = await this.db.withPublic((sql) =>
      sql.query<{ id: string; body: unknown }>(
        `SELECT a.id, a.body FROM advisory.advisories a
         WHERE a.id IN (SELECT i.advisory_id FROM advisory.affected_index i WHERE ${where})
         ORDER BY a.id`, params));
    return res.rows.map((r) => parseBody(r.body));
  }

  /**
   * WP-130 (c): advisories with an OSV GIT range for this repository (any URL spelling), ordered by id. Not on the
   * `AdvisoryStore` interface yet (contract-change request: `query({ gitRepo })`); callers duck-type it.
   */
  async queryGitRepo(repo: string): Promise<Advisory[]> {
    const key = canonicalRepoKey(repo);
    if (!key) return [];
    const res = await this.db.withPublic((sql) =>
      sql.query<{ body: unknown }>(
        `SELECT a.body FROM advisory.advisories a
         WHERE a.id IN (SELECT i.advisory_id FROM advisory.affected_index i WHERE i.git_repo = $1)
         ORDER BY a.id
         LIMIT 2000`, [key])); // bounded: a commit of a huge repo (linux) must not load every advisory ever written for it
    return res.rows.map((r) => parseBody(r.body));
  }

  async listModifiedSince(since: string, limit: number): Promise<Advisory[]> {
    if (limit <= 0) return [];
    const c = decodeAdvisoryCursor(since);
    const res = await this.db.withPublic((sql) =>
      c.id === null
        ? sql.query<{ body: unknown }>(
            `SELECT body FROM advisory.advisories WHERE modified > $1::timestamptz ORDER BY modified, id LIMIT $2`,
            [c.modified || '-infinity', limit])
        : sql.query<{ body: unknown }>(
            `SELECT body FROM advisory.advisories WHERE (modified, id) > ($1::timestamptz, $2) ORDER BY modified, id LIMIT $3`,
            [c.modified, c.id, limit]));
    return res.rows.map((r) => parseBody(r.body));
  }

  async headCursor(): Promise<string | null> {
    const res = await this.db.withPublic((sql) =>
      sql.query<{ body: unknown }>(`SELECT body FROM advisory.advisories ORDER BY modified DESC, id DESC LIMIT 1`));
    const row = res.rows[0];
    if (!row) return null;
    const a = parseBody(row.body);
    return encodeAdvisoryCursor(a.modified, a.id);
  }

  async getCursor(source: AdvisorySourceKey): Promise<string | null> {
    const res = await this.db.withPublic((sql) =>
      sql.query<{ cursor: string | null }>(`SELECT cursor FROM advisory.feed_cursors WHERE source = $1`, [source]));
    return res.rows[0]?.cursor ?? null;
  }

  async setCursor(source: AdvisorySourceKey, cursor: string | null): Promise<void> {
    await this.db.withPublic((sql) =>
      sql.query(
        `INSERT INTO advisory.feed_cursors (source, cursor, updated_at) VALUES ($1, $2, now())
         ON CONFLICT (source) DO UPDATE SET cursor = EXCLUDED.cursor, updated_at = EXCLUDED.updated_at`,
        [source, cursor]));
  }
}
