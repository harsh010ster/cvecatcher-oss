/**
 * CsafFeed (key "vendor-csaf"): reads CSAF 2.0 trusted providers.
 * Discovery: provider-metadata.json -> distributions -> ROLIE feed (JSON) or directory changes.csv -> documents.
 * See README.md in this directory for the cursor format and paging rules.
 */
import { canonicalJson, type Advisory, type AdvisoryFeed, type AdvisoryFeedPage, type Clock, type HttpClient, type Logger } from '@cvecatcher/contracts';
import { CsafDocumentError, mapCsafDocument } from './mapping.js';
import { DEFAULT_CSAF_PROVIDERS, type CsafProviderConfig } from './providers.js';
import type { CsafDocument, CsafProviderMetadata, RolieFeed } from './types.js';

export interface CsafFeedOptions {
  http: HttpClient;
  logger: Logger;
  /** Providers to read, in order. Default: DEFAULT_CSAF_PROVIDERS (Red Hat, Cisco, Siemens). */
  providers?: readonly CsafProviderConfig[];
  /**
   * Bootstrap window: with a null cursor, only documents updated strictly after this ISO timestamp are read.
   * Default: none (the whole history; Red Hat VEX alone is tens of thousands of documents).
   */
  since?: string;
  /** Documents fetched per page (fetchSince call). Default 50. */
  pageSize?: number;
  /** How long a distribution listing (ROLIE feed / changes.csv) is reused between pages. Default 10 min; 0 disables. */
  listingTtlMs?: number;
  /** Documents larger than this are skipped. Default 64 MiB. */
  maxDocumentBytes?: number;
  clock?: Clock;
}

interface Distribution {
  provider: CsafProviderConfig;
  kind: 'rolie' | 'directory';
  url: string;
}

interface Entry { url: string; updated: string }

/** Serialized as canonical JSON; opaque to callers. */
interface CursorState {
  v: 1;
  /** Per-distribution watermark: newest `updated` of a fully processed pass. */
  marks: Record<string, string>;
  /** Resume point inside the distribution being processed (entries are ordered by updated, then url). */
  pos: { dist: string; updated: string; url: string } | null;
}

const PUBLIC_TLP = new Set(['WHITE', 'CLEAR']);
const textDecoder = new TextDecoder();

class TransientHttpError extends Error {
  constructor(url: string, status: number) {
    super(`HTTP ${status} for ${url}`);
    this.name = 'TransientHttpError';
  }
}

function toIso(value: unknown): string | null {
  if (typeof value !== 'string') return null;
  const t = Date.parse(value);
  return Number.isNaN(t) ? null : new Date(t).toISOString();
}

function compareEntry(a: { updated: string; url: string }, b: { updated: string; url: string }): number {
  if (a.updated !== b.updated) return a.updated < b.updated ? -1 : 1;
  return a.url < b.url ? -1 : a.url > b.url ? 1 : 0;
}

export function decodeCsafCursor(cursor: string | null): CursorState {
  if (cursor === null || cursor === '') return { v: 1, marks: {}, pos: null };
  let raw: unknown;
  try { raw = JSON.parse(cursor); } catch { throw new Error('vendor-csaf: malformed cursor'); }
  const c = raw as Partial<CursorState>;
  if (!c || c.v !== 1 || typeof c.marks !== 'object' || c.marks === null) throw new Error('vendor-csaf: unsupported cursor');
  const marks: Record<string, string> = {};
  for (const [k, v] of Object.entries(c.marks)) if (typeof v === 'string') marks[k] = v;
  const p = c.pos;
  const pos = p && typeof p.dist === 'string' && typeof p.updated === 'string' && typeof p.url === 'string' ? { dist: p.dist, updated: p.updated, url: p.url } : null;
  return { v: 1, marks, pos };
}

function encodeCursor(s: CursorState): string {
  return canonicalJson(s);
}

/** Parses changes.csv: lines of `"relative/path.json","2026-01-01T00:00:00Z"` (quotes optional). */
export function parseChangesCsv(text: string): { path: string; updated: string }[] {
  const out: { path: string; updated: string }[] = [];
  for (const line of text.split(/\r?\n/)) {
    if (!line.trim()) continue;
    const fields: string[] = [];
    let cur = '', quoted = false;
    for (let i = 0; i < line.length; i++) {
      const ch = line[i]!;
      if (quoted) {
        if (ch === '"' && line[i + 1] === '"') { cur += '"'; i++; }
        else if (ch === '"') quoted = false;
        else cur += ch;
      } else if (ch === '"') quoted = true;
      else if (ch === ',') { fields.push(cur); cur = ''; }
      else cur += ch;
    }
    fields.push(cur);
    const [path, updated] = fields.map((f) => f.trim());
    if (path && updated) out.push({ path, updated });
  }
  return out;
}

export class CsafFeed implements AdvisoryFeed {
  readonly key = 'vendor-csaf' as const;
  private readonly http: HttpClient;
  private readonly logger: Logger;
  private readonly providers: readonly CsafProviderConfig[];
  private readonly since: string;
  private readonly pageSize: number;
  private readonly listingTtlMs: number;
  private readonly maxDocumentBytes: number;
  private readonly clock: Clock;
  private readonly listings = new Map<string, { at: number; entries: Entry[] }>();

  constructor(opts: CsafFeedOptions) {
    this.http = opts.http;
    this.logger = opts.logger.child({ feed: 'vendor-csaf' });
    this.providers = opts.providers ?? DEFAULT_CSAF_PROVIDERS;
    this.since = opts.since ? (toIso(opts.since) ?? '') : '';
    this.pageSize = opts.pageSize ?? 50;
    this.listingTtlMs = opts.listingTtlMs ?? 10 * 60_000;
    this.maxDocumentBytes = opts.maxDocumentBytes ?? 64 * 1024 * 1024;
    this.clock = opts.clock ?? { now: () => new Date() };
  }

  async fetchSince(cursor: string | null, opts?: { pageSize?: number }): Promise<AdvisoryFeedPage> {
    const state = decodeCsafCursor(cursor);
    const limit = Math.max(1, Math.min(1000, Math.floor(opts?.pageSize ?? this.pageSize)));
    const dists = await this.distributions();
    let start = 0;
    if (state.pos) {
      const idx = dists.findIndex((d) => d.url === state.pos!.dist);
      if (idx >= 0) start = idx; else state.pos = null;
    }
    const advisories: Advisory[] = [];
    let fetched = 0;
    let hasMore = false;
    for (let i = start; i < dists.length; i++) {
      const dist = dists[i]!;
      if (fetched >= limit) {
        hasMore = true;
        state.pos = { dist: dist.url, updated: '', url: '' };
        break;
      }
      let entries: Entry[];
      try {
        entries = await this.listEntries(dist);
      } catch (e) {
        if (e instanceof TransientHttpError) throw e;
        this.logger.warn('csaf distribution listing failed; skipped this pass', { provider: dist.provider.name, distribution: dist.url, error: (e as Error).message });
        continue;
      }
      const mark = state.marks[dist.url] ?? this.since;
      const after = state.pos?.dist === dist.url ? state.pos : null;
      const pending = entries.filter((e) => e.updated > mark && (!after || compareEntry(e, after) > 0)).sort(compareEntry);
      const take = pending.slice(0, limit - fetched);
      for (const e of take) {
        advisories.push(...(await this.fetchDocument(dist, e)));
        fetched++;
      }
      if (take.length < pending.length) {
        const last = take.at(-1)!;
        state.pos = { dist: dist.url, updated: last.updated, url: last.url };
        hasMore = true;
        break;
      }
      // Distribution exhausted for this pass: advance its watermark.
      const newest = pending.reduce((m, e) => (e.updated > m ? e.updated : m), mark);
      if (newest) state.marks[dist.url] = newest;
      state.pos = null;
    }
    if (!hasMore) state.pos = null;
    this.logger.info('csaf page fetched', { documents: fetched, advisories: advisories.length, hasMore });
    return { advisories, enrichments: [], nextCursor: encodeCursor(state), hasMore };
  }

  private async getText(url: string, accept: string): Promise<{ status: number; text: string; bytes: number }> {
    const res = await this.http.request({ method: 'GET', url, headers: { accept }, timeoutMs: 120_000 });
    if (res.status === 429 || res.status >= 500) throw new TransientHttpError(url, res.status);
    return { status: res.status, text: res.status === 200 && res.body.length <= this.maxDocumentBytes ? textDecoder.decode(res.body) : '', bytes: res.body.length };
  }

  /** Public distributions of every configured provider, in configuration order. Providers that fail are skipped. */
  private async distributions(): Promise<Distribution[]> {
    const out: Distribution[] = [];
    const seen = new Set<string>();
    for (const provider of this.providers) {
      let meta: CsafProviderMetadata;
      try {
        const res = await this.getText(provider.metadataUrl, 'application/json');
        if (res.status !== 200) throw new Error(`HTTP ${res.status}`);
        meta = JSON.parse(res.text) as CsafProviderMetadata;
        if (typeof meta.metadata_version !== 'string' || !meta.metadata_version.startsWith('2.')) throw new Error(`unsupported metadata_version ${String(meta.metadata_version)}`);
      } catch (e) {
        if (e instanceof TransientHttpError) throw e;
        this.logger.warn('csaf provider metadata unavailable; provider skipped', { provider: provider.name, error: (e as Error).message });
        continue;
      }
      const wanted = (url: string) => !provider.distributions || provider.distributions.some((p) => url.startsWith(p));
      for (const d of meta.distributions ?? []) {
        const candidates: Distribution[] = [];
        if (typeof d.directory_url === 'string' && /^https:\/\//i.test(d.directory_url)) {
          candidates.push({ provider, kind: 'directory', url: d.directory_url.endsWith('/') ? d.directory_url : `${d.directory_url}/` });
        }
        for (const f of d.rolie?.feeds ?? []) {
          if (typeof f.url !== 'string' || !/^https:\/\//i.test(f.url)) continue;
          if (!PUBLIC_TLP.has((f.tlp_label ?? '').toUpperCase())) continue;
          candidates.push({ provider, kind: 'rolie', url: f.url });
        }
        for (const c of candidates) if (wanted(c.url) && !seen.has(c.url)) { seen.add(c.url); out.push(c); }
      }
    }
    return out;
  }

  private async listEntries(dist: Distribution): Promise<Entry[]> {
    const now = this.clock.now().getTime();
    const cached = this.listings.get(dist.url);
    if (cached && this.listingTtlMs > 0 && now - cached.at < this.listingTtlMs) return cached.entries;
    const entries = dist.kind === 'rolie' ? await this.listRolie(dist.url) : await this.listDirectory(dist.url);
    if (this.listingTtlMs > 0) this.listings.set(dist.url, { at: now, entries });
    return entries;
  }

  private async listRolie(url: string): Promise<Entry[]> {
    const res = await this.getText(url, 'application/json');
    if (res.status !== 200) throw new Error(`ROLIE feed HTTP ${res.status}`);
    const feed = JSON.parse(res.text) as RolieFeed;
    const out: Entry[] = [];
    for (const e of feed.feed?.entry ?? []) {
      const href = e.content?.src ?? e.link?.find((l) => l.rel === 'self')?.href;
      const updated = toIso(e.updated);
      if (typeof href !== 'string' || !/^https:\/\//i.test(href) || !updated) continue;
      out.push({ url: href, updated });
    }
    return out;
  }

  private async listDirectory(dir: string): Promise<Entry[]> {
    const res = await this.getText(new URL('changes.csv', dir).href, 'text/csv');
    if (res.status !== 200) throw new Error(`changes.csv HTTP ${res.status}`);
    const out: Entry[] = [];
    for (const row of parseChangesCsv(res.text)) {
      const updated = toIso(row.updated);
      let href: string;
      try { href = new URL(row.path, dir).href; } catch { continue; }
      // Entries must stay inside the distribution directory (no "../" or absolute URLs to other hosts).
      if (!updated || !href.startsWith(dir) || !href.endsWith('.json')) continue;
      out.push({ url: href, updated });
    }
    return out;
  }

  private async fetchDocument(dist: Distribution, entry: Entry): Promise<Advisory[]> {
    const res = await this.getText(entry.url, 'application/json');
    if (res.status !== 200) {
      this.logger.warn('csaf document not retrievable; skipped', { provider: dist.provider.name, url: entry.url, status: res.status });
      return [];
    }
    if (res.bytes > this.maxDocumentBytes) {
      this.logger.warn('csaf document too large; skipped', { provider: dist.provider.name, url: entry.url, bytes: res.bytes });
      return [];
    }
    try {
      const doc = JSON.parse(res.text) as CsafDocument;
      const mapped = mapCsafDocument(doc, { url: entry.url, synthesizeCpe: dist.provider.synthesizeCpe === true });
      if (mapped.unmappedProducts) this.logger.debug('csaf products without cpe/purl', { url: entry.url, count: mapped.unmappedProducts });
      return mapped.advisories;
    } catch (e) {
      if (!(e instanceof SyntaxError) && !(e instanceof CsafDocumentError)) throw e;
      this.logger.warn('csaf document invalid; skipped', { provider: dist.provider.name, url: entry.url, error: e.message });
      return [];
    }
  }
}
