// Cross-tenant match cache in front of the matcher.
//
// Match results for an asset depend only on (a) the asset fields the candidate lookup and the matcher read and (b)
// public advisory data. So "which advisories affect npm:lodash@4.17.20" can be computed once per advisory snapshot and
// shared by every tenant that has that package@version. This module is pure (no I/O of its own): the cache store and
// the advisory store are injected.
//
// What goes into the shared cache is public-only by construction:
//  - key   = sha256 of the asset's MATCH IDENTITY (ecosystem, name, version, purl, CPE, distro, ...), never an asset id,
//            target, manifest path or tenant id. Hashed, so no package name (public or private) is stored in clear;
//  - value = sorted candidate advisory ids, a hash of their affected ranges, and the (advisoryId, matchedBy,
//            affectedIndex) hits, all derived from public advisory data;
//  - advisoryRevision = the advisory-plane snapshot the value was computed at; any other revision is a miss.
// Candidates are rebuilt per tenant from the tenant's own assets, so findings stay tenant-scoped.
//
// Equivalence with the uncached path (detect's computeMatch: candidate lookup over the whole SBOM, one matcher call):
// the matcher decides every (asset, advisory) pair independently, and an asset's candidate advisories are exactly
// what its own store queries return (candidateAdvisoryQueries). The rebuild applies the matcher's own order and its
// one-candidate-per-(asset id, advisory) rule, so the output is byte-identical (tested on the golden corpus and a
// synthetic multi-tenant world in products/detect/test/match-cache*.test.ts).
import { canonicalJson, sha256Hex, type Advisory, type AdvisoryStore, type Asset, type MatchCandidate, type Matcher, type Sbom } from '@cvecatcher/contracts';
import { advisoryQueries, type AdvisoryQuery } from './candidates.js';

/** Bump when matching semantics change in a way the matcher id does not capture: every old entry becomes a miss. */
export const MATCH_CACHE_FORMAT = 1;

/** The asset fields the candidate lookup and the matcher read. Everything else (id, location, tenant) is excluded. */
export interface MatchIdentity {
  ecosystem: string | null;
  name: string;
  version: string;
  versionStatus: string | null;
  purl: string | null;
  cpe: string | null;
  vendor: string | null;
  product: string | null;
  distro: { name: string; version: string } | null;
}

export function matchIdentityOf(asset: Asset): MatchIdentity {
  return {
    ecosystem: asset.ecosystem ?? null,
    name: asset.name,
    version: asset.version,
    versionStatus: asset.versionStatus ?? null,
    purl: asset.purl ?? null,
    cpe: asset.cpe ?? null,
    vendor: asset.vendor ?? null,
    product: asset.product ?? null,
    distro: asset.distro ? { name: asset.distro.name, version: asset.distro.version } : null,
  };
}

/**
 * Cache key of an asset: sha256 over the cache format, the matcher id (a matcher configured differently must not share
 * entries) and the match identity. Two assets of different tenants with the same package@version get the same key.
 */
export function matchCacheKey(asset: Asset, matcherId: string): string {
  return sha256Hex(canonicalJson({ f: MATCH_CACHE_FORMAT, m: matcherId, i: matchIdentityOf(asset) }));
}

/** One matching advisory for a match identity (the first matching affected entry, as the matcher reports it). */
export interface CachedHit {
  advisoryId: string;
  matchedBy: MatchCandidate['matchedBy'];
  affectedIndex: number;
}

export interface MatchCacheEntry {
  key: string;
  /** Advisory-plane snapshot (AdvisoryStore.headCursor(), '' when empty) the entry was computed at. */
  advisoryRevision: string;
  /** Candidate advisories the store returned for the identity, sorted. */
  advisoryIds: string[];
  /** sha256 over the candidates' (id, modified, withdrawn, affected): what the range evaluation saw. */
  rangeHash: string;
  /** Matching advisories, sorted by advisoryId. */
  hits: CachedHit[];
}

/** Shared (cross-tenant) store of match results. Public data only: see the module comment. */
export interface MatchCacheStore {
  /** Entries for these keys computed at exactly `advisoryRevision`; other revisions are misses. */
  getMany(keys: readonly string[], advisoryRevision: string): Promise<Map<string, MatchCacheEntry>>;
  /** Insert or replace by key. */
  putMany(entries: readonly MatchCacheEntry[]): Promise<void>;
  /** Drops entries of any other revision; returns how many. */
  pruneStale(advisoryRevision: string): Promise<number>;
}

export class InMemoryMatchCacheStore implements MatchCacheStore {
  private readonly entries = new Map<string, MatchCacheEntry>();
  async getMany(keys: readonly string[], advisoryRevision: string) {
    const out = new Map<string, MatchCacheEntry>();
    for (const k of keys) {
      const e = this.entries.get(k);
      if (e && e.advisoryRevision === advisoryRevision) out.set(k, structuredClone(e));
    }
    return out;
  }
  async putMany(entries: readonly MatchCacheEntry[]) {
    for (const e of entries) this.entries.set(e.key, structuredClone(e));
  }
  async pruneStale(advisoryRevision: string) {
    let n = 0;
    for (const [k, e] of this.entries) if (e.advisoryRevision !== advisoryRevision) { this.entries.delete(k); n++; }
    return n;
  }
  get size(): number { return this.entries.size; }
}

export interface MatchThroughCacheStats {
  assets: number;
  identities: number;
  hits: number;
  misses: number;
  /** AdvisoryStore.query calls made for the misses (deduplicated across them). */
  candidateQueries: number;
  /** Matcher.match calls (0 when every identity hit, else 1). */
  matcherCalls: number;
  /** Entries written (0 when the revision moved during the match: nothing stale is written). */
  written: number;
}

export interface MatchThroughCacheOptions {
  sbom: Sbom;
  advisories: Pick<AdvisoryStore, 'query'>;
  matcher: Matcher;
  cache: MatchCacheStore;
  /** Identifies the matcher and its configuration (e.g. 'default'); part of the key. */
  matcherId: string;
  /** Advisory snapshot read BEFORE the match (AdvisoryStore.headCursor() ?? ''). */
  advisoryRevision: string;
  /** Snapshot again AFTER the misses were computed; entries are written only if it still equals advisoryRevision. */
  revisionAfter?: () => Promise<string>;
  /** Called around each store query and matcher call (metering). */
  onCandidateQuery?: (ms: number) => void;
  onMatcherCall?: (ms: number) => void;
}

const cmpStr = (a: string, b: string) => (a < b ? -1 : a > b ? 1 : 0);

/**
 * The candidates `matcher.match(sbom, collectCandidateAdvisories(store, sbom.components))` returns, computing only the
 * match identities the cache does not hold at `advisoryRevision`.
 */
export async function matchThroughCache(o: MatchThroughCacheOptions): Promise<{ candidates: MatchCandidate[]; stats: MatchThroughCacheStats }> {
  const keyOf = new Map<Asset, string>();
  const repOf = new Map<string, Asset>();
  for (const a of o.sbom.components) {
    const k = matchCacheKey(a, o.matcherId);
    keyOf.set(a, k);
    if (!repOf.has(k)) repOf.set(k, a);
  }
  const keys = [...repOf.keys()].sort(cmpStr);
  const cached = keys.length ? await o.cache.getMany(keys, o.advisoryRevision) : new Map<string, MatchCacheEntry>();
  const missing = keys.filter((k) => !cached.has(k));
  const stats: MatchThroughCacheStats = {
    assets: o.sbom.components.length, identities: keys.length, hits: keys.length - missing.length, misses: missing.length,
    candidateQueries: 0, matcherCalls: 0, written: 0,
  };

  const hitsOf = new Map<string, CachedHit[]>();
  for (const [k, e] of cached) hitsOf.set(k, e.hits);

  if (missing.length) {
    // 1. Candidate lookup: each distinct store query once, in sorted order (as collectCandidateAdvisories does).
    const queriesOf = new Map<string, string[]>();
    const queries = new Map<string, AdvisoryQuery>();
    for (const k of missing) {
      const qs = advisoryQueries(repOf.get(k)!).map((q) => { const s = canonicalJson(q); queries.set(s, q); return s; });
      queriesOf.set(k, [...new Set(qs)]);
    }
    const resultOf = new Map<string, Advisory[]>();
    for (const s of [...queries.keys()].sort(cmpStr)) {
      const t0 = performance.now();
      resultOf.set(s, await o.advisories.query(queries.get(s)!));
      o.onCandidateQuery?.(performance.now() - t0);
      stats.candidateQueries++;
    }
    // 2. Per identity: its own candidate advisories (the union of its queries' results, by id).
    const candOf = new Map<string, Map<string, Advisory>>();
    const all = new Map<string, Advisory>();
    for (const k of missing) {
      const byId = new Map<string, Advisory>();
      for (const s of queriesOf.get(k)!) for (const adv of resultOf.get(s)!) { byId.set(adv.id, adv); all.set(adv.id, adv); }
      candOf.set(k, byId);
    }
    // 3. One matcher call over one synthetic asset per identity (id = key, so representatives never collide) and the
    //    union of their candidates; each pair is decided independently, so filtering a hit to the identity's own
    //    candidates equals matching the identity against only those.
    const reps = missing.map((k) => ({ ...repOf.get(k)!, id: k }));
    const advs = [...all.values()].sort((a, b) => cmpStr(a.id, b.id));
    const fresh = new Map<string, CachedHit[]>(missing.map((k) => [k, []]));
    if (advs.length) {
      const t0 = performance.now();
      const out = o.matcher.match({ ...o.sbom, components: reps }, advs);
      o.onMatcherCall?.(performance.now() - t0);
      stats.matcherCalls++;
      for (const c of out) {
        if (!candOf.get(c.asset.id)?.has(c.advisoryId)) continue;
        fresh.get(c.asset.id)!.push({ advisoryId: c.advisoryId, matchedBy: c.matchedBy, affectedIndex: c.affectedIndex });
      }
    }
    const entries: MatchCacheEntry[] = missing.map((k) => {
      const cands = [...candOf.get(k)!.values()].sort((a, b) => cmpStr(a.id, b.id));
      const hits = firstPerAdvisory(fresh.get(k)!);
      hitsOf.set(k, hits);
      return {
        key: k, advisoryRevision: o.advisoryRevision, advisoryIds: cands.map((a) => a.id), hits,
        rangeHash: sha256Hex(canonicalJson(cands.map((a) => [a.id, a.modified, a.withdrawn ?? null, a.affected]))),
      };
    });
    // A revision that moved while we computed would label newer data with an older snapshot: skip the write.
    if (!o.revisionAfter || (await o.revisionAfter()) === o.advisoryRevision) {
      await o.cache.putMany(entries);
      stats.written = entries.length;
    }
  }

  return { candidates: rebuild(o.sbom, keyOf, hitsOf), stats };
}

/** One hit per advisory (the lowest affectedIndex, as the matcher reports the first matching entry), sorted. */
function firstPerAdvisory(hits: readonly CachedHit[]): CachedHit[] {
  const by = new Map<string, CachedHit>();
  for (const h of hits) {
    const prev = by.get(h.advisoryId);
    if (!prev || h.affectedIndex < prev.affectedIndex) by.set(h.advisoryId, h);
  }
  return [...by.values()].sort((a, b) => cmpStr(a.advisoryId, b.advisoryId));
}

/**
 * Tenant candidates from cached hits, in DefaultMatcher's output order: assets by (id, canonical JSON), one candidate
 * per (asset id, advisory), sorted by (asset id, advisoryId, affectedIndex).
 */
function rebuild(sbom: Sbom, keyOf: Map<Asset, string>, hitsOf: Map<string, CachedHit[]>): MatchCandidate[] {
  const canon = new Map<Asset, string>();
  const c = (a: Asset) => { let s = canon.get(a); if (s === undefined) { s = canonicalJson(a); canon.set(a, s); } return s; };
  const assets = [...sbom.components].sort((a, b) => cmpStr(a.id, b.id) || cmpStr(c(a), c(b)));
  const seen = new Set<string>();
  const out: MatchCandidate[] = [];
  for (const asset of assets) {
    for (const h of hitsOf.get(keyOf.get(asset)!) ?? []) {
      const k = `${asset.id}\u0000${h.advisoryId}`;
      if (seen.has(k)) continue;
      seen.add(k);
      out.push({ tenantId: sbom.tenantId, advisoryId: h.advisoryId, asset, matchedBy: h.matchedBy, affectedIndex: h.affectedIndex });
    }
  }
  return out.sort((a, b) => cmpStr(a.asset.id, b.asset.id) || cmpStr(a.advisoryId, b.advisoryId) || a.affectedIndex - b.affectedIndex);
}
