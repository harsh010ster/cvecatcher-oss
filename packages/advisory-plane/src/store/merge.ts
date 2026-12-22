/**
 * Pure alias-merge rules for the advisory store. Same behaviour as InMemoryAdvisoryStore
 * (contracts/fakes) with three deterministic refinements, documented in src/store/README.md:
 *   1. affected ranges are replaced per range identity (origin record + purl / cpe / ecosystem+package), not
 *      wholesale; different source records about one vulnerability are unioned (contracts v0.3),
 *      so a vendor CSAF record for a CVE does not wipe the OSV ranges of the same CVE;
 *   2. `modified` is the max of the merged records, so listModifiedSince() sees every change;
 *   3. aliases and sources are sorted.
 */
import type { Advisory, AffectedRange } from '@cvecatcher/contracts';

/** Canonical id preference: CVE > GHSA > anything else, ties broken by string order. */
export function canonicalAdvisoryRank(id: string): number {
  return id.startsWith('CVE-') ? 0 : id.startsWith('GHSA-') ? 1 : 2;
}

export function compareAdvisoryIds(a: string, b: string): number {
  return canonicalAdvisoryRank(a) - canonicalAdvisoryRank(b) || (a < b ? -1 : a > b ? 1 : 0);
}

export function pickCanonicalId(ids: Iterable<string>): string {
  const sorted = [...new Set(ids)].sort(compareAdvisoryIds);
  if (!sorted.length) throw new Error('pickCanonicalId: no ids');
  return sorted[0]!;
}

/** Identity of an affected range: two ranges with the same key describe the same package/product. */
export function affectedRangeKey(r: AffectedRange): string {
  // contracts v0.3: the origin record is part of the identity, so records sharing an alias are unioned.
  return [r.origin ?? '', r.purl ?? '', r.cpe ?? '', r.ecosystem ?? '', r.packageName ?? ''].join('\u0000');
}

function mergeAffected(existing: AffectedRange[], incoming: AffectedRange[]): AffectedRange[] {
  if (!incoming.length) return existing;
  const keys = new Set(incoming.map(affectedRangeKey));
  return [...existing.filter((r) => !keys.has(affectedRangeKey(r))), ...incoming];
}

function laterOf(a: string, b: string): string {
  const ta = Date.parse(a), tb = Date.parse(b);
  if (Number.isNaN(ta) || Number.isNaN(tb)) return a > b ? a : b;
  return tb > ta ? b : a;
}

/** Re-labels `merged` with its canonical id; every other id becomes an alias. */
export function withCanonicalId(merged: Advisory): Advisory {
  const allIds = [...new Set([merged.id, ...merged.aliases])];
  const id = pickCanonicalId(allIds);
  return { ...merged, id, aliases: allIds.filter((x) => x !== id).sort() };
}

/**
 * WP-130 (gap d): local extension of `Advisory` until the contract carries it (contract-change request in the PR).
 * `withdrawnBy` lists the source records (range origins, e.g. "GHSA-…", "PYSEC-…", "NVD:CVE-…") that withdrew this
 * vulnerability. The merged advisory is withdrawn only when every source record that still asserts affected ranges has
 * withdrawn it; a withdrawn source's own ranges are emptied so they never match, and its re-publication (the same
 * source without `withdrawn`) brings it back. The result no longer depends on the order the sources arrive in.
 */
export type AdvisoryWithWithdrawals = Advisory & { withdrawnBy?: string[] };

/**
 * The source records an advisory speaks for: the origins of its ranges, else the origin its source would give them
 * (NVD ranges carry "NVD:<cve>", so a Rejected NVD record without configurations still withdraws the NVD ranges;
 * integrator review, wave 23), else its own id.
 */
export function sourceRecordIds(a: Advisory): string[] {
  const origins = [...new Set(a.affected.map((r) => r.origin).filter((o): o is string => typeof o === 'string' && o.length > 0))];
  if (origins.length) return origins.sort();
  return [a.sources.length === 1 && a.sources[0] === 'nvd' ? `NVD:${a.id}` : a.id];
}

/** Withdrawn source records of a stored advisory; records stored before WP-130 carry only `withdrawn`. */
function withdrawnSet(a: AdvisoryWithWithdrawals): Set<string> {
  if (a.withdrawnBy) return new Set(a.withdrawnBy);
  return new Set(a.withdrawn ? sourceRecordIds(a) : []);
}

const asserts = (r: AffectedRange) => r.ranges.some((x) => x.events.length > 0) || (r.versions?.length ?? 0) > 0;

/**
 * Merges `incoming` into `existing` (both may carry any of each other's ids). Incoming scalar fields win,
 * as in the in-memory fake. Idempotent: merge(merge(e, a), a) equals merge(e, a).
 * Withdrawal is tracked per source record (see `AdvisoryWithWithdrawals`).
 */
export function mergeAdvisoryRecords(existing: Advisory | undefined, incoming: Advisory): Advisory {
  const a = structuredClone(incoming) as AdvisoryWithWithdrawals;
  if (!existing) {
    const first = withCanonicalId({ ...a, sources: [...new Set(a.sources)].sort() }) as AdvisoryWithWithdrawals;
    return applyWithdrawals(first, withdrawnSet(a), a.withdrawn);
  }
  const e = structuredClone(existing) as AdvisoryWithWithdrawals;
  const withdrawnBy = withdrawnSet(e);
  for (const id of withdrawnSet(a)) withdrawnBy.add(id);
  if (!a.withdrawn) for (const id of sourceRecordIds(a)) if (!(a.withdrawnBy ?? []).includes(id)) withdrawnBy.delete(id);
  // A withdrawn source must not overwrite the live sources' severity and text (WP-95 rule, now for GHSA/NVD too).
  const scalars = a.withdrawn ? { ...a, summary: e.summary, cvss: e.cvss, ...(e.details !== undefined ? { details: e.details } : {}) } : a;
  const merged: AdvisoryWithWithdrawals = {
    ...e,
    ...scalars,
    aliases: [...new Set([...e.aliases, e.id, a.id, ...a.aliases])],
    sources: [...new Set([...e.sources, ...a.sources])].sort(),
    affected: mergeAffected(e.affected, a.affected),
    cvss: scalars.cvss.length ? scalars.cvss : e.cvss,
    modified: laterOf(e.modified, a.modified),
  };
  if (a.withdrawn && e.details === undefined) delete merged.details;
  const kev = a.kev ?? e.kev;
  const epss = a.epss ?? e.epss;
  if (kev) merged.kev = kev; else delete merged.kev;
  if (epss) merged.epss = epss; else delete merged.epss;
  const latest = [e.withdrawn, a.withdrawn].filter((x): x is string => !!x).reduce<string | undefined>((m, x) => (m ? laterOf(m, x) : x), undefined);
  return applyWithdrawals(withCanonicalId(merged) as AdvisoryWithWithdrawals, withdrawnBy, latest);
}

/**
 * Empties the ranges of withdrawn sources and sets `withdrawn` only when no live source still asserts a range.
 * An advisory whose sources all withdrew keeps its ranges (so a reader can see what was withdrawn).
 */
function applyWithdrawals(m: AdvisoryWithWithdrawals, withdrawnBy: Set<string>, when: string | undefined): Advisory {
  delete m.withdrawn;
  delete m.withdrawnBy;
  if (!withdrawnBy.size) return m;
  m.withdrawnBy = [...withdrawnBy].sort();
  const live = m.affected.filter((r) => asserts(r) && !withdrawnBy.has(r.origin ?? m.id));
  if (!live.length) {
    m.withdrawn = when ?? m.modified;
    return m;
  }
  m.affected = m.affected.map((r) => {
    if (!withdrawnBy.has(r.origin ?? m.id) || !asserts(r)) return r;
    const { versions: _v, ...rest } = r;
    return { ...rest, ranges: [] };
  });
  return m;
}
