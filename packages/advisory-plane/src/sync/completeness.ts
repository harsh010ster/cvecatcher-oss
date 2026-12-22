/**
 * Corpus completeness self-check. "The CVE exists but we have no record" must be something we measure, not
 * something a customer finds. A job samples N advisories per ecosystem from each upstream (OSV, GHSA, NVD), maps them
 * with our own mappers and checks that the store has a record for each (by id or any alias) with the same affected
 * ranges for that source record. Every difference is an "advisory-missing" learning item (the WP-129 format: cause
 * `advisory-missing-in-our-data`, with a minimal reproduction), so the miss is triaged instead of lost.
 *
 * Two halves, so the check runs offline in tests and the CLI harness:
 *   - `fetchUpstreamSample` (network) returns a `CompletenessSample`: raw upstream records, JSON-serialisable; save it
 *     to replay later;
 *   - `checkCorpusCompleteness` (store only) compares a sample with the store. Pure apart from store reads; output sorted.
 */
import { canonicalJson, sha256Hex, type Advisory, type AdvisoryStore, type AffectedRange, type HttpClient, type Logger } from '@cvecatcher/contracts';
import { mapGhsaAdvisory, type GhsaAdvisory } from '../feeds/ghsa/map.js';
import { mapNvdCve } from '../feeds/nvd/mapping.js';
import type { NvdCve, NvdCveResponse } from '../feeds/nvd/types.js';
import { OSV_BASE_URL, parseModifiedIdCsv } from '../feeds/osv/feed.js';
import { mapOsvRecord, type OsvRecord } from '../feeds/osv/map.js';
import { noopLogger } from '../feeds/osv/common.js';
import { affectedRangeKey } from '../store/merge.js';

export type UpstreamSource = 'osv' | 'ghsa' | 'nvd';

/** Raw upstream records, as fetched (or recorded). */
export interface CompletenessSample {
  generatedAt: string;
  osv: { ecosystem: string; records: OsvRecord[] }[];
  ghsa: GhsaAdvisory[];
  nvd: NvdCve[];
}

/** One upstream record, mapped with our own mapper. `ecosystem` is the OSV ecosystem, the GHSA one, or "cpe" for NVD. */
export interface UpstreamRecord {
  source: UpstreamSource;
  ecosystem: string;
  /** The upstream record's own id (OSV id, GHSA id, CVE id). */
  recordId: string;
  advisory: Advisory;
}

export type AdvisoryMissingReason = 'no-record' | 'range-missing' | 'range-differs' | 'withdrawn-differs';

/**
 * A WP-129-shaped learning item (WP-129's own type is not merged yet; same fields): an advisory upstream has that our
 * store does not hold, or holds differently. `reproduction` is enough to write a regression test.
 */
export interface AdvisoryMissingItem {
  kind: 'advisory-source-gap';
  cause: 'advisory-missing-in-our-data';
  source: UpstreamSource;
  ecosystem: string;
  advisoryId: string;
  recordId: string;
  reason: AdvisoryMissingReason;
  reproduction: {
    upstream: { source: UpstreamSource; id: string; ranges: string[] };
    ours: { id: string; ranges: string[]; withdrawn: boolean } | null;
  };
  detail: string;
}

export interface CompletenessGroup {
  source: UpstreamSource;
  ecosystem: string;
  sampled: number;
  present: number;
  missing: number;
  /** Records our mapper does not import (unsupported ecosystem, no package): counted, never "missing". */
  notImported: number;
}

export interface CompletenessReport {
  groups: CompletenessGroup[];
  items: AdvisoryMissingItem[];
  /** present / sampled over all groups, 0..1 (1 when nothing was sampled). */
  completeness: number;
}

const cmp = (a: string, b: string) => (a < b ? -1 : a > b ? 1 : 0);

/** Maps a sample. Records our mappers do not import are returned in `notImported` (source, ecosystem, id). */
export function upstreamRecords(sample: CompletenessSample): { records: UpstreamRecord[]; notImported: { source: UpstreamSource; ecosystem: string; recordId: string }[] } {
  const records: UpstreamRecord[] = [];
  const notImported: { source: UpstreamSource; ecosystem: string; recordId: string }[] = [];
  for (const g of sample.osv) {
    for (const r of g.records) {
      const a = mapOsvRecord(r);
      if (a) records.push({ source: 'osv', ecosystem: g.ecosystem, recordId: r.id, advisory: a });
      else notImported.push({ source: 'osv', ecosystem: g.ecosystem, recordId: r.id });
    }
  }
  for (const r of sample.ghsa) {
    const eco = r.vulnerabilities?.find((v) => v.package)?.package?.ecosystem ?? 'unknown';
    const a = mapGhsaAdvisory(r);
    if (a) records.push({ source: 'ghsa', ecosystem: eco, recordId: r.ghsa_id, advisory: a });
    else notImported.push({ source: 'ghsa', ecosystem: eco, recordId: r.ghsa_id });
  }
  for (const c of sample.nvd) records.push({ source: 'nvd', ecosystem: 'cpe', recordId: c.id, advisory: mapNvdCve(c) });
  return { records, notImported };
}

/** Deterministic sample: N records per (source, ecosystem), ordered by sha256(source|id) (not by recency or id). */
export function pickSample(records: readonly UpstreamRecord[], perGroup: number): UpstreamRecord[] {
  const groups = new Map<string, UpstreamRecord[]>();
  for (const r of records) {
    const k = `${r.source}\u0000${r.ecosystem}`;
    groups.set(k, [...(groups.get(k) ?? []), r]);
  }
  const out: UpstreamRecord[] = [];
  for (const k of [...groups.keys()].sort()) {
    const g = groups.get(k)!.map((r) => ({ r, h: sha256Hex(`${r.source}|${r.recordId}`) })).sort((a, b) => cmp(a.h, b.h));
    out.push(...g.slice(0, Math.max(0, perGroup)).map((x) => x.r));
  }
  return out;
}

const asserts = (r: AffectedRange) => r.ranges.some((x) => x.events.length > 0) || (r.versions?.length ?? 0) > 0;
const describeRange = (r: AffectedRange) => canonicalJson({
  key: [r.ecosystem ?? '', r.packageName ?? '', r.purl ?? '', r.cpe ?? '', r.distro ? `${r.distro.name}:${r.distro.version}` : ''].join('|'),
  ranges: r.ranges, versions: r.versions ?? [],
});

/** Compares sampled upstream records with the store. */
export async function checkCorpusCompleteness(opts: {
  store: Pick<AdvisoryStore, 'get' | 'findByAlias'>;
  sample: CompletenessSample;
  /** Records per (source, ecosystem). Default: every record of the sample. */
  perEcosystem?: number;
  logger?: Logger;
}): Promise<CompletenessReport> {
  const { records, notImported } = upstreamRecords(opts.sample);
  const picked = opts.perEcosystem === undefined ? records : pickSample(records, opts.perEcosystem);
  const groups = new Map<string, CompletenessGroup>();
  const group = (source: UpstreamSource, ecosystem: string) => {
    const k = `${source}\u0000${ecosystem}`;
    let g = groups.get(k);
    if (!g) { g = { source, ecosystem, sampled: 0, present: 0, missing: 0, notImported: 0 }; groups.set(k, g); }
    return g;
  };
  for (const n of notImported) group(n.source, n.ecosystem).notImported++;

  const items: AdvisoryMissingItem[] = [];
  for (const u of picked) {
    const g = group(u.source, u.ecosystem);
    g.sampled++;
    const up = u.advisory;
    let ours: Advisory | null = await opts.store.get(up.id);
    for (const id of [up.id, u.recordId, ...up.aliases]) {
      if (ours) break;
      ours = await opts.store.findByAlias(id);
    }
    const upRanges = up.affected.filter(asserts);
    const item = (reason: AdvisoryMissingReason, detail: string): AdvisoryMissingItem => ({
      kind: 'advisory-source-gap', cause: 'advisory-missing-in-our-data', source: u.source, ecosystem: u.ecosystem,
      advisoryId: up.id, recordId: u.recordId, reason,
      reproduction: {
        upstream: { source: u.source, id: u.recordId, ranges: upRanges.map(describeRange).sort() },
        ours: ours ? { id: ours.id, ranges: ours.affected.filter((r) => r.origin === u.recordId || (r.origin === undefined && ours!.id === up.id)).map(describeRange).sort(), withdrawn: !!ours.withdrawn } : null,
      },
      detail,
    });
    if (!ours) {
      if (up.withdrawn || !upRanges.length) { g.present++; continue; } // nothing to match: absence is correct
      g.missing++;
      items.push(item('no-record', `${u.source} ${u.recordId} (${up.id}) has no record in our store under any id or alias`));
      continue;
    }
    if (!up.withdrawn && ours.withdrawn) {
      g.missing++;
      items.push(item('withdrawn-differs', `${u.recordId} is live upstream but ${ours.id} is withdrawn in our store`));
      continue;
    }
    if (up.withdrawn) { g.present++; continue; }
    // A record can carry several entries for one package (one per range): compare them as multisets per identity.
    const body = (r: AffectedRange) => canonicalJson({ ranges: r.ranges, versions: r.versions ?? [] });
    const byKey = (list: readonly AffectedRange[]) => {
      const m = new Map<string, string[]>();
      for (const r of list) m.set(affectedRangeKey(r), [...(m.get(affectedRangeKey(r)) ?? []), body(r)]);
      for (const v of m.values()) v.sort();
      return m;
    };
    const want = byKey(upRanges);
    const have = byKey(ours.affected);
    const missingRange = upRanges.find((r) => !have.has(affectedRangeKey(r)));
    const differing = upRanges.find((r) => {
      const k = affectedRangeKey(r);
      return have.has(k) && canonicalJson(have.get(k)) !== canonicalJson(want.get(k));
    });
    if (missingRange) {
      g.missing++;
      items.push(item('range-missing', `${ours.id} lacks the ${missingRange.packageName ?? missingRange.cpe ?? 'affected'} entry of ${u.recordId}`));
    } else if (differing) {
      g.missing++;
      items.push(item('range-differs', `${ours.id} holds different ranges for ${differing.packageName ?? differing.cpe ?? 'an entry'} than ${u.recordId}`));
    } else {
      g.present++;
    }
  }
  const gs = [...groups.values()].sort((a, b) => cmp(a.source, b.source) || cmp(a.ecosystem, b.ecosystem));
  const sampled = gs.reduce((n, g) => n + g.sampled, 0);
  const present = gs.reduce((n, g) => n + g.present, 0);
  const report: CompletenessReport = {
    groups: gs,
    items: items.sort((a, b) => cmp(a.source, b.source) || cmp(a.ecosystem, b.ecosystem) || cmp(a.recordId, b.recordId)),
    completeness: sampled ? present / sampled : 1,
  };
  (opts.logger ?? noopLogger).info('advisory corpus completeness', { sampled, present, missing: items.length });
  return report;
}

/** Live sample: the newest `perEcosystem` records per OSV ecosystem (MAL-* skipped), GHSA reviewed per ecosystem, NVD recent. */
export async function fetchUpstreamSample(opts: {
  http: HttpClient;
  osvEcosystems: readonly string[];
  /** GitHub ecosystem names (pip, npm, maven, go, ...). Omit to skip GHSA. */
  ghsaEcosystems?: readonly string[];
  /** Sample NVD CVEs modified in the last 7 days. Default false. */
  nvd?: boolean;
  perEcosystem: number;
  now?: () => Date;
  osvBaseUrl?: string;
  ghsaBaseUrl?: string;
  nvdBaseUrl?: string;
  /** Optional GitHub token (never logged). */
  githubToken?: string;
}): Promise<CompletenessSample> {
  const now = opts.now ?? (() => new Date());
  const getText = async (url: string, headers: Record<string, string> = {}): Promise<string> => {
    const res = await opts.http.request({ method: 'GET', url, headers });
    if (res.status < 200 || res.status >= 300) throw Object.assign(new Error(`HTTP ${res.status}`), { status: res.status });
    return new TextDecoder().decode(res.body);
  };
  const osvBase = (opts.osvBaseUrl ?? OSV_BASE_URL).replace(/\/+$/, '');
  const sample: CompletenessSample = { generatedAt: now().toISOString(), osv: [], ghsa: [], nvd: [] };
  for (const eco of [...opts.osvEcosystems].sort()) {
    const rows = parseModifiedIdCsv(await getText(`${osvBase}/${encodeURIComponent(eco)}/modified_id.csv`), eco).filter((r) => !/^MAL-/.test(r.id)).slice(0, opts.perEcosystem);
    const records: OsvRecord[] = [];
    for (const r of rows) records.push(JSON.parse(await getText(`${osvBase}/${encodeURIComponent(eco)}/${encodeURIComponent(r.id)}.json`)) as OsvRecord);
    sample.osv.push({ ecosystem: eco, records });
  }
  const ghsaBase = (opts.ghsaBaseUrl ?? 'https://api.github.com').replace(/\/+$/, '');
  for (const eco of [...(opts.ghsaEcosystems ?? [])].sort()) {
    const headers: Record<string, string> = { accept: 'application/vnd.github+json', 'x-github-api-version': '2022-11-28' };
    if (opts.githubToken) headers.authorization = `Bearer ${opts.githubToken}`;
    const body = JSON.parse(await getText(`${ghsaBase}/advisories?type=reviewed&ecosystem=${encodeURIComponent(eco)}&sort=updated&direction=desc&per_page=${opts.perEcosystem}`, headers)) as GhsaAdvisory[];
    sample.ghsa.push(...body);
  }
  if (opts.nvd) {
    const end = now();
    const start = new Date(end.getTime() - 7 * 86_400_000);
    const q = new URLSearchParams({ lastModStartDate: start.toISOString(), lastModEndDate: end.toISOString(), resultsPerPage: String(opts.perEcosystem), startIndex: '0' });
    const body = JSON.parse(await getText(`${opts.nvdBaseUrl ?? 'https://services.nvd.nist.gov/rest/json/cves/2.0'}?${q.toString()}`, { accept: 'application/json' })) as NvdCveResponse;
    sample.nvd.push(...body.vulnerabilities.map((v) => v.cve));
  }
  return sample;
}
