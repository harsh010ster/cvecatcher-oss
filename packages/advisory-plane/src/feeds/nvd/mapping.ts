/**
 * Pure mapping from NVD CVE API 2.0 records to the normalized `Advisory` shape.
 * Deterministic: identical input gives byte-identical output (ranges and references are sorted / deduped).
 */
import { canonicalJson } from '@cvecatcher/contracts';
import type { Advisory, AffectedRange, CvssScore, RangeEvent } from '@cvecatcher/contracts';
import type { NvdCpeMatch, NvdCve, NvdCvssMetric } from './types.js';

/** NVD timestamps have no zone designator ("2021-12-10T10:15:09.143"); they are UTC. */
export function normalizeNvdTimestamp(ts: string): string {
  if (/[zZ]$|[+-]\d{2}:?\d{2}$/.test(ts)) return new Date(ts).toISOString();
  return new Date(`${ts}Z`).toISOString();
}

/** CPE 2.3 formatted string -> its `version` component (index 5), un-escaped. */
export function cpeVersion(cpe: string): string | undefined {
  const parts = splitCpe(cpe);
  return parts[5];
}

/** Splits a CPE 2.3 formatted string on unescaped colons. */
export function splitCpe(cpe: string): string[] {
  const out: string[] = [];
  let cur = '';
  for (let i = 0; i < cpe.length; i++) {
    const ch = cpe[i]!;
    if (ch === '\\' && i + 1 < cpe.length) {
      cur += cpe[i + 1]!;
      i++;
    } else if (ch === ':') {
      out.push(cur);
      cur = '';
    } else {
      cur += ch;
    }
  }
  out.push(cur);
  return out;
}

/**
 * Maps one vulnerable cpeMatch to an AffectedRange.
 *
 * - versionStartIncluding a        -> { introduced: a }
 * - versionStartExcluding a        -> { introduced_exclusive: a }  (contracts v0.2 extension; `a` itself is not affected)
 * - versionEndExcluding b          -> { fixed: b }
 * - versionEndIncluding b          -> { last_affected: b }
 * - only an end bound              -> { introduced: "0" } is prepended (all versions up to the bound)
 * - no bounds, CPE version "*"     -> { introduced: "0" } (every version affected)
 * - no bounds, concrete CPE version -> no range; `versions: [version]` (the CPE itself pins it); when the CPE
 *                                     also pins an `update` (e.g. "2.0:beta9") only the CPE carries the version
 * - no bounds, CPE version "-" (N/A) -> no range, no versions (the CPE itself is the match)
 */
export function mapCpeMatch(m: NvdCpeMatch): AffectedRange {
  const hasStart = m.versionStartIncluding !== undefined || m.versionStartExcluding !== undefined;
  const hasEnd = m.versionEndIncluding !== undefined || m.versionEndExcluding !== undefined;
  const range: AffectedRange = { cpe: m.criteria, ranges: [] };

  if (!hasStart && !hasEnd) {
    const parts = splitCpe(m.criteria);
    const v = parts[5];
    const update = parts[6];
    if (v === undefined || v === '*' || v === '') {
      range.ranges.push({ type: 'ECOSYSTEM', events: [{ introduced: '0' }] });
    } else if (v !== '-' && (update === undefined || update === '*' || update === '-' || update === '')) {
      range.versions = [v];
    }
    // A concrete update ("2.0:beta9") is only expressible in the CPE itself, so no versions list is emitted.
    return range;
  }

  const events: RangeEvent[] = [];
  if (m.versionStartExcluding !== undefined) events.push({ introduced_exclusive: m.versionStartExcluding });
  else events.push({ introduced: m.versionStartIncluding ?? '0' });
  if (m.versionEndExcluding !== undefined) events.push({ fixed: m.versionEndExcluding });
  else if (m.versionEndIncluding !== undefined) events.push({ last_affected: m.versionEndIncluding });
  range.ranges.push({ type: 'ECOSYSTEM', events });
  return range;
}

export function mapAffected(cve: NvdCve): AffectedRange[] {
  const byKey = new Map<string, AffectedRange>();
  for (const conf of cve.configurations ?? []) {
    for (const node of conf.nodes ?? []) {
      // A negated node means "NOT these CPEs"; its matches are never vulnerable targets.
      if (node.negate) continue;
      for (const m of node.cpeMatch ?? []) {
        if (m.vulnerable !== true) continue;
        const r = mapCpeMatch(m);
        byKey.set(canonicalJson(r), r);
      }
    }
  }
  return [...byKey.entries()].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)).map(([, r]) => r);
}

function pickMetric(list: NvdCvssMetric[] | undefined): NvdCvssMetric | undefined {
  if (!list || list.length === 0) return undefined;
  return list.find((m) => m.type === 'Primary') ?? list[0];
}

/** One score per CVSS version (4.0, 3.1, 3.0, 2.0), preferring the NVD "Primary" metric. */
export function mapCvss(cve: NvdCve): CvssScore[] {
  const out: CvssScore[] = [];
  const v2 = pickMetric(cve.metrics?.cvssMetricV2);
  if (v2) out.push({ version: '2.0', score: v2.cvssData.baseScore, vector: v2.cvssData.vectorString });
  const v30 = pickMetric(cve.metrics?.cvssMetricV30);
  if (v30) out.push({ version: '3.0', score: v30.cvssData.baseScore, vector: v30.cvssData.vectorString });
  const v31 = pickMetric(cve.metrics?.cvssMetricV31);
  if (v31) out.push({ version: '3.1', score: v31.cvssData.baseScore, vector: v31.cvssData.vectorString });
  const v40 = pickMetric(cve.metrics?.cvssMetricV40);
  if (v40) out.push({ version: '4.0', score: v40.cvssData.baseScore, vector: v40.cvssData.vectorString });
  return out;
}

function referenceType(tags: string[] | undefined): string {
  const t = tags ?? [];
  if (t.includes('Patch')) return 'FIX';
  if (t.includes('Vendor Advisory') || t.includes('Third Party Advisory')) return 'ADVISORY';
  if (t.includes('Exploit')) return 'EVIDENCE';
  if (t.includes('Issue Tracking')) return 'REPORT';
  return 'WEB';
}

export function mapReferences(cve: NvdCve): { type: string; url: string }[] {
  const seen = new Set<string>();
  const out: { type: string; url: string }[] = [];
  for (const r of cve.references ?? []) {
    if (!r.url || seen.has(r.url)) continue;
    seen.add(r.url);
    out.push({ type: referenceType(r.tags), url: r.url });
  }
  return out;
}

export function englishDescription(cve: NvdCve): string {
  const d = cve.descriptions?.find((x) => x.lang === 'en') ?? cve.descriptions?.[0];
  return d?.value ?? '';
}

export function mapNvdCve(cve: NvdCve): Advisory {
  const description = englishDescription(cve);
  const modified = normalizeNvdTimestamp(cve.lastModified);
  const adv: Advisory = {
    id: cve.id,
    aliases: [],
    sources: ['nvd'],
    summary: firstSentence(description),
    details: description || undefined,
    published: normalizeNvdTimestamp(cve.published),
    modified,
    cvss: mapCvss(cve),
    affected: mapAffected(cve).map((r) => ({ ...r, origin: `NVD:${cve.id}` })),
    references: mapReferences(cve),
  };
  if (adv.details === undefined) delete adv.details;
  if (cve.vulnStatus === 'Rejected') adv.withdrawn = modified;
  // NVD mirrors the CISA KEV fields; carry them so NVD-only deployments still see KEV status.
  if (cve.cisaExploitAdd) {
    adv.kev = { dateAdded: cve.cisaExploitAdd };
    if (cve.cisaActionDue) adv.kev.dueDate = cve.cisaActionDue;
  }
  return adv;
}

/** First sentence, capped at 300 chars. */
function firstSentence(text: string): string {
  const t = text.trim();
  const m = /^(.+?[.!?])(\s|$)/s.exec(t);
  const s = (m?.[1] ?? t).replace(/\s+/g, ' ');
  return s.length > 300 ? `${s.slice(0, 297)}...` : s;
}
