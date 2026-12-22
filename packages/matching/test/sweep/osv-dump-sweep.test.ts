/**
 * WP-33 sweep over real OSV dumps: counts every range event the schemes cannot parse or order, before and after the
 * WP-33 normalisation. Not hermetic, so it only runs when OSV_SWEEP_DIR points at a directory holding the unzipped
 * dumps (`<dir>/<Ecosystem>/*.json`, from https://osv-vulnerabilities.storage.googleapis.com/<Ecosystem>/all.zip).
 *
 *   OSV_SWEEP_DIR=/path/to/osv pnpm --filter @cvecatcher/matching exec vitest run test/sweep
 *
 * "before": the strict scheme rejects the raw bound (`isValid`), or the range has a closer the OSV replay mis-reads
 * (an orphan closer, e.g. PYSEC `introduced 0, last_affected 0.10.9, …, last_affected 0.8.5`).
 * "after": ingest normalisation (advisory-plane `normalizeSemverBound`) plus the tolerant evaluator's coercion.
 * Lossy coercions are evaluated conservatively; `unparseable` bounds make the range three-valued and are reported.
 */
import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import type { AffectedRange, Ecosystem, RangeEvent, VersionScheme } from '@cvecatcher/contracts';
import { createSchemeRegistry, isAffectedOsv } from '../../src/index.js';
import { evaluateAffected, rangeIssuesOf } from '../../src/ranges.js';
import { isSemverRange, normalizeSemverBound } from '../../../advisory-plane/src/feeds/osv/normalize.js';

const DIR = process.env['OSV_SWEEP_DIR'];
const ECOS: [string, Ecosystem][] = [['npm', 'npm'], ['PyPI', 'pypi'], ['Maven', 'maven'], ['Go', 'go']];

interface Counts {
  ranges: number; events: number;
  /** Raw bounds the strict scheme rejects but ingest normalisation makes valid. */
  ingestNormalized: number;
  beforeUnparseable: number; beforeOrphanRanges: number;
  afterCoerced: number; afterLossy: number; afterUnparseable: number; afterOrphanRanges: number;
  /** Clean ranges (valid, no orphan closer): tolerant evaluation vs the strict OSV replay at every bound. */
  differentialChecks: number; differentialMismatches: string[];
  examples: Map<string, number>;
}

function sweep(dir: string, eco: Ecosystem, osvEco: string): Counts {
  const s = createSchemeRegistry().get(eco) as VersionScheme & { readonly name: string };
  const c: Counts = { ranges: 0, events: 0, ingestNormalized: 0, beforeUnparseable: 0, beforeOrphanRanges: 0, afterCoerced: 0, afterLossy: 0, afterUnparseable: 0, afterOrphanRanges: 0, differentialChecks: 0, differentialMismatches: [], examples: new Map() };
  for (const f of readdirSync(dir).filter((x) => x.endsWith('.json')).sort()) {
    if (f.startsWith('MAL-')) continue; // malicious-package records: introduced "0" only
    const rec = JSON.parse(readFileSync(join(dir, f), 'utf8')) as { affected?: { package?: { ecosystem: string }; ranges?: { type: string; events: Record<string, string>[] }[] }[] };
    for (const a of rec.affected ?? []) {
      if (a.package?.ecosystem.split(':')[0] !== osvEco) continue;
      for (const r of a.ranges ?? []) {
        if (r.type !== 'SEMVER' && r.type !== 'ECOSYSTEM') continue;
        c.ranges++;
        const raw = r.events.map((e) => e as unknown as RangeEvent);
        const norm = isSemverRange(eco, r.type) ? normalizeSemverBound : (v: string) => v;
        const ingested = raw.map((e) => Object.fromEntries(Object.entries(e).map(([k, v]) => [k, norm(v as string)])) as unknown as RangeEvent);
        let rawBad = false;
        for (const e of raw) {
          const [k, v] = Object.entries(e)[0] as [string, string];
          if ((k === 'introduced' && v === '0') || (k === 'limit' && v === '*')) continue;
          c.events++;
          if (!s.isValid(v)) { c.beforeUnparseable++; rawBad = true; if (s.isValid(norm(v))) c.ingestNormalized++; }
        }
        const issues = rangeIssuesOf(s, { ranges: [{ type: r.type as 'SEMVER', events: ingested }] } as AffectedRange);
        for (const i of issues) {
          if (i.kind === 'coerced') c.afterCoerced++;
          if (i.kind === 'coerced-lossy') c.afterLossy++;
          if (i.kind === 'unparseable') { c.afterUnparseable++; c.examples.set(`${i.event}:${i.value}`, (c.examples.get(`${i.event}:${i.value}`) ?? 0) + 1); }
        }
        if (!rawBad && issues.length === 0) {
          const aff = { ranges: [{ type: r.type as 'SEMVER', events: raw }] } as AffectedRange;
          for (const e of raw) {
            const v = Object.values(e)[0] as string;
            if (v === '0' || v === '*') continue;
            c.differentialChecks++;
            if (isAffectedOsv(s, v, aff) !== (evaluateAffected(s, v, aff).verdict === 'affected')) c.differentialMismatches.push(`${f}@${v}`);
          }
        }
        if (issues.some((i) => i.kind === 'orphan-closer')) {
          c.afterOrphanRanges++; // read as intended by the tolerant pairing
          if (!rawBad) c.beforeOrphanRanges++; // the strict OSV replay closed these at the first closer
        }
      }
    }
  }
  return c;
}

describe.skipIf(!DIR)('OSV dump sweep (WP-33, needs OSV_SWEEP_DIR)', () => {
  it.each(ECOS)('%s', (osvEco, eco) => {
    const dir = join(DIR!, osvEco, 'x');
    const d = existsSync(dir) ? dir : join(DIR!, osvEco);
    const c = sweep(d, eco, osvEco);
    const top = [...c.examples.entries()].sort((a, b) => b[1] - a[1] || (a[0] < b[0] ? -1 : 1)).slice(0, 15).map(([k, n]) => `${n}x ${k}`);
    // eslint-disable-next-line no-console
    console.log(JSON.stringify({ ecosystem: osvEco, ranges: c.ranges, events: c.events,
      before: { unparseable: c.beforeUnparseable, misOrderedRanges: c.beforeOrphanRanges },
      after: { ingestNormalized: c.ingestNormalized, coercedLossless: c.afterCoerced, coercedLossy: c.afterLossy, unparseable: c.afterUnparseable, orphanClosersReadAsIntended: c.afterOrphanRanges },
      remainingUnparseable: top, differential: { checks: c.differentialChecks, mismatches: c.differentialMismatches.slice(0, 10) } }));
    expect(c.afterUnparseable).toBeLessThanOrEqual(c.beforeUnparseable);
    expect(c.differentialMismatches).toEqual([]);
  }, 600_000);
});
