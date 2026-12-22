/**
 * Corpus completeness self-check, offline from a recorded sample (real OSV records of 2026-12-02, real NVD
 * zlib CVEs, the GHSA feed fixture). Same entry points the CLI test harness and a scheduled worker job use.
 */
import { readFileSync } from 'node:fs';
import { afterEach, describe, expect, it } from 'vitest';
import { canonicalJson } from '@cvecatcher/contracts';
import { RecordedHttpClient, createPgliteDb, migrate, type Db } from '@cvecatcher/platform-core';
import { checkCorpusCompleteness, fetchUpstreamSample, pickSample, upstreamRecords, type CompletenessSample } from '../../src/sync/index.js';
import { ADVISORY_PLANE_MIGRATIONS_DIR, PgAdvisoryStore } from '../../src/store/index.js';

const SAMPLE = JSON.parse(readFileSync(new URL('./fixtures/completeness-sample.json', import.meta.url), 'utf8')) as CompletenessSample;

const dbs: Db[] = [];
afterEach(async () => { await Promise.all(dbs.splice(0).map((d) => d.close())); });
async function store() {
  const db = await createPgliteDb();
  dbs.push(db);
  await migrate(db, [ADVISORY_PLANE_MIGRATIONS_DIR]);
  return new PgAdvisoryStore(db);
}

describe('corpus completeness self-check', () => {
  it('a store holding every sampled record is complete: no items', async () => {
    const s = await store();
    await s.upsert(upstreamRecords(SAMPLE).records.map((r) => r.advisory));
    const report = await checkCorpusCompleteness({ store: s, sample: SAMPLE });
    expect(report.items).toEqual([]);
    expect(report.completeness).toBe(1);
    expect(report.groups.map((g) => `${g.source}:${g.ecosystem}:${g.sampled}/${g.present}`)).toEqual([
      'ghsa:maven:1/1', 'ghsa:npm:1/1', 'nvd:cpe:3/3', 'osv:Go:3/3', 'osv:Maven:3/3', 'osv:PyPI:3/3', 'osv:npm:3/3',
    ]);
  });

  it('reports a missing record, a missing entry and differing ranges as advisory-missing learning items', async () => {
    const s = await store();
    const { records } = upstreamRecords(SAMPLE);
    const keep = records.filter((r) => r.recordId !== 'PYSEC-2026-2946').map((r) => structuredClone(r.advisory));
    // Our copy of GHSA-5xf4-f2fq-f69j has a different fix; our copy of the NVD zlib CVE-2022-37434 lost its CPE entry.
    const ghsa = keep.find((a) => a.aliases.includes('GHSA-5xf4-f2fq-f69j') || a.id === 'GHSA-5xf4-f2fq-f69j')!;
    const fixedEvent = ghsa.affected[0]!.ranges[0]!.events.find((e) => 'fixed' in e) as { fixed: string } | undefined;
    if (fixedEvent) fixedEvent.fixed = '0.0.1'; else ghsa.affected[0]!.ranges[0]!.events.push({ fixed: '0.0.1' });
    const zlib = keep.find((a) => a.id === 'CVE-2022-37434')!;
    zlib.affected = [];
    await s.upsert(keep);
    const report = await checkCorpusCompleteness({ store: s, sample: SAMPLE });
    expect(report.items.map((i) => [i.source, i.ecosystem, i.recordId, i.reason])).toEqual([
      ['nvd', 'cpe', 'CVE-2022-37434', 'range-missing'],
      ['osv', 'PyPI', 'PYSEC-2026-2946', 'no-record'],
      ['osv', 'npm', 'GHSA-5xf4-f2fq-f69j', 'range-differs'],
    ]);
    const item = report.items[1]!;
    expect(item).toMatchObject({ kind: 'advisory-source-gap', cause: 'advisory-missing-in-our-data', advisoryId: 'CVE-2026-56074', reproduction: { ours: null } });
    expect(item.reproduction.upstream.ranges.length).toBeGreaterThan(0);
    expect(report.completeness).toBeCloseTo(14 / 17, 5); // 17 sampled (2 GHSA, 3 NVD, 12 OSV), 3 items
  });

  it('a record withdrawn in our store but live upstream is reported; withdrawn upstream and absent here is fine', async () => {
    const s = await store();
    const { records } = upstreamRecords(SAMPLE);
    const advs = records.map((r) => structuredClone(r.advisory));
    const go = advs.find((a) => a.id === 'GHSA-955h-xwp6-26x3')!;
    go.withdrawn = '2026-12-01T00:00:00Z';
    await s.upsert(advs);
    const report = await checkCorpusCompleteness({ store: s, sample: SAMPLE });
    expect(report.items.map((i) => [i.recordId, i.reason])).toEqual([['GHSA-955h-xwp6-26x3', 'withdrawn-differs']]);
  });

  it('samples deterministically per (source, ecosystem)', () => {
    const { records } = upstreamRecords(SAMPLE);
    const a = pickSample(records, 1).map((r) => r.recordId);
    expect(a).toHaveLength(7);
    expect(pickSample([...records].reverse(), 1).map((r) => r.recordId)).toEqual(a);
  });

  it('fetchUpstreamSample builds the same sample shape from recorded HTTP (newest first, MAL-* skipped)', async () => {
    const base = 'https://osv-vulnerabilities.storage.googleapis.com';
    const go = SAMPLE.osv.find((g) => g.ecosystem === 'Go')!.records[0]!;
    const http = new RecordedHttpClient({
      [`GET ${base}/Go/modified_id.csv`]: { body: `2026-12-02T09:00:00Z,MAL-2026-1\n${go.modified},${go.id}\n2020-01-01T00:00:00Z,GO-2020-0001\n` },
      [`GET ${base}/Go/${go.id}.json`]: { body: JSON.stringify(go) },
    });
    const sample = await fetchUpstreamSample({ http, osvEcosystems: ['Go'], perEcosystem: 1, now: () => new Date('2026-12-02T10:00:00Z') });
    expect(canonicalJson(sample)).toBe(canonicalJson({ generatedAt: '2026-12-02T10:00:00.000Z', osv: [{ ecosystem: 'Go', records: [go] }], ghsa: [], nvd: [] }));
  });
});
