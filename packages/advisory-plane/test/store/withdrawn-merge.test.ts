import { afterEach, describe, expect, it } from 'vitest';
import { canonicalJson, type Advisory } from '@cvecatcher/contracts';
import { createPgliteDb, migrate, type Db } from '@cvecatcher/platform-core';
import { mapGhsaAdvisory, type GhsaAdvisory } from '../../src/feeds/ghsa/index.js';
import { mapNvdCve, type NvdCve } from '../../src/feeds/nvd/index.js';
import { mapOsvRecord, type OsvRecord } from '../../src/feeds/osv/index.js';
import { ADVISORY_PLANE_MIGRATIONS_DIR, PgAdvisoryStore, mergeAdvisoryRecords, type AdvisoryWithWithdrawals } from '../../src/store/index.js';

/**
 * WP-130 gap (d): withdrawn and alias-merged records stay consistent across OSV, GHSA and NVD.
 * Real ids: CVE-2020-9402 (Django) is carried by PYSEC-2020-36 (live), PYSEC-2020-345 (withdrawn duplicate),
 * GHSA-3gh2-xw74-jmcw and NVD. GHSA-qmq6-f8pr-cx5x (uuid) was withdrawn on 2026-05-05 (dogfood woocommerce 5.3).
 */
const VECTOR = 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H';

const ghsa = (over: Partial<GhsaAdvisory> = {}): GhsaAdvisory => ({
  ghsa_id: 'GHSA-3gh2-xw74-jmcw', cve_id: 'CVE-2020-9402', type: 'reviewed', summary: 'SQL Injection in Django',
  description: 'ghsa details', published_at: '2020-03-05T15:58:00Z', updated_at: '2026-01-01T00:00:00Z',
  vulnerabilities: [{ package: { ecosystem: 'pip', name: 'Django' }, vulnerable_version_range: '>= 2.2, < 2.2.11', first_patched_version: '2.2.11' }],
  cvss: { vector_string: VECTOR, score: 8.8 },
  ...over,
});

const nvd = (status: string, modified = '2026-02-01T00:00:00.000'): NvdCve => ({
  id: 'CVE-2020-9402', vulnStatus: status, published: '2020-03-05T15:15:00.000', lastModified: modified,
  descriptions: [{ lang: 'en', value: 'nvd details' }],
  configurations: [{ nodes: [{ operator: 'OR', negate: false, cpeMatch: [{ vulnerable: true, criteria: 'cpe:2.3:a:djangoproject:django:*:*:*:*:*:*:*:*', versionStartIncluding: '2.2', versionEndExcluding: '2.2.11', matchCriteriaId: 'X' }] }] }],
} as unknown as NvdCve);

const pysec = (id: string, withdrawn?: string): OsvRecord => ({
  id, aliases: ['CVE-2020-9402', 'GHSA-3gh2-xw74-jmcw'], modified: '2026-07-09T14:49:00Z', summary: `${id} summary`, details: `${id} details`,
  ...(withdrawn ? { withdrawn } : {}),
  severity: [{ type: 'CVSS_V3', score: VECTOR }],
  affected: [{ package: { ecosystem: 'PyPI', name: 'django' }, ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '2.2' }, { fixed: '2.2.11' }] }] }],
});

const fold = (recs: Advisory[]) => recs.reduce<Advisory | undefined>((m, a) => mergeAdvisoryRecords(m, a), undefined)!;
const liveOrigins = (a: Advisory) => a.affected.filter((r) => r.ranges.some((x) => x.events.length) || r.versions?.length).map((r) => r.origin).sort();

const dbs: Db[] = [];
afterEach(async () => { await Promise.all(dbs.splice(0).map((d) => d.close())); });
async function store() {
  const db = await createPgliteDb();
  dbs.push(db);
  await migrate(db, [ADVISORY_PLANE_MIGRATIONS_DIR]);
  return new PgAdvisoryStore(db);
}

describe('withdrawal across OSV, GHSA and NVD', () => {
  it('a GHSA withdrawn under its CVE no longer withdraws the live OSV/NVD record, in either order', () => {
    const withdrawnGhsa = mapGhsaAdvisory(ghsa({ withdrawn_at: '2026-03-01T00:00:00Z', description: 'withdrawn text' }))!;
    expect(withdrawnGhsa.id).toBe('CVE-2020-9402');
    const live = mapOsvRecord(pysec('PYSEC-2020-36'))!;
    for (const order of [[withdrawnGhsa, live], [live, withdrawnGhsa]]) {
      const m = fold(order) as AdvisoryWithWithdrawals;
      expect(m.withdrawn).toBeUndefined();
      expect(liveOrigins(m)).toEqual(['PYSEC-2020-36']);
      expect(m.withdrawnBy).toEqual(['GHSA-3gh2-xw74-jmcw']);
      expect(m.details).toBe('PYSEC-2020-36 details'); // the withdrawn source does not overwrite the live text
      expect(m.cvss.length).toBeGreaterThan(0);
    }
  });

  it('re-applying the withdrawn source is idempotent', () => {
    const m = fold([mapOsvRecord(pysec('PYSEC-2020-36'))!, mapGhsaAdvisory(ghsa({ withdrawn_at: '2026-03-01T00:00:00Z' }))!]);
    const again = fold([m, mapGhsaAdvisory(ghsa({ withdrawn_at: '2026-03-01T00:00:00Z' }))!]);
    expect(canonicalJson(again)).toBe(canonicalJson(m)); // idempotent
  });

  it('a record withdrawn by every source that asserts ranges is withdrawn, with the latest timestamp', () => {
    const m = fold([
      mapGhsaAdvisory(ghsa({ withdrawn_at: '2026-03-01T00:00:00Z' }))!,
      mapNvdCve(nvd('Rejected', '2026-04-01T00:00:00.000')),
    ]);
    expect(m.withdrawn).toBeDefined();
    expect(Date.parse(m.withdrawn!)).toBeGreaterThanOrEqual(Date.parse('2026-03-01T00:00:00Z'));
  });

  it('NVD rejection with a live GHSA keeps the GHSA ranges and empties only the NVD CPE ranges (order independent)', () => {
    const a = fold([mapGhsaAdvisory(ghsa())!, mapNvdCve(nvd('Rejected'))]);
    const b = fold([mapNvdCve(nvd('Rejected')), mapGhsaAdvisory(ghsa())!]);
    for (const m of [a, b]) {
      expect(m.withdrawn).toBeUndefined();
      expect(liveOrigins(m)).toEqual(['GHSA-3gh2-xw74-jmcw']);
    }
    expect(canonicalJson(a.affected.map((r) => r.origin).sort())).toBe(canonicalJson(b.affected.map((r) => r.origin).sort()));
  });

  it('an NVD-only CVE rejected after analysis (Rejected records have no configurations) is withdrawn (integrator review)', () => {
    const rejected = { ...nvd('Rejected', '2026-03-01T00:00:00.000'), configurations: [] } as unknown as NvdCve;
    const m = fold([mapNvdCve(nvd('Analyzed')), mapNvdCve(rejected)]);
    expect(m.withdrawn).toBeDefined();
    expect(fold([mapNvdCve(rejected)]).withdrawn).toBeDefined();
  });

  it('a re-published record (same source, no longer withdrawn) is live again; before WP-130 withdrawal was sticky', () => {
    const uuid = (withdrawn?: string): GhsaAdvisory => ({
      ghsa_id: 'GHSA-qmq6-f8pr-cx5x', cve_id: null, type: 'reviewed', summary: 'uuid', published_at: '2026-04-01T00:00:00Z',
      updated_at: withdrawn ?? '2026-06-01T00:00:00Z', ...(withdrawn ? { withdrawn_at: withdrawn } : {}),
      vulnerabilities: [{ package: { ecosystem: 'npm', name: 'uuid' }, vulnerable_version_range: '< 14.0.0', first_patched_version: '14.0.0' }],
    });
    const w = fold([mapGhsaAdvisory(uuid())!, mapGhsaAdvisory(uuid('2026-05-05T00:00:00Z'))!]);
    expect(w.withdrawn).toBe('2026-05-05T00:00:00Z');
    const back = fold([w, mapGhsaAdvisory(uuid())!]) as AdvisoryWithWithdrawals;
    expect(back.withdrawn).toBeUndefined();
    expect(back.withdrawnBy).toBeUndefined();
    expect(liveOrigins(back)).toEqual(['GHSA-qmq6-f8pr-cx5x']);
  });

  it('PgAdvisoryStore gives the same record as the pure merge, and get/findByAlias agree', async () => {
    const s = await store();
    const recs = [mapNvdCve(nvd('Analyzed')), mapGhsaAdvisory(ghsa({ withdrawn_at: '2026-03-01T00:00:00Z' }))!, mapOsvRecord(pysec('PYSEC-2020-345', '2026-07-09T14:49:00Z'))!, mapOsvRecord(pysec('PYSEC-2020-36'))!];
    for (const r of recs) await s.upsert([r]);
    const got = (await s.get('CVE-2020-9402'))!;
    expect(got.withdrawn).toBeUndefined();
    expect(liveOrigins(got)).toEqual(['NVD:CVE-2020-9402', 'PYSEC-2020-36']);
    expect(canonicalJson(await s.findByAlias('GHSA-3gh2-xw74-jmcw'))).toBe(canonicalJson(got));
    expect(canonicalJson(await s.findByAlias('PYSEC-2020-345'))).toBe(canonicalJson(got));
    const pure = fold(recs);
    expect(liveOrigins(pure)).toEqual(liveOrigins(got));
    expect(pure.withdrawn).toBe(got.withdrawn);
  });
});
