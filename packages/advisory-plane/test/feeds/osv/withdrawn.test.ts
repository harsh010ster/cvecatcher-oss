import { describe, expect, it } from 'vitest';
import { InMemoryAdvisoryStore } from '@cvecatcher/contracts/fakes';
import { mapOsvRecord, type OsvRecord } from '../../../src/feeds/osv/index.js';

/** WP-95 (WP-88 finding 1): a withdrawn duplicate keyed by a live CVE must not withdraw the merged advisory. */
const django = (id: string, aliases: string[], withdrawn?: string): OsvRecord => ({
  id, aliases, modified: '2026-07-09T14:49:00Z',
  ...(withdrawn ? { withdrawn } : {}),
  summary: `${id} summary`,
  details: `${id} details`,
  severity: [{ type: 'CVSS_V3', score: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H' }],
  affected: [{ package: { ecosystem: 'PyPI', name: 'django' }, ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '2.2' }, { fixed: '2.2.11' }] }] }],
});

const WITHDRAWN = django('PYSEC-2020-345', ['BIT-django-2020-9402', 'CVE-2020-9402', 'GHSA-3gh2-xw74-jmcw', 'PYSEC-2020-36'], '2026-07-09T14:49:00Z');
const LIVE = django('PYSEC-2020-36', ['CVE-2020-9402', 'GHSA-3gh2-xw74-jmcw']);

describe('withdrawn OSV duplicates', () => {
  it('PYSEC-2020-345 maps under CVE-2020-9402 without withdrawing it, and contributes no ranges, severity or details', () => {
    const adv = mapOsvRecord(WITHDRAWN)!;
    expect(adv.id).toBe('CVE-2020-9402');
    expect(adv.withdrawn).toBeUndefined();
    expect(adv.affected).toHaveLength(1);
    expect(adv.affected[0]).toMatchObject({ origin: 'PYSEC-2020-345', ranges: [] });
    expect(adv.cvss).toEqual([]);
    expect(adv.details).toBeUndefined();
  });

  it.each([
    ['withdrawn first', [WITHDRAWN, LIVE]],
    ['withdrawn last', [LIVE, WITHDRAWN]],
  ])('the merged advisory stays live with the live record\'s range and severity (%s)', async (_label, recs) => {
    const store = new InMemoryAdvisoryStore();
    for (const r of recs) await store.upsert([mapOsvRecord(r)!]);
    const merged = (await store.get('CVE-2020-9402'))!;
    expect(merged.withdrawn).toBeUndefined();
    const live = merged.affected.filter((a) => a.ranges.length > 0);
    expect(live.map((a) => a.origin)).toEqual(['PYSEC-2020-36']);
    expect(live[0]!.ranges[0]!.events).toEqual([{ introduced: '2.2' }, { fixed: '2.2.11' }]);
    expect(merged.cvss.length).toBeGreaterThan(0);
    expect(merged.details).toBe('PYSEC-2020-36 details');
  });

  it('a live record withdrawn later retracts its own ranges (same origin) instead of leaving them behind', async () => {
    const store = new InMemoryAdvisoryStore();
    await store.upsert([mapOsvRecord(LIVE)!, mapOsvRecord({ ...WITHDRAWN, withdrawn: undefined } as OsvRecord)!]);
    expect((await store.get('CVE-2020-9402'))!.affected.filter((a) => a.ranges.length > 0)).toHaveLength(2);
    await store.upsert([mapOsvRecord(WITHDRAWN)!]);
    const merged = (await store.get('CVE-2020-9402'))!;
    expect(merged.affected.filter((a) => a.ranges.length > 0).map((a) => a.origin)).toEqual(['PYSEC-2020-36']);
  });

  it('a withdrawn record under its own canonical id still withdraws it', () => {
    const own = django('GHSA-xxxx-yyyy-zzzz', [], '2026-01-01T00:00:00Z');
    expect(mapOsvRecord(own)!.withdrawn).toBe('2026-01-01T00:00:00Z');
    const cve = django('CVE-2026-0001', ['PYSEC-2026-1'], '2026-01-01T00:00:00Z');
    expect(mapOsvRecord(cve)!.withdrawn).toBe('2026-01-01T00:00:00Z');
  });
});
