/** WP-130 gap (a), WP-62 finding: the incremental OSV feed dropped every DSA/DLA notice, even when no per-CVE record covers it. */
import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { InMemoryAdvisoryStore, fixedClock } from '@cvecatcher/contracts/fakes';
import { advisoryFeedConformance } from '@cvecatcher/contracts/conformance';
import { RecordedHttpClient } from '@cvecatcher/platform-core';
import { OSV_BASE_URL, OsvFeed, mapOsvRecord, type OsvRecord } from '../../../src/feeds/osv/index.js';
import { storeNoticeCoverage } from '../../../src/store/index.js';

const fixture = (p: string) => readFileSync(new URL(`./fixtures/distro/${p}.json`, import.meta.url), 'utf8');
const DSA = 'DSA-5514-1'; // glibc, CVE-2023-4911 on Debian 11 and 12 (real record)
const PER_CVE = 'DEBIAN-CVE-2023-4911'; // covers Debian 12, 13, 14 only (real record)

function feed(rows: string[], opts: { coverage?: boolean; store?: InMemoryAdvisoryStore } = {}) {
  const r: Record<string, { body: string }> = {
    [`GET ${OSV_BASE_URL}/Debian/modified_id.csv`]: { body: rows.map((id) => `${(JSON.parse(fixture(id)) as OsvRecord).modified},${id}`).sort().reverse().join('\n') },
  };
  for (const id of rows) r[`GET ${OSV_BASE_URL}/Debian/${id}.json`] = { body: fixture(id) };
  const store = opts.store ?? new InMemoryAdvisoryStore();
  return new OsvFeed({
    http: new RecordedHttpClient(r), clock: fixedClock('2026-11-28T12:00:00.000Z'), ecosystems: ['Debian'],
    ...(opts.coverage ? { noticeCoverage: storeNoticeCoverage(store) } : {}),
  });
}

advisoryFeedConformance('OsvFeed with notice coverage', () => feed([DSA, PER_CVE], { coverage: true }));

describe('OsvFeed: Debian notices on the incremental path', () => {
  it('without a coverage lookup DSA-5514-1 is dropped (the old behaviour, kept for callers that do not wire it)', async () => {
    const page = await feed([DSA]).fetchSince(null);
    expect(page.advisories).toEqual([]);
  });

  it('keeps the Debian 11 glibc fix of DSA-5514-1 that DEBIAN-CVE-2023-4911 (already in the store) does not carry', async () => {
    const store = new InMemoryAdvisoryStore();
    await store.upsert([mapOsvRecord(JSON.parse(fixture(PER_CVE)) as OsvRecord)!]);
    const page = await feed([DSA], { coverage: true, store }).fetchSince(null);
    expect(page.advisories.map((a) => a.id)).toEqual(['CVE-2023-4911']);
    const aff = page.advisories[0]!.affected;
    expect(aff.map((a) => [a.packageName, a.distro?.version, a.origin])).toEqual([['glibc', '11', DSA]]);
    // Merged into the store, the CVE now carries Debian 11 too, once (one advisory id, no notice-id duplicate).
    await store.upsert(page.advisories);
    const merged = (await store.get('CVE-2023-4911'))!;
    expect([...new Set(merged.affected.map((a) => a.distro?.version))].sort()).toEqual(['11', '12', '13', '14']);
    expect(await store.get(DSA)).toBeNull();
  });

  it('uses per-CVE records on the same page as coverage, so a fully covered notice adds nothing', async () => {
    const page = await feed([DSA, PER_CVE], { coverage: true }).fetchSince(null);
    const fromNotice = page.advisories.flatMap((a) => a.affected).filter((a) => a.origin === DSA);
    expect(fromNotice.map((a) => a.distro?.version)).toEqual(['11']);
  });

  it('a notice whose every fix is covered in the store is skipped', async () => {
    const store = new InMemoryAdvisoryStore();
    const perCve = JSON.parse(fixture(PER_CVE)) as OsvRecord;
    const deb11 = { ...perCve, affected: [...perCve.affected!, { ...perCve.affected![0]!, package: { ecosystem: 'Debian:11', name: 'glibc' } }] };
    await store.upsert([mapOsvRecord(deb11)!]);
    const page = await feed([DSA], { coverage: true, store }).fetchSince(null);
    expect(page.advisories).toEqual([]);
  });
});
