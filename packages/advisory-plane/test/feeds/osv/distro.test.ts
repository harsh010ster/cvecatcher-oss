/** OSV distro ecosystems -> ecosystem deb/apk/rpm + AffectedRange.distro (contracts v0.4). */
import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import type { HttpClient } from '@cvecatcher/contracts';
import { isOsvDistroEcosystem, mapOsvEcosystem, mapOsvRecord, OsvFeed, osvDistro, type OsvRecord } from '../../../src/feeds/osv/index.js';

const fixture = (name: string) => JSON.parse(readFileSync(new URL(`./fixtures/distro/${name}`, import.meta.url), 'utf8')) as OsvRecord;

describe('osvDistro', () => {
  it.each([
    ['Debian:12', { name: 'debian', version: '12' }], ['Debian:11', { name: 'debian', version: '11' }],
    ['Alpine:v3.20', { name: 'alpine', version: '3.20' }], ['Alpine:v3.18', { name: 'alpine', version: '3.18' }],
    ['Ubuntu:22.04:LTS', { name: 'ubuntu', version: '22.04' }], ['Ubuntu:24.10', { name: 'ubuntu', version: '24.10' }],
    ['Red Hat:enterprise_linux:9::appstream', { name: 'rhel', version: '9' }], ['Red Hat:enterprise_linux:8::baseos', { name: 'rhel', version: '8' }],
    ['Rocky Linux:9', { name: 'rocky', version: '9' }], ['AlmaLinux:8', { name: 'almalinux', version: '8' }],
  ])('%s -> %j', (eco, want) => expect(osvDistro(eco)).toEqual(want));
  it.each(['Debian', 'Debian:sid', 'Alpine', 'Alpine:edge', 'Ubuntu:Pro:18.04:LTS', 'Ubuntu:Pro:FIPS:22.04:LTS', 'Red Hat:rhel_eus:9.2::baseos', 'Red Hat:openshift:4.14::el9', 'Rocky Linux'])(
    '%s has no keyable release -> null', (eco) => expect(osvDistro(eco)).toBeNull(),
  );
  it('is undefined for language ecosystems; ecosystems map to deb/apk/rpm', () => {
    expect(osvDistro('npm')).toBeUndefined();
    expect(osvDistro('Maven:central')).toBeUndefined();
    expect(['Debian:12', 'Ubuntu:22.04:LTS', 'Alpine:v3.18', 'Red Hat:enterprise_linux:9::baseos', 'Rocky Linux:9', 'AlmaLinux:9'].map(mapOsvEcosystem))
      .toEqual(['deb', 'deb', 'apk', 'rpm', 'rpm', 'rpm']);
    expect(isOsvDistroEcosystem('Debian:12')).toBe(true);
    expect(isOsvDistroEcosystem('PyPI')).toBe(false);
  });
});

describe('mapOsvRecord: distro records', () => {
  it('DEBIAN-CVE-2023-4911: one affected entry per release, keyed by source package, CVE as canonical id', () => {
    const adv = mapOsvRecord(fixture('DEBIAN-CVE-2023-4911.json'))!;
    expect(adv.id).toBe('CVE-2023-4911');
    expect(adv.aliases).toEqual(['DEBIAN-CVE-2023-4911']);
    expect(adv.affected.map((a) => [a.ecosystem, a.packageName, a.distro, a.ranges])).toEqual([
      ['deb', 'glibc', { name: 'debian', version: '12' }, [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }, { fixed: '2.36-9+deb12u3' }] }]],
      ['deb', 'glibc', { name: 'debian', version: '13' }, [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }, { fixed: '2.37-12' }] }]],
      ['deb', 'glibc', { name: 'debian', version: '14' }, [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }, { fixed: '2.37-12' }] }]],
    ]);
  });
  it('DEBIAN-CVE-2005-2541: unfixed (introduced 0 only) is kept as an open range', () => {
    const adv = mapOsvRecord(fixture('DEBIAN-CVE-2005-2541.json'))!;
    expect(adv.id).toBe('CVE-2005-2541');
    expect(adv.affected[0]).toMatchObject({ ecosystem: 'deb', packageName: 'tar', distro: { name: 'debian', version: '12' }, ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }] }] });
  });
  it('Debian/Ubuntu notices (DSA, DLA, USN) are skipped: the per-CVE records carry the same per-release fixes', () => {
    expect(mapOsvRecord(fixture('DSA-5514-1.json'))).toBeNull();
    const usn: OsvRecord = { id: 'USN-6409-1', modified: '2026-01-01T00:00:00Z', upstream: ['CVE-2023-4911'], affected: [{ package: { ecosystem: 'Ubuntu:22.04:LTS', name: 'glibc' }, ranges: [] }] };
    expect(mapOsvRecord(usn)).toBeNull();
  });
  it('single-CVE errata are keyed by their CVE; multi-CVE errata keep their own id', () => {
    const rh = mapOsvRecord(fixture('RHSA-2024_3501.json'))!;
    expect([rh.id, rh.aliases]).toEqual(['CVE-2024-28182', ['RHSA-2024:3501']]);
    const multi = mapOsvRecord({ ...fixture('RLSA-2024_3501.json'), upstream: ['CVE-2024-1', 'CVE-2024-2'] })!;
    expect([multi.id, multi.aliases]).toEqual(['RLSA-2024:3501', []]);
  });
  it('UBUNTU / ALPINE records', () => {
    const u = mapOsvRecord(fixture('UBUNTU-CVE-2023-4911.json'))!;
    expect(u.id).toBe('CVE-2023-4911');
    expect(u.affected.every((a) => a.ecosystem === 'deb' && a.distro?.name === 'ubuntu' && a.packageName === 'glibc')).toBe(true);
    expect(u.affected.find((a) => a.distro?.version === '22.04')?.ranges[0]?.events).toEqual([{ introduced: '0' }, { fixed: '2.35-0ubuntu3.4' }]);
    const al = mapOsvRecord(fixture('ALPINE-CVE-2024-5535.json'))!;
    expect(al.id).toBe('CVE-2024-5535');
    expect(al.affected.find((a) => a.distro?.version === '3.18')).toMatchObject({ ecosystem: 'apk', packageName: 'openssl', ranges: [{ events: [{ introduced: '3.1.0' }, { fixed: '3.1.6-r0' }] }] });
  });
  it('Red Hat / Rocky / Alma errata: rpm EVR bounds, binary package names, per-release distro', () => {
    const rh = mapOsvRecord(fixture('RHSA-2024_3501.json'))!;
    expect(new Set(rh.affected.map((a) => `${a.ecosystem} ${a.distro?.name} ${a.distro?.version}`))).toEqual(new Set(['rpm rhel 9']));
    expect(rh.affected.find((a) => a.packageName === 'libnghttp2')?.ranges[0]?.events).toEqual([{ introduced: '0' }, { fixed: '0:1.43.0-5.el9_4.3' }]);
    expect(mapOsvRecord(fixture('RLSA-2024_3501.json'))!.affected[0]).toMatchObject({ ecosystem: 'rpm', packageName: 'nghttp2', distro: { name: 'rocky', version: '9' } });
    expect(mapOsvRecord(fixture('ALSA-2024_3501.json'))!.affected[0]).toMatchObject({ ecosystem: 'rpm', distro: { name: 'almalinux', version: '9' } });
  });
  it('a withdrawn distro CVE record contributes empty ranges instead of withdrawing the CVE (Ubuntu vs Debian)', async () => {
    const withdrawn = { ...fixture('UBUNTU-CVE-2023-4911.json'), withdrawn: '2026-08-25T17:41:28Z' };
    const adv = mapOsvRecord(withdrawn)!;
    expect(adv.id).toBe('CVE-2023-4911');
    expect(adv.withdrawn).toBeUndefined();
    expect(adv.affected.every((a) => a.ranges.length === 0 && a.versions === undefined)).toBe(true);
    const { InMemoryAdvisoryStore } = await import('@cvecatcher/contracts/fakes');
    const store = new InMemoryAdvisoryStore();
    await store.upsert([mapOsvRecord(fixture('DEBIAN-CVE-2023-4911.json'))!, mapOsvRecord(fixture('UBUNTU-CVE-2023-4911.json'))!]);
    await store.upsert([adv]); // the Ubuntu record is withdrawn later
    const merged = (await store.get('CVE-2023-4911'))!;
    expect(merged.withdrawn).toBeUndefined();
    expect(merged.affected.filter((a) => a.distro?.name === 'debian' && a.ranges.length > 0)).toHaveLength(3);
    expect(merged.affected.filter((a) => a.distro?.name === 'ubuntu').every((a) => a.ranges.length === 0)).toBe(true);
    // multi-CVE errata keep their own id, so their withdrawn flag stays
    expect(mapOsvRecord({ ...fixture('RLSA-2024_3501.json'), upstream: ['CVE-2024-1', 'CVE-2024-2'], withdrawn: '2026-01-01T00:00:00Z' })!.withdrawn).toBe('2026-01-01T00:00:00Z');
  });

  it('drops OS entries without a keyable release instead of merging releases', () => {
    const rec: OsvRecord = {
      id: 'USN-1', modified: '2026-01-01T00:00:00Z', aliases: ['CVE-2026-1'],
      affected: [
        { package: { ecosystem: 'Ubuntu:Pro:18.04:LTS', name: 'glibc' }, ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }] }] },
        { package: { ecosystem: 'Debian', name: 'glibc' }, ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }] }] },
      ],
    };
    expect(mapOsvRecord(rec)).toBeNull();
  });
  it('language records are unchanged (no distro)', () => {
    const rec: OsvRecord = { id: 'GHSA-x', modified: '2026-01-01T00:00:00Z', upstream: ['CVE-2026-9'], affected: [{ package: { ecosystem: 'npm', name: 'x' }, ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }] }] }] };
    const adv = mapOsvRecord(rec)!;
    expect(adv.id).toBe('GHSA-x');
    expect(adv.affected[0]!.distro).toBeUndefined();
  });
});

describe('OsvFeed: distro ecosystems only when listed', () => {
  const csv = ['2026-11-28T10:00:00Z,Debian:12/DEBIAN-CVE-2023-4911', '2026-11-28T09:00:00Z,npm/GHSA-a'].join('\n');
  const rec = (id: string, eco: string) => JSON.stringify({ id, modified: '2026-11-28T09:00:00Z', affected: [{ package: { ecosystem: eco, name: 'p' }, ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }] }] }] });
  const http: HttpClient = {
    request: async (r) => {
      const body = r.url.endsWith('modified_id.csv') ? (r.url.includes('/Debian') ? '2026-11-28T10:00:00Z,DEBIAN-CVE-2023-4911' : csv)
        : r.url.includes('DEBIAN') ? rec('DEBIAN-CVE-2023-4911', 'Debian:12') : rec('GHSA-a', 'npm');
      return { status: 200, headers: {}, body: new TextEncoder().encode(body) };
    },
  };
  const clock = { now: () => new Date('2026-11-28T12:00:00Z') };
  it('the all-ecosystem default skips them', async () => {
    const page = await new OsvFeed({ http, clock }).fetchSince(null);
    expect(page.advisories.map((a) => a.id)).toEqual(['GHSA-a']);
  });
  it('listing a distro ecosystem reads it', async () => {
    const page = await new OsvFeed({ http, clock, ecosystems: ['Debian'] }).fetchSince(null);
    expect(page.advisories.map((a) => [a.id, a.affected[0]?.distro])).toEqual([['DEBIAN-CVE-2023-4911', { name: 'debian', version: '12' }]]);
  });
});
