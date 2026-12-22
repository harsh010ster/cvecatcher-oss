/** Debian/Ubuntu notices (DSA/DLA/DTSA/USN) are kept only for the (CVE, package, release) no per-CVE record covers. */
import { describe, expect, it } from 'vitest';
import { canonicalJson } from '@cvecatcher/contracts';
import { InMemoryAdvisoryStore } from '@cvecatcher/contracts/fakes';
import {
  distroCoverageKey, distroNoticeKeys, isDistroNotice, isRedundantDistroNotice, mapOsvRecord, mapOsvRecords, noticeCves, perCveCoverageKeys,
  type OsvAffected, type OsvRecord,
} from '../../../src/feeds/osv/index.js';

const fixed = (ecosystem: string, name: string, version: string): OsvAffected => ({
  package: { ecosystem, name }, ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }, { fixed: version }] }],
});
const perCve = (id: string, affected: OsvAffected[]): OsvRecord => ({ id, modified: '2026-11-01T00:00:00Z', upstream: [id.replace(/^(DEBIAN|UBUNTU)-/, '')], affected });
const notice = (id: string, upstream: string[], affected: OsvAffected[]): OsvRecord => ({
  id, modified: '2026-11-02T00:00:00Z', published: '2026-10-01T00:00:00Z', summary: `${id} security update`, upstream, affected,
  references: [{ type: 'ADVISORY', url: `https://security-tracker.debian.org/tracker/${id}` }],
});
const coverage = (...recs: OsvRecord[]) => new Set(recs.flatMap(perCveCoverageKeys));

const debCve1 = perCve('DEBIAN-CVE-2024-0001', [fixed('Debian:11', 'openssl', '1.1.1w-0+deb11u2'), fixed('Debian:12', 'openssl', '3.0.15-1~deb12u1')]);
const ubuCve1 = perCve('UBUNTU-CVE-2024-0001', [fixed('Ubuntu:22.04:LTS', 'openssl', '3.0.2-0ubuntu1.18'), fixed('Ubuntu:Pro:18.04:LTS', 'openssl', '1.1.1-1ubuntu2.1~18.04.23+esm5')]);

describe('coverage keys', () => {
  it('per-CVE records cover (CVE, source package, release); unkeyable releases are ignored', () => {
    expect(perCveCoverageKeys(debCve1)).toEqual(['CVE-2024-0001|openssl|debian:11', 'CVE-2024-0001|openssl|debian:12']);
    expect(perCveCoverageKeys(ubuCve1)).toEqual(['CVE-2024-0001|openssl|ubuntu:22.04']);
    expect(perCveCoverageKeys(notice('DSA-1-1', ['CVE-2024-0001'], [fixed('Debian:12', 'openssl', '1')]))).toEqual([]);
    expect(distroCoverageKey('CVE-1', 'p', { name: 'debian', version: '12' })).toBe('CVE-1|p|debian:12');
  });
  it('a notice fixes each of its CVEs (upstream, aliases, DEBIAN-CVE-* ids) for each package/release', () => {
    const dsa = notice('DSA-5514-1', ['CVE-2023-4911', 'DEBIAN-CVE-2023-4911', 'DEBIAN-CVE-2023-4806'], [fixed('Debian:11', 'glibc', '1'), fixed('Debian:12', 'glibc', '2')]);
    expect(isDistroNotice(dsa)).toBe(true);
    expect(noticeCves(dsa)).toEqual(['CVE-2023-4806', 'CVE-2023-4911']);
    expect(distroNoticeKeys(dsa)).toEqual(['CVE-2023-4806|glibc|debian:11', 'CVE-2023-4806|glibc|debian:12', 'CVE-2023-4911|glibc|debian:11', 'CVE-2023-4911|glibc|debian:12']);
    expect(isDistroNotice({ ...dsa, id: 'DEBIAN-CVE-2023-4911' })).toBe(false);
    expect(isDistroNotice({ ...dsa, affected: [...dsa.affected!, fixed('npm', 'x', '1')] })).toBe(false);
  });
});

describe('mapOsvRecords: Debian notices', () => {
  it('notice fully covered -> skipped', () => {
    const dsa = notice('DSA-5800-1', ['CVE-2024-0001'], [fixed('Debian:11', 'openssl', '1.1.1w-0+deb11u2'), fixed('Debian:12', 'openssl', '3.0.15-1~deb12u1')]);
    expect(isRedundantDistroNotice(dsa, coverage(debCve1))).toBe(true);
    expect(mapOsvRecords(dsa, coverage(debCve1))).toEqual([]);
  });

  it('notice with one uncovered CVE -> imported for that CVE only (its uncovered entries, origin = notice, no notice alias)', () => {
    const dsa = notice('DSA-5801-1', ['CVE-2024-0001', 'CVE-2024-0002'], [fixed('Debian:12', 'openssl', '3.0.15-1~deb12u1')]);
    expect(isRedundantDistroNotice(dsa, coverage(debCve1))).toBe(false);
    const out = mapOsvRecords(dsa, coverage(debCve1));
    expect(out).toHaveLength(1);
    expect(out[0]).toMatchObject({ id: 'CVE-2024-0002', aliases: [], summary: 'DSA-5801-1 security update', sources: ['osv'] });
    expect(out[0]!.affected).toEqual([
      { ecosystem: 'deb', packageName: 'openssl', distro: { name: 'debian', version: '12' }, origin: 'DSA-5801-1', ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }, { fixed: '3.0.15-1~deb12u1' }] }] },
    ]);
  });

  it('a CVE covered for one release but not another -> only the uncovered release is kept', () => {
    const debCve3 = perCve('DEBIAN-CVE-2024-0003', [fixed('Debian:12', 'curl', '7.88.1-10+deb12u8')]);
    const dla = notice('DLA-4000-1', ['CVE-2024-0003'], [fixed('Debian:11', 'curl', '7.74.0-1.3+deb11u14'), fixed('Debian:12', 'curl', '7.88.1-10+deb12u8')]);
    const [adv, ...rest] = mapOsvRecords(dla, coverage(debCve3));
    expect(rest).toEqual([]);
    expect(adv!.id).toBe('CVE-2024-0003');
    expect(adv!.affected.map((a) => a.distro)).toEqual([{ name: 'debian', version: '11' }]);
  });

  it('notice without any CVE upstream -> imported under its own id', () => {
    const dla = notice('DLA-4001-1', [], [fixed('Debian:11', 'tzdata', '2024b-0+deb11u1')]);
    expect(isRedundantDistroNotice(dla, coverage(debCve1))).toBe(false);
    const out = mapOsvRecords(dla, coverage(debCve1));
    expect(out.map((a) => [a.id, a.aliases, a.affected[0]?.origin])).toEqual([['DLA-4001-1', [], 'DLA-4001-1']]);
  });

  it('several uncovered CVEs -> one advisory per CVE, and the store does not union them', async () => {
    const dsa = notice('DSA-5802-1', ['CVE-2024-0005', 'CVE-2024-0004'], [fixed('Debian:12', 'libxml2', '2.9.14+dfsg-1.3~deb12u1')]);
    const out = mapOsvRecords(dsa, coverage(debCve1));
    expect(out.map((a) => [a.id, a.aliases])).toEqual([['CVE-2024-0004', []], ['CVE-2024-0005', []]]);
    const store = new InMemoryAdvisoryStore();
    await store.upsert([mapOsvRecord(perCve('DEBIAN-CVE-2024-0004', [fixed('Debian:11', 'libxml2', '2.9.10+dfsg-6.7+deb11u5')]))!, ...out]);
    const a = (await store.get('CVE-2024-0004'))!;
    expect(a.aliases).toEqual(['DEBIAN-CVE-2024-0004']);
    expect(a.affected.map((x) => [x.distro?.version, x.origin])).toEqual([['11', 'DEBIAN-CVE-2024-0004'], ['12', 'DSA-5802-1']]);
    expect((await store.get('CVE-2024-0005'))!.aliases).toEqual([]);
  });

  it('a withdrawn notice keyed by a CVE contributes empty ranges instead of withdrawing the CVE', () => {
    const dsa = { ...notice('DSA-5803-1', ['CVE-2024-0002'], [fixed('Debian:12', 'openssl', '1')]), withdrawn: '2026-11-03T00:00:00Z' };
    const [adv] = mapOsvRecords(dsa, coverage(debCve1));
    expect(adv!.withdrawn).toBeUndefined();
    expect(adv!.affected[0]!.ranges).toEqual([]);
    const own = mapOsvRecords({ ...dsa, upstream: [] }, coverage(debCve1));
    expect(own[0]!.withdrawn).toBe('2026-11-03T00:00:00Z');
  });

  it('without coverage (incremental feed, offline mirror) every notice is still skipped, as before', () => {
    const dsa = notice('DSA-5801-1', ['CVE-2024-0002'], [fixed('Debian:12', 'openssl', '1')]);
    expect(isRedundantDistroNotice(dsa)).toBe(true);
    expect(mapOsvRecord(dsa)).toBeNull();
    expect(mapOsvRecords(dsa)).toEqual([]);
  });

  it('non-notice records map exactly like mapOsvRecord', () => {
    expect(mapOsvRecords(debCve1, coverage(debCve1))).toEqual([mapOsvRecord(debCve1)]);
  });

  it('is deterministic', () => {
    const dsa = notice('DSA-5802-1', ['CVE-2024-0005', 'CVE-2024-0004', 'CVE-2024-0001'], [fixed('Debian:12', 'openssl', '1'), fixed('Debian:11', 'openssl', '2')]);
    const covered = coverage(debCve1);
    expect(canonicalJson(mapOsvRecords(dsa, covered))).toBe(canonicalJson(mapOsvRecords(structuredClone(dsa), new Set([...covered].reverse()))));
  });
});

describe('mapOsvRecords: Ubuntu USN', () => {
  it('fully covered -> skipped; an uncovered release -> imported for the CVE with that release only; Pro entries never count', () => {
    const covered = coverage(ubuCve1);
    const usnCovered = notice('USN-7000-1', ['CVE-2024-0001'], [fixed('Ubuntu:22.04:LTS', 'openssl', '3.0.2-0ubuntu1.18'), fixed('Ubuntu:Pro:16.04:LTS', 'openssl', '1')]);
    expect(mapOsvRecords(usnCovered, covered)).toEqual([]);
    const usn = notice('USN-7001-1', ['CVE-2024-0001'], [fixed('Ubuntu:22.04:LTS', 'openssl', '3.0.2-0ubuntu1.18'), fixed('Ubuntu:24.04:LTS', 'openssl', '3.0.13-0ubuntu3.4')]);
    const out = mapOsvRecords(usn, covered);
    expect(out.map((a) => [a.id, a.aliases, a.affected.map((x) => x.distro)])).toEqual([['CVE-2024-0001', [], [{ name: 'ubuntu', version: '24.04' }]]]);
    expect(mapOsvRecords({ ...usn, upstream: [] }, covered).map((a) => a.id)).toEqual(['USN-7001-1']);
  });
});
