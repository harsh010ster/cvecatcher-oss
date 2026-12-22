import { describe, expect, it } from 'vitest';
import { canonicalJson } from '@cvecatcher/contracts';
import type { Advisory, AffectedRange, Asset, Distro, Ecosystem } from '@cvecatcher/contracts';
import { RecordingLogger, sampleSbom, T } from '@cvecatcher/contracts/fakes';
import { createSchemeRegistry, DefaultMatcher } from '../src/index.js';
import { distroFromQualifier, isKernelHeaders, normalizeDistro, osSourcePackage, purlQualifiers, sameDistro } from '../src/matcher.js';

// createSchemeRegistry registers the deb, apk and rpm schemes (WP-46 wiring).
function schemes() {
  const reg = createSchemeRegistry();
  for (const k of ['deb', 'apk', 'rpm'] as const) expect(reg.has(k)).toBe(true);
  return reg;
}
const m = new DefaultMatcher({ schemes: schemes() });

function adv(id: string, affected: AffectedRange[], over: Partial<Advisory> = {}): Advisory {
  return { id, aliases: [], sources: ['osv'], summary: id, published: '2026-01-01T00:00:00Z', modified: '2026-01-01T00:00:00Z', cvss: [], affected, references: [], ...over };
}
const range = (ecosystem: Ecosystem, packageName: string, distro: Distro, fixed?: string): AffectedRange => ({
  ecosystem, packageName, distro,
  ranges: [{ type: 'ECOSYSTEM', events: fixed ? [{ introduced: '0' }, { fixed }] : [{ introduced: '0' }] }],
});
function osAsset(ecosystem: Ecosystem, purl: string, version: string, distro?: Distro, over: Partial<Asset> = {}): Asset {
  const name = /^pkg:[^/]+\/[^/]+\/([^@?]+)/.exec(purl)![1]!;
  return {
    id: `asset-${name}-${version}-${distro ? `${distro.name}${distro.version}` : 'nodistro'}`, tenantId: T, kind: 'package', ecosystem, name, version, purl,
    ...(distro ? { distro } : {}), location: { targetId: 'img', direct: false, manifestPath: 'var/lib/dpkg/status' }, ...over,
  };
}
const D12 = { name: 'debian', version: '12' };
const D11 = { name: 'debian', version: '11' };

const LIBC6 = osAsset('deb', 'pkg:deb/debian/libc6@2.36-9%2Bdeb12u1?arch=amd64&upstream=glibc&distro=debian-12.1', '2.36-9+deb12u1', D12);
const LOONEY = adv('CVE-2023-4911', [
  range('deb', 'glibc', D11, '2.31-13+deb11u7'), range('deb', 'glibc', D12, '2.36-9+deb12u3'), range('deb', 'glibc', { name: 'debian', version: '13' }, '2.37-12'),
], { aliases: ['DEBIAN-CVE-2023-4911'] });

describe('DefaultMatcher: OS packages (deb/apk/rpm, WP-46)', () => {
  it('matches the binary package libc6 through its source package glibc, on the same Debian release', () => {
    const out = m.match(sampleSbom([LIBC6]), [LOONEY]);
    expect(out.map((c) => [c.asset.name, c.advisoryId, c.matchedBy, c.affectedIndex])).toEqual([['libc6', 'CVE-2023-4911', 'name+ecosystem', 1]]);
  });

  it('does not match a Debian 11 asset against a Debian 12-only record (the release is part of the match key)', () => {
    const libc11 = osAsset('deb', 'pkg:deb/debian/libc6@2.36-9?upstream=glibc&distro=debian-11', '2.36-9', D11);
    const only12 = adv('CVE-X', [range('deb', 'glibc', D12, '2.36-9+deb12u3')]);
    expect(m.match(sampleSbom([libc11]), [only12])).toEqual([]);
    // ... and the Debian 11 range decides for the Debian 11 asset: 2.36-9 >= 2.31-13+deb11u7 (fixed) -> not affected.
    expect(m.match(sampleSbom([libc11]), [LOONEY])).toEqual([]);
  });

  it('a fixed version is not affected', () => {
    const patched = osAsset('deb', 'pkg:deb/debian/libc6@2.36-9%2Bdeb12u3?upstream=glibc&distro=debian-12', '2.36-9+deb12u3', D12);
    expect(m.match(sampleSbom([patched]), [LOONEY])).toEqual([]);
  });

  it('unfixed distro CVEs (introduced 0, no fix) match; a release the tracker marks not-affected has no range and does not', () => {
    const unfixed = adv('CVE-2005-2541', [range('deb', 'tar', D12), range('deb', 'tar', D11)]);
    const tar = osAsset('deb', 'pkg:deb/debian/tar@1.34%2Bdfsg-1.2?distro=debian-12', '1.34+dfsg-1.2', D12);
    expect(m.match(sampleSbom([tar]), [unfixed]).map((c) => c.affectedIndex)).toEqual([0]);
    const notAffectedIn12 = adv('CVE-2099-1', [range('deb', 'tar', D11)]);
    expect(m.match(sampleSbom([tar]), [notAffectedIn12])).toEqual([]);
  });

  it('compares the SOURCE version on a source-name match (binNMU rebuild +bN), like grype', () => {
    const brotli = osAsset('deb', 'pkg:deb/debian/libbrotli1@1.0.9-2%2Bb6?arch=amd64&upstream=brotli%401.0.9-2&distro=debian-12', '1.0.9-2+b6', D12);
    const a = adv('CVE-2026-111497', [range('deb', 'brotli', D12, '1.0.9-2+deb12u1')]);
    expect(m.match(sampleSbom([brotli]), [a]).map((c) => c.matchedBy)).toEqual(['name+ecosystem']);
    const fixedSrc = osAsset('deb', 'pkg:deb/debian/libbrotli1@1.0.9-2%2Bdeb12u1%2Bb1?upstream=brotli%401.0.9-2%2Bdeb12u1&distro=debian-12', '1.0.9-2+deb12u1+b1', D12);
    expect(m.match(sampleSbom([fixedSrc]), [a])).toEqual([]);
  });

  it('matches by binary name too (records keyed by binary package)', () => {
    const a = adv('ALSA-1', [range('rpm', 'openssl-libs', { name: 'almalinux', version: '9' }, '1:3.0.7-27.el9_4.2')]);
    const ssl = osAsset('rpm', 'pkg:rpm/almalinux/openssl-libs@3.0.7-27.el9?arch=x86_64&epoch=1&upstream=openssl-3.0.7-27.el9.src.rpm&distro=almalinux-9.3', '3.0.7-27.el9', { name: 'almalinux', version: '9.3' });
    // version gets the epoch from the purl qualifier: 1:3.0.7-27.el9 < 1:3.0.7-27.el9_4.2
    expect(m.match(sampleSbom([ssl]), [a]).map((c) => c.advisoryId)).toEqual(['ALSA-1']);
    // without the epoch qualifier the bare 3.0.7 would be epoch 0 and still affected; with a fixed EVR it is not
    const fixed = osAsset('rpm', 'pkg:rpm/almalinux/openssl-libs@3.0.7-27.el9_4.2?epoch=1&distro=almalinux-9', '1:3.0.7-27.el9_4.2', { name: 'almalinux', version: '9' });
    expect(m.match(sampleSbom([fixed]), [a])).toEqual([]);
  });

  it('rpm source RPM name maps to the source package', () => {
    const a = adv('RHSA-1', [range('rpm', 'openssl', { name: 'rhel', version: '9' }, '1:3.0.7-28.el9')]);
    const ssl = osAsset('rpm', 'pkg:rpm/redhat/openssl-libs@3.0.7-27.el9?epoch=1&upstream=openssl-3.0.7-27.el9.src.rpm&distro=rhel-9.3', '1:3.0.7-27.el9', { name: 'rhel', version: '9.3' });
    expect(m.match(sampleSbom([ssl]), [a]).map((c) => c.advisoryId)).toEqual(['RHSA-1']);
  });

  it('Alpine: origin package and major.minor release', () => {
    const a = adv('CVE-2024-5535', [range('apk', 'openssl', { name: 'alpine', version: '3.18' }, '3.1.6-r0'), range('apk', 'openssl', { name: 'alpine', version: '3.20' }, '3.3.1-r0')]);
    const libcrypto = osAsset('apk', 'pkg:apk/alpine/libcrypto3@3.1.2-r0?arch=x86_64&upstream=openssl&distro=alpine-3.18.3', '3.1.2-r0', { name: 'alpine', version: '3.18.3' });
    expect(m.match(sampleSbom([libcrypto]), [a]).map((c) => c.affectedIndex)).toEqual([0]);
    const on319 = osAsset('apk', 'pkg:apk/alpine/libcrypto3@3.1.2-r0?upstream=openssl&distro=alpine-3.19.1', '3.1.2-r0', { name: 'alpine', version: '3.19.1' });
    expect(m.match(sampleSbom([on319]), [a])).toEqual([]);
  });

  it('Ubuntu releases are distinct from Debian and from each other', () => {
    const a = adv('UBUNTU-CVE-2023-4911', [range('deb', 'glibc', { name: 'ubuntu', version: '22.04' }, '2.35-0ubuntu3.4')]);
    const u = osAsset('deb', 'pkg:deb/ubuntu/libc6@2.35-0ubuntu3.1?upstream=glibc&distro=ubuntu-22.04', '2.35-0ubuntu3.1', { name: 'ubuntu', version: '22.04' });
    expect(m.match(sampleSbom([u]), [a])).toHaveLength(1);
    expect(m.match(sampleSbom([{ ...u, distro: { name: 'ubuntu', version: '24.04' } }]), [a])).toEqual([]);
    expect(m.match(sampleSbom([{ ...u, distro: D12 }]), [a])).toEqual([]);
  });

  it('falls back to the purl distro= qualifier when Asset.distro is absent', () => {
    const { distro: _d, ...noDistro } = LIBC6;
    expect(m.match(sampleSbom([noDistro]), [LOONEY])).toHaveLength(1);
  });

  it('kernel headers do not inherit kernel CVEs through the source package linux (grype ignore rule)', () => {
    const kernelCve = adv('CVE-2024-1086', [range('deb', 'linux', D12, '6.1.76-1')]);
    const headers = osAsset('deb', 'pkg:deb/debian/linux-libc-dev@6.1.38-4?arch=amd64&upstream=linux&distro=debian-12', '6.1.38-4', D12);
    expect(m.match(sampleSbom([headers]), [kernelCve])).toEqual([]);
    const byOwnName = adv('CVE-X-HEADERS', [range('deb', 'linux-libc-dev', D12, '6.1.76-1')]);
    expect(m.match(sampleSbom([headers]), [byOwnName])).toHaveLength(1);
    expect(isKernelHeaders('linux-headers-6.1.0-18-amd64', 'linux')).toBe(true);
    expect(isKernelHeaders('kernel-headers', 'kernel')).toBe(true);
    expect(isKernelHeaders('linux-image-6.1.0-18-amd64', 'linux')).toBe(false);
    expect(isKernelHeaders('linux-libc-dev', 'glibc')).toBe(false);
  });

  it('an OS package without any distro release is not matched, and is reported', () => {
    const bare = osAsset('deb', 'pkg:deb/debian/libc6@2.36-9?upstream=glibc', '2.36-9');
    const log = new RecordingLogger();
    const r = new DefaultMatcher({ schemes: schemes(), logger: log }).matchWithReport(sampleSbom([bare, LIBC6]), [LOONEY]);
    expect(r.candidates.map((c) => c.asset.id)).toEqual([LIBC6.id]);
    expect(r.report.osWithoutDistro).toEqual([bare.id]);
    expect(log.lines.some((e) => e.msg.includes('without distro'))).toBe(true);
  });

  it('never matches OS packages by CPE or against language-ecosystem / distro-less ranges', () => {
    const cpeAdv = adv('CVE-2023-4911-NVD', [{ cpe: 'cpe:2.3:a:gnu:glibc:*:*:*:*:*:*:*:*', ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '2.34' }, { fixed: '2.39' }] }] }]);
    const withCpe = { ...LIBC6, cpe: 'cpe:2.3:a:gnu:glibc:2.36:*:*:*:*:*:*:*' };
    expect(m.match(sampleSbom([withCpe]), [cpeAdv])).toEqual([]);
    const noDistroRange = adv('X-1', [{ ecosystem: 'deb', packageName: 'glibc', ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }] }] }]);
    expect(m.match(sampleSbom([LIBC6]), [noDistroRange])).toEqual([]);
  });

  it('language assets never match distro ranges', () => {
    const npm: Asset = { id: 'npm-glibc', tenantId: T, kind: 'package', ecosystem: 'npm', name: 'glibc', version: '1.0.0', location: { targetId: 'img', direct: true } };
    expect(m.match(sampleSbom([npm]), [LOONEY])).toEqual([]);
  });

  it('is deterministic regardless of input order', () => {
    const assets = [LIBC6, osAsset('deb', 'pkg:deb/debian/libc-bin@2.36-9%2Bdeb12u1?upstream=glibc&distro=debian-12', '2.36-9+deb12u1', D12)];
    const advs = [LOONEY, adv('CVE-2023-6246', [range('deb', 'glibc', D12, '2.36-9+deb12u4')])];
    const a = m.match(sampleSbom(assets), advs);
    const b = m.match(sampleSbom([...assets].reverse()), [...advs].reverse());
    expect(a).toHaveLength(4);
    expect(canonicalJson(a)).toBe(canonicalJson(b));
  });
});

describe('OS helpers', () => {
  it.each([
    [{ name: 'Debian', version: '12.5' }, { name: 'debian', version: '12' }], [{ name: 'alpine', version: 'v3.18.3' }, { name: 'alpine', version: '3.18' }],
    [{ name: 'ubuntu', version: '22.04' }, { name: 'ubuntu', version: '22.04' }], [{ name: 'rhel', version: '9.3' }, { name: 'rhel', version: '9' }],
    [{ name: 'redhat', version: '8' }, { name: 'rhel', version: '8' }], [{ name: 'rocky', version: '9.2' }, { name: 'rocky', version: '9' }],
    [{ name: 'wolfi', version: '20230201' }, { name: 'wolfi', version: 'rolling' }], // Rolling stream
    [{ name: 'mageia', version: '9.1' }, { name: 'mageia', version: '9.1' }],
  ])('normalizeDistro(%j) = %j', (a, b) => expect(normalizeDistro(a)).toEqual(b));
  it('sameDistro needs a release', () => {
    expect(sameDistro({ name: 'debian', version: '' }, { name: 'debian', version: '' })).toBe(false);
    expect(sameDistro({ name: 'debian', version: '12.1' }, { name: 'debian', version: '12' })).toBe(true);
  });
  it('parses purl qualifiers and distro', () => {
    const q = purlQualifiers('pkg:deb/debian/libbrotli1@1.0.9-2%2Bb6?arch=amd64&upstream=brotli%401.0.9-2&distro=debian-12');
    expect(q.get('upstream')).toBe('brotli@1.0.9-2');
    expect(distroFromQualifier(q.get('distro')!)).toEqual(D12);
    expect(distroFromQualifier('ubuntu-22.04')).toEqual({ name: 'ubuntu', version: '22.04' });
    expect(distroFromQualifier('nonsense')).toBeNull();
  });
  it('source packages', () => {
    expect(osSourcePackage('deb', 'glibc')).toEqual({ name: 'glibc' });
    expect(osSourcePackage('deb', 'brotli@1.0.9-2')).toEqual({ name: 'brotli', version: '1.0.9-2' });
    expect(osSourcePackage('rpm', 'openssl-3.0.7-27.el9.src.rpm', '1')).toEqual({ name: 'openssl', version: '1:3.0.7-27.el9' });
    expect(osSourcePackage('rpm', 'python3.11-3.11.5-1.el9.src.rpm')).toEqual({ name: 'python3.11', version: '3.11.5-1.el9' });
  });
});
