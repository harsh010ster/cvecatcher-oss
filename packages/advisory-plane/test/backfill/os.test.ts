/** OS packages in the bulk import: per-release dumps, source-package keys, release filter. */
import { readFileSync } from 'node:fs';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import type { Asset, Distro, Ecosystem } from '@cvecatcher/contracts';
import { InMemoryAdvisoryStore, RecordingLogger, T } from '@cvecatcher/contracts/fakes';
import { NodeCommandRunner } from '@cvecatcher/platform-core';
import {
  assetAdvisoryQueries, assetDistro, assetPackageKeys, importOsvBulk, osPackageNames, osvDumpForDistro, osvDumpsForAssets, packageKey,
} from '../../src/backfill/index.js';

const zip = readFileSync(new URL('./fixtures/debian-all.zip', import.meta.url));
const requested: string[] = [];
const http = { request: async (r: { url: string }) => { requested.push(r.url); return { status: r.url.endsWith('/Debian/all.zip') ? 200 : 404, headers: {}, body: new Uint8Array(zip) }; } };

function asset(ecosystem: Ecosystem, name: string, version: string, purl: string, distro?: Distro): Asset {
  return { id: `${name}-${version}`, tenantId: T, kind: 'package', ecosystem, name, version, purl, ...(distro ? { distro } : {}), location: { targetId: 'img', direct: false } };
}
const libc6 = asset('deb', 'libc6', '2.36-9+deb12u1', 'pkg:deb/debian/libc6@2.36-9%2Bdeb12u1?arch=amd64&upstream=glibc&distro=debian-12.1', { name: 'debian', version: '12' });
const tar = asset('deb', 'tar', '1.34+dfsg-1.2', 'pkg:deb/debian/tar@1.34%2Bdfsg-1.2?arch=amd64&distro=debian-12', { name: 'debian', version: '12' });

describe('osvDumpForDistro', () => {
  it.each([
    [{ name: 'debian', version: '12' }, 'Debian'], [{ name: 'debian', version: '12.5' }, 'Debian'], [{ name: 'alpine', version: '3.18.3' }, 'Alpine'],
    [{ name: 'ubuntu', version: '22.04' }, 'Ubuntu'], [{ name: 'ubuntu', version: '24.10' }, 'Ubuntu'],
    [{ name: 'rhel', version: '9.3' }, 'Red Hat'], [{ name: 'rocky', version: '9' }, 'Rocky Linux'], [{ name: 'almalinux', version: '8.9' }, 'AlmaLinux'],
    [{ name: 'wolfi', version: '20230201' }, 'Wolfi'] /* WP-130 */, [{ name: 'mageia', version: '9' }, null], [{ name: 'debian', version: '' }, null], [{ name: 'amzn', version: '2023' }, null],
  ])('%j -> %s', (d, want) => expect(osvDumpForDistro(d)).toBe(want));
});

describe('asset names and keys', () => {
  it('binary + source names (deb upstream, apk origin, rpm source RPM)', () => {
    expect(osPackageNames(libc6)).toEqual(['libc6', 'glibc']);
    expect(osPackageNames(tar)).toEqual(['tar']);
    expect(osPackageNames(asset('deb', 'libbrotli1', '1.0.9-2+b6', 'pkg:deb/debian/libbrotli1@1.0.9-2%2Bb6?upstream=brotli%401.0.9-2&distro=debian-12'))).toEqual(['libbrotli1', 'brotli']);
    expect(osPackageNames(asset('apk', 'libcrypto3', '3.1.2-r0', 'pkg:apk/alpine/libcrypto3@3.1.2-r0?upstream=openssl&distro=alpine-3.18.3'))).toEqual(['libcrypto3', 'openssl']);
    expect(osPackageNames(asset('deb', 'linux-libc-dev', '6.1.38-4', 'pkg:deb/debian/linux-libc-dev@6.1.38-4?upstream=linux&distro=debian-12'))).toEqual(['linux-libc-dev']);
    expect(osPackageNames(asset('rpm', 'openssl-libs', '1:3.0.7-27.el9', 'pkg:rpm/redhat/openssl-libs@3.0.7-27.el9?epoch=1&upstream=openssl-3.0.7-27.el9.src.rpm&distro=rhel-9.3'))).toEqual(['openssl-libs', 'openssl']);
  });
  it('keys and store queries', () => {
    expect(assetPackageKeys(libc6)).toEqual([packageKey('deb', 'libc6'), packageKey('deb', 'glibc')]);
    expect(assetAdvisoryQueries(libc6)).toEqual([{ ecosystem: 'deb', packageName: 'libc6' }, { ecosystem: 'deb', packageName: 'glibc' }]);
    const npm: Asset = { id: 'n', tenantId: T, kind: 'package', ecosystem: 'npm', name: 'lodash', version: '4.17.20', purl: 'pkg:npm/lodash@4.17.20?upstream=x', location: { targetId: 'r', direct: true } };
    expect(assetPackageKeys(npm)).toEqual([packageKey('npm', 'lodash')]);
    expect(assetPackageKeys({ ...npm, ecosystem: undefined } as unknown as Asset)).toEqual([]);
  });
  it('distro from Asset.distro or the purl qualifier', () => {
    expect(assetDistro({ ...libc6, distro: undefined } as unknown as Asset)).toEqual({ name: 'debian', version: '12' });
    expect(assetDistro(asset('deb', 'x', '1', 'pkg:deb/debian/x@1'))).toBeNull();
  });
  it('osvDumpsForAssets: dumps, releases and what cannot be checked', () => {
    const plan = osvDumpsForAssets([
      libc6, tar,
      asset('apk', 'musl', '1.2.4-r1', 'pkg:apk/alpine/musl@1.2.4-r1?distro=alpine-3.18.3', { name: 'alpine', version: '3.18.3' }),
      asset('rpm', 'bash', '5.2.15-2.amzn2023', 'pkg:rpm/amazonlinux/bash@5.2.15-2.amzn2023?distro=amzn-2023', { name: 'amzn', version: '2023' }),
      asset('deb', 'x', '1', 'pkg:deb/debian/x@1'),
      { ...libc6, ecosystem: 'npm', id: 'npm' },
    ]);
    expect(plan).toEqual({
      dumps: ['Alpine', 'Debian'],
      distros: [{ name: 'alpine', version: '3.18' }, { name: 'debian', version: '12' }],
      unsupported: [{ label: 'deb (unknown distro)', count: 1 }, { label: 'rpm amzn 2023', count: 1 }],
    });
  });
});

describe('importOsvBulk: distro dumps', () => {
  it('imports the base Debian dump; release filter keeps only Debian 12 entries; the DSA (covered for Debian 12) adds nothing', async () => {
    const store = new InMemoryAdvisoryStore();
    const res = await importOsvBulk({ ecosystems: ['Debian'], store, runner: new NodeCommandRunner(), http, distros: [{ name: 'debian', version: '12.5' }] });
    expect(res.ecosystems[0]).toMatchObject({ ecosystem: 'Debian', records: 3, imported: 2, skipped: 1 });
    const glibc = await store.get('CVE-2023-4911');
    expect(glibc?.aliases).toEqual(['DEBIAN-CVE-2023-4911']);
    expect(glibc?.affected.map((a) => [a.packageName, a.distro])).toEqual([['glibc', { name: 'debian', version: '12' }]]);
    expect((await store.query({ ecosystem: 'deb', packageName: 'tar' }))[0]?.id).toBe('CVE-2005-2541');
  });

  it('a release no record covers imports nothing', async () => {
    const store = new InMemoryAdvisoryStore();
    const res = await importOsvBulk({ ecosystems: ['Debian'], store, runner: new NodeCommandRunner(), http, distros: [{ name: 'debian', version: '9' }] });
    expect(res.ecosystems[0]).toMatchObject({ imported: 0, skipped: 3 });
  });

  it('packageFilter by source package (from assetPackageKeys) selects glibc for libc6, also through the name index', async () => {
    const mirror = await mkdtemp(join(tmpdir(), 'osv-mirror-'));
    try {
      const packageFilter = new Set(assetPackageKeys(libc6));
      const opts = { ecosystems: ['Debian'], runner: new NodeCommandRunner(), http, mirrorDir: mirror, cacheDownloads: true, packageFilter, distros: [{ name: 'debian', version: '12' }] };
      const a = await importOsvBulk({ ...opts, store: new InMemoryAdvisoryStore() });
      const b = await importOsvBulk({ ...opts, store: new InMemoryAdvisoryStore() });
      expect(a.ecosystems[0]).toMatchObject({ read: 'full', imported: 1, affectedPackages: [packageKey('deb', 'glibc')] });
      expect(b.ecosystems[0]).toMatchObject({ read: 'index', imported: 1, digest: a.ecosystems[0]!.digest });
    } finally {
      await rm(mirror, { recursive: true, force: true });
    }
  });

  it('accepts per-release dump names ("Debian:12") with a warning (they are frozen) and rejects unknown ones', async () => {
    requested.length = 0;
    const logger = new RecordingLogger();
    await expect(importOsvBulk({ ecosystems: ['Debian:12'], store: new InMemoryAdvisoryStore(), runner: new NodeCommandRunner(), http, logger })).rejects.toThrow(/HTTP 404/);
    expect(requested).toEqual(['https://osv-vulnerabilities.storage.googleapis.com/Debian%3A12/all.zip']);
    expect(logger.lines.some((l) => l.level === 'warn' && /frozen/.test(l.msg))).toBe(true);
    await expect(importOsvBulk({ ecosystems: ['openEuler'], store: new InMemoryAdvisoryStore(), runner: new NodeCommandRunner(), http })).rejects.toThrow(/unsupported/);
  });
});

describe('importOsvBulk digest', () => {
  it('is sha256 of the canonical JSON array of the imported advisories (computed incrementally)', async () => {
    const { canonicalJson, sha256Hex } = await import('@cvecatcher/contracts');
    const store = new InMemoryAdvisoryStore();
    const upserted: unknown[] = [];
    const recording = Object.assign(Object.create(store), { upsert: async (a: unknown[]) => { upserted.push(...a); return store.upsert(a as never); } });
    const res = await importOsvBulk({ ecosystems: ['Debian'], store: recording, runner: new NodeCommandRunner(), http });
    // DSA-5514-1 also fixes Debian 11, which this fixture's DEBIAN-CVE-2023-4911 does not list: kept for that release.
    expect(upserted).toHaveLength(3);
    expect(res.ecosystems[0]!.notices).toEqual({ kept: 1, redundant: 0 });
    expect(res.ecosystems[0]!.digest).toBe(sha256Hex(canonicalJson(upserted)));
    const none = await importOsvBulk({ ecosystems: ['Debian'], store: new InMemoryAdvisoryStore(), runner: new NodeCommandRunner(), http, distros: [{ name: 'debian', version: '9' }] });
    expect(none.ecosystems[0]!.digest).toBe(sha256Hex('[]'));
  });
});
