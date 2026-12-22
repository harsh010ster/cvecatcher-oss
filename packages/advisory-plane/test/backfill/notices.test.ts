/** Two-pass Debian/Ubuntu bulk import. Notices are kept only for what no DEBIAN-CVE-* / UBUNTU-CVE-* record covers. */
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import type { Advisory, AdvisoryStore, Asset, CommandRunner } from '@cvecatcher/contracts';
import { InMemoryAdvisoryStore, T } from '@cvecatcher/contracts/fakes';
import { NodeCommandRunner } from '@cvecatcher/platform-core';
import { assetAdvisoryQueries, assetDistro, assetPackageKeys, importOsvBulk } from '../../src/backfill/index.js';
import type { OsvAffected, OsvRecord } from '../../src/feeds/osv/index.js';
import { buildZip } from './helpers/zip.js';

const fixed = (ecosystem: string, name: string, version: string): OsvAffected => ({
  package: { ecosystem, name }, ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }, { fixed: version }] }],
});
const rec = (id: string, upstream: string[], affected: OsvAffected[]): OsvRecord => ({ id, modified: '2026-11-01T00:00:00Z', summary: id, upstream, affected });
const dump = (...recs: OsvRecord[]) => buildZip(Object.fromEntries(recs.map((r) => [`${r.id}.json`, r])));

const DEBIAN = dump(
  rec('DEBIAN-CVE-2024-0001', ['CVE-2024-0001'], [fixed('Debian:11', 'openssl', '1.1.1w-0+deb11u2'), fixed('Debian:12', 'openssl', '3.0.15-1~deb12u1')]),
  rec('DEBIAN-CVE-2024-0003', ['CVE-2024-0003'], [fixed('Debian:12', 'openssl', '3.0.15-1~deb12u1')]),
  // fully covered -> skipped
  rec('DSA-5800-1', ['CVE-2024-0001', 'DEBIAN-CVE-2024-0001'], [fixed('Debian:11', 'openssl', '1.1.1w-0+deb11u2'), fixed('Debian:12', 'openssl', '3.0.15-1~deb12u1')]),
  // CVE-2024-0002 has no per-CVE record -> imported for that CVE only
  rec('DSA-5801-1', ['CVE-2024-0001', 'CVE-2024-0002'], [fixed('Debian:12', 'openssl', '3.0.15-1~deb12u1')]),
  // no CVE -> imported under its own id
  rec('DLA-4001-1', [], [fixed('Debian:11', 'tzdata', '2024b-0+deb11u1')]),
  // CVE-2024-0003 is covered for openssl only: kept for curl
  rec('DSA-5802-1', ['CVE-2024-0003'], [fixed('Debian:12', 'openssl', '3.0.15-1~deb12u1'), fixed('Debian:12', 'curl', '7.88.1-10+deb12u8')]),
);
const UBUNTU = dump(
  rec('UBUNTU-CVE-2024-0001', ['CVE-2024-0001'], [fixed('Ubuntu:22.04:LTS', 'openssl', '3.0.2-0ubuntu1.18')]),
  rec('USN-7000-1', ['CVE-2024-0001'], [fixed('Ubuntu:22.04:LTS', 'openssl', '3.0.2-0ubuntu1.18')]),
  rec('USN-7001-1', ['CVE-2024-0001'], [fixed('Ubuntu:22.04:LTS', 'openssl', '3.0.2-0ubuntu1.18'), fixed('Ubuntu:24.04:LTS', 'openssl', '3.0.13-0ubuntu3.4')]),
);

const http = {
  request: async (r: { url: string }) => {
    const body = r.url.endsWith('/Debian/all.zip') ? DEBIAN : r.url.endsWith('/Ubuntu/all.zip') ? UBUNTU : null;
    return { status: body ? 200 : 404, headers: {}, body: new Uint8Array(body ?? []) };
  },
};
const runner = new NodeCommandRunner();
const ids = async (store: InMemoryAdvisoryStore, pkg: string) => (await store.query({ ecosystem: 'deb', packageName: pkg })).map((a) => a.id).sort();

describe('importOsvBulk: Debian notices (two passes)', () => {
  it('skips covered notices, keeps the uncovered CVEs/releases, imports CVE-less notices under their id', async () => {
    const store = new InMemoryAdvisoryStore();
    const res = await importOsvBulk({ ecosystems: ['Debian'], store, runner, http });
    expect(res.ecosystems[0]).toMatchObject({ records: 6, imported: 5, skipped: 1, notices: { kept: 3, redundant: 1 } });
    expect(await ids(store, 'openssl')).toEqual(['CVE-2024-0001', 'CVE-2024-0002', 'CVE-2024-0003']);
    expect(await ids(store, 'curl')).toEqual(['CVE-2024-0003']);
    expect(await ids(store, 'tzdata')).toEqual(['DLA-4001-1']);
    // no notice id became an alias, so no unrelated CVEs were unioned
    expect((await store.get('CVE-2024-0001'))!.aliases).toEqual(['DEBIAN-CVE-2024-0001']);
    expect((await store.get('CVE-2024-0002'))!.aliases).toEqual([]);
    const c3 = (await store.get('CVE-2024-0003'))!;
    expect(c3.affected.map((a) => [a.packageName, a.origin])).toEqual([['openssl', 'DEBIAN-CVE-2024-0003'], ['curl', 'DSA-5802-1']]);
    expect(await store.findByAlias('DSA-5800-1')).toBeNull();
  });

  it('the name index (packageFilter) gives the same result; a covering per-CVE record that is not picked still counts', async () => {
    const mirror = await mkdtemp(join(tmpdir(), 'osv-mirror-'));
    try {
      // curl only: DSA-5802-1 is picked (it names curl), DEBIAN-CVE-2024-0003 (openssl) is not, yet it covers the openssl entry.
      const unzips: string[][] = [];
      const counting: CommandRunner = { run: async (c) => { unzips.push(c.args); return runner.run(c); } };
      const opts = { ecosystems: ['Debian'], runner: counting, http, mirrorDir: mirror, cacheDownloads: true, packageFilter: new Set(['deb\u0000curl']) };
      const a = new InMemoryAdvisoryStore();
      const full = await importOsvBulk({ ...opts, store: a });
      const b = new InMemoryAdvisoryStore();
      const indexed = await importOsvBulk({ ...opts, store: b });
      expect(full.ecosystems[0]).toMatchObject({ read: 'full', imported: 1 });
      expect(indexed.ecosystems[0]).toMatchObject({ read: 'index', imported: 1, digest: full.ecosystems[0]!.digest, notices: { kept: 1, redundant: 0 } });
      expect((await b.get('CVE-2024-0003'))!.affected.map((x) => x.packageName)).toEqual(['curl']);
      expect(unzips.at(-1)).toContain('DEBIAN-CVE-2024-0003.json');
      // whole selection, every filter: identical digests
      for (const filter of [['deb\u0000openssl'], ['deb\u0000tzdata'], ['deb\u0000openssl', 'deb\u0000curl']]) {
        const o = { ...opts, runner, packageFilter: new Set(filter) };
        const x = await importOsvBulk({ ...o, store: new InMemoryAdvisoryStore(), useIndex: false });
        const y = await importOsvBulk({ ...o, store: new InMemoryAdvisoryStore() });
        expect([y.ecosystems[0]!.read, y.ecosystems[0]!.digest, y.ecosystems[0]!.imported]).toEqual(['index', x.ecosystems[0]!.digest, x.ecosystems[0]!.imported]);
      }
    } finally {
      await rm(mirror, { recursive: true, force: true });
    }
  });

  it('dumps without notices are unaffected (no notices field)', async () => {
    const store = new InMemoryAdvisoryStore();
    const plain = buildZip({ 'DEBIAN-CVE-2024-0001.json': rec('DEBIAN-CVE-2024-0001', ['CVE-2024-0001'], [fixed('Debian:12', 'openssl', '1')]) });
    const res = await importOsvBulk({ ecosystems: ['Debian'], store, runner, http: { request: async () => ({ status: 200, headers: {}, body: new Uint8Array(plain) }) } });
    expect(res.ecosystems[0]).toMatchObject({ records: 1, imported: 1 });
    expect(res.ecosystems[0]!.notices).toBeUndefined();
  });
});

describe('importOsvBulk: Ubuntu USN', () => {
  it('a covered USN is skipped; a USN fixing an uncovered release is merged into its CVE for that release only', async () => {
    const store = new InMemoryAdvisoryStore();
    const res = await importOsvBulk({ ecosystems: ['Ubuntu'], store, runner, http });
    expect(res.ecosystems[0]).toMatchObject({ records: 3, imported: 2, notices: { kept: 1, redundant: 1 } });
    const all = await store.query({ ecosystem: 'deb', packageName: 'openssl' });
    expect(all.map((a) => a.id)).toEqual(['CVE-2024-0001']);
    expect(all[0]!.affected.map((a) => [a.distro?.version, a.origin])).toEqual([['22.04', 'UBUNTU-CVE-2024-0001'], ['24.04', 'USN-7001-1']]);
  });
});

// ------------------------------------------------------------------------------- matched against a deb asset

/** dpkg version order (epoch:upstream-revision, "~" sorts first). Enough for the synthetic versions here. */
function dpkgCompare(a: string, b: string): number {
  const split = (v: string) => {
    const c = v.indexOf(':');
    const epoch = c >= 0 ? Number(v.slice(0, c)) : 0;
    const rest = c >= 0 ? v.slice(c + 1) : v;
    const d = rest.lastIndexOf('-');
    return [epoch, d >= 0 ? rest.slice(0, d) : rest, d >= 0 ? rest.slice(d + 1) : '0'] as const;
  };
  const order = (ch: string) => (ch === '~' ? -1 : /[A-Za-z]/.test(ch) ? ch.charCodeAt(0) : ch ? ch.charCodeAt(0) + 256 : 0);
  const part = (x: string, y: string): number => {
    let i = 0;
    let j = 0;
    while (i < x.length || j < y.length) {
      while ((i < x.length && !/\d/.test(x[i]!)) || (j < y.length && !/\d/.test(y[j]!))) {
        const cx = i < x.length && !/\d/.test(x[i]!) ? x[i]! : '';
        const cy = j < y.length && !/\d/.test(y[j]!) ? y[j]! : '';
        if (order(cx) !== order(cy)) return order(cx) - order(cy);
        if (cx) i++;
        if (cy) j++;
      }
      let nx = '';
      let ny = '';
      while (i < x.length && /\d/.test(x[i]!)) nx += x[i++];
      while (j < y.length && /\d/.test(y[j]!)) ny += y[j++];
      if (Number(nx || 0) !== Number(ny || 0)) return Number(nx || 0) - Number(ny || 0);
    }
    return 0;
  };
  const [ea, ua, ra] = split(a);
  const [eb, ub, rb] = split(b);
  return ea !== eb ? ea - eb : part(ua, ub) || part(ra, rb);
}

/** One finding per (advisory, asset): an OS range matches when the package and release match and the version is below the fix. */
async function findings(store: AdvisoryStore, asset: Asset): Promise<string[]> {
  const distro = assetDistro(asset)!;
  const out: string[] = [];
  const seen = new Map<string, Advisory>();
  for (const q of assetAdvisoryQueries(asset)) for (const adv of await store.query(q)) seen.set(adv.id, adv);
  for (const adv of seen.values()) {
    const hit = adv.affected.some((r) => r.distro?.name === distro.name && r.distro.version === distro.version && assetAdvisoryQueries(asset).some((q) => q.packageName === r.packageName)
      && r.ranges.some((range) => {
        const fix = range.events.find((e) => 'fixed' in e)?.fixed;
        return fix !== undefined && dpkgCompare(asset.version, fix) < 0;
      }));
    if (hit) out.push(adv.id);
  }
  return out.sort();
}

describe('no finding duplicated when matched against a deb asset', () => {
  const libssl = (version: string, distro: string, release: string): Asset => ({
    id: `libssl3-${distro}-${release}`, tenantId: T, kind: 'package', ecosystem: 'deb', name: 'libssl3', version,
    purl: `pkg:deb/${distro}/libssl3@${version}?arch=amd64&upstream=openssl&distro=${distro}-${release}`, distro: { name: distro, version: release },
    location: { targetId: 'img', direct: false },
  });

  it('Debian 12: each CVE once, under its CVE id, never under a notice id', async () => {
    const store = new InMemoryAdvisoryStore();
    await importOsvBulk({ ecosystems: ['Debian'], store, runner, http });
    const asset = libssl('3.0.11-1~deb12u2', 'debian', '12');
    expect(assetPackageKeys(asset)).toEqual(['deb\u0000libssl3', 'deb\u0000openssl']);
    expect(await findings(store, asset)).toEqual(['CVE-2024-0001', 'CVE-2024-0002', 'CVE-2024-0003']);
    expect(await findings(store, libssl('3.0.15-1~deb12u1', 'debian', '12'))).toEqual([]);
  });

  it('Ubuntu 24.04 (covered only by the USN) and 22.04 (covered by both): CVE-2024-0001 once each', async () => {
    const store = new InMemoryAdvisoryStore();
    await importOsvBulk({ ecosystems: ['Ubuntu'], store, runner, http });
    expect(await findings(store, libssl('3.0.13-0ubuntu3.1', 'ubuntu', '24.04'))).toEqual(['CVE-2024-0001']);
    expect(await findings(store, libssl('3.0.2-0ubuntu1.10', 'ubuntu', '22.04'))).toEqual(['CVE-2024-0001']);
  });
});
