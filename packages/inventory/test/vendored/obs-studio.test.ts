/**
 * What the golden obs-studio case (apps/cli/test/golden/obs-studio) needs from the vendored detector, in
 * isolation: the librtmp fork rule (with the recorded NVD CPE data its match would need) and the external pins
 * (CMakePresets.json prebuilt bundles, Flatpak modules and runtime) reported as coverage gaps.
 */
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import {
  cpeIdFromString, detectLibraries, externalPinGaps, FsVendoredLibrarySource, isPinCandidate, readCmakePresetPins, readExternalPins,
  readFlatpakPins, VENDORED_RULES, vendoredAsset,
} from '../../src/vendored/index.js';

const FIXTURES = fileURLToPath(new URL('./fixtures/', import.meta.url));
const OBS_MINI = `${FIXTURES}obs-mini`;
const fx = (p: string) => readFileSync(`${OBS_MINI}/${p}`, 'utf8');
const rtmpdump = VENDORED_RULES.find((r) => r.id === 'rtmpdump')!;

interface NvdCve { configurations: { nodes: { cpeMatch: { criteria: string; vulnerable: boolean }[] }[] }[] }
const nvd = JSON.parse(readFileSync(`${FIXTURES}nvd-rtmpdump.json`, 'utf8')) as { cves: Record<string, NvdCve> };
const criteria = (id: string) => nvd.cves[id]!.configurations.flatMap((c) => c.nodes.flatMap((n) => n.cpeMatch.filter((m) => m.vulnerable).map((m) => m.criteria)));

describe('rtmpdump rule (librtmp fork, obs-studio plugins/obs-outputs/librtmp)', () => {
  it('reads RTMP_LIB_VERSION as major.minor[.patch]', () => {
    expect(rtmpdump.extract(fx('plugins/obs-outputs/librtmp/rtmp.h'), 'x/librtmp/rtmp.h')).toBe('2.3');
    expect(rtmpdump.extract('#define RTMP_LIB_VERSION 0x020401\n', 'x/librtmp/rtmp.h')).toBe('2.4.1');
    expect(rtmpdump.extract('#define RTMP_LIB_VERSION RTMP_V\n', 'x/librtmp/rtmp.h')).toBeNull();
  });

  it('only a librtmp/rtmp.h path is evidence (an unrelated rtmp.h is not librtmp)', () => {
    const line = '#define RTMP_LIB_VERSION 0x020300\n';
    expect(detectLibraries([{ path: 'plugins/obs-outputs/librtmp/rtmp.h', content: line }]).map((l) => `${l.name}@${l.version}@${l.root}`))
      .toEqual(['rtmpdump@2.3@plugins/obs-outputs/']);
    expect(detectLibraries([{ path: 'src/net/rtmp.h', content: line }])).toEqual([]);
  });

  it('carries the CPE identity NVD uses for every rtmpdump CVE (recorded NVD data, fixtures/nvd-rtmpdump.json)', () => {
    const [lib] = detectLibraries([{ path: 'plugins/obs-outputs/librtmp/rtmp.h', content: fx('plugins/obs-outputs/librtmp/rtmp.h') }]);
    const asset = vendoredAsset(lib!, 't' as never, 'target');
    expect(asset).toMatchObject({ name: 'rtmpdump', version: '2.3', cpe: 'cpe:2.3:a:rtmpdump_project:rtmpdump:2.3:-:*:*:*:*:*:*', ecosystem: 'generic' });
    for (const id of ['CVE-2015-8270', 'CVE-2015-8271', 'CVE-2015-8272']) {
      const c = criteria(id).map(cpeIdFromString);
      expect(c.map((x) => x?.id)).toEqual([{ vendor: 'rtmpdump_project', product: 'rtmpdump' }]);
      // Known false negative (NOTES.md): NVD lists exactly 2.4; the fork's label is 2.3, so a version match never fires
      // although the AMF3 bugs of CVE-2015-8270/8271 are in its code. Only a code signature can find it.
      expect(c.map((x) => x?.version)).toEqual(['2.4']);
    }
  });
});

describe('external pins: CMakePresets.json vendor blocks', () => {
  it('one pin per (name, version, url) across presets, sorted', () => {
    expect(readCmakePresetPins('CMakePresets.json', fx('CMakePresets.json'))).toEqual([
      { manifestPath: 'CMakePresets.json', kind: 'cmake-preset', name: 'cef', version: '7871', url: 'https://cdn-fastly.obsproject.com/downloads', label: 'Chromium Embedded Framework' },
      { manifestPath: 'CMakePresets.json', kind: 'cmake-preset', name: 'prebuilt', version: '2026-10-23', url: 'https://github.com/obsproject/obs-deps/releases/download', label: 'Pre-Built obs-deps' },
    ]);
  });

  it('ignores presets without vendor pins and unparseable files', () => {
    expect(readCmakePresetPins('CMakePresets.json', '{"version":8,"configurePresets":[{"name":"x","cacheVariables":{"A":"1"}}]}')).toEqual([]);
    expect(readCmakePresetPins('CMakePresets.json', '{ not json')).toEqual([]);
    // a version without any download location is not a pin (e.g. a tool minimum)
    expect(readCmakePresetPins('CMakePresets.json', '{"configurePresets":[{"vendor":{"v":{"tool":{"version":"3.28"}}}}]}')).toEqual([]);
  });
});

describe('external pins: Flatpak manifests', () => {
  it('runtime, remote module sources (nested, git tag) and included module files; local dir sources are the app itself', () => {
    const r = readFlatpakPins('build-aux/com.obsproject.Studio.json', fx('build-aux/com.obsproject.Studio.json'))!;
    expect(r.pins.map((p) => [p.kind, p.name, p.version ?? p.ref ?? '', p.url ?? ''])).toEqual([
      ['flatpak-module', 'libvpl', 'v2.15.0', 'https://github.com/intel/libvpl.git'],
      ['flatpak-module', 'obs-deps-buildstream-base', '', 'https://github.com/obsproject/obs-deps-buildstream/releases/download/2026-09-24/flatpak-base-x86_64-2026-09-24.tar.xz'],
      ['flatpak-runtime', 'org.freedesktop.Platform', '26.08', ''],
    ]);
    expect(r.unread).toEqual(['Flatpak module file build-aux/modules/extra.json (included by build-aux/com.obsproject.Studio.json) was not read; its modules are not inventoried']);
  });

  it('a reverse-DNS JSON that is not a Flatpak manifest is ignored; a YAML manifest is named as unread', () => {
    expect(readFlatpakPins('conf/org.example.settings.json', '{"theme":"dark"}')).toBeNull();
    expect(readFlatpakPins('packaging/org.example.App.yml', fx('packaging/org.example.App.yml'))?.unread)
      .toEqual(['Flatpak manifest packaging/org.example.App.yml (YAML) was not read; its modules and runtime are not inventoried']);
    expect(readFlatpakPins('x/org.example.other.yml', 'name: ci\non: push\n')).toBeNull();
  });

  it('candidate names: CMakePresets.json and reverse-DNS manifests only', () => {
    expect(['CMakePresets.json', 'build-aux/com.obsproject.Studio.json', 'flatpak/org.a.B.yaml'].every(isPinCandidate)).toBe(true);
    expect(['CMakeUserPresets.json', 'package.json', 'tsconfig.app.json', 'com.example.json', 'src/a.b.c.h'].some(isPinCandidate)).toBe(false);
  });

  it('readExternalPins + externalPinGaps are order-independent and byte-identical', () => {
    const files = ['CMakePresets.json', 'build-aux/com.obsproject.Studio.json', 'packaging/org.example.App.yml'].map((path) => ({ path, content: fx(path) }));
    const a = externalPinGaps(readExternalPins(files));
    expect(externalPinGaps(readExternalPins([...files].reverse()))).toEqual(a);
    expect(a).toEqual([...a].sort());
    expect(a).toContain('vendored: prebuilt bundle prebuilt 2026-10-23 pinned in CMakePresets.json (Pre-Built obs-deps, https://github.com/obsproject/obs-deps/releases/download) not inventoried: the libraries it ships are defined outside this repository');
    expect(a).toContain('vendored: Flatpak runtime org.freedesktop.Platform 26.08 (build-aux/com.obsproject.Studio.json) not inventoried: the libraries it provides are not checked');
    expect(a).toContain('vendored: Flatpak module libvpl (build-aux/com.obsproject.Studio.json: https://github.com/intel/libvpl.git @ v2.15.0) not inventoried');
  });
});

describe('FsVendoredLibrarySource on an obs-like tree (fixtures/obs-mini)', () => {
  it('detects the librtmp fork and names every pin, submodule and unidentified directory; test fixtures are ignored', async () => {
    const r = await new FsVendoredLibrarySource().scan({ root: OBS_MINI, tenantId: 't' as never, targetId: 'target' });
    expect(r.assets.map((a) => `${a.name}@${a.version} ${a.location.manifestPath}`)).toEqual(['rtmpdump@2.3 plugins/obs-outputs/librtmp/rtmp.h']);
    expect(r.externalPins?.map((p) => `${p.manifestPath}:${p.name}`)).toEqual([
      'CMakePresets.json:cef', 'CMakePresets.json:prebuilt',
      'build-aux/com.obsproject.Studio.json:libvpl', 'build-aux/com.obsproject.Studio.json:obs-deps-buildstream-base', 'build-aux/com.obsproject.Studio.json:org.freedesktop.Platform',
    ]);
    expect(r.coverageGaps.filter((g) => g.includes('test/fixtures'))).toEqual([]);
    expect(r.coverageGaps).toContain('vendored: deps/json11/ contains C/C++ code that was not identified (no known version header)');
    expect(r.coverageGaps).toContain('vendored: git submodule plugins/obs-browser (https://github.com/obsproject/obs-browser.git) not inventoried: not checked out');
    expect(r.coverageGaps).toContain('vendored: Flatpak manifest packaging/org.example.App.yml (YAML) was not read; its modules and runtime are not inventoried');
    expect(r.coverageGaps).toEqual([...r.coverageGaps].sort());
    expect(r.coverageGaps).toHaveLength(9); // 5 pins, 2 unread manifests, 1 directory, 1 submodule
  });
});
