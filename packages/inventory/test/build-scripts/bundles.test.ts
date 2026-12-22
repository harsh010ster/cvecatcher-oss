import { describe, expect, it } from 'vitest';
import {
  bundleSourceOf, dropResolvedPinGaps, memoryCodeTree, readDependencyScript, resolvePinnedBundles, scanCodeWithoutManifests,
  buildFingerprintIndex, gitBlobId, type BundleFetcher, type ExternalPin,
} from '../../src/vendored/index.js';

// Shapes of obsproject/obs-deps scripts (headers only; the build steps are irrelevant to the reader).
const FFMPEG_ZSH = `autoload -Uz log_debug log_error

## Dependency Information
local name='FFmpeg'
local version='8.1.2'
local url='https://github.com/FFmpeg/FFmpeg.git'
local hash='38b88335f99e76ed89ff3c93f877fdefce736c13'
local -a patches=()

setup() { setup_dep \${url} \${hash} }
`;
const ZLIB_PS1 = `param(
    [string] $Name = 'zlib',
    [string] $Version = '1.3.1',
    [string] $Uri = 'https://github.com/madler/zlib.git',
    [string] $Hash = "51b7f2abdade71cd9bb0e7a373ef2610ec6f9daf",
    [array] $Targets = @('x64', 'arm64')
)
`;
const ZLIB_ZSH = `local name='zlib'\nlocal version='1.3.1'\nlocal url='https://github.com/madler/zlib.git'\nlocal hash='51b7f2abdade71cd9bb0e7a373ef2610ec6f9daf'\n`;
const LIBPNG_PS1 = `param([string] $Name = 'libpng', [string] $Version = '1.6.47')\n$Version = '1.6.47'\n$Name = 'libpng'\n$Uri = 'https://downloads.sourceforge.net/project/libpng/libpng16/1.6.47/libpng-1.6.47.tar.xz'\n`;

describe('dependency scripts', () => {
  it('zsh and PowerShell headers: declared version, commit, CPE', () => {
    expect(readDependencyScript('deps.ffmpeg/99-ffmpeg.zsh', FFMPEG_ZSH).installs).toMatchObject([{
      name: 'ffmpeg', version: '8.1.2', commit: '38b88335f99e76ed89ff3c93f877fdefce736c13', cpe: { vendor: 'ffmpeg', product: 'ffmpeg' },
      purl: 'pkg:github/ffmpeg/ffmpeg@8.1.2', matchable: true, line: 5, how: 'script:dependency',
    }]);
    expect(readDependencyScript('deps.ffmpeg/10-zlib.ps1', ZLIB_PS1).installs).toMatchObject([{ name: 'zlib', version: '1.3.1', commit: '51b7f2abdade71cd9bb0e7a373ef2610ec6f9daf', cpe: { vendor: 'zlib', product: 'zlib' } }]);
    expect(readDependencyScript('deps.ffmpeg/20-libpng.ps1', LIBPNG_PS1).installs).toMatchObject([{ name: 'libpng', version: '1.6.47', cpe: { vendor: 'libpng', product: 'libpng' } }]);
  });

  it('ordinary scripts are not dependencies', () => {
    for (const s of ['#!/bin/sh\nname=$1\nversion=$(git describe)\nurl=https://example.com\n', 'version=1.2\nname=foo\n', 'local name="x"\nlocal version="dev"\nlocal url="https://a/b.git"\n']) {
      expect(readDependencyScript('build.sh', s).installs).toEqual([]);
    }
  });
});

const PRESET_PIN: ExternalPin = { manifestPath: 'CMakePresets.json', kind: 'cmake-preset', name: 'prebuilt', version: '2026-10-23', url: 'https://github.com/obsproject/obs-deps/releases/download', label: 'Pre-Built obs-deps' };
const QT_PIN: ExternalPin = { ...PRESET_PIN, name: 'qt6', label: 'Pre-Built Qt6' };
const SPARKLE_PIN: ExternalPin = { manifestPath: 'CMakePresets.json', kind: 'cmake-preset', name: 'sparkle', version: '2.9.2', url: 'https://github.com/sparkle-project/Sparkle/releases/download' };
const CEF_PIN: ExternalPin = { manifestPath: 'CMakePresets.json', kind: 'cmake-preset', name: 'cef', version: '7871', url: 'https://cdn-fastly.obsproject.com/downloads' };

function fakeFetcher(repos: Record<string, Record<string, string>>): BundleFetcher & { calls: string[] } {
  const calls: string[] = [];
  return {
    calls,
    fetch: async (repo, ref) => { calls.push(`${repo}@${ref}`); const files = repos[`${repo}@${ref}`]; return files ? memoryCodeTree(files) : null; },
  };
}

describe('pinned bundles', () => {
  it('only GitHub release pins have a source repository', () => {
    expect(bundleSourceOf(PRESET_PIN)).toEqual({ repo: 'https://github.com/obsproject/obs-deps', ref: '2026-10-23' });
    expect(bundleSourceOf(CEF_PIN)).toBeNull();
  });

  it('reads the bundle scripts once per repo@tag, dedupes zsh/ps1, and turns a plain release pin into a component', async () => {
    const fetcher = fakeFetcher({
      'https://github.com/obsproject/obs-deps@2026-10-23': {
        'deps.ffmpeg/99-ffmpeg.zsh': FFMPEG_ZSH, 'deps.ffmpeg/10-zlib.ps1': ZLIB_PS1, 'deps.ffmpeg/10-zlib.zsh': ZLIB_ZSH, 'deps.ffmpeg/20-libpng.ps1': LIBPNG_PS1, 'README.md': '# obs-deps',
      },
      'https://github.com/sparkle-project/Sparkle@2.9.2': { 'README.md': 'Sparkle' },
    });
    const r = await resolvePinnedBundles([PRESET_PIN, QT_PIN, SPARKLE_PIN, CEF_PIN], fetcher, { tenantId: 't' as never, targetId: 'obs' });
    expect(fetcher.calls).toEqual(['https://github.com/obsproject/obs-deps@2026-10-23', 'https://github.com/sparkle-project/Sparkle@2.9.2']);
    expect(r.components.map((c) => [c.asset.name, c.asset.version, c.asset.cpe ?? '-', c.asset.location.manifestPath, c.asset.location.direct, c.commit ?? '-'])).toEqual([
      ['ffmpeg', '8.1.2', 'cpe:2.3:a:ffmpeg:ffmpeg:8.1.2:-:*:*:*:*:*:*', 'CMakePresets.json', false, '38b88335f99e76ed89ff3c93f877fdefce736c13'],
      ['libpng', '1.6.47', 'cpe:2.3:a:libpng:libpng:1.6.47:-:*:*:*:*:*:*', 'CMakePresets.json', false, '-'],
      ['sparkle', '2.9.2', '-', 'CMakePresets.json', true, '-'],
      ['zlib', '1.3.1', 'cpe:2.3:a:zlib:zlib:1.3.1:-:*:*:*:*:*:*', 'CMakePresets.json', false, '51b7f2abdade71cd9bb0e7a373ef2610ec6f9daf'],
    ]);
    expect(r.components[0]!.evidence[0]).toEqual({ path: 'CMakePresets.json', how: 'bundle:script:dependency', detail: 'prebuilt+qt6 2026-10-23 = https://github.com/obsproject/obs-deps @ 2026-10-23, deps.ffmpeg/99-ffmpeg.zsh' });
    expect(r.resolved.map((p) => p.name)).toEqual(['prebuilt', 'qt6', 'sparkle']);
    const wp60 = [
      'vendored: prebuilt bundle prebuilt 2026-10-23 pinned in CMakePresets.json (Pre-Built obs-deps, https://github.com/obsproject/obs-deps/releases/download) not inventoried: the libraries it ships are defined outside this repository',
      'vendored: prebuilt bundle cef 7871 pinned in CMakePresets.json (Chromium Embedded Framework, https://cdn-fastly.obsproject.com/downloads) not inventoried: the libraries it ships are defined outside this repository',
    ];
    expect(dropResolvedPinGaps(wp60, r.resolved)).toEqual([wp60[1]]);
  });

  it('a fetch failure is a named gap', async () => {
    const r = await resolvePinnedBundles([PRESET_PIN], fakeFetcher({}), { tenantId: 't' as never, targetId: 'obs' });
    expect(r.components).toEqual([]);
    expect(r.coverageGaps).toEqual(['build-script: bundle prebuilt 2026-10-23 (https://github.com/obsproject/obs-deps @ 2026-10-23) could not be fetched; not inventoried']);
  });
});

describe('scanCodeWithoutManifests', () => {
  const enc = new TextEncoder();
  const lib = { id: 'libfoo', cpes: [{ vendor: 'foo', product: 'libfoo' }], repo: 'https://github.com/foo/libfoo', releases: [{ version: '1.0', tag: 'v1.0', files: [0, 1, 2, 3].map((i) => ({ path: `f${i}.c`, blobId: gitBlobId(enc.encode(`int f${i};\n`)), size: 1000 })) }] };
  const index = buildFingerprintIndex([lib], { minSize: 0 });
  const files = { 'deps/foo/f0.c': 'int f0;\n', 'deps/foo/f1.c': 'int f1;\n', 'deps/foo/f2.c': 'int f2;\n', 'Dockerfile': 'FROM alpine:3.19\nRUN pip install requests==2.31.0\n', 'CMakePresets.json': '{}' };

  it('off by default: nothing listed, nothing read', async () => {
    let listed = 0;
    const tree = memoryCodeTree(files);
    const r = await scanCodeWithoutManifests({ root: '/nowhere', tenantId: 't' as never, targetId: 'r', settings: { enabled: false }, tree: { list: async () => { listed++; return tree.list(); }, read: tree.read }, index });
    expect(listed).toBe(0);
    expect(r.components).toEqual([]);
  });

  it('runs fingerprints, binaries and build scripts over one listing; bundles only with their own setting', async () => {
    let listed = 0;
    const tree = memoryCodeTree(files);
    const fetcher = fakeFetcher({ 'https://github.com/obsproject/obs-deps@2026-10-23': { 'z.zsh': ZLIB_ZSH } });
    const counted = { list: async () => { listed++; return tree.list(); }, read: tree.read };
    const r = await scanCodeWithoutManifests({ root: '/x', tenantId: 't' as never, targetId: 'r', settings: { enabled: true }, tree: counted, index, externalPins: [PRESET_PIN], bundleFetcher: fetcher });
    expect(listed).toBe(1);
    expect(r.components.map((c) => `${c.evidence[0]!.how} ${c.asset.purl}`)).toEqual(['dockerfile:pip pkg:pypi/requests@2.31.0', 'fingerprint pkg:github/foo/libfoo@1.0']);
    expect(fetcher.calls).toEqual([]);
    const withBundles = await scanCodeWithoutManifests({ root: '/x', tenantId: 't' as never, targetId: 'r', settings: { enabled: true, resolvePinnedBundles: true }, tree: counted, index, externalPins: [PRESET_PIN], bundleFetcher: fetcher });
    expect(withBundles.components.map((c) => c.asset.name)).toContain('zlib');
    expect(withBundles.resolvedPins).toEqual([PRESET_PIN]);
  });

  it('without an index the fingerprint step is a named gap', async () => {
    const r = await scanCodeWithoutManifests({ root: '/x', tenantId: 't' as never, targetId: 'r', settings: { enabled: true, binaries: false, buildScripts: false }, tree: memoryCodeTree(files) });
    expect(r.coverageGaps).toEqual(['fingerprint: no fingerprint index available; vendored sources were identified by version headers only']);
  });
});
