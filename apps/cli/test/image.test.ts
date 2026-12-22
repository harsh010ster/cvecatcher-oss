/**
 * WP-62 unit tests for `scan --image` (src/image.ts): distro fix selection, the fixStatus lane, and the CLI wiring.
 * Hermetic: syft is a scripted runner, the advisory DB is PGlite in a temp dir, no network.
 */
import { execFile } from 'node:child_process';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { promisify } from 'node:util';
import { afterAll, describe, expect, it } from 'vitest';
import type { Advisory, Asset, CommandRunner, MatchCandidate } from '@cvecatcher/contracts';
import { syftImageArgs } from '@cvecatcher/inventory';
import { createSchemeRegistry } from '@cvecatcher/matching';
import { distroFixedVersions, distroFixes, osBump, osPackageIdentities, scanImage } from '../src/image.js';
import { goldenImageHttp } from './golden-images/replay.js';

const schemes = createSchemeRegistry();
const deb = schemes.get('deb');

function debAsset(name: string, version: string, upstream?: string, distro = { name: 'debian', version: '12' }): Asset {
  const q = upstream ? `&upstream=${encodeURIComponent(upstream)}` : '';
  return {
    id: `a-${name}`, tenantId: 'local', kind: 'package', name, version, ecosystem: 'deb', distro,
    purl: `pkg:deb/debian/${name}@${encodeURIComponent(version)}?arch=amd64${q}&distro=debian-12.5`,
    location: { targetId: 't', direct: true },
  };
}

function adv(id: string, affected: Advisory['affected']): Advisory {
  return { id, aliases: [], sources: ['osv'], summary: id, published: '2026-01-01T00:00:00Z', modified: '2026-01-01T00:00:00Z', cvss: [], affected, references: [] };
}

const range = (...events: Advisory['affected'][number]['ranges'][number]['events']) => [{ type: 'ECOSYSTEM' as const, events }];

describe('osPackageIdentities', () => {
  it('binary first, then the source package with its version (as the matcher compares)', () => {
    expect(osPackageIdentities(debAsset('libssl3', '3.0.11-1~deb12u2', 'openssl@3.0.11-1~deb12u2'))).toEqual([
      { name: 'libssl3', version: '3.0.11-1~deb12u2' }, { name: 'openssl', version: '3.0.11-1~deb12u2' },
    ]);
  });
  it('kernel headers never take the kernel source package', () => {
    expect(osPackageIdentities(debAsset('linux-libc-dev', '6.1.76-1', 'linux@6.1.76-1')).map((x) => x.name)).toEqual(['linux-libc-dev']);
  });
});

describe('distroFixedVersions', () => {
  const asset = debAsset('libssl3', '3.0.11-1~deb12u2', 'openssl@3.0.11-1~deb12u2');
  it('takes the fixed events of the same release, by source package, above the installed version, ascending', () => {
    const a = adv('DEBIAN-CVE-2024-0001', [
      { ecosystem: 'deb', packageName: 'openssl', distro: { name: 'debian', version: '12' }, ranges: range({ introduced: '0' }, { fixed: '3.0.13-1~deb12u1' }) },
      { ecosystem: 'deb', packageName: 'openssl', distro: { name: 'debian', version: '11' }, ranges: range({ introduced: '0' }, { fixed: '1.1.1w-0+deb11u2' }) },
      { ecosystem: 'deb', packageName: 'openssl', distro: { name: 'debian', version: '13' }, ranges: range({ introduced: '0' }, { fixed: '3.0.11-2' }) },
      { ecosystem: 'deb', packageName: 'openssl', distro: { name: 'debian', version: '12' }, ranges: range({ introduced: '3.0.12-0' }, { fixed: '3.0.12-1~deb12u1' }) },
    ]);
    expect(distroFixedVersions(a, asset, deb)).toEqual(['3.0.12-1~deb12u1', '3.0.13-1~deb12u1']);
  });
  it('is empty when the release has no fix yet (the "affected, no fix" lane) or the advisory is withdrawn', () => {
    const open = adv('DEBIAN-CVE-2024-0002', [{ ecosystem: 'deb', packageName: 'openssl', distro: { name: 'debian', version: '12' }, ranges: range({ introduced: '0' }) }]);
    expect(distroFixedVersions(open, asset, deb)).toEqual([]);
    const fixed = adv('X', [{ ecosystem: 'deb', packageName: 'openssl', ranges: range({ introduced: '0' }, { fixed: '9.9.9-1' }) }]);
    expect(distroFixedVersions({ ...fixed, withdrawn: '2026-01-02T00:00:00Z' }, asset, deb)).toEqual([]);
  });
  it('ignores language packages and other package names', () => {
    const a = adv('Y', [{ ecosystem: 'deb', packageName: 'curl', ranges: range({ introduced: '0' }, { fixed: '9.0-1' }) }]);
    expect(distroFixedVersions(a, asset, deb)).toEqual([]);
    expect(distroFixedVersions(a, { ...asset, ecosystem: 'npm', name: 'curl' }, deb)).toEqual([]);
  });
});

describe('osBump', () => {
  it('compares the upstream version (epoch and distro revision stripped)', () => {
    expect(osBump('3.0.11-1~deb12u2', '3.0.13-1~deb12u1')).toBe('patch');
    expect(osBump('1:1.2.13.dfsg-1', '1:1.3.0-1')).toBe('minor');
    expect(osBump('2.36-9+deb12u4', '3.0-1')).toBe('major');
    expect(osBump('3.0.7-24.el9', '3.0.7-27.el9')).toBe('patch');
    expect(osBump('1.36.1-r5', '1.36.1-r7')).toBe('patch');
  });
});

describe('distroFixes', () => {
  const asset = debAsset('libssl3', '3.0.11-1~deb12u2', 'openssl@3.0.11-1~deb12u2');
  const a1 = adv('CVE-1', [{ ecosystem: 'deb', packageName: 'openssl', distro: { name: 'debian', version: '12' }, ranges: range({ introduced: '0' }, { fixed: '3.0.13-1~deb12u1' }) }]);
  const a2 = adv('CVE-2', [{ ecosystem: 'deb', packageName: 'openssl', distro: { name: 'debian', version: '12' }, ranges: range({ introduced: '0' }, { fixed: '3.0.15-1~deb12u1' }) }]);
  const a3 = adv('CVE-3', [{ ecosystem: 'deb', packageName: 'openssl', distro: { name: 'debian', version: '12' }, ranges: range({ introduced: '0' }) }]);
  const npm: Asset = { id: 'n', tenantId: 'local', kind: 'package', name: 'tar', version: '6.1.14', ecosystem: 'npm', purl: 'pkg:npm/tar@6.1.14', location: { targetId: 't', direct: true } };
  const a4 = adv('GHSA-1', [{ ecosystem: 'npm', packageName: 'tar', ranges: range({ introduced: '0' }, { fixed: '6.2.1' }) }]);
  const m = (asset: Asset, advisoryId: string): MatchCandidate => ({ tenantId: 'local', asset, advisoryId, matchedBy: 'name+ecosystem', affectedIndex: 0 });
  const all = new Map([a1, a2, a3, a4].map((a) => [a.id, a]));
  const fixes = distroFixes([m(asset, 'CVE-1'), m(asset, 'CVE-2'), m(asset, 'CVE-3'), m(npm, 'GHSA-1')], all, (e) => schemes.get(e), '2026-11-28T12:00:00.000Z');

  it('proposes the lowest fixed version and names what it leaves open', () => {
    expect(fixes[0]).toEqual({
      currentVersion: '3.0.11-1~deb12u2', targetVersion: '3.0.13-1~deb12u1', bump: 'patch', fixedVersions: ['3.0.13-1~deb12u1'],
      remainingAdvisories: ['CVE-2', 'CVE-3'], withinConstraint: true, foundAt: '2026-11-28T12:00:00.000Z',
    });
    // CVE-1's fix (3.0.13) is below CVE-2's target: only the unfixed CVE-3 remains.
    expect(fixes[1]?.remainingAdvisories).toEqual(['CVE-3']);
  });
  it('null for "no fix released" and for language packages (registry lookups, not distro data)', () => {
    expect(fixes[2]).toBeNull();
    expect(fixes[3]).toBeNull();
  });
  it('is deterministic', () => {
    const again = distroFixes([m(asset, 'CVE-1'), m(asset, 'CVE-2'), m(asset, 'CVE-3'), m(npm, 'GHSA-1')], all, (e) => schemes.get(e), '2026-11-28T12:00:00.000Z');
    expect(JSON.stringify(again)).toBe(JSON.stringify(fixes));
  });
});

const dirs: string[] = [];
afterAll(async () => { await Promise.all(dirs.map((d) => rm(d, { recursive: true, force: true }))); });

describe('scanImage', () => {
  it('runs syft with SyftImageSource arguments (registry pull, platform) and fails loudly when syft fails', async () => {
    const root = await mkdtemp(join(tmpdir(), 'vc-image-'));
    dirs.push(root);
    const calls: string[][] = [];
    const runner: CommandRunner = { async run(cmd) { calls.push([cmd.bin, ...cmd.args]); return { exitCode: 1, stdout: '', stderr: 'boom' }; } };
    await expect(scanImage({
      image: 'nginx:1.25.3', dbDir: join(root, 'db'), internetFacing: false, environment: 'prod', checkFixes: false, refreshEnrichment: false,
      platform: 'linux/arm64', log: () => {}, deps: { runner, http: goldenImageHttp, syftBin: '/opt/syft' },
    })).rejects.toThrow(/syft failed: exit code 1/);
    expect(calls).toEqual([['/opt/syft', ...syftImageArgs('nginx:1.25.3', 'linux/arm64')]]);
  });

  it('an image with no packages is an empty, honest result (no dumps, no findings)', async () => {
    const root = await mkdtemp(join(tmpdir(), 'vc-image-'));
    dirs.push(root);
    const digest = `sha256:${'a'.repeat(64)}`;
    const syft = { artifacts: [], source: { type: 'image', metadata: { userInput: 'scratch', manifestDigest: digest } }, descriptor: { name: 'syft', version: '1.57.1' } };
    const runner: CommandRunner = { async run() { return { exitCode: 0, stdout: JSON.stringify(syft), stderr: '' }; } };
    const r = await scanImage({
      image: 'example/scratch:1', dbDir: join(root, 'db'), internetFacing: true, environment: 'prod', checkFixes: true, refreshEnrichment: false,
      log: () => {}, deps: { runner, http: goldenImageHttp, now: () => new Date('2026-11-28T12:00:00.000Z') },
    });
    expect(r).toMatchObject({ target: 'example/scratch:1', sourceRevision: digest, components: 0, findings: [], coverageGaps: [] });
  });
});

describe('cvecatcher scan --image (CLI)', () => {
  const run = (args: string[]) => promisify(execFile)(process.execPath, ['--import', 'tsx', new URL('../src/main.ts', import.meta.url).pathname, ...args])
    .then((r) => ({ code: 0, stderr: r.stderr }), (e: { code: number; stderr: string }) => ({ code: e.code, stderr: e.stderr }));
  it('documents --image and rejects a path and an image together', async () => {
    const help = await run(['--help']);
    expect(help.stderr).toContain('cvecatcher scan --image <ref>');
    expect((await run(['scan', '.', '--image', 'nginx:1'])).code).toBe(2);
  }, 30_000);
});
