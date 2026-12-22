import { mkdir, mkdtemp, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { assetId, type Asset, type ManifestDeclaration } from '@cvecatcher/contracts';
import { sampleSbom } from '@cvecatcher/contracts/fakes';
import { applyGoInventory } from '../src/sources.js';
import { reconcileSbom, type ManifestSource } from '../src/reconcile.js';

// Go inventory from go.mod only (dogfood containerd: vendor duplicates; prometheus: local replace false positives).
async function repo(files: Record<string, string>): Promise<string> {
  const root = await mkdtemp(join(tmpdir(), 'go-'));
  for (const [p, c] of Object.entries(files)) {
    await mkdir(join(root, p, '..'), { recursive: true });
    await writeFile(join(root, p), c);
  }
  return root;
}

/** Declarations as @cvecatcher/ecosystems parseGoMod emits them for the fixture below (inventory does not depend on ecosystems). */
const GO_MOD_DECLS: Omit<ManifestDeclaration, 'manifestPath'>[] = [
  { name: 'github.com/prometheus/prometheus', constraint: 'v0.0.0-00010101000000-000000000000', direct: true }, // replace => ../../..
  { name: 'golang.org/x/net', constraint: 'v0.10.0', resolved: 'v0.30.0', direct: false }, // replace => x/net v0.30.0
  { name: 'google.golang.org/grpc', constraint: 'v1.81.1', resolved: 'v1.81.1', direct: true },
  { name: 'stdlib', constraint: '>=v1.27.0', direct: false }, // go 1.27.0, no toolchain
];
const goSource: ManifestSource = {
  ecosystem: 'go',
  matches: (p) => /(^|\/)go\.mod$/.test(p),
  parse: (manifestPath) => GO_MOD_DECLS.map((d) => ({ ...d, manifestPath })),
};

const goAsset = (s: ReturnType<typeof sampleSbom>, name: string, version: string, manifestPath: string, eco: 'go' | 'pypi' = 'go', direct = false): Asset => {
  const purl = eco === 'go' ? `pkg:golang/${name}@${version}` : `pkg:pypi/${name}@${version}`;
  return { id: assetId(s.tenantId, s.targetId, manifestPath, purl), tenantId: s.tenantId, kind: 'package', purl, ecosystem: eco, name, version, location: { targetId: s.targetId, manifestPath, direct } };
};

describe('applyGoInventory', () => {
  it('attributes vendor/modules.txt to go.mod (one asset per module) and drops non-Go manifests under a Go vendor/ tree', async () => {
    const root = await repo({ 'go.mod': 'module m\n', 'vendor/modules.txt': '', 'vendor/github.com/urfave/cli/v3/mkdocs-requirements.txt': 'mkdocs==1.6.1\n', 'tools/vendor/requirements.txt': '' });
    const base = sampleSbom([]);
    const sbom = { ...base, components: [
      goAsset(base, 'google.golang.org/grpc', 'v1.85.0', 'go.mod', 'go', true),
      goAsset(base, 'google.golang.org/grpc', 'v1.85.0', 'vendor/modules.txt'),
      goAsset(base, 'golang.org/x/crypto', 'v0.58.0', 'vendor/modules.txt'),
      goAsset(base, 'mkdocs', '1.6.1', 'vendor/github.com/urfave/cli/v3/mkdocs-requirements.txt', 'pypi'),
      goAsset(base, 'flask', '3.0.0', 'tools/vendor/requirements.txt', 'pypi'), // not a Go module's vendor/: kept
    ] };
    const res = await applyGoInventory(sbom, { root });
    expect(res.vendorDropped).toBe(1);
    expect(res.sbom.components.map((a) => [a.purl, a.location.manifestPath, a.location.direct])).toEqual([
      ['pkg:golang/golang.org/x/crypto@v0.58.0', 'go.mod', false],
      ['pkg:golang/google.golang.org/grpc@v1.85.0', 'go.mod', true],
      ['pkg:pypi/flask@3.0.0', 'tools/vendor/requirements.txt', false],
    ]);
    expect(res.sbom.components.every((a) => a.id === assetId(base.tenantId, base.targetId, a.location.manifestPath, a.purl!))).toBe(true);
  });

  it('never matches a local replace; stdlib from the go directive is a range with one coverage gap; module replace via reconcile', async () => {
    const root = await repo({ 'go.mod': 'module m\n', 'documentation/examples/remote_storage/go.mod': 'module r\n', 'vendor/modules.txt': '' });
    const base = sampleSbom([]);
    // An exact asset at go.mod for the local-replace module (e.g. from another inventory source) must not survive.
    const sbom = { ...base, components: [goAsset(base, 'github.com/prometheus/prometheus', 'v0.0.0-00010101000000-000000000000', 'documentation/examples/remote_storage/go.mod')] };
    const { sbom: reconciled } = await reconcileSbom(sbom, { root, sources: [goSource] });
    const res = await applyGoInventory(reconciled, { root, goSource });
    const view = res.sbom.components.map((a) => [a.location.manifestPath, a.name, a.version, a.versionStatus ?? 'exact']);
    expect(view).toEqual([
      ['documentation/examples/remote_storage/go.mod', 'github.com/prometheus/prometheus', 'v0.0.0-00010101000000-000000000000', 'unresolved'],
      ['go.mod', 'github.com/prometheus/prometheus', 'v0.0.0-00010101000000-000000000000', 'unresolved'],
      ['documentation/examples/remote_storage/go.mod', 'golang.org/x/net', 'v0.30.0', 'exact'],
      ['go.mod', 'golang.org/x/net', 'v0.30.0', 'exact'],
      ['documentation/examples/remote_storage/go.mod', 'google.golang.org/grpc', 'v1.81.1', 'exact'],
      ['go.mod', 'google.golang.org/grpc', 'v1.81.1', 'exact'],
      ['documentation/examples/remote_storage/go.mod', 'stdlib', 'v1.27.0', 'range'],
      ['go.mod', 'stdlib', 'v1.27.0', 'range'],
    ]);
    expect(res.sbom.coverageGaps).toEqual([
      'Go stdlib: 2 go.mod file(s) (documentation/examples/remote_storage/go.mod, go.mod) declare only a minimum Go version and no toolchain; the Go version that builds them is unknown, so stdlib advisories are not matched',
    ]);
    // Deterministic: same input, same output.
    expect((await applyGoInventory(reconciled, { root, goSource })).sbom).toEqual(res.sbom);
  });
});
