import { describe, expect, it } from 'vitest';
import { mkdtemp, mkdir, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { ManifestDeclaration } from '@cvecatcher/contracts';
import { sampleSbom } from '@cvecatcher/contracts/fakes';
import { cycloneDxToAssets, versionStatusOf } from '../../src/cyclonedx.js';
import { globToRegExp } from '../../src/sources.js';
import { reconcileSbom, type ManifestSource } from '../../src/reconcile.js';

// Tiny stand-in parsers (the real ones live in packages/ecosystems and are wired by apps).
const goSource: ManifestSource = {
  ecosystem: 'go', matches: (p) => p.endsWith('go.mod'),
  parse: (p, c): ManifestDeclaration[] => [...c.matchAll(/^\s*(\S+) (v\S+)$/gm)].map((m) => ({ name: m[1]!, constraint: m[2]!, resolved: c.includes(`replace ${m[1]}`) ? c.match(/=> \S+ (v\S+)/)![1]! : m[2]!, direct: true, manifestPath: p })),
};
const lockSource: ManifestSource = {
  ecosystem: 'maven', matches: (p) => p.endsWith('gradle.lockfile'),
  parse: (p, c): ManifestDeclaration[] => c.split('\n').filter((l) => l.includes(':')).map((l) => { const [g, a, v] = l.split('=')[0]!.split(':'); return { name: `${g}:${a}`, constraint: v!, resolved: v!, direct: false, manifestPath: p }; }),
};
const pySource: ManifestSource = {
  ecosystem: 'pypi', matches: (p) => p.endsWith('requirements.txt'),
  parse: (p): ManifestDeclaration[] => [{ name: 'Django', constraint: '>=4.2,<5.0', direct: true, manifestPath: p }],
};

describe('version status from CycloneDX (dogfood: unpinned / unresolved versions)', () => {
  it('marks pypi ranges and maven placeholders as not exact', () => {
    expect(versionStatusOf({ properties: [{ name: 'cdx:pypi:versionSpecifiers', value: '>=4.2,<5.0' }] }, '4.2', 'pypi')).toBe('range');
    expect(versionStatusOf({ properties: [{ name: 'cdx:pypi:versionSpecifiers', value: '==2.30.0' }] }, '2.30.0', 'pypi')).toBe('exact');
    for (const v of ['', '${slf4j.major}.36', '[31.0,33.0)']) expect(versionStatusOf({}, v, 'maven')).toBe('unresolved');
    expect(versionStatusOf({}, '2.14.1', 'maven')).toBe('exact');
    const [a] = cycloneDxToAssets({ components: [{ purl: 'pkg:pypi/django@4.2', properties: [{ name: 'cdx:pypi:versionSpecifiers', value: '>=4.2' }] }] }, { tenantId: 't', targetId: 'x' });
    expect(a?.versionStatus).toBe('range');
  });
});

describe('reconcileSbom', () => {
  it('applies go replace, attributes path-less assets, adds lockfile-only deps, and leaves unpinned ranges unmatched', async () => {
    const root = await mkdtemp(join(tmpdir(), 'rec-'));
    await mkdir(join(root, 'svc'), { recursive: true });
    await writeFile(join(root, 'go.mod'), 'module x\nrequire (\n golang.org/x/net v0.17.0\n)\nreplace golang.org/x/net v0.17.0 => golang.org/x/net v0.23.0\n');
    await writeFile(join(root, 'svc', 'gradle.lockfile'), 'com.fasterxml.jackson.core:jackson-databind:2.13.0=runtimeClasspath\n');
    await writeFile(join(root, 'requirements.txt'), 'Django>=4.2,<5.0\n');
    const sbom = sampleSbom([
      { id: 'a1', tenantId: 't-acme', kind: 'package', purl: 'pkg:golang/golang.org/x/net@v0.17.0', ecosystem: 'go', name: 'golang.org/x/net', version: 'v0.17.0', location: { targetId: 'tgt-payments', direct: false } },
      { id: 'a2', tenantId: 't-acme', kind: 'package', purl: 'pkg:pypi/django@4.2', ecosystem: 'pypi', name: 'django', version: '4.2', versionStatus: 'range', location: { targetId: 'tgt-payments', manifestPath: 'requirements.txt', direct: true } },
    ]);
    const { sbom: out, changes } = await reconcileSbom(sbom, { root, sources: [goSource, lockSource, pySource] });
    expect(changes.map((c) => `${c.kind}:${c.name}:${c.to}`)).toEqual([
      'attributed:golang.org/x/net:v0.23.0',
      'added:com.fasterxml.jackson.core:jackson-databind:2.13.0',
    ]);
    const net = out.components.find((a) => a.name === 'golang.org/x/net')!;
    expect(net).toMatchObject({ version: 'v0.23.0', purl: 'pkg:golang/golang.org/x/net@v0.23.0', location: { manifestPath: 'go.mod' } });
    expect(out.components.find((a) => a.name === 'django')?.versionStatus).toBe('range');
    expect(out.components.find((a) => a.name.endsWith('jackson-databind'))?.purl).toBe('pkg:maven/com.fasterxml.jackson.core/jackson-databind@2.13.0');
    // deterministic
    expect((await reconcileSbom(sbom, { root, sources: [goSource, lockSource, pySource] })).sbom).toEqual(out);
  });
  it('honours exclusions', async () => {
    const root = await mkdtemp(join(tmpdir(), 'rec-'));
    await mkdir(join(root, 'test', 'fixtures'), { recursive: true });
    await writeFile(join(root, 'test', 'fixtures', 'gradle.lockfile'), 'g:a:1.0=runtimeClasspath\n');
    const re = globToRegExp('**/fixtures/**');
    const { changes } = await reconcileSbom(sampleSbom([]), { root, sources: [lockSource], excluded: (p) => re.test(p) });
    expect(changes).toEqual([]);
  });
});

describe('constraints never add packages (dogfood: managed-only snakeyaml)', () => {
  it('uses a constraint to correct a present package but not to add one', async () => {
    const root = await mkdtemp(join(tmpdir(), 'rec-'));
    await writeFile(join(root, 'pom.xml'), '<project/>');
    const pom: ManifestSource = {
      ecosystem: 'maven', matches: (p) => p === 'pom.xml',
      parse: (p): ManifestDeclaration[] => [
        { name: 'org.yaml:snakeyaml', constraint: '1.33', resolved: '1.33', direct: false, role: 'constraint', manifestPath: p },
        { name: 'com.google.guava:guava', constraint: '32.1.3-jre', resolved: '32.1.3-jre', direct: false, role: 'constraint', manifestPath: p },
      ],
    };
    const sbom = sampleSbom([{ id: 'g', tenantId: 't-acme', kind: 'package', purl: 'pkg:maven/com.google.guava/guava@31.0', ecosystem: 'maven', name: 'com.google.guava:guava', version: '31.0', location: { targetId: 'tgt-payments', manifestPath: 'pom.xml', direct: false } }]);
    const { sbom: out, changes } = await reconcileSbom(sbom, { root, sources: [pom] });
    expect(changes.map((c) => `${c.kind}:${c.name}`)).toEqual(['corrected:com.google.guava:guava']);
    expect(out.components.map((a) => a.name)).toEqual(['com.google.guava:guava']);
  });
});

describe('usage scope from cdxgen (contracts v0.3)', () => {
  it('maps npm development/optional flags and keeps runtime when any occurrence is runtime', async () => {
    const { usageScopeOf } = await import('../../src/cyclonedx.js');
    expect(usageScopeOf({ properties: [{ name: 'cdx:npm:package:development', value: 'true' }] })).toBe('development');
    expect(usageScopeOf({ properties: [{ name: 'cdx:npm:package:optional', value: 'true' }, { name: 'cdx:npm:package:development', value: 'true' }] })).toBe('development');
    // WP-31 (dogfood mastodon G2): CycloneDX scope 'optional' is cdxgen's import analysis, not the package manager's flag.
    expect(usageScopeOf({ scope: 'optional' })).toBeUndefined();
    expect(usageScopeOf({ properties: [{ name: 'cdx:npm:package:optional', value: 'true' }] })).toBe('optional');
    expect(usageScopeOf({})).toBeUndefined();
    const assets = cycloneDxToAssets({ components: [
      { purl: 'pkg:npm/vitest@2.1.9', properties: [{ name: 'SrcFile', value: 'pnpm-lock.yaml' }, { name: 'cdx:npm:package:development', value: 'true' }] },
      { purl: 'pkg:npm/vitest@2.1.9', properties: [{ name: 'SrcFile', value: 'pnpm-lock.yaml' }] },
    ] }, { tenantId: 't', targetId: 'x' });
    expect(assets[0]?.location.scope).toBeUndefined();
  });
});

describe('reconcileSbom direct-only sources (dogfood: pnpm workspaces reported every dependency as transitive)', () => {
  it('marks matching name+version as direct and never corrects, attributes or adds', async () => {
    const root = await mkdtemp(join(tmpdir(), 'rec-pnpm-'));
    await writeFile(join(root, 'pnpm-lock.yaml'), 'x');
    const pnpm: ManifestSource = {
      ecosystem: 'npm', matches: (p) => p.endsWith('pnpm-lock.yaml'), directOnly: true,
      parse: (p): ManifestDeclaration[] => [
        { name: 'vitest', constraint: '^2.1.0', resolved: '2.1.9', direct: true, manifestPath: p },
        { name: 'esbuild', constraint: '^0.28.0', resolved: '0.28.2', direct: true, manifestPath: p },
        { name: 'left-pad', constraint: '^1.0.0', resolved: '1.3.0', direct: true, manifestPath: p },
      ],
    };
    const asset = (name: string, version: string, manifestPath = 'pnpm-lock.yaml') => ({
      id: `${name}@${version}`, tenantId: 't-acme', kind: 'package' as const, purl: `pkg:npm/${name}@${version}`, ecosystem: 'npm' as const, name, version,
      location: { targetId: 'tgt-payments', manifestPath, direct: false },
    });
    const sbom = sampleSbom([asset('vitest', '2.1.9'), asset('esbuild', '0.21.5'), asset('esbuild', '0.28.2'), asset('tinypool', '1.1.1'), asset('vitest', '2.1.9', 'other/package-lock.json')]);
    const { sbom: out, changes } = await reconcileSbom(sbom, { root, sources: [pnpm] });
    expect(changes.map((c) => `${c.kind}:${c.name}:${c.to}`)).toEqual(['direct:esbuild:0.28.2', 'direct:vitest:2.1.9']);
    const direct = out.components.map((a) => `${a.name}@${a.version}:${a.location.manifestPath}:${a.location.direct}`).sort();
    expect(direct).toEqual([
      'esbuild@0.21.5:pnpm-lock.yaml:false',
      'esbuild@0.28.2:pnpm-lock.yaml:true',
      'tinypool@1.1.1:pnpm-lock.yaml:false',
      'vitest@2.1.9:other/package-lock.json:false',
      'vitest@2.1.9:pnpm-lock.yaml:true',
    ]);
  });
});
