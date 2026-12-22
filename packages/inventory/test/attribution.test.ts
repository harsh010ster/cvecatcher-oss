/**
 * JS/Python inventory correctness. Each block names the project whose test scan showed the bug.
 */
import { describe, expect, it } from 'vitest';
import { mkdir, mkdtemp, symlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { Asset, ManifestDeclaration } from '@cvecatcher/contracts';
import { sampleSbom } from '@cvecatcher/contracts/fakes';
import { cycloneDxToAssets, isNonRegistry, manifestPathsOf, usageScopeOf, type CdxBom, type CdxComponent } from '../src/cyclonedx.js';
import { isDevTreePath, manifestSourcesFrom, reconcileSbom, repoFiles, type ManifestFiles, type ManifestSource, type ReconcileDeclaration } from '../src/reconcile.js';

const opts = { tenantId: 't', targetId: 'x', basePath: '/tmp/oss/repo' };
const src = (...paths: string[]) => paths.map((value) => ({ name: 'SrcFile', value }));
const row = (a: Asset) => `${a.location.manifestPath}|${a.name}@${a.version}|${a.location.direct ? 'direct' : 'transitive'}|${a.location.scope ?? '-'}${a.versionStatus ? `|${a.versionStatus}` : ''}`;

describe('one asset per (purl, SrcFile) (dogfood excalidraw #3, prometheus #2, defectdojo #2, plausible B3, jellyfin 5.4)', () => {
  it('a component with two SrcFile properties gives two assets with distinct ids and manifest paths', () => {
    const bom: CdxBom = { components: [{ 'bom-ref': 'z', purl: 'pkg:npm/zod@4.5.4', properties: [...src('web/ui/pnpm-lock.yaml', '/tmp/oss/repo/web/ui/react-app/pnpm-lock.yaml'), { name: 'cdx:npm:package:development', value: 'true' }] }] };
    const assets = cycloneDxToAssets(bom, opts);
    expect(assets.map((a) => a.location.manifestPath)).toEqual(['web/ui/pnpm-lock.yaml', 'web/ui/react-app/pnpm-lock.yaml']);
    expect(new Set(assets.map((a) => a.id)).size).toBe(2);
    // cdxgen's flags are merged across lockfiles: the dev flag from one must not leak onto the other.
    expect(assets.every((a) => a.location.scope === undefined)).toBe(true);
  });

  it('a single SrcFile keeps the scope; duplicate SrcFile values collapse', () => {
    const c: CdxComponent = { purl: 'pkg:npm/a@1.0.0', properties: [...src('yarn.lock', '/tmp/oss/repo/yarn.lock'), { name: 'cdx:npm:package:development', value: 'true' }] };
    expect(manifestPathsOf(c, opts.basePath)).toEqual(['yarn.lock']);
    expect(cycloneDxToAssets({ components: [c] }, opts).map(row)).toEqual(['yarn.lock|a@1.0.0|direct|development']);
  });

  it('ids are stable across checkout directories (manifest paths are repo-relative)', () => {
    const bom = (base: string): CdxBom => ({ components: [{ purl: 'pkg:npm/a@1.0.0', properties: src(`${base}/yarn.lock`, `${base}/docs/yarn.lock`) }] });
    const a = cycloneDxToAssets(bom('/tmp/vc-checkout-a'), { ...opts, basePath: '/tmp/vc-checkout-a' }).map((x) => x.id);
    const b = cycloneDxToAssets(bom('/tmp/vc-checkout-b'), { ...opts, basePath: '/tmp/vc-checkout-b' }).map((x) => x.id);
    expect(a).toEqual(b);
  });
});

describe('first-party workspace packages are not dependencies (dogfood excalidraw #5, mastodon G5)', () => {
  it('drops the workspace package.json occurrence and yarn berry use.local placeholders, keeps the published copy', () => {
    const bom: CdxBom = { components: [
      { purl: 'pkg:npm/%40excalidraw/excalidraw@0.18.0', properties: [...src('packages/excalidraw/package.json', '/tmp/oss/repo/dev-docs/yarn.lock'), { name: 'cdx:npm:is_workspace', value: 'true' }] },
      { purl: 'pkg:npm/%40mastodon/streaming@0.0.0-use.local', properties: src('/tmp/oss/repo/yarn.lock') },
      { purl: 'pkg:npm/app@1.0.0', properties: [...src('app/package.json'), { name: 'cdx:npm:is_workspace', value: 'true' }] },
    ] };
    expect(cycloneDxToAssets(bom, opts).map(row)).toEqual(['dev-docs/yarn.lock|@excalidraw/excalidraw@0.18.0|direct|-']);
  });
});

describe('git / URL dependencies are not registry versions (dogfood defectdojo #5)', () => {
  it('a vcs_url / download_url qualifier makes the version unresolved (listed, never matched)', () => {
    expect(isNonRegistry('pkg:npm/jquery.hotkeys@0.2.0?vcs_url=https%3A//codeload.github.com/x/y/tar.gz/abc')).toBe(true);
    expect(isNonRegistry('pkg:pypi/x@1.0?download_url=https://example.com/x.whl')).toBe(true);
    expect(isNonRegistry('pkg:npm/lodash@4.17.21')).toBe(false);
    expect(isNonRegistry('pkg:deb/debian/zlib@1.2?distro=debian-12')).toBe(false);
    const [a] = cycloneDxToAssets({ components: [{ purl: 'pkg:npm/jquery.hotkeys@0.2.0?vcs_url=https%3A//codeload.github.com/x/y/tar.gz/abc', properties: src('components/yarn.lock') }] }, opts);
    expect(a?.versionStatus).toBe('unresolved');
  });
});

describe('usage scope from cdxgen (dogfood paperless-ngx gap 4, mastodon G2)', () => {
  it('PEP 735 dependency groups are development; CycloneDX scope optional alone is not optional', () => {
    expect(usageScopeOf({ scope: 'optional', properties: [{ name: 'cdx:pyproject:group', value: 'testing' }] })).toBe('development');
    expect(usageScopeOf({ scope: 'optional' })).toBeUndefined();
    expect(usageScopeOf({ scope: 'excluded' })).toBe('development');
  });
});

describe('direct resolution per ecosystem (dogfood mastodon B2, monica 5.2)', () => {
  it('a gem root with edges does not make every npm package transitive', () => {
    const bom: CdxBom = {
      metadata: { component: { 'bom-ref': 'pkg:gem/mastodon@latest', purl: 'pkg:gem/mastodon@latest' } },
      components: [
        { 'bom-ref': 'pkg:gem/rails@7.1.0', purl: 'pkg:gem/rails@7.1.0' },
        { 'bom-ref': 'pkg:gem/rack@3.0.0', purl: 'pkg:gem/rack@3.0.0' },
        { 'bom-ref': 'pkg:npm/react@18.2.0', purl: 'pkg:npm/react@18.2.0' },
        { 'bom-ref': 'pkg:npm/loose-envify@1.4.0', purl: 'pkg:npm/loose-envify@1.4.0' },
      ],
      dependencies: [
        { ref: 'pkg:gem/mastodon@latest', dependsOn: ['pkg:gem/rails@7.1.0'] },
        { ref: 'pkg:gem/rails@7.1.0', dependsOn: ['pkg:gem/rack@3.0.0'] },
        { ref: 'pkg:npm/react@18.2.0', dependsOn: ['pkg:npm/loose-envify@1.4.0'] },
      ],
    };
    expect(cycloneDxToAssets(bom, opts).map((a) => `${a.name}:${a.location.direct}`)).toEqual([
      'rack:false', 'rails:true', 'loose-envify:false', 'react:true',
    ]);
  });
});

// ---------------------------------------------------------------- reconcile, lockfile mode
const asset = (name: string, version: string, manifestPath: string, eco: 'npm' | 'pypi' = 'npm', extra: Partial<Asset['location']> = {}): Asset => ({
  id: `${manifestPath}|${name}@${version}`, tenantId: 't-acme', kind: 'package', purl: `pkg:${eco}/${name}@${version}`, ecosystem: eco, name, version,
  location: { targetId: 'tgt-payments', manifestPath, direct: true, ...extra },
});
const lockSource = (eco: 'npm' | 'pypi', file: string, decls: (p: string, files?: ManifestFiles) => ReconcileDeclaration[], lockfile: ManifestSource['lockfile'] = {}): ManifestSource => ({
  ecosystem: eco, matches: (p) => p.endsWith(file), parse: (p, _c, f) => decls(p, f), lockfile,
});
async function repoWith(files: Record<string, string>): Promise<string> {
  const root = await mkdtemp(join(tmpdir(), 'wp31-'));
  for (const [p, c] of Object.entries(files)) {
    await mkdir(join(root, p, '..'), { recursive: true });
    await writeFile(join(root, p), c);
  }
  return root;
}

describe('reconcile: authoritative npm lockfiles (dogfood excalidraw #4, monica 5.2, mastodon B2)', () => {
  it('yarn v1 a -> b: only the declared package stays direct; member deps move to the member package.json; scope per lockfile', async () => {
    const root = await repoWith({ 'yarn.lock': 'x', 'packages/app/package.json': '{}' });
    const yarn = lockSource('npm', 'yarn.lock', (p) => [
      { name: 'a', constraint: '^1', resolved: '1.0.0', direct: true, manifestPath: p, scope: 'runtime' },
      { name: 'b', constraint: '1.1.0', resolved: '1.1.0', direct: false, manifestPath: p, scope: 'runtime' },
      { name: 'vitest', constraint: '^2', resolved: '2.1.9', direct: true, manifestPath: 'packages/app/package.json', scope: 'development' },
      { name: 'gh', constraint: '0.0.0', resolved: '0.0.0', direct: true, manifestPath: p, nonRegistry: true },
    ]);
    // cdxgen's yarn v1 graph hangs every package off the root: all direct.
    const sbom = sampleSbom([asset('a', '1.0.0', 'yarn.lock'), asset('b', '1.1.0', 'yarn.lock'), asset('vitest', '2.1.9', 'yarn.lock'), asset('gh', '0.0.0', 'yarn.lock'), asset('phantom', '1.0.0', 'yarn.lock')]);
    const { sbom: out, changes } = await reconcileSbom(sbom, { root, sources: [yarn] });
    expect(out.components.map(row)).toEqual([
      'yarn.lock|a@1.0.0|direct|runtime',
      'yarn.lock|b@1.1.0|transitive|runtime',
      'yarn.lock|gh@0.0.0|direct|-|unresolved',
      'yarn.lock|phantom@1.0.0|transitive|-',
      'packages/app/package.json|vitest@2.1.9|direct|development',
    ]);
    expect(changes.filter((c) => c.kind === 'added')).toEqual([]);
    expect(changes.filter((c) => c.kind === 'attributed').map((c) => `${c.from}->${c.manifestPath}`)).toEqual(['yarn.lock->packages/app/package.json']);
  });

  it('pnpm member attribution keeps the lockfile copy when the package is also transitive, and never adds npm packages', async () => {
    const root = await repoWith({ 'web/ui/pnpm-lock.yaml': 'x' });
    const pnpm = lockSource('npm', 'pnpm-lock.yaml', (p) => [
      { name: 'zod', constraint: '^4', resolved: '4.5.4', direct: true, manifestPath: 'web/ui/mantine-ui/package.json', scope: 'runtime' },
      { name: 'zod', constraint: '4.5.4', resolved: '4.5.4', direct: false, manifestPath: p, scope: 'development' },
      { name: 'not-in-sbom', constraint: '1', resolved: '1.0.0', direct: true, manifestPath: p },
    ]);
    const { sbom: out } = await reconcileSbom(sampleSbom([asset('zod', '4.5.4', 'web/ui/pnpm-lock.yaml', 'npm', { direct: false })]), { root, sources: [pnpm] });
    expect(out.components.map(row)).toEqual(['web/ui/mantine-ui/package.json|zod@4.5.4|direct|runtime', 'web/ui/pnpm-lock.yaml|zod@4.5.4|transitive|development']);
  });

  it('a member with its own lockfile does not take over the root lockfile\'s member attribution (excalidraw with-nextjs)', async () => {
    const root = await repoWith({ 'yarn.lock': 'x', 'zz/yarn.lock': 'x' });
    const decl = (manifestPath: string, direct: boolean): ReconcileDeclaration => ({ name: 'next', constraint: '14.1', resolved: '14.1.4', direct, manifestPath });
    const rootLock = lockSource('npm', 'yarn.lock', (p) => (p === 'yarn.lock' ? [decl('zz/package.json', true)] : [decl(p, false)]), { covers: (p) => [p.replace('yarn.lock', 'package.json')] });
    const sbom = sampleSbom([asset('next', '14.1.4', 'yarn.lock'), asset('next', '14.1.4', 'zz/yarn.lock')]);
    // The walk is sorted, so the root yarn.lock runs first and attributes next to zz/package.json; zz/yarn.lock
    // (which covers zz/package.json) must then leave that asset alone.
    const { sbom: out } = await reconcileSbom(sbom, { root, sources: [rootLock] });
    expect(out.components.map(row)).toEqual(['zz/package.json|next@14.1.4|direct|-', 'zz/yarn.lock|next@14.1.4|transitive|-']);
  });

  it('passes a confined sibling-file reader to lockfile parsers', async () => {
    const root = await repoWith({ 'yarn.lock': 'x', 'package.json': '{"name":"r"}' });
    let seen: (string | undefined)[] = [];
    const yarn = lockSource('npm', 'yarn.lock', (_p, f) => ((seen = [f?.read('package.json'), f?.read('../etc/passwd'), f?.read('/etc/passwd')]), []));
    await reconcileSbom(sampleSbom([]), { root, sources: [yarn] });
    expect(seen).toEqual(['{"name":"r"}', undefined, undefined]);
  });
});

describe('reconcile: PyPI lockfiles (dogfood paperless-ngx bug 1 + gap 3)', () => {
  it('uv.lock packages reported on pyproject.toml become ONE asset on uv.lock, with direct flags, and nothing is added twice', async () => {
    const root = await repoWith({ 'uv.lock': 'x', 'pyproject.toml': 'x' });
    const uv = lockSource('pypi', 'uv.lock', (p) => [
      { name: 'django', constraint: '~=5.2', resolved: '5.2.1', direct: true, manifestPath: p, scope: 'runtime' },
      { name: 'asgiref', constraint: '3.8.1', resolved: '3.8.1', direct: false, manifestPath: p, scope: 'runtime' },
      { name: 'pytest', constraint: '>=8', resolved: '8.3.4', direct: true, manifestPath: p, scope: 'development' },
    ], { covers: (p) => [p.replace('uv.lock', 'pyproject.toml')], correctVersions: true, addMissing: true });
    const sbom = sampleSbom([
      asset('django', '5.2.1', 'pyproject.toml', 'pypi', { direct: false }),
      asset('asgiref', '3.8.1', 'pyproject.toml', 'pypi', { direct: false }),
      asset('pytest', '8.3', 'pyproject.toml', 'pypi', { direct: false, scope: 'optional' }),
    ]);
    const { sbom: out, changes } = await reconcileSbom(sbom, { root, sources: [uv] });
    expect(out.components.map(row)).toEqual([
      'uv.lock|asgiref@3.8.1|transitive|runtime',
      'uv.lock|django@5.2.1|direct|runtime',
      'uv.lock|pytest@8.3.4|direct|development',
    ]);
    expect(changes.filter((c) => c.kind === 'added')).toEqual([]);
    // one advisory on django -> one asset to match, not two
    expect(out.components.filter((a) => a.name === 'django')).toHaveLength(1);
  });

  it('adds lockfile packages the SBOM lacks (PyPI only) and keeps requirements-dev scope', async () => {
    const root = await repoWith({ 'Pipfile.lock': 'x', 'requirements-dev.txt': 'x' });
    const pipfile = lockSource('pypi', 'Pipfile.lock', (p) => [{ name: 'pytest', constraint: '*', resolved: '8.0.0', direct: true, manifestPath: p, scope: 'development' }], { addMissing: true });
    const reqs: ManifestSource = { ecosystem: 'pypi', matches: (p) => p.endsWith('.txt'), parse: (p): ManifestDeclaration[] => [{ name: 'vcrpy', constraint: '==6.0.1', resolved: '6.0.1', direct: true, manifestPath: p, scope: 'development' } as ReconcileDeclaration] };
    const { sbom: out } = await reconcileSbom(sampleSbom([asset('vcrpy', '6.0.1', 'requirements-dev.txt', 'pypi')]), { root, sources: [pipfile, reqs] });
    expect(out.components.map(row)).toEqual(['Pipfile.lock|pytest@8.0.0|direct|development', 'requirements-dev.txt|vcrpy@6.0.1|direct|development']);
  });

  it('a manifest reader can name what it declares but can never match (D8 plausible: 11 Hex git deps were invisible)', async () => {
    const root = await repoWith({ 'mix.lock': 'x' });
    const hex: ManifestSource = {
      ecosystem: 'hex', matches: (p) => p.endsWith('mix.lock'), parse: () => [],
      gaps: (p) => [`${p}: 1 Hex git dependencies have no version and were not checked (g)`],
    };
    const { sbom: out } = await reconcileSbom(sampleSbom([]), { root, sources: [hex] });
    expect(out.coverageGaps).toEqual(['mix.lock: 1 Hex git dependencies have no version and were not checked (g)']);
  });

  it('claims a path-less SBOM component the lockfile declares exactly, instead of adding a second copy (D8 pipenv N1)', async () => {
    const root = await repoWith({ 'Pipfile.lock': 'x' });
    const pipfile = lockSource('pypi', 'Pipfile.lock', (p) => [
      { name: 'black', constraint: '*', resolved: '21.11b0', direct: false, manifestPath: p, scope: 'development' },
    ], { addMissing: true, correctVersions: true });
    // cdxgen reported the root Pipfile.lock package without any manifest path.
    const pathless = { ...asset('black', '21.11b0', '', 'pypi', { direct: true }) };
    delete pathless.location.manifestPath;
    const { sbom: out } = await reconcileSbom(sampleSbom([pathless]), { root, sources: [pipfile] });
    expect(out.components.map(row)).toEqual(['Pipfile.lock|black@21.11b0|transitive|development']);
  });
});

describe('tools/, test/, docs/ trees are development (brief WP-31)', () => {
  it('marks assets by manifest directory, never by file name or absolute image paths', async () => {
    expect(isDevTreePath('docs/package-lock.json')).toBe(true);
    expect(isDevTreePath('internal/tools/go.mod')).toBe(true);
    expect(isDevTreePath('web/ui/tests/e2e/package.json')).toBe(true);
    expect(isDevTreePath('package-lock.json')).toBe(false);
    expect(isDevTreePath('src/docs-viewer/package.json')).toBe(false);
    expect(isDevTreePath('/usr/share/doc/zlib/copyright')).toBe(false);
    const root = await repoWith({});
    const { sbom: out } = await reconcileSbom(sampleSbom([asset('a', '1.0.0', 'docs/package-lock.json'), asset('b', '1.0.0', 'package-lock.json')]), { root, sources: [] });
    expect(out.components.map(row)).toEqual(['docs/package-lock.json|a@1.0.0|direct|development', 'package-lock.json|b@1.0.0|direct|-']);
  });
});

describe('repoFiles', () => {
  it('reads inside the checkout only (no ../, no absolute paths, no symlinks out)', async () => {
    const outside = await mkdtemp(join(tmpdir(), 'wp31-out-'));
    await writeFile(join(outside, 'secret.json'), 'secret');
    const root = await repoWith({ 'a/package.json': '{}' });
    await symlink(join(outside, 'secret.json'), join(root, 'link.json'));
    const f = repoFiles(root);
    expect(f.read('a/package.json')).toBe('{}');
    expect(f.read('link.json')).toBeUndefined();
    expect(f.read('../x')).toBeUndefined();
    expect(f.listDirs('')).toEqual(['a']);
    expect(f.listDirs('..')).toEqual([]);
  });
});

describe('manifestSourcesFrom', () => {
  const parseManifest = (p: string): ManifestDeclaration[] => [{ name: 'x', constraint: '1', resolved: '1', direct: true, manifestPath: p }];
  it('adapters with parseLockfile get authoritative lockfile sources; requirements stay on parseManifest', () => {
    const sources = manifestSourcesFrom({ npm: { parseManifest, parseLockfile: parseManifest }, pypi: { parseManifest, parseLockfile: parseManifest } });
    const pick = (p: string) => sources.find((s) => s.matches(p));
    for (const p of ['yarn.lock', 'a/package-lock.json', 'bun.lock', 'web/pnpm-lock.yaml', 'npm-shrinkwrap.json']) expect(pick(p)?.lockfile, p).toBeDefined();
    for (const p of ['uv.lock', 'poetry.lock', 'Pipfile.lock', 'pdm.lock']) expect(pick(p)?.lockfile?.covers?.(`x/${p}`), p).toEqual(['x/pyproject.toml', 'x/Pipfile']);
    expect(pick('requirements-dev.txt')?.lockfile).toBeUndefined();
    expect(pick('requirements-dev.txt')?.ecosystem).toBe('pypi');
  });
  it('without parseLockfile keeps the previous behaviour (pnpm direct-only, PyPI lockfiles via parseManifest)', () => {
    const sources = manifestSourcesFrom({ npm: { parseManifest }, pypi: { parseManifest } });
    expect(sources.find((s) => s.matches('pnpm-lock.yaml'))?.directOnly).toBe(true);
    expect(sources.find((s) => s.matches('yarn.lock'))).toBeUndefined();
    expect(sources.find((s) => s.matches('uv.lock'))?.lockfile).toBeUndefined();
  });
});
