/**
 * Silent-skip detector, unit cases, and the ragflow shape (differential 2026-11-29 B2) through the real readers.
 */
import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { assetId, type Asset, type Sbom, type Target, type TenantContext } from '@cvecatcher/contracts';
import { JsonLogger, LocalCheckoutGitHubClient } from '@cvecatcher/platform-core';
import { createEcosystemAdapters } from '../../ecosystems/src/index.js';
import { GenericVersionScheme, createSchemeRegistry } from '../../matching/src/index.js';
import { CdxgenRepoSource, manifestSourcesFrom } from '../src/index.js';
import { accountDependencyFiles, listDependencyFiles, silentSkipGaps, silentSkips } from '../src/silent-skip.js';

const asset = (manifestPath: string, name = 'x', declaredIn?: string): Asset => ({
  id: assetId('t', 'tg', manifestPath, `pkg:npm/${name}@1.0.0`), tenantId: 't', kind: 'package', purl: `pkg:npm/${name}@1.0.0`, ecosystem: 'npm', name, version: '1.0.0',
  location: { targetId: 'tg', manifestPath, direct: true, ...(declaredIn ? { declaredIn: { path: declaredIn } } : {}) },
});
const sbom = (components: Asset[], coverageGaps: string[] = [], gaps: Sbom['gaps'] = []): Sbom => ({
  id: 's', tenantId: 't', targetId: 'tg', format: 'cyclonedx-1.6', generatedAt: '2026-12-02T00:00:00.000Z', generator: { name: 'test', version: '0' },
  sourceRevision: '', components, ...(coverageGaps.length ? { coverageGaps } : {}), ...(gaps.length ? { gaps } : {}),
});

describe('accountDependencyFiles', () => {
  it('read (manifestPath or declaredIn), gap (typed path or a line naming the path), empty, covered, silent', () => {
    const files = [
      { path: 'package-lock.json' }, { path: 'package.json', content: '{"dependencies":{"x":"^1"}}' },
      { path: 'web/package.json', content: '{"dependencies":{"y":"^1"}}' },
      { path: 'docs/requirements.txt', content: '# nothing\n--index-url https://example.invalid/simple\n' },
      { path: 'Gemfile' }, { path: 'api/composer.json', content: '{"require":{"a/b":"^1"}}' },
      { path: 'tools/firecrawl/requirements.txt', content: 'aiohttp>=3.8.0\n' },
      { path: 'tools/firecrawl/requirements.txt.bak' }, { path: 'gradle.properties' },
    ];
    const accounts = accountDependencyFiles(
      sbom([asset('package-lock.json', 'x', 'package.json')], ['Gemfile: no Gemfile.lock pins these gems, so they were not inventoried (4 entries)'],
        [{ kind: 'unread-manifest', path: 'api/composer.json', count: 1, detail: 'api/composer.json: no composer.lock' }]),
      files,
    );
    expect(accounts.map((a) => `${a.path} ${a.status}${a.by ? ` ${a.by}` : ''}`)).toEqual([
      'Gemfile gap',
      'api/composer.json gap',
      'docs/requirements.txt empty',
      'gradle.properties covered build configuration',
      'package-lock.json read',
      'package.json read',
      'tools/firecrawl/requirements.txt silent',
      'tools/firecrawl/requirements.txt.bak silent',
      'web/package.json covered package-lock.json',
    ]);
  });

  it('a line naming a longer path does not account for a shorter one', () => {
    const s = sbom([], ['sub/requirements.txt.in: x', 'a/requirements.txt: y']);
    expect(silentSkips(s, [{ path: 'requirements.txt', content: 'a==1' }, { path: 'a/requirements.txt' }])).toEqual(['requirements.txt']);
  });

  it('pip-compile inputs, include-only files, compiled-from projects, setup.py beside them', () => {
    const files = [
      { path: 'requirements/base.in', content: 'flask\n' },
      { path: 'requirements/base.txt', content: '#    uv pip compile pyproject.toml requirements/base.in -o requirements/base.txt\nflask==3.0.0\n    # via apache-superset (pyproject.toml)\n' },
      { path: 'requirements-dev.txt', content: '-r requirements/base.txt\n' },
      { path: 'pyproject.toml', content: '[project]\ndependencies=["flask"]\n' }, { path: 'setup.py', content: 'setup()' },
    ];
    const s = sbom([{ ...asset('requirements/base.txt', 'flask'), ecosystem: 'pypi', purl: 'pkg:pypi/flask@3.0.0' }]);
    expect(accountDependencyFiles(s, files).map((a) => `${a.path} ${a.status} ${a.by ?? ''}`.trim())).toEqual([
      'pyproject.toml covered requirements/base.txt',
      'requirements-dev.txt covered requirements/base.txt',
      'requirements/base.in covered requirements/base.txt',
      'requirements/base.txt read',
      'setup.py covered pyproject.toml',
    ]);
  });

  it('Gradle scripts of a build with read packages (and its included build-logic) are covered; a build with nothing read is silent', () => {
    const files = [
      { path: 'settings.gradle.kts', content: 'pluginManagement {\n  includeBuild("build-logic")\n}\ninclude(":app")\n' }, { path: 'gradle/libs.versions.toml' }, { path: 'app/build.gradle.kts', content: 'dependencies { implementation(libs.x) }' },
      { path: 'build-logic/settings.gradle.kts' }, { path: 'build-logic/convention/build.gradle.kts', content: 'dependencies { compileOnly(libs.agp) }' },
      { path: 'other/settings.gradle' }, { path: 'other/build.gradle', content: 'dependencies { implementation "a:b:1" }' },
    ];
    const s = sbom([{ ...asset('gradle/libs.versions.toml'), ecosystem: 'maven' }]);
    expect(silentSkips(s, files)).toEqual(['other/build.gradle']);
  });

  it('empty marks: explicit, and lockfiles / manifests that declare nothing', () => {
    const files = [
      { path: 'util/packages.lock.json', content: '{"version":1,"dependencies":{"net6.0":{}}}' },
      { path: 'package-lock.json', content: '{"name":"x","lockfileVersion":2,"packages":{}}' },
      { path: 'pom.xml', content: '<project><artifactId>a</artifactId></project>' },
      { path: 'Cargo.toml', content: '[package]\nname="a"\n[dependencies]\nserde="1"\n' },
      { path: 'go.mod', content: 'module x\n' },
    ];
    expect(silentSkips(sbom([]), files)).toEqual(['Cargo.toml']);
    expect(silentSkips(sbom([]), files, { empty: new Set(['Cargo.toml']) })).toEqual([]);
  });

  it('census coverage (WP-84 editable installs) is passed in', () => {
    expect(silentSkips(sbom([]), [{ path: 'core/pyproject.toml', content: '[project]\ndependencies=["a"]' }], { covered: new Map([['core/pyproject.toml', 'requirements.txt']]) })).toEqual([]);
  });

  it('silentSkipGaps: one typed unread-manifest gap per silent file, sorted', () => {
    expect(silentSkipGaps(['b/requirements.txt', 'a/Pipfile'])).toEqual([
      { kind: 'unread-manifest', path: 'a/Pipfile', count: 1, detail: 'a/Pipfile: dependency file not read: no component and no named gap came from it (silent-skip detector)' },
      { kind: 'unread-manifest', path: 'b/requirements.txt', count: 1, detail: 'b/requirements.txt: dependency file not read: no component and no named gap came from it (silent-skip detector)' },
    ]);
  });
});

const dirs: string[] = [];
afterEach(async () => { await Promise.all(dirs.splice(0).map((d) => rm(d, { recursive: true, force: true }))); });

describe('B2 (ragflow): requirements files next to uv.lock projects are read or named', () => {
  it('reader inventory of the ragflow shape leaves no silent file', async () => {
    const root = await mkdtemp(join(tmpdir(), 'vc-silent-'));
    dirs.push(root);
    const files: Record<string, string> = {
      'pyproject.toml': '[project]\nname = "ragflow"\nversion = "0.1.0"\ndependencies = ["requests>=2.0"]\n',
      'uv.lock': 'version = 1\nrequires-python = ">=3.10"\n\n[[package]]\nname = "ragflow"\nversion = "0.1.0"\nsource = { virtual = "." }\ndependencies = [{ name = "requests" }]\n\n[[package]]\nname = "requests"\nversion = "2.32.3"\nsource = { registry = "https://pypi.org/simple" }\n',
      'tools/firecrawl/requirements.txt': 'aiohttp>=3.8.0\nbeautifulsoup4==4.12.3\n',
      'tools/chatgpt-on-wechat/plugins/requirements.txt': 'requests\n',
    };
    for (const [rel, c] of Object.entries(files)) { await mkdir(dirname(join(root, rel)), { recursive: true }); await writeFile(join(root, rel), c); }
    const schemes = createSchemeRegistry();
    const http = { request: async () => ({ status: 404, headers: {}, body: new Uint8Array() }) };
    const adapters = createEcosystemAdapters({ http, scheme: (e) => (schemes.has(e) ? schemes.get(e) : new GenericVersionScheme(e)) });
    const target: Target = { id: 'tg', tenantId: 't', kind: 'repo', ref: 'acme/ragflow', internetFacing: false, environment: 'prod' };
    const ctx: TenantContext = { tenantId: 't', region: 'eu', logger: new JsonLogger({ app: 'test' }, undefined, () => {}) };
    const s = await new CdxgenRepoSource({
      github: new LocalCheckoutGitHubClient({ 'acme/ragflow': root }), runner: { run: async () => ({ exitCode: 0, stdout: '0123456789abcdef0123456789abcdef01234567\n', stderr: '' }) },
      clock: { now: () => new Date('2026-12-02T00:00:00.000Z') }, manifestSources: manifestSourcesFrom(adapters, { readersOnly: true }), cdxgen: false, vendored: false,
    }).generateSbom(ctx, target);
    const accounts = accountDependencyFiles(s, await listDependencyFiles(root));
    expect(accounts.map((a) => `${a.path} ${a.status}`)).toEqual([
      'pyproject.toml read',
      // `requests` with no version: named as an unpinned requirement (a gap), never silent.
      'tools/chatgpt-on-wechat/plugins/requirements.txt gap',
      'tools/firecrawl/requirements.txt read',
      'uv.lock read',
    ]);
  });
});
