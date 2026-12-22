/** FixRecipe per ecosystem, package manager and kind (direct / parent / override). */
import { describe, expect, it } from 'vitest';
import type { Asset, Ecosystem, FixCandidate } from '@cvecatcher/contracts';
import { buildFixRecipe, shq, type RecipeAdapterLike } from '../../src/remediation/recipe.js';

const asset = (eco: Ecosystem, name: string, version: string, manifestPath: string, direct: boolean, extra: Partial<Asset['location']> = {}): Asset => ({
  id: 'a', tenantId: 't', kind: 'package', ecosystem: eco, name, version, location: { targetId: 't1', manifestPath, direct, ...extra },
});
const fix = (current: string, target: string, within = false, parent?: FixCandidate['parent']): FixCandidate => ({
  currentVersion: current, targetVersion: target, bump: 'patch', fixedVersions: [target], remainingAdvisories: [], withinConstraint: within, foundAt: '2026-12-01T00:00:00.000Z',
  ...(parent ? { parent } : {}),
});
/** A locator like ecosystems' (one name per line, "name: ..."), and declaringManifests by convention. */
const adapter: RecipeAdapterLike = {
  declarationLines: (_p, content) => new Map(content.split('\n').map((l, i) => [l.split(':')[0]!.trim(), i + 1] as [string, number]).filter(([n]) => n)),
  declaringManifests: (p) => {
    const dir = p.includes('/') ? p.slice(0, p.lastIndexOf('/') + 1) : '';
    const f = p.slice(dir.length);
    const m: Record<string, string> = { 'package-lock.json': 'package.json', 'yarn.lock': 'package.json', 'pnpm-lock.yaml': 'package.json', 'poetry.lock': 'pyproject.toml', 'uv.lock': 'pyproject.toml', 'Cargo.lock': 'Cargo.toml', 'Gemfile.lock': 'Gemfile', 'composer.lock': 'composer.json', 'mix.lock': 'mix.exs' };
    return m[f] ? [`${dir}${m[f]}`] : [p];
  },
};
const repo = (files: Record<string, string>) => ({ read: async (p: string) => files[p] ?? null, files: new Set(Object.keys(files)) });

describe('buildFixRecipe: direct', () => {
  it('npm (design example): package.json line, npm install in the manifest directory, manifest + lockfile change', async () => {
    const r = await buildFixRecipe({
      asset: asset('npm', 'lodash', '4.17.15', 'services/payments/package.json', true, { line: 23 }), fix: fix('4.17.15', '4.17.21', true), adapter,
      ...repo({ 'services/payments/package.json': '{}', 'services/payments/package-lock.json': '{}' }),
    });
    expect(r).toEqual({
      kind: 'direct', file: 'services/payments/package.json', line: 23, commands: ['npm install lodash@4.17.21'], workingDir: 'services/payments',
      changes: ['services/payments/package.json', 'services/payments/package-lock.json'], withinRange: true,
    });
  });

  it('npm family by lockfile (also a workspace root lockfile above the member), dev and optional scopes, line from the declaring manifest', async () => {
    const files = repo({ 'pnpm-lock.yaml': '', 'packages/ui/package.json': 'react\nvite\n' });
    const dev = await buildFixRecipe({ asset: asset('npm', 'vite', '5.0.0', 'packages/ui/package.json', true, { scope: 'development' }), fix: fix('5.0.0', '5.4.21'), adapter, ...files });
    expect(dev).toMatchObject({ file: 'packages/ui/package.json', line: 2, commands: ['pnpm add --save-dev vite@5.4.21'], workingDir: 'packages/ui', changes: ['packages/ui/package.json', 'pnpm-lock.yaml'] });
    const yarn = await buildFixRecipe({ asset: asset('npm', '@scope/x', '1.0.0', 'yarn.lock', true), fix: fix('1.0.0', '1.0.1'), adapter, ...repo({ 'yarn.lock': '', 'package.json': 'left-pad\n@scope/x: ^1\n' }) });
    expect(yarn).toMatchObject({ kind: 'direct', file: 'package.json', line: 2, commands: ['yarn add @scope/x@1.0.1'], workingDir: '', changes: ['package.json', 'yarn.lock'] });
    const bun = await buildFixRecipe({ asset: asset('npm', 'x', '1', 'bun.lock', true, { scope: 'optional' }), fix: fix('1', '2'), adapter, ...repo({ 'package.json': '' }) });
    expect(bun!.commands).toEqual(['bun add --optional x@2']);
    // Nothing known about the repository: npm is the default, no line.
    expect(await buildFixRecipe({ asset: asset('npm', 'x', '1', 'package.json', true), fix: fix('1', '2') })).toMatchObject({ commands: ['npm install x@2'], changes: ['package.json'] });
  });

  it('PyPI: pip (requirements line snippet), poetry, uv, pdm, pipenv; within range only touches the lockfile', async () => {
    expect(await buildFixRecipe({ asset: asset('pypi', 'Django', '4.2.0', 'requirements.txt', true, { line: 3 }), fix: fix('4.2.0', '4.2.16'), adapter }))
      .toEqual({ kind: 'direct', file: 'requirements.txt', line: 3, commands: ['pip install -r requirements.txt'], workingDir: '', snippet: { file: 'requirements.txt', language: 'text', text: 'Django==4.2.16' }, changes: ['requirements.txt'], withinRange: false });
    expect(await buildFixRecipe({ asset: asset('pypi', 'requests', '2.31.0', 'requirements.txt', true), fix: fix('2.31.0', '2.32.3', true), adapter }))
      .toMatchObject({ commands: ['pip install --upgrade requests==2.32.3'], changes: [], withinRange: true });
    const poetry = repo({ 'backend/pyproject.toml': 'fastapi\n', 'backend/poetry.lock': '' });
    expect(await buildFixRecipe({ asset: asset('pypi', 'fastapi', '0.100.0', 'backend/poetry.lock', true), fix: fix('0.100.0', '0.115.0'), adapter, ...poetry }))
      .toMatchObject({ file: 'backend/pyproject.toml', line: 1, commands: ["poetry add 'fastapi>=0.115.0'"], workingDir: 'backend', changes: ['backend/pyproject.toml', 'backend/poetry.lock'] });
    expect(await buildFixRecipe({ asset: asset('pypi', 'fastapi', '0.100.0', 'backend/poetry.lock', true), fix: fix('0.100.0', '0.115.0', true), adapter, ...poetry }))
      .toMatchObject({ commands: ['poetry update fastapi'], changes: ['backend/poetry.lock'], withinRange: true });
    expect((await buildFixRecipe({ asset: asset('pypi', 'httpx', '0.1', 'uv.lock', true, { scope: 'development' }), fix: fix('0.1', '0.2'), adapter, ...repo({ 'pyproject.toml': '' }) }))!.commands)
      .toEqual(["uv add --dev 'httpx>=0.2'"]);
    expect((await buildFixRecipe({ asset: asset('pypi', 'httpx', '0.1', 'uv.lock', true), fix: fix('0.1', '0.2', true), adapter }))!.commands).toEqual(['uv lock --upgrade-package httpx']);
    expect((await buildFixRecipe({ asset: asset('pypi', 'x', '1', 'pyproject.toml', true), fix: fix('1', '2'), read: async () => '[tool.pdm]\n' }))!.commands).toEqual(["pdm add 'x>=2'"]);
    expect((await buildFixRecipe({ asset: asset('pypi', 'x', '1', 'Pipfile', true), fix: fix('1', '2'), ...repo({ 'Pipfile.lock': '' }) }))!).toMatchObject({ commands: ["pipenv install 'x>=2'"], changes: ['Pipfile', 'Pipfile.lock'] });
  });

  it('Maven and Gradle (build script, version catalog, lockfile)', async () => {
    expect(await buildFixRecipe({ asset: asset('maven', 'org.yaml:snakeyaml', '1.33', 'pom.xml', true, { line: 41 }), fix: fix('1.33', '2.0'), adapter })).toEqual({
      kind: 'direct', file: 'pom.xml', line: 41,
      commands: ['mvn versions:use-dep-version -Dincludes=org.yaml:snakeyaml -DdepVersion=2.0 -DforceVersion=true -DgenerateBackupPoms=false'], workingDir: '',
      snippet: { file: 'pom.xml', language: 'xml', text: '<dependency>\n  <groupId>org.yaml</groupId>\n  <artifactId>snakeyaml</artifactId>\n  <version>2.0</version>\n</dependency>' },
      changes: ['pom.xml'], withinRange: false,
    });
    expect(await buildFixRecipe({ asset: asset('maven', 'com.squareup.okhttp3:okhttp', '4.9.0', 'app/build.gradle.kts', true), fix: fix('4.9.0', '4.12.0'), ...repo({ 'app/gradle.lockfile': '' }) })).toMatchObject({
      commands: ['./gradlew dependencies --write-locks'], workingDir: 'app', snippet: { file: 'app/build.gradle.kts', language: 'kotlin', text: 'implementation("com.squareup.okhttp3:okhttp:4.12.0")' },
      changes: ['app/build.gradle.kts', 'app/gradle.lockfile'],
    });
    expect(await buildFixRecipe({ asset: asset('maven', 'io.coil-kt:coil', '2.0', 'gradle/libs.versions.toml', true), fix: fix('2.0', '2.6.0') })).toMatchObject({
      commands: [], snippet: { language: 'toml', text: '"io.coil-kt:coil:2.6.0"' }, changes: ['gradle/libs.versions.toml'],
    });
  });

  it('Go, Cargo, Bundler, Composer, NuGet, Mix', async () => {
    expect(await buildFixRecipe({ asset: asset('go', 'golang.org/x/net', 'v0.20.0', 'api/go.mod', true, { line: 8 }), fix: fix('v0.20.0', '0.23.0'), adapter })).toEqual({
      kind: 'direct', file: 'api/go.mod', line: 8, commands: ['go get golang.org/x/net@v0.23.0', 'go mod tidy'], workingDir: 'api', changes: ['api/go.mod', 'api/go.sum'], withinRange: false,
    });
    expect((await buildFixRecipe({ asset: asset('cargo', 'tokio', '1.0.0', 'Cargo.lock', true), fix: fix('1.0.0', '1.38.2', true), adapter }))).toMatchObject({ file: 'Cargo.toml', commands: ['cargo update -p tokio --precise 1.38.2'], changes: ['Cargo.lock'] });
    expect((await buildFixRecipe({ asset: asset('cargo', 'tokio', '0.2.0', 'Cargo.lock', true, { scope: 'development' }), fix: fix('0.2.0', '1.38.2'), adapter }))!.commands).toEqual(['cargo add --dev tokio@1.38.2']);
    expect(await buildFixRecipe({ asset: asset('rubygems', 'rack', '2.0.0', 'Gemfile.lock', true), fix: fix('2.0.0', '3.0.8'), adapter, ...repo({ Gemfile: 'source\nrack\n' }) })).toMatchObject({
      file: 'Gemfile', line: 2, commands: ['bundle update --conservative rack'], snippet: { file: 'Gemfile', language: 'ruby', text: 'gem "rack", ">= 3.0.8"' }, changes: ['Gemfile', 'Gemfile.lock'],
    });
    expect((await buildFixRecipe({ asset: asset('composer', 'guzzlehttp/guzzle', '7.0.0', 'composer.lock', true), fix: fix('7.0.0', '7.4.5'), adapter }))!.commands).toEqual(['composer require guzzlehttp/guzzle:^7.4.5']);
    expect((await buildFixRecipe({ asset: asset('nuget', 'Newtonsoft.Json', '12.0.1', 'src/App/App.csproj', true), fix: fix('12.0.1', '13.0.1'), ...repo({ 'src/App/packages.lock.json': '' }) }))).toMatchObject({
      commands: ['dotnet add App.csproj package Newtonsoft.Json --version 13.0.1', 'dotnet restore --force-evaluate'], workingDir: 'src/App', changes: ['src/App/App.csproj', 'src/App/packages.lock.json'],
    });
    expect((await buildFixRecipe({ asset: asset('nuget', 'jQuery', '3.4.1', 'packages.config', true), fix: fix('3.4.1', '3.5.0') }))!.commands).toEqual(['nuget update packages.config -Id jQuery -Version 3.5.0']);
    expect(await buildFixRecipe({ asset: asset('hex', 'plug', '1.0.0', 'mix.lock', true), fix: fix('1.0.0', '1.15.3'), adapter })).toMatchObject({
      file: 'mix.exs', commands: ['mix deps.get'], snippet: { language: 'elixir', text: '{:plug, "~> 1.15.3"}' },
    });
  });
});

describe('buildFixRecipe: parent and override', () => {
  it('parent: upgrade the direct dependency on its own line', async () => {
    const r = await buildFixRecipe({
      asset: asset('npm', 'body-parser', '1.19.0', 'package-lock.json', false, { introducedBy: [['express@4.17.1']] }),
      fix: fix('1.19.0', '1.20.1', true, { name: 'express', currentVersion: '4.17.1', targetVersion: '4.18.2', bump: 'minor' }),
      adapter, ...repo({ 'package.json': '{\nexpress\n' }),
    });
    expect(r).toEqual({
      kind: 'parent', file: 'package.json', line: 2, parent: { name: 'express', fromVersion: '4.17.1', toVersion: '4.18.2' },
      commands: ['npm install express@4.18.2'], workingDir: '', changes: ['package.json', 'package-lock.json'], withinRange: true,
    });
  });

  it('override per ecosystem: snippet in the right file, the command, linked to the direct dependency that brings it in', async () => {
    const t = (eco: Ecosystem, name: string, path: string, files: Record<string, string> = {}) =>
      buildFixRecipe({ asset: asset(eco, name, '1.0.0', path, false, { introducedBy: [['top@2.0.0', 'mid@1.0.0']] }), fix: fix('1.0.0', '1.0.5'), adapter, ...repo(files) });
    expect(await t('npm', 'minimist', 'web/package-lock.json', { 'web/package.json': 'x\ntop\n' })).toEqual({
      kind: 'override', file: 'web/package.json', line: 2, commands: ['npm install'], workingDir: 'web',
      snippet: { file: 'web/package.json', language: 'json', text: '{\n  "overrides": {\n    "minimist": "1.0.5"\n  }\n}' },
      changes: ['web/package.json', 'web/package-lock.json'], withinRange: false,
    });
    expect((await t('npm', 'minimist', 'pnpm-lock.yaml'))!.snippet!.text).toBe('{\n  "pnpm": {\n    "overrides": {\n      "minimist": "1.0.5"\n    }\n  }\n}');
    expect((await t('npm', 'minimist', 'yarn.lock'))!.snippet!.text).toContain('"resolutions"');
    expect(await t('pypi', 'urllib3', 'requirements.txt')).toMatchObject({ snippet: { file: 'constraints.txt', language: 'text', text: 'urllib3>=1.0.5' }, commands: ['pip install -r requirements.txt -c constraints.txt'] });
    expect(await t('pypi', 'urllib3', 'uv.lock')).toMatchObject({ snippet: { file: 'pyproject.toml', text: '[tool.uv]\nconstraint-dependencies = ["urllib3>=1.0.5"]' }, commands: ['uv lock'] });
    expect((await t('pypi', 'urllib3', 'poetry.lock'))!.commands).toEqual(["poetry add 'urllib3>=1.0.5'"]);
    expect((await t('maven', 'org.yaml:snakeyaml', 'pom.xml'))!.snippet!.text).toContain('<dependencyManagement>');
    expect((await t('maven', 'org.yaml:snakeyaml', 'app/build.gradle'))!.snippet).toEqual({ file: 'app/build.gradle', language: 'groovy', text: 'dependencies {\n    constraints {\n        implementation("org.yaml:snakeyaml:1.0.5")\n    }\n}' });
    expect((await t('go', 'golang.org/x/text', 'go.mod'))!.commands).toEqual(['go get golang.org/x/text@v1.0.5', 'go mod tidy']);
    expect(await t('cargo', 'idna', 'Cargo.lock')).toMatchObject({ commands: ['cargo update -p idna --precise 1.0.5'], changes: ['Cargo.lock'] });
    expect((await t('rubygems', 'nokogiri', 'Gemfile.lock'))!.commands).toEqual(['bundle update --conservative nokogiri']);
    expect((await t('composer', 'symfony/http-kernel', 'composer.lock'))!.commands).toEqual(['composer update symfony/http-kernel --with-dependencies']);
    expect((await t('hex', 'plug', 'mix.lock'))!.snippet!.text).toBe('{:plug, "~> 1.0.5", override: true}');
  });
});

describe('buildFixRecipe: safety', () => {
  it('quotes shell metacharacters and refuses control characters', async () => {
    expect(shq('lodash@4.17.21')).toBe('lodash@4.17.21');
    expect(shq("a b'c")).toBe("'a b'\\''c'");
    expect((await buildFixRecipe({ asset: asset('npm', 'x;rm -rf ~', '1', 'package.json', true), fix: fix('1', '2') }))!.commands).toEqual(["npm install 'x;rm -rf ~@2'"]);
    expect(await buildFixRecipe({ asset: asset('npm', 'x', '1', 'package.json', true), fix: fix('1', '2\nrm -rf /') })).toBeUndefined();
  });

  it('no recipe without an ecosystem with a package manager, or without a manifest path', async () => {
    expect(await buildFixRecipe({ asset: asset('deb', 'openssl', '1', 'var/lib/dpkg/status', true), fix: fix('1', '2') })).toBeUndefined();
    expect(await buildFixRecipe({ asset: { ...asset('npm', 'x', '1', '', true), location: { targetId: 't', direct: true } }, fix: fix('1', '2') })).toBeUndefined();
  });

  it('a reader that fails only loses the line', async () => {
    const r = await buildFixRecipe({ asset: asset('npm', 'x', '1', 'yarn.lock', true), fix: fix('1', '2'), adapter, read: async () => { throw new Error('rate limited'); } });
    expect(r).toMatchObject({ file: 'package.json', commands: ['yarn add x@2'] });
    expect(r!.line).toBeUndefined();
  });
});
