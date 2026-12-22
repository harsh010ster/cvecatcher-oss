/** Wave 6 C (reader-first inventory): cdxgen per family, cdxgen off, and the census for manifests without a lockfile. */
import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { FakeGitHubClient, T, fixedClock, sampleTarget, tenantContext } from '@cvecatcher/contracts/fakes';
import type { Asset, GitHubClient, Sbom, TenantContext } from '@cvecatcher/contracts';
import { ScriptedCommandRunner } from '@cvecatcher/platform-core';
import { censusGaps, manifestCensus } from '../src/census.js';
import { READER_FIRST_ECOSYSTEMS } from '../src/reconcile.js';
import { CdxgenRepoSource, cdxgenArgs } from '../src/sources.js';
// Test-fixture directories are excluded by default, so cdxgen gets their globs too.
import { TEST_FIXTURE_GLOBS } from '../src/test-fixtures.js';
import { CHECKOUT, COMMIT, fixtureText } from './helpers.js';

const clock = fixedClock('2026-11-29T10:00:00.000Z');
const TMP = '/tmp/vc-cdxgen-test';
const base = { clock, tempDirs: { create: async () => TMP, remove: async () => {} }, cdxgenRoot: '/opt/cdxgen', vendored: false as const };
class CheckoutGitHub implements GitHubClient {
  private readonly fake = new FakeGitHubClient();
  readFile = this.fake.readFile.bind(this.fake);
  listRepoTeams = this.fake.listRepoTeams.bind(this.fake);
  mergePullRequest = this.fake.mergePullRequest.bind(this.fake);
  async checkout(_c: TenantContext, _repo: string, _ref: string) { return { path: CHECKOUT, cleanup: async () => {} }; }
}

describe('CdxgenRepoSource reader-first families', () => {
  it('excludes their cdxgen project types and drops any component of theirs cdxgen still emits', async () => {
    const key = ['cdxgen', ...cdxgenArgs(CHECKOUT, TEST_FIXTURE_GLOBS, `${TMP}/bom.json`, ['csharp', 'elixir', 'js', 'php', 'python', 'ruby', 'rust'])].join(' ');
    expect(key).toContain('--exclude-type js');
    const runner = new ScriptedCommandRunner({ 'git rev-parse HEAD': { stdout: COMMIT }, [key]: {} });
    const bom = fixtureText('cdxgen-node-monorepo.json'); // npm and PyPI components, both reader-first
    const sbom = await new CdxgenRepoSource({ ...base, runner, github: new CheckoutGitHub(), files: { readFile: async () => bom }, readerEcosystems: READER_FIRST_ECOSYSTEMS })
      .generateSbom(tenantContext(T), sampleTarget());
    expect(runner.calls).toEqual(['git rev-parse HEAD', key]);
    expect(sbom.components.map((c) => c.purl).filter(Boolean)).toEqual([]);
    // A family that is not reader-first keeps cdxgen's components.
    const some = new Set(['npm'] as const);
    const runner2 = new ScriptedCommandRunner({ 'git rev-parse HEAD': { stdout: COMMIT }, [['cdxgen', ...cdxgenArgs(CHECKOUT, TEST_FIXTURE_GLOBS, `${TMP}/bom.json`, ['js'])].join(' ')]: {} });
    const sbom2 = await new CdxgenRepoSource({ ...base, runner: runner2, github: new CheckoutGitHub(), files: { readFile: async () => bom }, readerEcosystems: some })
      .generateSbom(tenantContext(T), sampleTarget());
    expect(sbom2.components.map((c) => c.purl).filter(Boolean).sort()).toEqual(['pkg:pypi/requests@2.31.0', 'pkg:pypi/urllib3@2.0.7']);
  });

  it('cdxgen: false never runs cdxgen and starts from an empty inventory', async () => {
    const runner = new ScriptedCommandRunner({ 'git rev-parse HEAD': { stdout: COMMIT } });
    const sbom = await new CdxgenRepoSource({ ...base, runner, github: new CheckoutGitHub(), cdxgen: false }).generateSbom(tenantContext(T), sampleTarget());
    expect(runner.calls).toEqual(['git rev-parse HEAD']);
    expect(sbom.components).toEqual([]);
    expect(sbom.generator.name).toBe('cvecatcher-readers');
  });
});

const dirs: string[] = [];
afterEach(async () => { await Promise.all(dirs.splice(0).map((d) => rm(d, { recursive: true, force: true }))); });
async function census(files: Record<string, string>, components: Asset[] = []) {
  const root = await mkdtemp(join(tmpdir(), 'vc-rf-census-'));
  dirs.push(root);
  for (const [rel, content] of Object.entries(files)) {
    await mkdir(dirname(join(root, rel)), { recursive: true });
    await writeFile(join(root, rel), content);
  }
  const sbom: Sbom = { id: 's', tenantId: 't', targetId: 'tg', format: 'cyclonedx-1.6', generatedAt: '2026-11-29T00:00:00Z', generator: { name: 'x', version: '1' }, sourceRevision: 'abc', components };
  return censusGaps(await manifestCensus(sbom, { root }));
}

describe('census: reader-first manifests without a lockfile', () => {
  it('names each one with its dependency count', async () => {
    expect(await census({
      'tools/package.json': JSON.stringify({ devDependencies: { eslint: '^9', prettier: '^3', local: 'file:../x' } }),
      'rb/Gemfile': "source 'https://rubygems.org'\ngem 'rails', '~> 7.1'\ngem 'pg'\n",
      'php/composer.json': JSON.stringify({ require: { php: '^8.2', 'ext-json': '*', 'monolog/monolog': '^3' } }),
      'rs/Cargo.toml': '[package]\nname = "x"\n\n[dependencies]\nserde = "1"\nlocal = { path = "../local" }\n\n[dev-dependencies]\ntokio = { version = "1" }\n',
      'ex/mix.exs': 'defp deps do\n  [{:phoenix, "~> 1.7"}, {:jason, "~> 1.4"}]\nend\n',
    })).toEqual([
      'ex/mix.exs: no mix.lock pins these Hex packages, so they were not inventoried (2 entries)',
      'php/composer.json: no composer.lock pins these Composer packages, so they were not inventoried (1 entry)',
      'rb/Gemfile: no Gemfile.lock pins these gems, so they were not inventoried (2 entries)',
      'rs/Cargo.toml: no Cargo.lock pins these crates, so they were not inventoried (2 entries)',
      'tools/package.json: no lockfile pins these npm dependencies, so they were not inventoried (2 entries)',
    ]);
  });

  it('is silent with a lockfile in the same or a parent directory, without dependencies, or when cdxgen listed them', async () => {
    expect(await census({
      'yarn.lock': '# yarn lockfile v1\n', 'packages/a/package.json': JSON.stringify({ dependencies: { lodash: '^4' } }),
      'Cargo.lock': 'version = 3\n', 'crates/b/Cargo.toml': '[dependencies]\nserde = "1"\n',
      'scripts/package.json': JSON.stringify({ name: 'scripts', scripts: { build: 'tsc' } }),
      'web/package.json': JSON.stringify({ dependencies: { react: '^18' } }),
    }, [{
      id: 'r', tenantId: 't', kind: 'package', ecosystem: 'npm', name: 'react', version: '^18', versionStatus: 'range', purl: 'pkg:npm/react@%5E18',
      location: { targetId: 'tg', manifestPath: 'web/package.json', direct: true },
    }])).toEqual([]);
  });
});

describe('census: committed Python wheels', () => {
  it('names committed wheels; Python project manifests are named by the WP-69 catch-all', async () => {
    const gaps = await census({ 'tests/artifacts/six-1.11.0-py2.py3-none-any.whl': 'PK', 'pyproject.toml': '[project]\nname = "x"\ndependencies = ["requests>=2", "click"]\n' });
    expect(gaps.some((g) => g.startsWith('tests/artifacts/six-1.11.0-py2.py3-none-any.whl: committed Python wheels'))).toBe(true);
    expect(gaps.some((g) => g.startsWith('pyproject.toml:'))).toBe(true);
  });
});

describe('Maven placeholders', () => {
  it('a resource-filtering placeholder version (@project.version@) is never inventoried as exact', async () => {
    const { reconcileSbom, manifestSourcesFrom } = await import('../src/reconcile.js');
    const root = await mkdtemp(join(tmpdir(), 'vc-b6-'));
    dirs.push(root);
    await writeFile(join(root, 'pom.xml'), 'x');
    const source = manifestSourcesFrom({
      maven: { parseManifest: () => [
        { name: 'org.springframework.boot:spring-boot-starter', constraint: '@project.version@', resolved: '@project.version@', direct: true, manifestPath: 'pom.xml' },
        { name: 'org.slf4j:slf4j-api', constraint: '2.0.9', resolved: '2.0.9', direct: true, manifestPath: 'pom.xml' },
      ] },
    }, { readersOnly: true });
    const sbom: Sbom = { id: 's', tenantId: 't', targetId: 'tg', format: 'cyclonedx-1.6', generatedAt: '2026-11-29T00:00:00Z', generator: { name: 'x', version: '1' }, sourceRevision: 'abc', components: [] };
    const { sbom: out } = await reconcileSbom(sbom, { root, sources: source });
    expect(out.components.map((c) => `${c.name}@${c.version}`)).toEqual(['org.slf4j:slf4j-api@2.0.9']);
  });
});

describe('typed gaps for every text gap', () => {
  it('classifies resolver, reader and census lines; keeps existing typed gaps', async () => {
    const { withTypedGaps } = await import('../src/sources.js');
    const sbom: Sbom = {
      id: 's', tenantId: 't', targetId: 'tg', format: 'cyclonedx-1.6', generatedAt: '2026-11-29T00:00:00Z', generator: { name: 'x', version: '1' }, sourceRevision: 'abc', components: [],
      coverageGaps: [
        'Maven dubbo-registry/pom.xml: BOM org.apache.dubbo:dubbo-dependencies-bom has no resolvable version (${revision})',
        'tools/x/requirements.txt: 2 PyPI requirements are not pinned (version ranges), so the installed versions are unknown and were not checked (a, b)',
        'mobile/ios/Podfile.lock: CocoaPods pods are not inventoried yet (2 entries)',
        'already typed',
      ],
      gaps: [{ kind: 'parse-error', count: 1, detail: 'already typed' }],
    };
    const out = withTypedGaps(sbom);
    expect(out.gaps!.map((g) => `${g.kind}|${g.count}|${g.path ?? ''}`)).toEqual([
      'resolution-failed|1|dubbo-registry/pom.xml',
      'parse-error|1|',
      'unread-manifest|2|mobile/ios/Podfile.lock',
      'unresolved-version|2|tools/x/requirements.txt',
    ]);
    expect(withTypedGaps(out)).toEqual(out);
  });
});
