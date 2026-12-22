/**
 * Dependency files under test-fixture directories are skipped by default (and named in one coverage note),
 * `includeTestFixtures` scans them again; progress events; stage budgets.
 */
import { mkdir, writeFile } from 'node:fs/promises';
import { dirname, join } from 'node:path';
import { afterAll, describe, expect, it } from 'vitest';
import { FakeGitHubClient, RecordingLogger, T, fixedClock, sampleTarget, tenantContext } from '@cvecatcher/contracts/fakes';
import type { GitHubClient, TenantContext } from '@cvecatcher/contracts';
import { ScriptedCommandRunner } from '@cvecatcher/platform-core';
import { CdxgenRepoSource, classifyGapLine } from '../src/sources.js';
import { isDependencyFile } from '../src/dependency-files.js';
import {
  FixtureFilter, TEST_FIXTURE_DIRS, findFixtureDependencyFiles, fixtureSkipGap, isTestFixturePath, parseFixtureSkipGap,
} from '../src/test-fixtures.js';
import type { InventoryProgressEvent } from '../src/scan-state.js';
import { ScanStageTimeoutError } from '../src/scan-limits.js';
import { FilesGitHub, LOCK_SOURCE, cleanupTempDirs, lock, tempDir } from './scan-helpers.js';

afterAll(cleanupTempDirs);

const REPO = {
  'requirements.txt': lock('app', 3),
  'tests/requirements.txt': lock('tests', 2), // tests/ stays scanned: real projects keep requirements there
  'examples/demo/requirements.txt': lock('example', 1),
  'apps/cli/test/golden/django/requirements.txt': lock('golden', 40),
  'fixtures/a/requirements.txt': lock('fix', 10),
  'pkg/testdata/requirements.txt': lock('td', 5),
  'src/__snapshots__/requirements.txt': lock('snap', 5),
  'src/__fixtures__/b/requirements.txt': lock('fx', 5),
  'Test-Data/requirements.txt': lock('cap', 5),
  'golden/README.md': 'not a dependency file',
  'src/main.py': 'print(1)',
};

const source = (github: GitHubClient, extra: Partial<ConstructorParameters<typeof CdxgenRepoSource>[0]> = {}) => new CdxgenRepoSource({
  runner: new ScriptedCommandRunner({}), github, clock: fixedClock('2026-12-02T10:00:00.000Z'), cdxgen: false, vendored: false,
  gapReaders: { actions: false, images: false, vendoredJs: false }, manifestSources: [LOCK_SOURCE], ...extra,
});

describe('isTestFixturePath', () => {
  it('matches fixture directories at any depth, case-insensitively; never test/, tests/, examples/ or the file name', () => {
    for (const p of ['fixtures/package-lock.json', 'a/b/__fixtures__/x/go.sum', 'testdata/go.mod', 'x/test-data/Gemfile.lock',
      'x/test_data/poetry.lock', 'apps/cli/test/golden/k/package-lock.json', 'src/__snapshots__/package.json', 'snapshots/yarn.lock', 'Fixtures/pom.xml']) {
      expect(isTestFixturePath(p), p).toBe(true);
    }
    for (const p of ['test/requirements.txt', 'tests/package.json', 'examples/app/package-lock.json', 'golden.lock', 'src/fixtures.json', 'package-lock.json', 'fixturesx/go.mod']) {
      expect(isTestFixturePath(p), p).toBe(false);
    }
    expect([...TEST_FIXTURE_DIRS].sort()).toEqual(['__fixtures__', '__snapshots__', 'fixtures', 'golden', 'snapshots', 'test-data', 'test_data', 'testdata']);
  });

  it('the note names the count and the way back, and is typed not-inventoried by the generic classifier too', () => {
    expect(fixtureSkipGap(880)).toMatch(/^Skipped 880 dependency files in test fixtures \(/);
    expect(fixtureSkipGap(1)).toMatch(/^Skipped 1 dependency file in test fixtures/);
    expect(fixtureSkipGap(1234)).toContain('include test fixtures');
    expect(parseFixtureSkipGap(fixtureSkipGap(12_345))).toBe(12_345);
    expect(parseFixtureSkipGap('package.json: no lockfile')).toBeNull();
    expect(classifyGapLine(fixtureSkipGap(3)).kind).toBe('not-inventoried');
  });

  it('FixtureFilter counts dependency files only, once each', () => {
    const f = new FixtureFilter(false);
    expect(f.skipFile('fixtures/package-lock.json')).toBe(true);
    expect(f.skipFile('fixtures/package-lock.json')).toBe(true);
    expect(f.skipFile('fixtures/README.md')).toBe(true);
    expect(f.skipFile('package-lock.json')).toBe(false);
    expect(f.skipped).toBe(1);
    const all = new FixtureFilter(true);
    expect(all.skipFile('fixtures/package-lock.json')).toBe(false);
    expect(all.skipped).toBe(0);
  });
});

describe('CdxgenRepoSource: test fixtures (dependency-file checkout)', () => {
  it('by default never fetches fixture dependency files, names them in one note, keeps test/ and examples/', async () => {
    const github = new FilesGitHub(REPO);
    const sbom = await source(github).generateSbom(tenantContext(T), sampleTarget());
    expect(github.accepted).toEqual(['examples/demo/requirements.txt', 'requirements.txt', 'tests/requirements.txt']);
    const names = sbom.components.map((c) => c.name);
    expect(names.filter((n) => n.startsWith('app-'))).toHaveLength(3);
    expect(names.filter((n) => n.startsWith('tests-'))).toHaveLength(2);
    expect(names.filter((n) => n.startsWith('example-'))).toHaveLength(1);
    expect(sbom.components).toHaveLength(6);
    const fixtureFiles = Object.keys(REPO).filter((p) => isTestFixturePath(p) && isDependencyFile(p)).length;
    expect(fixtureFiles).toBe(6);
    expect(sbom.coverageGaps).toContain(fixtureSkipGap(6));
    expect(sbom.gaps?.find((g) => g.detail === fixtureSkipGap(6))).toEqual({ kind: 'not-inventoried', count: 6, detail: fixtureSkipGap(6) });
    expect(github.cleanups).toBe(1);
  });

  it('includeTestFixtures (per scan or per source) scans them, with no note', async () => {
    for (const make of [
      (g: GitHubClient) => source(g).generateSbom(tenantContext(T), sampleTarget(), { includeTestFixtures: true }),
      (g: GitHubClient) => source(g, { includeTestFixtures: true }).generateSbom(tenantContext(T), sampleTarget()),
    ]) {
      const github = new FilesGitHub(REPO);
      const sbom = await make(github);
      expect(github.accepted).toHaveLength(9);
      expect(sbom.components).toHaveLength(6 + 40 + 10 + 5 + 5 + 5 + 5);
      expect((sbom.coverageGaps ?? []).some((g) => g.startsWith('Skipped '))).toBe(false);
    }
    // A per-scan false wins over a source default of true.
    const github = new FilesGitHub(REPO);
    await source(github, { includeTestFixtures: true }).generateSbom(tenantContext(T), sampleTarget(), { includeTestFixtures: false });
    expect(github.accepted).toHaveLength(3);
  });

  it('a repository without fixtures keeps its dependency fingerprint and has no note', async () => {
    const plain = { 'requirements.txt': lock('app', 2) };
    const a = await source(new FilesGitHub(plain)).generateSbom(tenantContext(T), sampleTarget());
    expect((a.coverageGaps ?? []).some((g) => g.startsWith('Skipped '))).toBe(false);
    // The fingerprint names the fixture setting only when it is the non-default "include".
    const b = await source(new FilesGitHub(plain)).generateSbom(tenantContext(T), sampleTarget(), { includeTestFixtures: true });
    expect(a.dependencyFingerprint).not.toBe(b.dependencyFingerprint);
    const c = await source(new FilesGitHub(plain)).generateSbom(tenantContext(T), sampleTarget(), { includeTestFixtures: false });
    expect(c.dependencyFingerprint).toBe(a.dependencyFingerprint);
  });

  it('reports fetching, reading N of M files and the package count, with the skipped fixtures', async () => {
    const events: InventoryProgressEvent[] = [];
    await source(new FilesGitHub(REPO)).generateSbom(tenantContext(T), sampleTarget(), { progress: (e) => events.push(e) });
    expect(events[0]).toEqual({ phase: 'fetching' });
    const reading = events.filter((e) => e.phase === 'reading');
    expect(reading[0]).toEqual({ phase: 'reading', done: 0, total: 3, skippedFixtures: 6 });
    expect(reading.at(-1)).toEqual({ phase: 'reading', done: 3, total: 3, skippedFixtures: 6 });
    expect(reading.map((e) => (e.phase === 'reading' ? e.done : -1))).toEqual([0, 1, 2, 3]);
    expect(events.at(-1)).toEqual({ phase: 'inventoried', packages: 6, skippedFixtures: 6 });
  });

  it('a fetch over its budget fails with "Fetching the files took too long" and cleans up the late checkout', async () => {
    const github = new FilesGitHub(REPO, 200);
    const err = await source(github).generateSbom(tenantContext(T), sampleTarget(), { budget: { fetchMs: 20 } }).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(ScanStageTimeoutError);
    expect((err as Error).message).toBe('Fetching the files took too long (more than 1 minute).');
    expect((err as ScanStageTimeoutError).stage).toBe('fetch');
    await new Promise((r) => setTimeout(r, 400));
    expect(github.cleanups).toBe(1);
  });

  it('budgetScale sets budgets from scanBudget; without it the source runs unbounded (CLI)', async () => {
    // Generous real budgets pass; the CLI default (no budgetScale) never wraps the work.
    const sbom = await source(new FilesGitHub(REPO), { budgetScale: 1 }).generateSbom(tenantContext(T), sampleTarget());
    expect(sbom.components).toHaveLength(6);
  });
});

describe('CdxgenRepoSource: test fixtures (files on disk: full checkout, CLI, uploads)', () => {
  it('fromDirectory leaves fixture directories out and counts what it left out', async () => {
    const root = await tempDir();
    for (const [p, c] of Object.entries(REPO)) {
      await mkdir(dirname(join(root, p)), { recursive: true });
      await writeFile(join(root, p), c);
    }
    await mkdir(join(root, 'node_modules/x/fixtures'), { recursive: true });
    await writeFile(join(root, 'node_modules/x/fixtures/package-lock.json'), '{}');
    expect(await findFixtureDependencyFiles(root)).toEqual([
      'Test-Data/requirements.txt', 'apps/cli/test/golden/django/requirements.txt', 'fixtures/a/requirements.txt',
      'pkg/testdata/requirements.txt', 'src/__fixtures__/b/requirements.txt', 'src/__snapshots__/requirements.txt',
    ]);
    const logger = new RecordingLogger();
    const ctx: TenantContext = { tenantId: T, region: 'eu', logger };
    const sbom = await source(new FakeGitHubClient()).fromDirectory(ctx, sampleTarget(), root, '');
    expect(sbom.components).toHaveLength(6);
    expect(sbom.coverageGaps).toContain(fixtureSkipGap(6));
    expect(logger.lines.find((l) => l.msg === 'sbom generated')?.fields).toMatchObject({ fixture_files_skipped: 6 });
    const all = await source(new FakeGitHubClient(), { includeTestFixtures: true }).fromDirectory(ctx, sampleTarget(), root, '');
    expect(all.components).toHaveLength(6 + 40 + 10 + 5 + 5 + 5 + 5);
    // Nothing about the fixture lockfiles shows up as a census gap either.
    expect((sbom.coverageGaps ?? []).filter((g) => /golden|fixtures\/a|testdata\//.test(g) && !g.startsWith('Skipped '))).toEqual([]);
  });
});

describe('fixture note: how to close it', () => {
  it('names the setting and the CLI flag, one step', async () => {
    const { fixForGap } = await import('../src/gap-fixes.js');
    const f = fixForGap(classifyGapLine(fixtureSkipGap(880)));
    expect(f).toEqual({ action: 'enable-setting', oneStep: true, text: expect.stringContaining('--include-fixtures') });
  });
});
