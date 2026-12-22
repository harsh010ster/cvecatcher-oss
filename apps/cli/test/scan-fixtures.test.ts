/**
 * The CLI skips dependency files under test-fixture directories by default (one coverage note says how many),
 * --include-fixtures scans them; `cvecatcher upload` does not send them unless --include-fixtures. Hermetic (readers
 * only, recorded KEV/EPSS answers, no cdxgen).
 */
import { execFile } from 'node:child_process';
import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import { gzipSync } from 'node:zlib';
import { afterAll, describe, expect, it } from 'vitest';
import type { CommandRunner, HttpClient } from '@cvecatcher/contracts';
import { fixtureSkipGap } from '@cvecatcher/inventory';
import { scan } from '../src/scan.js';
import { collectDependencyFiles, runUploadCommand } from '../src/upload.js';

const KEV_URL = 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json';
const EPSS_URL = 'https://epss.empiricalsecurity.com/epss_scores-current.csv.gz';
const http: HttpClient = {
  async request(req) {
    if (req.url === KEV_URL) return { status: 200, headers: {}, body: new TextEncoder().encode(JSON.stringify({ dateReleased: '2026-11-28T00:00:00.000Z', vulnerabilities: [] })) };
    if (req.url === EPSS_URL) return { status: 200, headers: {}, body: gzipSync('#model_version:v2026.06.15,score_date:2026-11-28T00:00:00Z\ncve,epss,percentile\n') };
    return { status: 404, headers: {}, body: new Uint8Array() };
  },
};
const runner: CommandRunner = {
  async run(cmd) {
    if (cmd.bin === 'git') return { exitCode: 0, stdout: 'abcdef1234567\n', stderr: '' };
    throw new Error(`unexpected command ${cmd.bin}`);
  },
};

const yarnLock = (pkgs: [string, string][]) => ['# yarn lockfile v1', '', ...pkgs.flatMap(([n, v]) => [`${n}@^${v}:`, `  version "${v}"`, `  resolved "https://registry.yarnpkg.com/${n}/-/${n}-${v}.tgz#abc"`, ''])].join('\n');
const pkgJson = (deps: [string, string][]) => JSON.stringify({ name: 'x', dependencies: Object.fromEntries(deps.map(([n, v]) => [n, `^${v}`])) });

const REAL: [string, string][] = [['lodash', '4.17.20']];
const GOLDEN: [string, string][] = [['left-pad', '1.3.0'], ['minimist', '1.2.5']];
const FILES: Record<string, string> = {
  'package.json': pkgJson(REAL),
  'yarn.lock': yarnLock(REAL),
  'test/golden/other-project/package.json': pkgJson(GOLDEN),
  'test/golden/other-project/yarn.lock': yarnLock(GOLDEN),
  'pkg/testdata/package.json': pkgJson([['ms', '2.0.0']]),
  'pkg/testdata/yarn.lock': yarnLock([['ms', '2.0.0']]),
  // tests/ (not a fixture dir) stays scanned
  'tests/e2e/package.json': pkgJson([['debug', '2.6.9']]),
  'tests/e2e/yarn.lock': yarnLock([['debug', '2.6.9']]),
};

const dirs: string[] = [];
afterAll(async () => { await Promise.all(dirs.map((d) => rm(d, { recursive: true, force: true }))); });
async function repo(): Promise<string> {
  const root = await mkdtemp(join(tmpdir(), 'vc-wp128-cli-'));
  dirs.push(root);
  for (const [rel, content] of Object.entries(FILES)) {
    await mkdir(dirname(join(root, 'repo', rel)), { recursive: true });
    await writeFile(join(root, 'repo', rel), content);
  }
  return root;
}
const run = async (root: string, includeFixtures?: boolean) => scan({
  path: join(root, 'repo'), name: 'wp128', dbDir: join(root, 'db'), internetFacing: false, environment: 'prod', checkFixes: false,
  refreshEnrichment: false, exclude: [], resolveTransitive: false, log: () => {}, inventory: 'readers',
  ...(includeFixtures ? { includeFixtures } : {}),
  deps: { http, runner, now: () => new Date('2026-12-02T12:00:00.000Z') },
});

describe('cvecatcher scan: test fixtures', () => {
  it('skips fixture directories by default and says how many files it skipped', async () => {
    const r = await run(await repo());
    expect(r.componentsByEcosystem).toEqual({ npm: 2 });
    expect(r.coverageGaps).toContain(fixtureSkipGap(4));
  });

  it('--include-fixtures scans them, with no note', async () => {
    const r = await run(await repo(), true);
    expect(r.componentsByEcosystem).toEqual({ npm: 5 });
    expect(r.coverageGaps.some((g) => g.startsWith('Skipped '))).toBe(false);
  });

  it('--help documents --include-fixtures', async () => {
    const main = fileURLToPath(new URL('../src/main.ts', import.meta.url));
    const r = await promisify(execFile)(process.execPath, ['--import', 'tsx', main, '--help'], { cwd: fileURLToPath(new URL('..', import.meta.url)), timeout: 120_000 })
      .then((x) => x, (e: { stdout: string; stderr: string }) => e);
    expect(`${r.stdout}${r.stderr}`).toMatch(/--include-fixtures: also scan dependency files under test-fixture directories/);
  });
});

describe('cvecatcher upload: test fixtures', () => {
  it('does not collect fixture files unless asked', async () => {
    const root = join(await repo(), 'repo');
    const def = await collectDependencyFiles(root);
    expect(def.files.map((f) => f.path)).toEqual(['package.json', 'tests/e2e/package.json', 'tests/e2e/yarn.lock', 'yarn.lock']);
    expect(def.skippedFixtures).toEqual(['pkg/testdata/package.json', 'pkg/testdata/yarn.lock', 'test/golden/other-project/package.json', 'test/golden/other-project/yarn.lock']);
    const all = await collectDependencyFiles(root, { maxFileBytes: 1e6 }, { includeFixtures: true });
    expect(all.files).toHaveLength(8);
    expect(all.skippedFixtures).toEqual([]);
  });

  it('--dry-run says what it left out; --include-fixtures sends them', async () => {
    const root = join(await repo(), 'repo');
    const out: string[] = [];
    const err: string[] = [];
    const io = { env: {}, fetch: (async () => { throw new Error('no network'); }) as typeof fetch, out: (l: string) => out.push(l), err: (l: string) => err.push(l), cwd: root };
    const sha = 'a'.repeat(40);
    expect(await runUploadCommand(['--target', 'tgt-1', '--api', 'https://vc.example.com', '--dry-run', '--source-revision', sha], io)).toBe(0);
    expect(err).toContain('Skipped 4 dependency files in test fixtures (__fixtures__, __snapshots__, fixtures, golden, snapshots, test-data, test_data, testdata directories) (not sent; --include-fixtures sends them)');
    expect(out[0]).toMatch(/^Target tgt-1: 4 dependency file\(s\)/);
    out.length = 0;
    expect(await runUploadCommand(['--target', 'tgt-1', '--api', 'https://vc.example.com', '--dry-run', '--include-fixtures', '--source-revision', sha], io)).toBe(0);
    expect(out[0]).toMatch(/^Target tgt-1: 8 dependency file\(s\)/);
  });
});
