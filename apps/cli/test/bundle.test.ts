/**
 * The bundle (dist/cvecatcher.mjs, plain `node`, no workspace, no tsx) behaves like the tsx entry point.
 * Hermetic: the advisory database is warmed in-process from the recorded OSV dump (test/fixtures/osv-npm-all.zip)
 * and recorded KEV/EPSS; both CLI processes then run in readers mode with --no-fixes and fetch() disabled.
 * Real processes: node, git (fixture repo), unzip (OSV dump), as in the other CLI suites.
 */
import { execFile } from 'node:child_process';
import { copyFile, mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import { gzipSync } from 'node:zlib';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import type { HttpClient } from '@cvecatcher/contracts';
import { scan, type ScanResult } from '../src/scan.js';

const run = promisify(execFile);
const cliDir = fileURLToPath(new URL('..', import.meta.url));
const noNetwork = fileURLToPath(new URL('./bundle-no-network.mjs', import.meta.url));

const KEV_URL = 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json';
const EPSS_URL = 'https://epss.empiricalsecurity.com/epss_scores-current.csv.gz';
const RESPONSES: Record<string, string | Uint8Array> = {
  [KEV_URL]: JSON.stringify({ dateReleased: '2026-11-27T00:00:00.000Z', vulnerabilities: [{ cveID: 'CVE-2021-23337', vendorProject: 'lodash', product: 'lodash', dateAdded: '2025-01-01', knownRansomwareCampaignUse: 'Unknown' }] }),
  [EPSS_URL]: gzipSync('#model_version:v2026.06.15,score_date:2026-11-27T00:00:00Z\ncve,epss,percentile\nCVE-2021-23337,0.01234,0.85000\n'),
};
const recorded: HttpClient = {
  async request(req) {
    const body = RESPONSES[req.url];
    if (body === undefined) throw new Error(`unexpected request ${req.url}`);
    return { status: 200, headers: {}, body: typeof body === 'string' ? new TextEncoder().encode(body) : body };
  },
};

const lock = (deps: Record<string, string>) => JSON.stringify({
  name: 'demo', version: '1.0.0', lockfileVersion: 3, requires: true,
  packages: {
    '': { name: 'demo', version: '1.0.0', dependencies: deps },
    ...Object.fromEntries(Object.entries(deps).map(([n, v]) => [`node_modules/${n}`, { version: v, resolved: `https://registry.npmjs.org/${n}/-/${n}-${v}.tgz` }])),
  },
});

let root = '';
let repo = '';
let bundle = '';
let dbDir = '';
let inProcess: ScanResult;

/** Everything but wall-clock values. */
const comparable = (r: ScanResult) => JSON.stringify({ ...r, generatedAt: undefined, timingsMs: undefined });

beforeAll(async () => {
  root = await mkdtemp(join(tmpdir(), 'vc-cli-bundle-'));
  bundle = join(root, 'bin', 'cvecatcher.mjs');
  await run(process.execPath, [join(cliDir, 'build/bundle.mjs'), '--outfile', bundle], { cwd: cliDir });

  // A tiny repo: lodash in two lockfiles (one row in the report, both manifests), a malicious package, a clean one.
  repo = join(root, 'repo');
  await mkdir(join(repo, 'web'), { recursive: true });
  for (const [dir, deps] of [[repo, { lodash: '4.17.20', 'evil-pkg': '1.0.0', 'left-pad': '1.3.0' }], [join(repo, 'web'), { lodash: '4.17.20' }]] as const) {
    await writeFile(join(dir, 'package.json'), JSON.stringify({ name: 'demo', version: '1.0.0', dependencies: deps }));
    await writeFile(join(dir, 'package-lock.json'), lock(deps));
  }
  const git = (...args: string[]) => run('git', ['-c', 'user.name=t', '-c', 'user.email=t@example.invalid', '-c', 'commit.gpgsign=false', ...args], { cwd: repo });
  await git('init', '-q');
  await git('add', '.');
  await git('commit', '-q', '-m', 'fixture');

  // The OSV dump is "already downloaded" (mirror next to the db, as the CLI lays it out); KEV/EPSS are recorded.
  dbDir = join(root, 'cache', 'advisories');
  await mkdir(join(root, 'cache', 'osv-mirror', 'npm'), { recursive: true });
  await copyFile(new URL('./fixtures/osv-npm-all.zip', import.meta.url), join(root, 'cache', 'osv-mirror', 'npm', 'all.zip'));
  inProcess = await scan({
    path: repo, name: 'acme/demo', dbDir, internetFacing: false, environment: 'prod', checkFixes: false, refreshEnrichment: false,
    exclude: [], resolveTransitive: false, inventory: 'readers', log: () => {}, deps: { http: recorded },
  });
}, 180_000);

afterAll(async () => {
  if (root) await rm(root, { recursive: true, force: true });
});

const scanArgs = (out: string) => ['scan', repo, '--name', 'acme/demo', '--db', dbDir, '--inventory', 'readers', '--no-fixes', '--no-resolve-transitive', '--out', out];
const env = () => ({ ...process.env, CVECATCHER_RUNTIME_DIR: join(root, 'runtime') });

describe('bundle (dist/cvecatcher.mjs)', () => {
  it('the warmed fixture has findings (an empty comparison would prove nothing)', () => {
    expect(inProcess.findings.map((f) => `${f.advisoryId}|${f.asset.name}@${f.asset.version}|${f.asset.manifestPath}`)).toEqual([
      'MAL-2024-1|evil-pkg@1.0.0|package-lock.json',
      'CVE-2021-23337|lodash@4.17.20|package-lock.json',
      'CVE-2021-23337|lodash@4.17.20|web/package-lock.json',
    ]);
  });

  it('runs --help and --version with plain node from outside the workspace', async () => {
    const help = await run(process.execPath, [bundle, '--help'], { cwd: root, env: env() });
    expect(help.stderr).toContain('Usage: cvecatcher scan <path>');
    const version = await run(process.execPath, [bundle, '--version'], { cwd: root, env: env() });
    const pkg = JSON.parse(await readFile(join(cliDir, 'package.json'), 'utf8')) as { version: string };
    expect(version.stdout.trim()).toBe(pkg.version);
  });

  it('scans the fixture repo with the same JSON result as the tsx entry point, without the network', async () => {
    const tsxOut = join(root, 'tsx-report');
    const bundleOut = join(root, 'bundle-report');
    await run(process.execPath, ['--import', 'tsx', '--import', noNetwork, join(cliDir, 'src/main.ts'), ...scanArgs(tsxOut)], { cwd: cliDir, env: env() });
    // From a directory with no node_modules above it: the bundle must not resolve anything from the workspace.
    await run(process.execPath, ['--import', noNetwork, bundle, ...scanArgs(bundleOut)], { cwd: root, env: env() });
    const viaTsx = JSON.parse(await readFile(`${tsxOut}.json`, 'utf8')) as ScanResult;
    const viaBundle = JSON.parse(await readFile(`${bundleOut}.json`, 'utf8')) as ScanResult;
    expect(viaBundle.findings.length).toBe(3);
    expect(comparable(viaBundle)).toBe(comparable(viaTsx));
    expect(comparable(viaBundle)).toBe(comparable(inProcess));
    const md = await readFile(`${bundleOut}.md`, 'utf8');
    // Two lockfiles, one row.
    expect(md.split('\n').filter((l) => l.includes('lodash@4.17.20'))).toHaveLength(1);
    expect(md).toContain('package-lock.json<br>web/package-lock.json');
  }, 180_000);

  it('extracts its embedded runtime once (PGlite, migrations) and reuses it', async () => {
    const files = await readFile(join(root, 'runtime', '.complete'), 'utf8');
    expect(files).toMatch(/^\d+\.\d+\.\d+-[0-9a-f]{16}\n$/);
    expect((await readFile(join(root, 'runtime', '@electric-sql/pglite/dist/postgres.wasm'))).byteLength).toBeGreaterThan(1_000_000);
    expect((await readFile(join(root, 'runtime', 'packages/advisory-plane/migrations/advisory_plane_0100_advisories.sql'), 'utf8'))).toContain('CREATE');
  });
});
