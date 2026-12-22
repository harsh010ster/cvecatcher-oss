/**
 * Wave 6 C: reader-first inventory. A small repo with one lockfile per reader-first family, scanned with cdxgen off
 * (`inventory: 'readers'`): every package comes from our own readers, first-party and git packages are never matched,
 * and a manifest without a lockfile is a named gap instead of silently missing. Hermetic: no network, no cdxgen.
 */
import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { gzipSync } from 'node:zlib';
import { afterAll, describe, expect, it } from 'vitest';
import type { CommandRunner, HttpClient } from '@cvecatcher/contracts';
import { scan } from '../src/scan.js';

const KEV_URL = 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json';
const EPSS_URL = 'https://epss.empiricalsecurity.com/epss_scores-current.csv.gz';
const http: HttpClient = {
  async request(req) {
    if (req.url === KEV_URL) return { status: 200, headers: {}, body: new TextEncoder().encode(JSON.stringify({ dateReleased: '2026-11-28T00:00:00.000Z', vulnerabilities: [] })) };
    if (req.url === EPSS_URL) return { status: 200, headers: {}, body: gzipSync('#model_version:v2026.06.15,score_date:2026-11-28T00:00:00Z\ncve,epss,percentile\n') };
    return { status: 404, headers: {}, body: new Uint8Array() };
  },
};
const calls: string[] = [];
const runner: CommandRunner = {
  async run(cmd) {
    calls.push(cmd.bin);
    if (cmd.bin === 'git') return { exitCode: 0, stdout: 'abcdef1234567\n', stderr: '' };
    throw new Error(`unexpected command ${cmd.bin}`);
  },
};

const REPO: Record<string, string> = {
  'Cargo.lock': [
    'version = 3', '',
    '[[package]]', 'name = "app"', 'version = "0.1.0"', 'dependencies = ["memchr 2.7.4", "memchr 2.5.0", "x11-clipboard"]', '',
    '[[package]]', 'name = "memchr"', 'version = "2.5.0"', 'source = "registry+https://github.com/rust-lang/crates.io-index"', '',
    '[[package]]', 'name = "memchr"', 'version = "2.7.4"', 'source = "registry+https://github.com/rust-lang/crates.io-index"', '',
    '[[package]]', 'name = "x11-clipboard"', 'version = "0.9.3"', 'source = "git+https://github.com/quininer/x11-clipboard.git?rev=19ab216#19ab216"', '',
  ].join('\n'),
  'Cargo.toml': '[package]\nname = "app"\nversion = "0.1.0"\n\n[dependencies]\nmemchr = "2"\n',
  'ruby/Gemfile': "source 'https://rubygems.org'\ngem 'rack'\n",
  'ruby/Gemfile.lock': [
    'GEM', '  remote: https://rubygems.org/', '  specs:', '    rack (2.2.3)', '    rack-test (1.1.0)', '      rack (>= 1.0, < 3)', '',
    'PLATFORMS', '  ruby', '', 'DEPENDENCIES', '  rack', '  rack-test', '',
  ].join('\n'),
  'php/composer.json': JSON.stringify({ require: { php: '^8.1', 'guzzlehttp/guzzle': '^7.2', 'laravel/framework': '^10' } }),
  'php/composer.lock': JSON.stringify({
    packages: [
      { name: 'guzzlehttp/guzzle', version: '7.8.1', require: {} },
      { name: 'laravel/framework', version: 'v10.0.0', require: { 'guzzlehttp/guzzle': '^7.2' } },
    ],
    'packages-dev': [],
  }),
  'web/package.json': JSON.stringify({ name: 'web', dependencies: { lodash: '^4.17.0', shared: 'workspace:^' } }),
  'web/yarn.lock': [
    '# yarn lockfile v1', '',
    'lodash@^4.17.0:', '  version "4.17.20"', '  resolved "https://registry.yarnpkg.com/lodash/-/lodash-4.17.20.tgz#abc"', '',
    // yarn v1 does not know workspace:, so it installed the registry release.
    '"shared@workspace:^":', '  version "1.2.0"', '  resolved "https://registry.yarnpkg.com/shared/-/shared-1.2.0.tgz#def"', '',
  ].join('\n'),
  'tools/package.json': JSON.stringify({ name: 'tools', devDependencies: { eslint: '^9.0.0', prettier: '^3.0.0' } }),
};

const dirs: string[] = [];
afterAll(async () => { await Promise.all(dirs.map((d) => rm(d, { recursive: true, force: true }))); });

describe('reader-first inventory (Wave 6 C)', () => {
  it('builds the inventory from our own readers without running cdxgen', async () => {
    const root = await mkdtemp(join(tmpdir(), 'vc-readers-'));
    dirs.push(root);
    const checkout = join(root, 'repo');
    for (const [rel, content] of Object.entries(REPO)) {
      await mkdir(dirname(join(checkout, rel)), { recursive: true });
      await writeFile(join(checkout, rel), content);
    }
    const sbomOut = join(root, 'sbom.json');
    const r = await scan({
      path: checkout, name: 'readers', dbDir: join(root, 'db'), internetFacing: false, environment: 'prod', checkFixes: false,
      refreshEnrichment: false, exclude: [], resolveTransitive: false, log: () => {}, inventory: 'readers', sbomOut,
      deps: { http, runner, now: () => new Date('2026-11-29T12:00:00.000Z') },
    });
    expect(calls).not.toContain('cdxgen');
    const { readFile } = await import('node:fs/promises');
    const bom = JSON.parse(await readFile(sbomOut, 'utf8')) as { components: { purl: string }[] };
    expect(bom.components.map((c) => c.purl).sort()).toEqual([
      'pkg:cargo/memchr@2.5.0', 'pkg:cargo/memchr@2.7.4',
      'pkg:composer/guzzlehttp/guzzle@7.8.1', 'pkg:composer/laravel/framework@v10.0.0',
      'pkg:gem/rack-test@1.1.0', 'pkg:gem/rack@2.2.3',
      'pkg:npm/lodash@4.17.20', 'pkg:npm/shared@1.2.0',
    ]);
    expect(r.componentsByEcosystem).toEqual({ cargo: 2, composer: 2, npm: 2, rubygems: 2 });
    const gaps = r.coverageGaps.join('\n');
    expect(gaps).toContain('Cargo.lock: 1 crates from git have no crates.io release and were not checked (x11-clipboard)');
    expect(gaps).toContain('tools/package.json: no lockfile pins these npm dependencies, so they were not inventoried (2 entries)');
    // Manifests next to their lockfile are covered by it.
    expect(gaps).not.toMatch(/Cargo\.toml|Gemfile|composer\.json|web\/package\.json/);
  });
});
