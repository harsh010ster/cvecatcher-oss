/**
 * The CLI scan survives what used to abort it, and says so. Hermetic: fake HttpClient and clock, scripted
 * cdxgen and git, real unzip.
 *   - KEV down -> the scan completes with a named gap; the next run loads it.
 *   - one OSV ecosystem dump 500 -> the others are still matched, the gap names the dump and the error.
 *   - a cached dump past the maximum age is revalidated (304) or replaced (200); a failed refresh keeps it, stale.
 *   - --offline never fetches and reports ages; missing cdxgen (reader-first) -> readers proceed + a gap.
 *   - advisoryData is sorted and deterministic for a fixed clock.
 */
import { copyFile, mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { gzipSync } from 'node:zlib';
import { afterEach, describe, expect, it } from 'vitest';
import type { CommandRunner, HttpClient } from '@cvecatcher/contracts';
import { CDXGEN_MISSING_GAP } from '@cvecatcher/inventory';
import { NodeCommandRunner } from '@cvecatcher/platform-core';
import { EXIT_TOOL_MISSING, cliExitCode, scan, type ScanOptions } from '../src/scan.js';
import { SyftNotInstalledError, scanImage } from '../src/image.js';

const KEV_URL = 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json';
const EPSS_URL = 'https://epss.empiricalsecurity.com/epss_scores-current.csv.gz';
const OSV = 'https://osv-vulnerabilities.storage.googleapis.com';
const REV = '0123456789abcdef0123456789abcdef01234567';
const NOW = new Date('2026-11-29T12:00:00.000Z');
const H = 3_600_000;
const NPM_ZIP = new URL('./fixtures/osv-npm-all.zip', import.meta.url);

type Answer = { status: number; body?: string | Uint8Array; headers?: Record<string, string> };
const KEV_OK: Answer = { status: 200, body: JSON.stringify({ dateReleased: '2026-11-27T00:00:00.000Z', vulnerabilities: [{ cveID: 'CVE-2021-23337', vendorProject: 'lodash', product: 'lodash', dateAdded: '2025-01-01', knownRansomwareCampaignUse: 'Unknown' }] }) };
const EPSS_OK: Answer = { status: 200, body: gzipSync('#model_version:v2026.06.15,score_date:2026-11-27T00:00:00Z\ncve,epss,percentile\nCVE-2021-23337,0.01234,0.85000\n') };

/** Answers by exact URL (404 otherwise); records every request with its conditional headers. */
class FakeHttp implements HttpClient {
  readonly calls: { url: string; headers?: Record<string, string> }[] = [];
  constructor(readonly answers: Record<string, Answer>) {}
  async request(req: Parameters<HttpClient['request']>[0]) {
    this.calls.push({ url: req.url, ...(req.headers ? { headers: req.headers } : {}) });
    const a = this.answers[req.url] ?? { status: 404 };
    const body = a.body === undefined ? new Uint8Array() : typeof a.body === 'string' ? new TextEncoder().encode(a.body) : a.body;
    return { status: a.status, headers: a.headers ?? {}, body };
  }
  urls(prefix: string) { return this.calls.filter((c) => c.url.startsWith(prefix)); }
}

/** cdxgen writes a BOM with an npm and a Cargo package; git answers REV; unzip really runs. */
function tools(checkout: string): CommandRunner {
  const real = new NodeCommandRunner();
  const comp = (type: string, name: string, version: string, src: string) => ({
    type: 'library', name, version, 'bom-ref': `pkg:${type}/${name}@${version}`, purl: `pkg:${type}/${name}@${version}`, properties: [{ name: 'SrcFile', value: join(checkout, src) }],
  });
  const bom = {
    bomFormat: 'CycloneDX', specVersion: '1.6', version: 1,
    metadata: { component: { type: 'application', name: 'demo', 'bom-ref': 'root' }, tools: { components: [{ name: 'cdxgen', version: '12.9.2' }] } },
    components: [comp('npm', 'lodash', '4.17.20', 'package-lock.json'), comp('cargo', 'smallvec', '1.6.0', 'Cargo.lock')],
  };
  return {
    async run(cmd) {
      if (cmd.bin === 'git') return { exitCode: 0, stdout: `${REV}\n`, stderr: '' };
      if (cmd.bin === 'cdxgen') {
        await writeFile(cmd.args[cmd.args.indexOf('--output') + 1]!, JSON.stringify(bom));
        return { exitCode: 0, stdout: '', stderr: '' };
      }
      if (cmd.bin === 'unzip') return real.run(cmd);
      throw new Error(`unexpected command ${cmd.bin}`);
    },
  };
}

const dirs: string[] = [];
afterEach(async () => { await Promise.all(dirs.splice(0).map((d) => rm(d, { recursive: true, force: true }))); });

/** Checkout + db; the npm dump cached `ageMs` before NOW (meta as the importer writes it), crates.io not cached. */
async function workspace(ageMs = 1 * H, meta: Record<string, string> = {}) {
  const root = await mkdtemp(join(tmpdir(), 'vc-wp85-'));
  dirs.push(root);
  const checkout = join(root, 'repo');
  await mkdir(checkout, { recursive: true });
  await writeFile(join(checkout, 'package.json'), JSON.stringify({ name: 'demo', version: '1.0.0' }));
  const npmDir = join(root, 'osv-mirror', 'npm');
  await mkdir(npmDir, { recursive: true });
  await copyFile(NPM_ZIP, join(npmDir, 'all.zip'));
  await writeFile(join(npmDir, 'all.zip.meta.json'), JSON.stringify({ fetchedAt: new Date(NOW.getTime() - ageMs).toISOString(), ...meta }));
  return { root, checkout, dbDir: join(root, 'advdb'), npmZip: join(npmDir, 'all.zip') };
}

function options(ws: { checkout: string; dbDir: string }, http: HttpClient, over: Partial<ScanOptions> = {}, now = NOW): ScanOptions {
  return {
    path: ws.checkout, name: 'acme/demo', dbDir: ws.dbDir, internetFacing: true, environment: 'prod', checkFixes: false,
    refreshEnrichment: false, exclude: [], resolveTransitive: false, log: () => {}, inventory: 'cdxgen',
    deps: { http, runner: tools(ws.checkout), now: () => now, cdxgenSandbox: false },
    ...over,
  };
}

const CRATES_EMPTY: Answer = { status: 200, body: new Uint8Array(await readFile(NPM_ZIP)), headers: { etag: '"c1"' } };
const healthy = (extra: Record<string, Answer> = {}) => new FakeHttp({ [KEV_URL]: KEV_OK, [EPSS_URL]: EPSS_OK, [`${OSV}/crates.io/all.zip`]: CRATES_EMPTY, ...extra });
const lodash = (r: { findings: { asset: { name: string }; advisoryId: string; kev: boolean }[] }) => r.findings.filter((f) => f.asset.name === 'lodash').map((f) => `${f.advisoryId}${f.kev ? ' kev' : ''}`);

// Each test runs whole scans (real unzip of advisory dumps): about 3 s alone, but over the 30 s default under the full
// parallel run (Wave 16 verify: "KEV down" timed out at 30 s, passed in 3.1 s alone). Lesson 7: a budget, not a race.
describe('scan reliability', { timeout: 120_000 }, () => {
  it('KEV down: the scan completes with a named gap; the next run loads it', async () => {
    const ws = await workspace();
    const down = healthy({ [KEV_URL]: { status: 503 } });
    const r1 = await scan(options(ws, down));
    expect(lodash(r1)).toEqual(['CVE-2021-23337']);
    const gap = 'CISA KEV could not be loaded (HTTP 503): known-exploited flags are missing';
    expect(r1.coverageGaps).toContain(gap);
    expect(r1.gaps).toContainEqual({ kind: 'advisory-source-unavailable', count: 1, detail: gap });
    expect(r1.advisoryData?.find((d) => d.source === 'kev')).toEqual({ source: 'kev', fetchedAt: null, ageHours: null, stale: true });
    expect(r1.advisoryData?.find((d) => d.source === 'epss')).toEqual({ source: 'epss', fetchedAt: NOW.toISOString(), ageHours: 0, stale: false });

    const r2 = await scan(options(ws, healthy()));
    expect(lodash(r2)).toEqual(['CVE-2021-23337 kev']);
    expect(r2.coverageGaps.filter((g) => g.includes('KEV'))).toEqual([]);
  });

  it('EPSS throwing (network) is a gap too; KEV still applies', async () => {
    const ws = await workspace();
    const http = healthy();
    const throwing: HttpClient = { request: async (req) => { if (req.url === EPSS_URL) throw Object.assign(new TypeError('fetch failed'), { cause: { code: 'ECONNRESET' } }); return http.request(req); } };
    const r = await scan(options(ws, throwing));
    expect(lodash(r)).toEqual(['CVE-2021-23337 kev']);
    expect(r.coverageGaps).toContain('FIRST EPSS could not be loaded (ECONNRESET): exploit probability scores are missing');
  });

  it('one OSV ecosystem dump 500: the other ecosystems are still matched, the gap names the dump and the error', async () => {
    const ws = await workspace();
    const r = await scan(options(ws, healthy({ [`${OSV}/crates.io/all.zip`]: { status: 500 } })));
    expect(lodash(r)).toEqual(['CVE-2021-23337 kev']);
    const gap = r.gaps.find((g) => g.ecosystem === 'cargo');
    expect(gap).toMatchObject({ kind: 'advisory-source-unavailable', count: 1 });
    expect(gap?.detail).toContain('the OSV crates.io advisory dump could not be read');
    expect(gap?.detail).toContain('HTTP 500');
    expect(r.advisoryData?.find((d) => d.source === 'osv:crates.io')).toEqual({ source: 'osv:crates.io', fetchedAt: null, ageHours: null, stale: true });
  });

  it('a stale cached dump is revalidated with a conditional GET: 304 keeps it, fetchedAt is renewed', async () => {
    const ws = await workspace(30 * H, { etag: '"n1"' });
    const before = await readFile(ws.npmZip);
    const http = healthy({ [`${OSV}/npm/all.zip`]: { status: 304 } });
    const r = await scan(options(ws, http));
    expect(http.urls(`${OSV}/npm/`)).toEqual([{ url: `${OSV}/npm/all.zip`, headers: { 'if-none-match': '"n1"' } }]);
    expect(Buffer.compare(await readFile(ws.npmZip), before)).toBe(0);
    expect(lodash(r)).toEqual(['CVE-2021-23337 kev']);
    expect(r.advisoryData?.find((d) => d.source === 'osv:npm')).toEqual({ source: 'osv:npm', fetchedAt: NOW.toISOString(), ageHours: 0, stale: false });
    expect(r.coverageGaps.filter((g) => g.includes('stale'))).toEqual([]);
  });

  it('a stale cached dump is replaced by a 200', async () => {
    const ws = await workspace(30 * H, { etag: '"n1"' });
    const http = healthy({ [`${OSV}/npm/all.zip`]: { status: 200, body: new Uint8Array(await readFile(NPM_ZIP)), headers: { etag: '"n2"' } } });
    const r = await scan(options(ws, http));
    expect(http.urls(`${OSV}/npm/`)).toHaveLength(1);
    expect(JSON.parse(await readFile(`${ws.npmZip}.meta.json`, 'utf8'))).toEqual({ fetchedAt: NOW.toISOString(), etag: '"n2"' });
    expect(r.advisoryData?.find((d) => d.source === 'osv:npm')?.stale).toBe(false);
  });

  it('a failed refresh keeps the old dump (findings unchanged) and warns that it is stale', async () => {
    const ws = await workspace(30 * H, { etag: '"n1"' });
    const r = await scan(options(ws, healthy({ [`${OSV}/npm/all.zip`]: { status: 503 } })));
    expect(lodash(r)).toEqual(['CVE-2021-23337 kev']);
    expect(r.advisoryData?.find((d) => d.source === 'osv:npm')).toEqual({ source: 'osv:npm', fetchedAt: new Date(NOW.getTime() - 30 * H).toISOString(), ageHours: 30, stale: true });
    const stale = r.gaps.find((g) => g.ecosystem === 'npm');
    expect(stale?.detail).toBe('1 npm components were checked against stale OSV npm advisory data, 30 h old (maximum 24 h; refresh failed: HTTP 503): advisories published since are missing');
    expect(r.coverageGaps).toContain(stale?.detail);
  });

  it('--max-advisory-age: a larger maximum keeps a 30 h dump without any request', async () => {
    const ws = await workspace(30 * H);
    const http = healthy();
    const r = await scan(options(ws, http, { maxAdvisoryAgeHours: 48 }));
    expect(http.urls(`${OSV}/npm/`)).toEqual([]);
    expect(r.advisoryData?.find((d) => d.source === 'osv:npm')).toMatchObject({ ageHours: 30, stale: false });
  });

  it('--refresh revalidates a young dump too', async () => {
    const ws = await workspace(1 * H, { etag: '"n1"' });
    const http = healthy({ [`${OSV}/npm/all.zip`]: { status: 304 } });
    await scan(options(ws, http, { refreshEnrichment: true }));
    expect(http.urls(`${OSV}/npm/`)).toHaveLength(1);
  });

  it('--offline: no request at all; cached data is used with its age; what is not cached is a named gap', async () => {
    const ws = await workspace(50 * H);
    // Load KEV/EPSS once while online (crates.io too), then go offline two days later.
    await scan(options(ws, healthy(), { maxAdvisoryAgeHours: 1000 }));
    const http = healthy();
    const logs: string[] = [];
    const later = new Date(NOW.getTime() + 2 * 24 * H);
    const r = await scan(options(ws, http, { offline: true, log: (m) => logs.push(m) }, later));
    expect(http.calls).toEqual([]);
    expect(lodash(r)).toEqual(['CVE-2021-23337 kev']);
    expect(r.advisoryData).toEqual([
      { source: 'epss', fetchedAt: NOW.toISOString(), ageHours: 48, stale: true },
      { source: 'kev', fetchedAt: NOW.toISOString(), ageHours: 48, stale: true },
      { source: 'osv:crates.io', fetchedAt: NOW.toISOString(), ageHours: 48, stale: true },
      { source: 'osv:npm', fetchedAt: new Date(NOW.getTime() - 50 * H).toISOString(), ageHours: 98, stale: true },
    ]);
    expect(logs).toContain('  offline: OSV npm advisory data is 98 h old');
    expect(r.coverageGaps).toContain('CISA KEV data is 48 h old (offline, not refreshed): known-exploited flags may be out of date');
    expect(r.coverageGaps.some((g) => g.includes('stale OSV npm advisory data, 98 h old (maximum 24 h; offline, not refreshed)'))).toBe(true);

    // Offline on an empty database: nothing is fetched, everything is named.
    const ws2 = await workspace(1 * H);
    const http2 = healthy();
    const r2 = await scan(options(ws2, http2, { offline: true }));
    expect(http2.calls).toEqual([]);
    expect(r2.coverageGaps).toContain('CISA KEV was never loaded (offline): known-exploited flags are missing');
    expect(r2.gaps.find((g) => g.ecosystem === 'cargo')?.detail).toContain('not cached and offline mode never downloads');
  });

  it('advisoryData is sorted and identical for identical runs with a fixed clock', async () => {
    const ws = await workspace();
    const a = await scan(options(ws, healthy()));
    const b = await scan(options(ws, healthy()));
    expect(a.advisoryData?.map((d) => d.source)).toEqual(['epss', 'kev', 'osv:crates.io', 'osv:npm']);
    expect(b.advisoryData).toEqual(a.advisoryData);
  });

  it('missing cdxgen in the default reader-first mode: lockfile readers proceed, one gap says how to install it', async () => {
    const ws = await workspace();
    await writeFile(join(ws.checkout, 'package-lock.json'), JSON.stringify({
      name: 'demo', version: '1.0.0', lockfileVersion: 3,
      packages: { '': { name: 'demo', version: '1.0.0', dependencies: { lodash: '4.17.20' } }, 'node_modules/lodash': { version: '4.17.20' } },
    }));
    const calls: string[] = [];
    const runner: CommandRunner = {
      async run(cmd) {
        calls.push(cmd.bin);
        if (cmd.bin === 'git') return { exitCode: 0, stdout: `${REV}\n`, stderr: '' };
        if (cmd.bin === 'unzip') return new NodeCommandRunner().run(cmd);
        throw new Error(`unexpected command ${cmd.bin}`);
      },
    };
    // The CLI default: reader-first, cdxgen sandboxed (so its absence is found on PATH before anything runs).
    const r = await scan(options(ws, healthy(), { inventory: undefined, deps: { http: healthy(), runner, now: () => NOW, cdxgenBin: 'cdxgen-not-installed-wp85' } }));
    expect(calls).not.toContain('cdxgen-not-installed-wp85');
    expect(lodash(r)).toEqual(['CVE-2021-23337 kev']);
    expect(r.coverageGaps).toContain(CDXGEN_MISSING_GAP);
    expect(r.gaps).toContainEqual(expect.objectContaining({ kind: 'not-inventoried', count: 1, detail: CDXGEN_MISSING_GAP }));
  });

  it('--inventory cdxgen without cdxgen: a clear error with exit code 3', async () => {
    const ws = await workspace();
    const err = await scan(options(ws, healthy(), { deps: { http: healthy(), runner: tools(ws.checkout), now: () => NOW, cdxgenBin: 'cdxgen-not-installed-wp85' } })).catch((e: unknown) => e);
    expect((err as Error).message).toContain('npm install -g @cyclonedx/cdxgen@');
    expect(cliExitCode(err)).toBe(EXIT_TOOL_MISSING);
    expect(cliExitCode(new Error('boom'))).toBe(1);
  });

  it('scan --image without syft: a clear error with the install command and exit code 3, before anything is pulled', async () => {
    const ws = await workspace();
    const calls: string[] = [];
    const err = await scanImage({
      image: 'nginx:1.25.3', dbDir: ws.dbDir, internetFacing: false, environment: 'prod', checkFixes: false, refreshEnrichment: false, log: () => {},
      deps: { http: healthy(), runner: { run: async (cmd) => { calls.push(cmd.bin); return { exitCode: 1, stdout: '', stderr: '' }; } }, path: join(ws.root, 'empty-path') },
    }).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(SyftNotInstalledError);
    expect((err as Error).message).toMatch(/syft is required for scan --image .* install syft \d/);
    expect(cliExitCode(err)).toBe(EXIT_TOOL_MISSING);
    expect(calls).toEqual([]);
  });
});
