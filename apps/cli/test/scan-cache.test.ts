/**
 * A warm scan (OSV dump indexed, advisories already imported and enriched) must report exactly what a cold
 * scan reports. Hermetic: cdxgen and git are scripted, unzip is real, every HTTP response is recorded.
 */
import { copyFile, mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { gzipSync } from 'node:zlib';
import { afterEach, describe, expect, it } from 'vitest';
import type { CommandRunner, HttpClient } from '@cvecatcher/contracts';
import { NodeCommandRunner } from '@cvecatcher/platform-core';
import { scan, type ScanOptions, type ScanResult } from '../src/scan.js';
import { CachingHttpClient, lookupFixes, withVersionCache } from '../src/fixes.js';

const KEV_URL = 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json';
const EPSS_URL = 'https://epss.empiricalsecurity.com/epss_scores-current.csv.gz';
const NPM = 'https://registry.npmjs.org';
const REV = '0123456789abcdef0123456789abcdef01234567';

/** Recorded responses; counts requests per URL. */
class FakeHttp implements HttpClient {
  readonly calls: string[] = [];
  async request(req: Parameters<HttpClient['request']>[0]) {
    this.calls.push(req.url);
    const body = RESPONSES[req.url];
    if (body === undefined) return { status: 404, headers: {}, body: new Uint8Array() };
    return { status: 200, headers: {}, body: typeof body === 'string' ? new TextEncoder().encode(body) : body };
  }
  count(prefix: string) {
    return this.calls.filter((u) => u.startsWith(prefix)).length;
  }
}

const RESPONSES: Record<string, string | Uint8Array> = {
  [KEV_URL]: JSON.stringify({
    dateReleased: '2026-11-27T00:00:00.000Z',
    vulnerabilities: [{ cveID: 'CVE-2021-23337', vendorProject: 'lodash', product: 'lodash', dateAdded: '2025-01-01', knownRansomwareCampaignUse: 'Unknown' }],
  }),
  [EPSS_URL]: gzipSync('#model_version:v2026.06.15,score_date:2026-11-27T00:00:00Z\ncve,epss,percentile\nCVE-2021-23337,0.01234,0.85000\n'),
  [`${NPM}/lodash`]: JSON.stringify({
    name: 'lodash',
    versions: { '4.17.20': {}, '4.17.21': {}, '4.17.22': {} },
    time: { '4.17.20': '2020-08-13T00:00:00Z', '4.17.21': '2021-02-20T00:00:00Z', '4.17.22': '2025-01-01T00:00:00Z' },
  }),
};

/** cdxgen writes this BOM; git rev-parse answers REV; unzip really runs. */
function fakeTools(checkout: string): CommandRunner & { unzips: string[][] } {
  const real = new NodeCommandRunner();
  const unzips: string[][] = [];
  const comp = (name: string, version: string, src: string, type = 'npm') => ({
    type: 'library', name, version, 'bom-ref': `pkg:${type}/${name}@${version}?src=${src}`, purl: `pkg:${type}/${name}@${version}`,
    properties: [{ name: 'SrcFile', value: join(checkout, src) }],
  });
  const bom = {
    bomFormat: 'CycloneDX', specVersion: '1.6', version: 1,
    metadata: { component: { type: 'application', name: 'demo', 'bom-ref': 'root' }, tools: { components: [{ name: 'cdxgen', version: '12.9.2' }] } },
    components: [
      comp('lodash', '4.17.20', 'package-lock.json'),
      comp('lodash', '4.17.20', 'web/package-lock.json'),
      comp('evil-pkg', '1.0.0', 'package-lock.json'),
      comp('left-pad', '1.3.0', 'package-lock.json'),
      comp('zlib', '1.2.13', 'native/conanfile.txt', 'conan'), // a purl type with no ecosystem (Swift is supported since Wave 5)
    ],
  };
  return {
    unzips,
    async run(cmd) {
      if (cmd.bin === 'git') return { exitCode: 0, stdout: `${REV}\n`, stderr: '' };
      if (cmd.bin === 'cdxgen') {
        const out = cmd.args[cmd.args.indexOf('--output') + 1]!;
        await writeFile(out, JSON.stringify(bom));
        return { exitCode: 0, stdout: '', stderr: '' };
      }
      if (cmd.bin === 'unzip') {
        unzips.push(cmd.args);
        return real.run(cmd);
      }
      throw new Error(`unexpected command ${cmd.bin}`);
    },
  };
}

const dirs: string[] = [];
afterEach(async () => {
  await Promise.all(dirs.splice(0).map((d) => rm(d, { recursive: true, force: true })));
});

async function workspace() {
  const root = await mkdtemp(join(tmpdir(), 'vc-cli-scan-'));
  dirs.push(root);
  const checkout = join(root, 'repo');
  await mkdir(checkout, { recursive: true });
  await writeFile(join(checkout, 'package.json'), JSON.stringify({ name: 'demo', version: '1.0.0' }));
  // The OSV dump is "already downloaded" (mirror next to the db, as the CLI lays it out).
  await mkdir(join(root, 'osv-mirror', 'npm'), { recursive: true });
  await copyFile(new URL('./fixtures/osv-npm-all.zip', import.meta.url), join(root, 'osv-mirror', 'npm', 'all.zip'));
  return { root, checkout, dbDir: join(root, 'advdb') };
}

function options(ws: { checkout: string; dbDir: string }, http: HttpClient, runner: CommandRunner): ScanOptions {
  return {
    path: ws.checkout, name: 'acme/demo', dbDir: ws.dbDir, internetFacing: true, environment: 'prod', checkFixes: true,
    refreshEnrichment: false, exclude: [], resolveTransitive: false, log: () => {},
    // The packages come only from the scripted cdxgen BOM (no lockfile on disk): this suite tests caching, not inventory.
    inventory: 'cdxgen',
    deps: { http, runner, now: () => new Date('2026-11-28T12:00:00.000Z'), cdxgenSandbox: false },
  };
}

/** Everything but wall-clock timings. */
const comparable = (r: ScanResult) => JSON.stringify({ ...r, timingsMs: undefined });

describe('scan: warm runs are fast paths of the cold run', () => {
  it('a cold and a warm scan produce byte-identical results; the warm one reads the index and skips KEV/EPSS', async () => {
    const ws = await workspace();
    const coldHttp = new FakeHttp();
    const coldTools = fakeTools(ws.checkout);
    const cold = await scan(options(ws, coldHttp, coldTools));

    expect(cold.findings.map((f) => `${f.advisoryId}|${f.asset.name}@${f.asset.version}|${f.asset.manifestPath}`)).toEqual([
      'MAL-2024-1|evil-pkg@1.0.0|package-lock.json',
      'CVE-2021-23337|lodash@4.17.20|package-lock.json',
      'CVE-2021-23337|lodash@4.17.20|web/package-lock.json',
    ]);
    const lodash = cold.findings.find((f) => f.asset.name === 'lodash')!;
    expect(lodash).toMatchObject({ kev: true, epss: 0.01234, fix: { targetVersion: '4.17.21', foundAt: '2026-11-28T12:00:00.000Z' } });
    expect(cold.coverageGaps).toEqual(['1 pkg:conan components (C/C++, Conan) were not checked: no advisory source for this package type yet']);
    expect(cold.unknownByPurlType).toEqual({ conan: 1 });
    // Two lodash findings, one registry request (memoised lookup + per-run registry cache).
    expect(coldHttp.count(`${NPM}/`)).toBe(1);
    expect(coldHttp.count(KEV_URL)).toBe(1);
    expect(coldTools.unzips).toHaveLength(1); // the whole dump, once; the index is built on the way
    expect(existsSync(join(ws.root, 'osv-mirror', 'npm', 'all.zip.index.json'))).toBe(true);

    const warmHttp = new FakeHttp();
    const warmTools = fakeTools(ws.checkout);
    const warm = await scan(options(ws, warmHttp, warmTools));
    expect(comparable(warm)).toBe(comparable(cold));
    expect(warmHttp.count(KEV_URL) + warmHttp.count(EPSS_URL)).toBe(0);
    expect(warmTools.unzips).toHaveLength(1);
    expect(warmTools.unzips[0]!.filter((a) => a.endsWith('.json')).sort()).toEqual(['GHSA-35jh-r3h4-6jhm.json', 'MAL-2024-1.json']);

    // --refresh still reloads KEV/EPSS, with the same result.
    const refreshHttp = new FakeHttp();
    const refreshed = await scan({ ...options(ws, refreshHttp, fakeTools(ws.checkout)), refreshEnrichment: true });
    expect(refreshHttp.count(KEV_URL)).toBe(1);
    expect(comparable(refreshed)).toBe(comparable(cold));
  }, 60_000);

  it('re-imports and re-enriches when the selection changes (state file lost = cold)', async () => {
    const ws = await workspace();
    await scan(options(ws, new FakeHttp(), fakeTools(ws.checkout)));
    const state = join(ws.dbDir, 'cvecatcher-import-state.json');
    expect(JSON.parse(await readFile(state, 'utf8')).osvDigests.npm).toMatch(/^[0-9a-f]{64}$/);
    await rm(state);
    const http = new FakeHttp();
    await scan(options(ws, http, fakeTools(ws.checkout)));
    expect(http.count(KEV_URL)).toBe(1);
  }, 60_000);
});

describe('fix lookups (134 s on excalidraw)', () => {
  it('CachingHttpClient: one request per GET URL, shared by concurrent callers; failures are not cached', async () => {
    let n = 0;
    let fail = true;
    const inner: HttpClient = {
      request: async (r) => {
        n++;
        if (r.url.endsWith('/flaky') && fail) { fail = false; throw new Error('reset'); }
        return { status: 200, headers: {}, body: new TextEncoder().encode(r.url) };
      },
    };
    const http = new CachingHttpClient(inner);
    const [a, b] = await Promise.all([http.request({ method: 'GET', url: 'u/1' }), http.request({ method: 'GET', url: 'u/1' })]);
    expect(a).toBe(b);
    expect(n).toBe(1);
    await http.request({ method: 'GET', url: 'u/1', headers: { authorization: 'x' } });
    await http.request({ method: 'POST', url: 'u/1' });
    await http.request({ method: 'POST', url: 'u/1' });
    expect(n).toBe(4);
    const small = new CachingHttpClient(inner, 3);
    await small.request({ method: 'GET', url: 'big/1' });
    await small.request({ method: 'GET', url: 'big/1' });
    expect(n).toBe(6); // bodies over the limit are not retained
    await expect(http.request({ method: 'GET', url: 'u/flaky' })).rejects.toThrow('reset');
    await expect(http.request({ method: 'GET', url: 'u/flaky' })).resolves.toMatchObject({ status: 200 });
  });

  it('memoises per (package, version, advisory), parses versions once per package, keeps match order', async () => {
    const { NpmAdapter } = await import('@cvecatcher/ecosystems');
    const { createSchemeRegistry } = await import('@cvecatcher/matching');
    const http = new FakeHttp();
    const adapter = withVersionCache(new NpmAdapter(http, createSchemeRegistry().get('npm')));
    const adv = (id: string, fixed: string) => ({
      id, aliases: [], summary: id, details: '', published: '2020-01-01T00:00:00Z', modified: '2020-01-01T00:00:00Z', sources: ['osv' as const],
      cvss: [], references: [], affected: [{ ecosystem: 'npm' as const, packageName: 'lodash', ranges: [{ type: 'SEMVER' as const, events: [{ introduced: '0' }, { fixed }] }] }],
    });
    const advisories = new Map([['A-1', adv('A-1', '4.17.21')], ['A-2', adv('A-2', '4.17.22')]]);
    const asset = (id: string) => ({ id, tenantId: 't', kind: 'package' as const, ecosystem: 'npm' as const, name: 'lodash', version: '4.17.20', location: { targetId: 'x', direct: true } });
    const m = (assetId: string, advisoryId: string) => ({ tenantId: 't', advisoryId, asset: asset(assetId), matchedBy: 'purl' as const, affectedIndex: 0 });
    const fixes = await lookupFixes({
      matches: [m('a', 'A-1'), m('b', 'A-1'), m('a', 'A-2')], advisories, adapters: { npm: adapter }, now: '2026-11-28T00:00:00.000Z', log: () => {},
    });
    expect(fixes.map((f) => [f?.targetVersion, f?.remainingAdvisories])).toEqual([['4.17.22', []], ['4.17.22', []], ['4.17.22', []]]);
    // No CachingHttpClient here: one request means withVersionCache served both advisories' lookups.
    expect(http.count(`${NPM}/lodash`)).toBe(1);
  });
});
