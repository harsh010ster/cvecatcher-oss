/**
 * Golden corpus (Wave 6 E): real dogfood repos, replayed hermetically on every CI run.
 *
 * Each case under test/golden/<name>/ holds only what the scan reads: the repo's manifests and lockfiles (repo/), the
 * raw cdxgen output recorded once (cdxgen.json, so cdxgen never runs here), the OSV records for exactly those packages
 * (osv/<Ecosystem>.zip, in the dump layout) and the expected result (expected.json). No network: KEV/EPSS are fixed
 * empty catalogs and fix lookups are off. Any change in findings, coverage or gaps fails with a readable diff;
 * an intended improvement updates the snapshot in the same PR: GOLDEN_UPDATE=1 npx vitest run test/golden.test.ts
 * How to add a case: test/golden/build.mts (header).
 */
import { cp, mkdir, mkdtemp, readFile, readdir, rm, writeFile } from 'node:fs/promises';
import { existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { gunzipSync, gzipSync } from 'node:zlib';
import { afterAll, describe, expect, it } from 'vitest';
import type { CommandRunner, HttpClient } from '@cvecatcher/contracts';
import { FetchHttpClient, NodeCommandRunner } from '@cvecatcher/platform-core';
import { scan, type ScanResult } from '../src/scan.js';

const GOLDEN = new URL('./golden/', import.meta.url).pathname;
const UPDATE = process.env['GOLDEN_UPDATE'] === '1';
/**
 * Wave 6 C shadow run: GOLDEN_INVENTORY=readers|cdxgen replays the case in that inventory mode and writes
 * expected.<mode>.json next to the snapshot instead of comparing (diff it against expected.json; never committed).
 */
const SHADOW = process.env['GOLDEN_INVENTORY'] === 'readers' || process.env['GOLDEN_INVENTORY'] === 'cdxgen' ? process.env['GOLDEN_INVENTORY'] : undefined;
const KEV_URL = 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json';
const EPSS_URL = 'https://epss.empiricalsecurity.com/epss_scores-current.csv.gz';

/**
 * Per-case options (`case.json`, optional): fix lookups and static JVM resolution need registry responses, which are
 * replayed from `http.json` (RecordedHttpClient format: { "GET <url>": { status, body, headers } }).
 */
interface CaseOptions { checkFixes?: boolean; resolveTransitive?: boolean; exclude?: string[] }
type Recordings = Record<string, { status?: number; body: string; headers?: Record<string, string> }>;
/** GOLDEN_RECORD=1 (network, by hand): unrecorded requests go to the network and are written to the case's http.json. */
const RECORD = process.env['GOLDEN_RECORD'] === '1';

/**
 * Fixed, empty enrichment catalogs; the case's recorded responses; everything else is "not found" (the OSV dumps come
 * from the mirror). In record mode, misses are fetched for real and kept.
 */
function caseHttp(recordings: Recordings, recorded: Recordings | undefined): HttpClient {
  const live = RECORD ? new FetchHttpClient() : undefined;
  return {
    async request(req) {
      if (req.url === KEV_URL) return { status: 200, headers: {}, body: new TextEncoder().encode(JSON.stringify({ dateReleased: '2026-11-28T00:00:00.000Z', vulnerabilities: [] })) };
      if (req.url === EPSS_URL) return { status: 200, headers: {}, body: gzipSync('#model_version:v2026.06.15,score_date:2026-11-28T00:00:00Z\ncve,epss,percentile\n') };
      const key = `${req.method} ${req.url}`;
      const r = recordings[key];
      if (r) return { status: r.status ?? 200, headers: r.headers ?? {}, body: new TextEncoder().encode(r.body) };
      if (live && recorded && !req.url.includes('osv-vulnerabilities.storage.googleapis.com')) {
        const res = await live.request(req);
        const body = new TextDecoder().decode(res.body);
        recorded[key] = { status: res.status, body, ...(res.headers['content-type'] ? { headers: { 'content-type': res.headers['content-type'] } } : {}) };
        return res;
      }
      return { status: 404, headers: {}, body: new Uint8Array() };
    },
  };
}

function replayTools(caseDir: string, checkout: string, sha: string): CommandRunner {
  const real = new NodeCommandRunner();
  return {
    async run(cmd) {
      if (cmd.bin === 'git') return { exitCode: 0, stdout: `${sha}\n`, stderr: '' };
      if (cmd.bin === 'cdxgen') {
        const bom = (await readFile(join(caseDir, 'cdxgen.json'), 'utf8')).replaceAll('__GOLDEN_REPO__', checkout);
        await writeFile(cmd.args[cmd.args.indexOf('--output') + 1]!, bom);
        return { exitCode: 0, stdout: '', stderr: '' };
      }
      if (cmd.bin === 'unzip') return real.run(cmd);
      throw new Error(`golden replay: unexpected command ${cmd.bin}`);
    },
  };
}

/** What the snapshot pins: findings as rows, inventory counts, coverage and gaps. No timings, no timestamps. */
function snapshot(r: ScanResult, fixesOn = false) {
  const rows = r.findings
    .map((f) => `${f.asset.manifestPath ?? ''} | ${f.asset.ecosystem ?? ''} | ${f.asset.name}@${f.asset.version} | ${f.advisoryId} | ${f.priority.tier}${f.asset.direct ? '' : ' transitive'}${f.priority.factors.devOnly ? ' dev' : ''}`)
    .sort();
  return {
    components: r.components, componentsByEcosystem: r.componentsByEcosystem, coverage: r.coverage, coverageGaps: r.coverageGaps,
    findings: rows.length, rows,
    // Only with fix lookups on (case.json checkFixes): the chosen upgrade per finding, pinned like the findings.
    ...(r.findings.some((f) => f.fix) || fixesOn ? {
      fixes: r.findings
        .map((f) => `${f.asset.manifestPath ?? ''} | ${f.asset.name}@${f.asset.version} | ${f.advisoryId} -> ${f.fix
          ? `${f.fix.targetVersion} (${f.fix.bump}${f.fix.withinConstraint ? '' : ', edits constraint'}${f.fix.parent ? `; via ${f.fix.parent.name} ${f.fix.parent.currentVersion} -> ${f.fix.parent.targetVersion}` : ''}${f.fix.remainingAdvisories.length ? `; still ${f.fix.remainingAdvisories.join(',')}` : ''})`
          : f.fixStatus === 'not-released' ? 'no fix released' : 'none'}`)
        .sort(),
    } : {}),
  };
}

const dirs: string[] = [];
afterAll(async () => { await Promise.all(dirs.map((d) => rm(d, { recursive: true, force: true }))); });

const cases = existsSync(GOLDEN) ? (await readdir(GOLDEN, { withFileTypes: true })).filter((d) => d.isDirectory()).map((d) => d.name).sort() : [];

describe('golden corpus: real repos replayed hermetically', () => {
  it('has cases', () => expect(cases.length).toBeGreaterThan(0));
  for (const name of cases) {
    it(name, async () => {
      const caseDir = join(GOLDEN, name);
      const sha = (await readFile(join(caseDir, 'SOURCE'), 'utf8')).trim().split(/\s+/)[1]!;
      const root = await mkdtemp(join(tmpdir(), `vc-golden-${name}-`));
      dirs.push(root);
      const checkout = join(root, 'repo');
      await cp(join(caseDir, 'repo'), checkout, { recursive: true });
      for (const z of existsSync(join(caseDir, 'osv')) ? await readdir(join(caseDir, 'osv')) : []) {
        const eco = z.replace(/\.zip$/, '');
        await mkdir(join(root, 'osv-mirror', eco), { recursive: true });
        await cp(join(caseDir, 'osv', z), join(root, 'osv-mirror', eco, 'all.zip'));
      }
      const opts: CaseOptions = existsSync(join(caseDir, 'case.json')) ? JSON.parse(await readFile(join(caseDir, 'case.json'), 'utf8')) : {};
      // Large recordings are stored gzipped (http.json.gz); either form is read, and record mode keeps the form found.
      const gz = existsSync(join(caseDir, 'http.json.gz'));
      const httpPath = join(caseDir, gz ? 'http.json.gz' : 'http.json');
      const recordings: Recordings = existsSync(httpPath)
        ? JSON.parse(gz ? gunzipSync(await readFile(httpPath)).toString('utf8') : await readFile(httpPath, 'utf8'))
        : {};
      const recorded: Recordings | undefined = RECORD ? {} : undefined;
      const r = await scan({
        path: checkout, name: `golden/${name}`, dbDir: join(root, 'advdb'), internetFacing: false, environment: 'prod', checkFixes: opts.checkFixes ?? false,
        refreshEnrichment: false, exclude: opts.exclude ?? [], resolveTransitive: opts.resolveTransitive ?? false, log: () => {}, ...(SHADOW ? { inventory: SHADOW } : {}),
        // One fix lookup at a time: the recorded responses are replayed in a deterministic order.
        deps: { http: caseHttp(recordings, recorded), runner: replayTools(caseDir, checkout, sha), now: () => new Date('2026-11-28T12:00:00.000Z'), cdxgenSandbox: false, fixConcurrency: 1 },
      });
      if (recorded && Object.keys(recorded).length) {
        const all = { ...recordings, ...recorded };
        const text = `${JSON.stringify(Object.fromEntries(Object.keys(all).sort().map((k) => [k, all[k]])), null, 1)}\n`;
        await writeFile(httpPath, gz ? gzipSync(text, { level: 9 }) : text);
      }
      const got = snapshot(r, opts.checkFixes === true);
      if (SHADOW) {
        await writeFile(join(caseDir, `expected.${SHADOW}.json`), `${JSON.stringify(got, null, 2)}\n`);
        return;
      }
      const expectedPath = join(caseDir, 'expected.json');
      if (UPDATE || !existsSync(expectedPath)) {
        if (!UPDATE) throw new Error(`${name}: no expected.json; run with GOLDEN_UPDATE=1 and review the diff`);
        await writeFile(expectedPath, `${JSON.stringify(got, null, 2)}\n`);
        return;
      }
      expect(got).toEqual(JSON.parse(await readFile(expectedPath, 'utf8')));
    }, 300_000);
  }
});
