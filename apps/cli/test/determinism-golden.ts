/**
 * WP-66 shared golden-corpus replay (no tests here). Used by test/determinism.test.ts (CLI determinism) and by the
 * worker parity test (apps/worker/test/golden-parity.test.ts), so the CLI and the worker read exactly the same case:
 * the same checkout, OSV mirror, recorded cdxgen output, fixed empty KEV/EPSS catalogs and clock.
 *
 * Mirrors test/golden.test.ts (which keeps its own copy: that file is not WP-66's to change). Hermetic: no network,
 * no Docker; the only real process is `unzip` for the OSV dumps.
 */
import { cp, mkdir, mkdtemp, readFile, readdir, rm, stat, writeFile } from 'node:fs/promises';
import { existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { gzipSync } from 'node:zlib';
import type { CommandRunner, HttpClient } from '@cvecatcher/contracts';
import { NodeCommandRunner } from '@cvecatcher/platform-core';
import { scan, type ScanOptions, type ScanResult } from '../src/scan.js';

export const GOLDEN_DIR = new URL('./golden/', import.meta.url).pathname;
export const KEV_URL = 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json';
export const EPSS_URL = 'https://epss.empiricalsecurity.com/epss_scores-current.csv.gz';
/** The golden harness's fixed clock. */
export const GOLDEN_NOW = '2026-11-28T12:00:00.000Z';

export interface GoldenCaseOptions { checkFixes?: boolean; resolveTransitive?: boolean; exclude?: string[] }
export type Recordings = Record<string, { status?: number; body: string; headers?: Record<string, string> }>;

export interface PreparedCase {
  name: string;
  caseDir: string;
  /** Temp root: checkout (repo/), OSV mirror (osv-mirror/<Ecosystem>/all.zip), databases. */
  root: string;
  checkout: string;
  /** OSV ecosystem names of the case's dumps (e.g. ["RubyGems", "npm"]). */
  osvEcosystems: string[];
  sha: string;
  opts: GoldenCaseOptions;
  recordings: Recordings;
}

/**
 * Cases the parity and determinism suites run on every PR: the lightest per kind (Cargo, Go, PyPI lock + requirements),
 * keep CI fast (each case is scanned several times). VC_GOLDEN_ALL=1 (weekly CI) runs every golden case.
 */
export const PR_GOLDEN_CASES: readonly string[] = ['alacritty', 'containerd', 'pipenv', 'superset'];

export async function goldenCases(): Promise<string[]> {
  if (!existsSync(GOLDEN_DIR)) return [];
  const all = (await readdir(GOLDEN_DIR, { withFileTypes: true })).filter((d) => d.isDirectory()).map((d) => d.name).sort();
  return process.env['VC_GOLDEN_ALL'] === '1' ? all : all.filter((c) => PR_GOLDEN_CASES.includes(c));
}

/** Every file under `dir`, relative, sorted (byte order). */
export async function listFiles(dir: string, prefix = ''): Promise<string[]> {
  const out: string[] = [];
  for (const e of await readdir(join(dir, prefix), { withFileTypes: true })) {
    const rel = prefix ? `${prefix}/${e.name}` : e.name;
    if (e.isDirectory()) out.push(...(await listFiles(dir, rel)));
    else out.push(rel);
  }
  return out.sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
}

/**
 * Copies `from` to `to` creating files (and their directories) in reverse byte order of their paths, so directory
 * listings that follow creation order (tmpfs lists newest first) come back in the opposite order of a plain `cp`.
 */
export async function copyReversed(from: string, to: string): Promise<void> {
  const files = (await listFiles(from)).reverse();
  for (const rel of files) {
    await mkdir(dirname(join(to, rel)), { recursive: true });
    await cp(join(from, rel), join(to, rel));
  }
}

/** Materialises a case in a fresh temp root. `reversed`: the checkout is copied in reverse file-creation order. */
export async function prepareCase(name: string, o: { reversed?: boolean } = {}): Promise<PreparedCase> {
  const caseDir = join(GOLDEN_DIR, name);
  const sha = (await readFile(join(caseDir, 'SOURCE'), 'utf8')).trim().split(/\s+/)[1]!;
  const root = await mkdtemp(join(tmpdir(), `vc-wp66-${name}-`));
  const checkout = join(root, 'repo');
  await recopyCheckout({ caseDir, checkout }, o.reversed === true);
  const osvEcosystems: string[] = [];
  for (const z of existsSync(join(caseDir, 'osv')) ? (await readdir(join(caseDir, 'osv'))).sort() : []) {
    const eco = z.replace(/\.zip$/, '');
    osvEcosystems.push(eco);
    await mkdir(join(root, 'osv-mirror', eco), { recursive: true });
    await cp(join(caseDir, 'osv', z), join(root, 'osv-mirror', eco, 'all.zip'));
  }
  const opts: GoldenCaseOptions = existsSync(join(caseDir, 'case.json')) ? JSON.parse(await readFile(join(caseDir, 'case.json'), 'utf8')) : {};
  const httpPath = join(caseDir, 'http.json');
  const recordings: Recordings = existsSync(httpPath) ? JSON.parse(await readFile(httpPath, 'utf8')) : {};
  return { name, caseDir, root, checkout, osvEcosystems, sha, opts, recordings };
}

/** Replaces the checkout at the same path (so no absolute path changes), optionally in reverse creation order. */
export async function recopyCheckout(c: Pick<PreparedCase, 'caseDir' | 'checkout'>, reversed: boolean): Promise<void> {
  if (existsSync(c.checkout)) await rm(c.checkout, { recursive: true, force: true });
  if (reversed) await copyReversed(join(c.caseDir, 'repo'), c.checkout);
  else await cp(join(c.caseDir, 'repo'), c.checkout, { recursive: true });
  if (!(await stat(c.checkout)).isDirectory()) throw new Error(`no checkout for ${c.caseDir}`);
}

/**
 * Fixed empty KEV/EPSS catalogs, the case's recorded registry responses, and 404 for everything else (OSV dumps come
 * from the mirror). `requests` lists every request, in order.
 */
export function goldenHttp(recordings: Recordings): HttpClient & { requests: string[] } {
  const requests: string[] = [];
  return {
    requests,
    async request(req) {
      requests.push(`${req.method} ${req.url}`);
      if (req.url === KEV_URL) return { status: 200, headers: {}, body: new TextEncoder().encode(JSON.stringify({ dateReleased: '2026-11-28T00:00:00.000Z', vulnerabilities: [] })) };
      if (req.url === EPSS_URL) return { status: 200, headers: {}, body: gzipSync('#model_version:v2026.06.15,score_date:2026-11-28T00:00:00Z\ncve,epss,percentile\n') };
      const r = recordings[`${req.method} ${req.url}`];
      if (r) return { status: r.status ?? 200, headers: r.headers ?? {}, body: new TextEncoder().encode(r.body) };
      return { status: 404, headers: {}, body: new Uint8Array() };
    },
  };
}

/** git answers the pinned commit, cdxgen replays the recorded output (paths rewritten to the checkout), unzip is real. */
export function goldenTools(c: Pick<PreparedCase, 'caseDir' | 'checkout' | 'sha'>): CommandRunner {
  const real = new NodeCommandRunner();
  return {
    async run(cmd) {
      if (cmd.bin === 'git') return { exitCode: 0, stdout: `${c.sha}\n`, stderr: '' };
      if (cmd.bin === 'cdxgen') {
        const bom = (await readFile(join(c.caseDir, 'cdxgen.json'), 'utf8')).replaceAll('__GOLDEN_REPO__', c.checkout);
        await writeFile(cmd.args[cmd.args.indexOf('--output') + 1]!, bom);
        return { exitCode: 0, stdout: '', stderr: '' };
      }
      if (cmd.bin === 'unzip') return real.run(cmd);
      throw new Error(`golden replay: unexpected command ${cmd.bin}`);
    },
  };
}

/** The CLI scan of a prepared case, exactly as test/golden.test.ts runs it (plus optional overrides). */
export async function scanCase(c: PreparedCase, over: Partial<ScanOptions> = {}): Promise<ScanResult> {
  return scan({
    path: c.checkout, name: `golden/${c.name}`, dbDir: join(c.root, 'advdb'), internetFacing: false, environment: 'prod',
    checkFixes: c.opts.checkFixes ?? false, refreshEnrichment: false, exclude: c.opts.exclude ?? [], resolveTransitive: c.opts.resolveTransitive ?? false,
    log: () => {},
    deps: { http: goldenHttp(c.recordings), runner: goldenTools(c), now: () => new Date(GOLDEN_NOW), cdxgenSandbox: false, fixConcurrency: 1 },
    ...over,
  });
}

/** ScanResult as JSON without what legitimately varies between runs (timings). */
export function stableScanJson(r: ScanResult): string {
  const { timingsMs: _timings, ...rest } = r;
  return JSON.stringify(rest, null, 1);
}

export async function removeCase(c: PreparedCase): Promise<void> {
  await rm(c.root, { recursive: true, force: true });
}
