#!/usr/bin/env -S npx tsx
import { spawn } from 'node:child_process';
import { stat, writeFile } from 'node:fs/promises';
import { basename, resolve } from 'node:path';
import { parseArgs } from 'node:util';
import { SbomGenerationError } from '@cvecatcher/inventory';
import { UploadCliError, runUploadCommand } from './upload.js';
import { DEFAULT_MAX_ADVISORY_AGE_HOURS, cliExitCode, scan, type ScanResult } from './scan.js';
import { scanImage } from './image.js';
import { checkoutName } from './checkout-name.js';
import { renderHtml } from './report-html.js';
import { renderMarkdown } from './report.js';

const USAGE = `Usage: cvecatcher scan <path> [--name owner/repo] [--db <dir>] [--out <file-prefix>]
                         [--internet-facing] [--env prod|staging|dev] [--no-fixes] [--refresh]
                         [--exclude <glob>]... [--include-fixtures] [--no-resolve-transitive] [--sbom-out <file.cdx.json>]
                         [--inventory reader-first|readers|cdxgen] [--max-advisory-age <hours>] [--offline]
                         [--fail-on critical|high|medium|low|kev]
       cvecatcher scan --image <ref> [--platform linux/amd64] [--name <display name>] [--db <dir>] [--out <file-prefix>]
                         [--internet-facing] [--env prod|staging|dev] [--no-fixes] [--refresh] [--sbom-out <file.cdx.json>]
                         [--max-advisory-age <hours>] [--offline] [--fail-on critical|high|medium|low|kev]
                         (syft on PATH, pinned version: see @cvecatcher/inventory SYFT_VERSION; pin the image by digest)

Writes <file-prefix>.html (to read in a browser), .md and .json; the default prefix is cvecatcher-report.

Advisory data: cached OSV dumps and KEV/EPSS older than --max-advisory-age (default ${DEFAULT_MAX_ADVISORY_AGE_HOURS} h) are refreshed
(conditional GET); if that fails the cached data is used and reported stale. --refresh refreshes everything now.
--offline never uses the network (implies --no-fixes and --no-resolve-transitive) and reports each source's age.
Every report lists the age of its advisory data (advisoryData in the JSON).

--include-fixtures: also scan dependency files under test-fixture directories (fixtures, __fixtures__, testdata,
test-data, test_data, golden, __snapshots__, snapshots). By default they are skipped and the report says how many.

--fail-on <level>: after writing the report, exit 4 when a finding at or above that priority tier remains
(critical > high > medium > low); --fail-on kev: when a finding is on the CISA KEV list. For CI gates.

A folder that is not a Git checkout (an unpacked tarball, a repository without commits) is scanned too; the report
then has no revision. HTTPS_PROXY / HTTP_PROXY (and NO_PROXY) are honoured. DEBUG=1 prints stack traces.

Exit codes: 0 report written; 1 unexpected error; 2 usage error; 3 a required tool is not installed (syft for --image,
cdxgen for --inventory cdxgen; the message says how to install it); 4 --fail-on matched (the report is written).
Feed or dump failures do not fail the scan: they are coverage gaps in the report.`;

/** Exit code of `--fail-on` when a finding at or above the level remains. */
export const EXIT_FAIL_ON = 4;
export const EXIT_USAGE = 2;

/** A mistake in the command line: one line and the usage hint, exit 2. */
export class UsageError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'UsageError';
  }
}

export type FailOnLevel = 'critical' | 'high' | 'medium' | 'low' | 'kev';
const TIER_RANK: Record<string, number> = { critical: 4, high: 3, medium: 2, low: 1 };

/** --fail-on value, validated. */
export function parseFailOn(v: string | undefined): FailOnLevel | undefined {
  if (v === undefined) return undefined;
  if (v === 'kev' || v in TIER_RANK) return v as FailOnLevel;
  throw new UsageError(`--fail-on must be critical, high, medium, low or kev (got ${JSON.stringify(v)})`);
}

/**
 * Findings that make `--fail-on <level>` fail: priority tier at or above the level, or on the KEV list for `kev`.
 * TODO(WP-94): exclude suppressed findings (triage actions) once they are part of the scan result.
 */
export function failOnMatches(findings: readonly Pick<ScanResult['findings'][number], 'priority' | 'kev'>[], level: FailOnLevel): number {
  if (level === 'kev') return findings.filter((f) => f.kev).length;
  const min = TIER_RANK[level]!;
  return findings.filter((f) => (TIER_RANK[f.priority.tier] ?? 0) >= min).length;
}

/**
 * Node's fetch ignores HTTPS_PROXY unless NODE_USE_ENV_PROXY=1 is set when the process starts (Node >= 22.21 / 24.5).
 * Returns the environment to re-run the CLI with when a proxy variable is set and the flag is not, else null.
 */
export function proxyReexecEnv(env: NodeJS.ProcessEnv): NodeJS.ProcessEnv | null {
  if (env['NODE_USE_ENV_PROXY'] !== undefined) return null;
  const proxy = ['HTTPS_PROXY', 'https_proxy', 'HTTP_PROXY', 'http_proxy'].some((k) => !!env[k]?.trim());
  return proxy ? { ...env, NODE_USE_ENV_PROXY: '1' } : null;
}

/**
 * How an error is reported: one line (the message's first line) and the exit code; the stack (and a tool's detail
 * lines) only with DEBUG=1. Unexpected errors say how to get the stack.
 */
export function describeError(e: unknown, debug: boolean): { code: number; lines: string[] } {
  const code = e instanceof UsageError ? EXIT_USAGE : e instanceof UploadCliError ? e.exitCode : cliExitCode(e);
  const err = e instanceof Error ? e : new Error(String(e));
  const first = err.message.split('\n')[0]!.trim() || err.name;
  const known = code !== 1 || e instanceof SbomGenerationError || e instanceof UploadCliError || isMissingPath(e);
  const more = err.message.includes('\n');
  const lines = [`cvecatcher: ${first} (exit ${code})`];
  if (debug) lines.push(err.stack ?? err.message);
  else if (!known) lines.push('An unexpected error; run again with DEBUG=1 for the stack trace.');
  else if (more) lines.push('Run again with DEBUG=1 for details.');
  if (code === EXIT_USAGE && !debug) lines.push('Run cvecatcher --help for usage.');
  return { code, lines };
}

function isMissingPath(e: unknown): boolean {
  return e instanceof Error && ['ENOENT', 'ENOTDIR', 'EACCES'].includes((e as NodeJS.ErrnoException).code ?? '');
}

async function main(): Promise<number> {
  // `cvecatcher upload ...` sends dependency files / an SBOM from CI (never source code).
  if (process.argv[2] === 'upload') return runUploadCommand(process.argv.slice(3));
  let parsed;
  try {
    parsed = parseArgs({
      allowPositionals: true,
      options: {
        name: { type: 'string' }, db: { type: 'string' }, out: { type: 'string' }, env: { type: 'string' },
        'internet-facing': { type: 'boolean' }, exclude: { type: 'string', multiple: true }, 'include-fixtures': { type: 'boolean' }, 'no-fixes': { type: 'boolean' }, 'no-resolve-transitive': { type: 'boolean' }, 'sbom-out': { type: 'string' }, inventory: { type: 'string' }, refresh: { type: 'boolean' }, help: { type: 'boolean' },
        'max-advisory-age': { type: 'string' }, offline: { type: 'boolean' },
        image: { type: 'string' }, platform: { type: 'string' }, 'fail-on': { type: 'string' },
      },
    });
  } catch (e) {
    throw new UsageError((e as Error).message); // unknown option, missing value
  }
  const { values, positionals } = parsed;
  const image = values.image;
  if (values.help || positionals[0] !== 'scan' || (!positionals[1] && !image) || (positionals[1] && image)) {
    console.error(USAGE);
    return values.help || positionals[0] === undefined ? 0 : EXIT_USAGE;
  }
  const env = (values.env ?? 'prod') as 'prod' | 'staging' | 'dev';
  if (!['prod', 'staging', 'dev'].includes(env)) throw new UsageError(`--env must be prod, staging or dev (got ${JSON.stringify(values.env)})`);
  let freshness: { maxAdvisoryAgeHours?: number; offline?: boolean };
  try {
    freshness = freshnessFlags(values);
  } catch (e) {
    throw new UsageError((e as Error).message);
  }
  const failOn = parseFailOn(values['fail-on']);
  const result: ScanResult = image ? await scanImage({
    image,
    ...(values.name ? { name: values.name } : {}),
    dbDir: resolve(values.db ?? '.cvecatcher/advisories'),
    internetFacing: !!values['internet-facing'],
    environment: env,
    checkFixes: !values['no-fixes'] && !values.offline,
    refreshEnrichment: !!values.refresh,
    ...freshness,
    ...(values.platform ? { platform: values.platform } : {}),
    ...(values['sbom-out'] ? { sbomOut: resolve(values['sbom-out']) } : {}),
    log: (m) => console.error(m),
  }) : await scanPath(positionals[1]!, values, freshness);
  const out = values.out ?? 'cvecatcher-report';
  await writeFile(`${out}.json`, JSON.stringify(result, null, 2));
  await writeFile(`${out}.html`, renderHtml(result, !image && !result.sourceRevision ? { note: NO_REVISION_NOTE } : {}));
  await writeFile(`${out}.md`, withRevisionNote(renderMarkdown(result), result, image));
  if (!image && !result.sourceRevision) console.error(`Note: ${NO_REVISION_NOTE}`);
  console.error(`Wrote ${out}.html, ${out}.md and ${out}.json: ${result.findings.length} findings. Open ${out}.html in a browser to read them.`);
  if (failOn) {
    const n = failOnMatches(result.findings, failOn);
    const what = failOn === 'kev' ? 'on the CISA KEV list' : `at ${failOn} priority or above`;
    if (n) {
      console.error(`--fail-on ${failOn}: ${n} finding${n === 1 ? '' : 's'} ${what} (exit ${EXIT_FAIL_ON})`);
      return EXIT_FAIL_ON;
    }
    console.error(`--fail-on ${failOn}: no findings ${what}`);
  }
  return 0;
}

export const NO_REVISION_NOTE = 'the scanned folder is not a Git checkout with a commit (e.g. an unpacked archive), so this report has no revision.';

/** A scan of a folder without a commit says so under the report's title. */
export function withRevisionNote(markdown: string, result: Pick<ScanResult, 'sourceRevision'>, image?: string): string {
  if (image || result.sourceRevision) return markdown;
  const lines = markdown.split('\n');
  const title = lines.findIndex((l) => l.startsWith('# '));
  lines.splice(title + 1, 0, '', `> **Note**: ${NO_REVISION_NOTE[0]!.toUpperCase()}${NO_REVISION_NOTE.slice(1)}`);
  return lines.join('\n');
}

type Values = { name?: string; db?: string; env?: string; 'internet-facing'?: boolean; exclude?: string[]; 'include-fixtures'?: boolean; 'no-fixes'?: boolean; 'no-resolve-transitive'?: boolean; 'sbom-out'?: string; inventory?: string; refresh?: boolean; 'max-advisory-age'?: string; offline?: boolean; 'fail-on'?: string };

async function scanPath(dir: string, values: Values, freshness: { maxAdvisoryAgeHours?: number; offline?: boolean }): Promise<ScanResult> {
  const path = resolve(dir);
  const env = (values.env ?? 'prod') as 'prod' | 'staging' | 'dev';
  const st = await stat(path).catch(() => null);
  if (!st?.isDirectory()) throw new UsageError(`${dir} is not a directory`);
  const inventory = values.inventory ? inventoryMode(values.inventory) : undefined;
  return scan({
    path,
    name: values.name ?? await checkoutName(path) ?? basename(path),
    dbDir: resolve(values.db ?? '.cvecatcher/advisories'),
    internetFacing: !!values['internet-facing'],
    environment: env,
    checkFixes: !values['no-fixes'] && !values.offline,
    refreshEnrichment: !!values.refresh,
    ...freshness,
    exclude: values.exclude ?? [],
    ...(values['include-fixtures'] ? { includeFixtures: true } : {}),
    resolveTransitive: !values['no-resolve-transitive'] && !values.offline,
    ...(values['sbom-out'] ? { sbomOut: resolve(values['sbom-out']) } : {}),
    ...(inventory ? { inventory } : {}),
    log: (m) => console.error(m),
  });
}

/** Set by tests that import this module for its helpers (the CLI then does not run). */
declare global { var __vcCliNoAutorun: boolean | undefined }

async function entry(): Promise<void> {
  const reexec = proxyReexecEnv(process.env);
  if (reexec) {
    // Same node, same loader flags (tsx) or bundle, same arguments; only NODE_USE_ENV_PROXY is added.
    const child = spawn(process.execPath, [...process.execArgv, ...process.argv.slice(1)], { stdio: 'inherit', env: reexec });
    const forward = (sig: NodeJS.Signals) => () => child.kill(sig);
    process.on('SIGINT', forward('SIGINT')).on('SIGTERM', forward('SIGTERM'));
    child.on('error', (e) => { for (const l of describeError(e, process.env['DEBUG'] === '1').lines) console.error(l); process.exit(1); });
    child.on('exit', (code, signal) => process.exit(code ?? (signal ? 128 + 2 : 1)));
    return;
  }
  try {
    process.exit(await main());
  } catch (e) {
    const { code, lines } = describeError(e, process.env['DEBUG'] === '1');
    for (const l of lines) console.error(l);
    process.exit(code);
  }
}

if (!globalThis.__vcCliNoAutorun) void entry();

/** --max-advisory-age <hours> (positive number) and --offline. */
function freshnessFlags(values: Pick<Values, 'max-advisory-age' | 'offline'>): { maxAdvisoryAgeHours?: number; offline?: boolean } {
  const raw = values['max-advisory-age'];
  const hours = raw === undefined ? undefined : Number(raw);
  if (hours !== undefined && (!Number.isFinite(hours) || hours <= 0)) throw new Error(`--max-advisory-age must be a positive number of hours (got ${JSON.stringify(raw)})`);
  return { ...(hours !== undefined ? { maxAdvisoryAgeHours: hours } : {}), ...(values.offline ? { offline: true } : {}) };
}

/** --inventory: reader-first (default), readers (cdxgen never runs) or cdxgen (pre-Wave-6 path). */
function inventoryMode(v: string): 'reader-first' | 'readers' | 'cdxgen' {
  if (v === 'reader-first' || v === 'readers' || v === 'cdxgen') return v;
  throw new UsageError(`--inventory must be reader-first, readers or cdxgen (got ${JSON.stringify(v)})`);
}
