/**
 * `cvecatcher upload --target <id> --api <url> [--sbom <file> | <dir>] [--source-revision <sha>] [--dry-run]`
 *
 * Runs in the customer's CI. Collects ONLY dependency files (isDependencyFile: manifests, lockfiles, build files) from
 * the checkout, never source files, never through symlinks, and never from node_modules / .git / build output; or sends
 * one SBOM file. `--dry-run` prints exactly what would be sent and sends nothing. The token comes from the environment
 * (CVECATCHER_TOKEN) and is never printed or logged.
 *
 * TODO: apps/cli/src/main.ts dispatches before its scan parseArgs:
 *   if (process.argv[2] === 'upload') process.exit(await runUploadCommand(process.argv.slice(3)));
 */
import { lstat, readFile, readdir } from 'node:fs/promises';
import { join, relative, resolve, sep } from 'node:path';
import { parseArgs } from 'node:util';
import { DEFAULT_SKIP_DIRS, fixtureSkipGap, isDependencyFile, isTestFixturePath } from '@cvecatcher/inventory';

/** Same limits as the server (packages/inventory/src/upload/limits.ts DEFAULT_UPLOAD_LIMITS); the server re-checks. */
export const CLI_UPLOAD_LIMITS = { maxFileBytes: 20 * 1024 * 1024, maxTotalBytes: 200 * 1024 * 1024, maxFiles: 10_000, maxSbomBytes: 50 * 1024 * 1024 } as const;

export const UPLOAD_USAGE = `Usage: cvecatcher upload --target <target-id> --api <https://cvecatcher.example.com> [--sbom <file> | <dir>]
                           [--source-revision <commit-sha>] [--dry-run] [--include-fixtures]
  Uploads the dependency files of <dir> (default: .) or one SBOM (CycloneDX 1.4-1.6 / SPDX 2.3 JSON).
  Dependency files under test-fixture directories (fixtures, testdata, golden, __snapshots__, ...) are not sent unless
  --include-fixtures; the repository's "include test fixtures" setting decides what the server scans.
  Token: environment variable CVECATCHER_TOKEN. Commit: --source-revision, else GITHUB_SHA / CI_COMMIT_SHA / BUILD_SOURCEVERSION.`;

export class UploadCliError extends Error {
  constructor(message: string, readonly exitCode = 1) {
    super(message);
    this.name = 'UploadCliError';
  }
}

export interface CollectedFile {
  path: string;
  size: number;
}
export interface CollectResult {
  files: CollectedFile[];
  /** Repo-relative paths skipped because they are symlinks to dependency-file names (never followed). */
  skippedSymlinks: string[];
  /** Dependency files over the per-file limit. */
  oversize: CollectedFile[];
  /** Dependency files under test-fixture directories that were left out (without includeFixtures). */
  skippedFixtures: string[];
}

const toPosix = (p: string) => p.split(sep).join('/');

/**
 * Walks `root` and returns the dependency files (sorted). Directories in DEFAULT_SKIP_DIRS are not entered (except
 * vendor/, for vendor/modules.txt), symlinks are never followed, and only isDependencyFile paths are listed.
 */
export async function collectDependencyFiles(
  root: string, limits: { maxFileBytes: number } = CLI_UPLOAD_LIMITS, opts: { includeFixtures?: boolean } = {},
): Promise<CollectResult> {
  const files: CollectedFile[] = [];
  const skippedFixtures: string[] = [];
  const skippedSymlinks: string[] = [];
  const oversize: CollectedFile[] = [];
  const walk = async (dir: string): Promise<void> => {
    const entries = await readdir(dir, { withFileTypes: true });
    entries.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
    for (const e of entries) {
      const abs = join(dir, e.name);
      const rel = toPosix(relative(root, abs));
      if (e.isSymbolicLink()) {
        if (isDependencyFile(rel)) skippedSymlinks.push(rel);
        continue;
      }
      if (e.isDirectory()) {
        if (DEFAULT_SKIP_DIRS.has(e.name) && e.name !== 'vendor') continue;
        await walk(abs);
        continue;
      }
      if (!e.isFile() || !isDependencyFile(rel)) continue;
      if (!opts.includeFixtures && isTestFixturePath(rel)) {
        skippedFixtures.push(rel);
        continue;
      }
      const st = await lstat(abs);
      const f = { path: rel, size: st.size };
      (st.size > limits.maxFileBytes ? oversize : files).push(f);
    }
  };
  await walk(root);
  return { files, skippedSymlinks, oversize, skippedFixtures };
}

export interface UploadCommandOptions {
  target: string;
  api: string;
  /** Directory to collect dependency files from (default "."). Ignored with `sbom`. */
  dir?: string;
  sbom?: string;
  sourceRevision?: string;
  dryRun?: boolean;
  /** Also send dependency files under test-fixture directories. */
  includeFixtures?: boolean;
}

export interface UploadIo {
  env: Record<string, string | undefined>;
  fetch: typeof fetch;
  out(line: string): void;
  err(line: string): void;
  cwd: string;
}

const defaultIo = (): UploadIo => ({
  env: process.env,
  fetch: globalThis.fetch,
  out: (l) => console.log(l),
  err: (l) => console.error(l),
  cwd: process.cwd(),
});

function apiUrl(api: string, target: string): URL {
  let u: URL;
  try {
    u = new URL(api);
  } catch {
    throw new UploadCliError(`--api is not a URL`, 2);
  }
  const local = ['localhost', '127.0.0.1', '[::1]'].includes(u.hostname);
  if (u.protocol !== 'https:' && !(u.protocol === 'http:' && local)) throw new UploadCliError('--api must use https (the token would be sent in clear text)', 2);
  if (u.username || u.password) throw new UploadCliError('--api must not contain credentials; use CVECATCHER_TOKEN', 2);
  if (!/^[A-Za-z0-9][A-Za-z0-9._:/-]{0,199}$/.test(target)) throw new UploadCliError('--target is not a valid target id', 2);
  return new URL(`${u.pathname.replace(/\/+$/, '')}/v1/targets/${encodeURIComponent(target)}/uploads`, u);
}

function revisionFrom(opts: UploadCommandOptions, env: UploadIo['env']): string | undefined {
  const v = opts.sourceRevision ?? env['GITHUB_SHA'] ?? env['CI_COMMIT_SHA'] ?? env['BUILD_SOURCEVERSION'];
  if (v === undefined || v === '') return undefined;
  if (!/^([0-9a-f]{40}|[0-9a-f]{64})$/i.test(v.trim())) throw new UploadCliError('source revision must be a full commit SHA', 2);
  return v.trim().toLowerCase();
}

const human = (n: number) => (n >= 1024 * 1024 ? `${(n / 1024 / 1024).toFixed(1)} MB` : n >= 1024 ? `${(n / 1024).toFixed(1)} KB` : `${n} B`);

export interface UploadCommandResult {
  status: 'dry-run' | 'uploaded';
  files: string[];
  response?: Record<string, unknown>;
}

/** The command. Throws UploadCliError for usage, collection and server errors. */
export async function uploadCommand(opts: UploadCommandOptions, io: UploadIo = defaultIo()): Promise<UploadCommandResult> {
  const url = apiUrl(opts.api, opts.target);
  const sourceRevision = revisionFrom(opts, io.env);
  const token = io.env['CVECATCHER_TOKEN'];
  if (!token && !opts.dryRun) throw new UploadCliError('CVECATCHER_TOKEN is not set', 2);
  const workspace = io.env['GITHUB_WORKSPACE'] ?? io.env['CI_PROJECT_DIR'] ?? io.env['BUILD_SOURCESDIRECTORY'] ?? io.cwd;

  let body: Record<string, unknown>;
  let listed: string[];
  if (opts.sbom) {
    const path = resolve(io.cwd, opts.sbom);
    const st = await lstat(path).catch(() => null);
    if (!st?.isFile()) throw new UploadCliError(`--sbom: not a regular file`, 2);
    if (st.size > CLI_UPLOAD_LIMITS.maxSbomBytes) throw new UploadCliError(`--sbom: larger than ${human(CLI_UPLOAD_LIMITS.maxSbomBytes)}`, 2);
    listed = [opts.sbom];
    io.out(`Target ${opts.target}: SBOM ${opts.sbom} (${human(st.size)})${sourceRevision ? ` at ${sourceRevision}` : ''}`);
    if (opts.dryRun) {
      io.out('Dry run: nothing was sent.');
      return { status: 'dry-run', files: listed };
    }
    body = { sbom: await readFile(path, 'utf8'), basePath: resolve(workspace), ...(sourceRevision ? { sourceRevision } : {}) };
  } else {
    const root = resolve(io.cwd, opts.dir ?? '.');
    const st = await lstat(root).catch(() => null);
    if (!st?.isDirectory()) throw new UploadCliError('upload directory not found', 2);
    const found = await collectDependencyFiles(root, CLI_UPLOAD_LIMITS, { includeFixtures: opts.includeFixtures === true });
    for (const s of found.skippedSymlinks) io.err(`skipped symlink (never followed): ${s}`);
    if (found.skippedFixtures.length) io.err(`${fixtureSkipGap(found.skippedFixtures.length).split(';')[0]} (not sent; --include-fixtures sends them)`);
    if (found.oversize.length) throw new UploadCliError(`dependency files larger than ${human(CLI_UPLOAD_LIMITS.maxFileBytes)}: ${found.oversize.map((f) => f.path).join(', ')}`);
    if (!found.files.length) throw new UploadCliError('no dependency files (manifests, lockfiles, build files) found');
    if (found.files.length > CLI_UPLOAD_LIMITS.maxFiles) throw new UploadCliError(`more than ${CLI_UPLOAD_LIMITS.maxFiles} dependency files`);
    const total = found.files.reduce((n, f) => n + f.size, 0);
    if (total > CLI_UPLOAD_LIMITS.maxTotalBytes) throw new UploadCliError(`dependency files total more than ${human(CLI_UPLOAD_LIMITS.maxTotalBytes)}`);
    listed = found.files.map((f) => f.path);
    io.out(`Target ${opts.target}: ${found.files.length} dependency file(s), ${human(total)}${sourceRevision ? ` at ${sourceRevision}` : ''}`);
    for (const f of found.files) io.out(`  ${f.path} (${human(f.size)})`);
    if (opts.dryRun) {
      io.out('Dry run: nothing was sent.');
      return { status: 'dry-run', files: listed };
    }
    const files = await Promise.all(found.files.map(async (f) => ({ path: f.path, contentBase64: (await readFile(join(root, f.path))).toString('base64') })));
    body = { files, ...(sourceRevision ? { sourceRevision } : {}) };
  }

  if (!token) throw new UploadCliError('CVECATCHER_TOKEN is not set', 2);
  let res: Response;
  try {
    res = await io.fetch(url, {
      method: 'POST',
      headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json', 'user-agent': 'cvecatcher-cli' },
      body: JSON.stringify(body),
    });
  } catch (e) {
    throw new UploadCliError(`upload failed: ${e instanceof Error ? e.name : 'network error'}`);
  }
  const text = await res.text();
  let json: Record<string, unknown> = {};
  try {
    json = text ? (JSON.parse(text) as Record<string, unknown>) : {};
  } catch {
    json = {};
  }
  if (!res.ok) {
    const details = json['details'] && typeof json['details'] === 'object' ? ` ${JSON.stringify(json['details'])}` : '';
    const msg = typeof json['error'] === 'string' ? json['error'] : `HTTP ${res.status}`;
    throw new UploadCliError(`upload rejected (${res.status}): ${msg}${details}`.split(token).join('[REDACTED]'));
  }
  io.out(`Upload ${String(json['outcome'] ?? 'accepted')}: sbom ${String(json['sbomId'] ?? '?')}, ${String(json['components'] ?? '?')} component(s)${json['detectRequested'] ? ', detection started' : ''}`);
  for (const g of Array.isArray(json['coverageGaps']) ? (json['coverageGaps'] as unknown[]) : []) io.out(`  not checked: ${String(g)}`);
  return { status: 'uploaded', files: listed, response: json };
}

/** argv (after "upload") -> exit code. */
export async function runUploadCommand(argv: string[], io: UploadIo = defaultIo()): Promise<number> {
  let values: Record<string, string | boolean | undefined>;
  let positionals: string[];
  try {
    ({ values, positionals } = parseArgs({
      args: argv,
      allowPositionals: true,
      options: { target: { type: 'string' }, api: { type: 'string' }, sbom: { type: 'string' }, 'source-revision': { type: 'string' }, 'dry-run': { type: 'boolean' }, 'include-fixtures': { type: 'boolean' }, help: { type: 'boolean' } },
    }));
  } catch (e) {
    io.err(e instanceof Error ? e.message : String(e));
    io.err(UPLOAD_USAGE);
    return 2;
  }
  if (values['help']) {
    io.out(UPLOAD_USAGE);
    return 0;
  }
  const target = values['target'];
  const api = values['api'] ?? io.env['CVECATCHER_API'];
  if (typeof target !== 'string' || typeof api !== 'string' || positionals.length > 1 || (values['sbom'] && positionals.length)) {
    io.err(UPLOAD_USAGE);
    return 2;
  }
  try {
    await uploadCommand({
      target,
      api,
      ...(positionals[0] ? { dir: positionals[0] } : {}),
      ...(typeof values['sbom'] === 'string' ? { sbom: values['sbom'] } : {}),
      ...(typeof values['source-revision'] === 'string' ? { sourceRevision: values['source-revision'] } : {}),
      dryRun: !!values['dry-run'],
      ...(values['include-fixtures'] ? { includeFixtures: true } : {}),
    }, io);
    return 0;
  } catch (e) {
    if (e instanceof UploadCliError) {
      io.err(e.message);
      return e.exitCode;
    }
    io.err(`upload failed: ${e instanceof Error ? e.name : 'error'}`);
    return 1;
  }
}
