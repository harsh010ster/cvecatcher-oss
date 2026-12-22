/**
 * Shared by silent-skip.golden.test.ts and gap-estimates.golden.test.ts. The silent-skip detector over the whole golden corpus (apps/cli/test/golden). Each case's inventory is built
 * the way the CLI builds it (reader-first, the recorded cdxgen BOM, recorded registry responses for cases with
 * resolveTransitive), then every dependency file of the checkout must be read, a named gap, empty or covered.
 * Known silent files are listed in KNOWN_SILENT with a reason (mirrored in apps/cli/test/golden/NOTES.md); any other
 * silent file fails the test. Hermetic: no network (unrecorded URLs are 404), cdxgen/git replayed.
 *
 * ecosystems and matching are imported by relative path: inventory does not depend on them (structural ports), and
 * this test only needs them to build the same SBOM the CLI would.
 */
import { cp, readFile, readdir, writeFile } from 'node:fs/promises';
import { existsSync } from 'node:fs';
import { join } from 'node:path';
import { gunzipSync } from 'node:zlib';
import type { CommandRunner, HttpClient, Target, TenantContext } from '@cvecatcher/contracts';
import { JsonLogger, LocalCheckoutGitHubClient } from '@cvecatcher/platform-core';
import { createClojureProjectResolver, createEcosystemAdapters, createGradleProjectResolver, createSbtProjectResolver } from '../../ecosystems/src/index.js';
import { GenericVersionScheme, createSchemeRegistry } from '../../matching/src/index.js';
import { CdxgenRepoSource, READER_FIRST_ECOSYSTEMS, globToRegExp, manifestCensus, manifestSourcesFrom } from '../src/index.js';
import { listDependencyFiles } from '../src/silent-skip.js';
import { isTestFixturePath } from '../src/test-fixtures.js';

export const GOLDEN = new URL('../../../apps/cli/test/golden/', import.meta.url).pathname;

/**
 * Silent files found when the detector was added, each with the reason. Keep in sync with the "Silent-skip
 * detector" section of apps/cli/test/golden/NOTES.md. Removing an entry once its reader is fixed is the goal.
 */
export const KNOWN_SILENT: Record<string, Record<string, string>> = {
  // Empty since the integrator wired the detector into the pipeline (wave 23): py-pdm's tests/fixtures/Pipfile (census
  // same-directory rule, still open) is now a named silent-skip gap in the SBOM, so it is no longer silent here.
};

type Recordings = Record<string, { status?: number; body: string; headers?: Record<string, string> }>;
function replayHttp(recordings: Recordings): HttpClient {
  return {
    async request(req) {
      const r = recordings[`${req.method} ${req.url}`];
      if (!r) return { status: 404, headers: {}, body: new Uint8Array() };
      return { status: r.status ?? 200, headers: r.headers ?? {}, body: new TextEncoder().encode(r.body) };
    },
  };
}

function replayTools(caseDir: string, checkout: string, sha: string): CommandRunner {
  return {
    async run(cmd) {
      if (cmd.bin === 'git') return { exitCode: 0, stdout: `${sha}\n`, stderr: '' };
      if (cmd.bin === 'cdxgen') {
        const bom = (await readFile(join(caseDir, 'cdxgen.json'), 'utf8')).replaceAll('__GOLDEN_REPO__', checkout);
        await writeFile(cmd.args[cmd.args.indexOf('--output') + 1]!, bom);
        return { exitCode: 0, stdout: '', stderr: '' };
      }
      throw new Error(`silent-skip golden: unexpected command ${cmd.bin}`);
    },
  };
}

/** The case's SBOM, built like apps/cli scan() (reader-first mode). */
export async function goldenSbom(name: string, root: string) {
  const caseDir = join(GOLDEN, name);
  const sha = (await readFile(join(caseDir, 'SOURCE'), 'utf8')).trim().split(/\s+/)[1]!;
  const checkout = join(root, 'repo');
  await cp(join(caseDir, 'repo'), checkout, { recursive: true });
  const opts: { resolveTransitive?: boolean; exclude?: string[] } = existsSync(join(caseDir, 'case.json')) ? JSON.parse(await readFile(join(caseDir, 'case.json'), 'utf8')) : {};
  const gz = existsSync(join(caseDir, 'http.json.gz'));
  const httpPath = join(caseDir, gz ? 'http.json.gz' : 'http.json');
  const recordings: Recordings = existsSync(httpPath) ? JSON.parse(gz ? gunzipSync(await readFile(httpPath)).toString('utf8') : await readFile(httpPath, 'utf8')) : {};
  const http = replayHttp(recordings);
  const logger = new JsonLogger({ app: 'silent-skip-test' }, undefined, () => {});
  const ctx: TenantContext = { tenantId: 'local', region: 'eu', logger };
  const schemes = createSchemeRegistry();
  const scheme = (e: Parameters<typeof schemes.has>[0]) => (schemes.has(e) ? schemes.get(e) : new GenericVersionScheme(e));
  const manifestSources = manifestSourcesFrom(createEcosystemAdapters({ http, scheme }), { readersOnly: READER_FIRST_ECOSYSTEMS });
  const compare = (a: string, b: string) => schemes.get('maven').compare(a, b);
  const resolve = opts.resolveTransitive === true;
  const exclude = opts.exclude ?? [];
  const target: Target = { id: 'local-target', tenantId: 'local', kind: 'repo', ref: `golden/${name}`, internetFacing: false, environment: 'prod' };
  const sbom = await new CdxgenRepoSource({
    github: new LocalCheckoutGitHubClient({ [`golden/${name}`]: checkout }), runner: replayTools(caseDir, checkout, sha), clock: { now: () => new Date('2026-11-28T12:00:00.000Z') },
    exclude, manifestSources, sandbox: false, readerEcosystems: READER_FIRST_ECOSYSTEMS,
    ...(resolve ? {
      gradleResolver: createGradleProjectResolver({ http, compare, logger }),
      sbtResolver: createSbtProjectResolver({ http, compare, logger }),
      clojureResolver: createClojureProjectResolver({ http, compare, logger }),
    } : {}),
  }).generateSbom(ctx, target);
  const ex = exclude.map(globToRegExp);
  // Same rule as sources.ts: test-fixture trees are skipped by default, so they are not silent either.
  const excluded = (rel: string) => ex.some((re) => re.test(rel)) || isTestFixturePath(rel) || isTestFixturePath(`${rel}/x`);
  const files = await listDependencyFiles(checkout, excluded);
  // The census's WP-84 coverage (directories installed by a read requirements/lock file), as sources.ts sees it.
  const covered = new Map<string, string>();
  await manifestCensus(sbom, { root: checkout, excluded, onCovered: (c) => covered.set(c.relPath, c.coveredBy.join(', ')) });
  return { sbom, files, covered };
}

/** Golden case names, sorted. */
export async function goldenCases(): Promise<string[]> {
  return existsSync(GOLDEN) ? (await readdir(GOLDEN, { withFileTypes: true })).filter((d) => d.isDirectory()).map((d) => d.name).sort() : [];
}
