/**
 * Builds one golden case (Wave 6 E) from a read-only clone. Run by hand, with network, never in CI:
 *
 *   cd apps/cli && npx tsx test/golden/build.mts <name> <clone-dir> <osv-mirror-dir>
 *   python3 test/golden/osv_subset.py test/golden/<name> <osv-mirror-dir>
 *   GOLDEN_UPDATE=1 npx vitest run test/golden.test.ts -t <name>
 *
 * 1. Copies only manifests and lockfiles (paths kept, no source code) into test/golden/<name>/repo.
 * 2. Runs the real scan on that copy with real cdxgen (sandboxed, as in production) and records cdxgen's raw output
 *    (cdxgen.json), so CI replays the inventory without running cdxgen.
 * 3. Writes the reconciled SBOM (sbom.cdx.json), from which osv_subset.py extracts the OSV records the case needs.
 * The target's build tools and package managers are never run.
 */
import { copyFile, mkdir, readdir, readFile, rm, writeFile } from 'node:fs/promises';
import { dirname, join, relative } from 'node:path';
import type { CommandRunner } from '@cvecatcher/contracts';
import { NodeCommandRunner } from '@cvecatcher/platform-core';
import { ACTIONS_FILE, isImageInventoryFile, jsRuleForPath } from '@cvecatcher/inventory';
import { scan } from '../../src/scan.js';

const MANIFEST = /^(package\.json|package-lock\.json|npm-shrinkwrap\.json|yarn\.lock|pnpm-lock\.yaml|bun\.lock|deno\.lock|Cargo\.toml|Cargo\.lock|composer\.json|composer\.lock|mix\.exs|mix\.lock|Gemfile|Gemfile\.lock|go\.mod|go\.sum|requirements[^/]*\.(txt|in)|pyproject\.toml|uv\.lock|poetry\.lock|Pipfile|Pipfile\.lock|pdm\.lock|pom\.xml|build\.gradle(\.kts)?|settings\.gradle(\.kts)?|gradle\.lockfile|libs\.versions\.toml|gradle\.properties|[^/]+\.(cs|fs|vb)proj|packages\.lock\.json|packages\.config|Directory\.Packages\.props|pubspec\.(yaml|lock)|Package\.resolved|renv\.lock|DESCRIPTION|cabal\.project(\.freeze)?|stack\.yaml(\.lock)?|[^/]+\.cabal)$/;
const SKIP = new Set(['.git', 'node_modules', 'vendor', 'target', 'dist', 'build', '.venv', '__pycache__']);
// Files the gap-closing readers read (workflows, Dockerfiles, compose files, vendored JS library copies). Check
// a vendored copy is third-party code (its banner names the library) before committing it; never copy project code.
const GAP_READER_FILES = (rel: string) => ACTIONS_FILE.test(rel) || isImageInventoryFile(rel) || jsRuleForPath(rel) !== undefined;

async function copyManifests(from: string, to: string, dir = from): Promise<number> {
  let n = 0;
  for (const e of await readdir(dir, { withFileTypes: true })) {
    const full = join(dir, e.name);
    if (e.isDirectory()) {
      if (!SKIP.has(e.name)) n += await copyManifests(from, to, full);
    } else if (e.isFile() && (MANIFEST.test(e.name) || GAP_READER_FILES(relative(from, full).split('\\').join('/')))) {
      const dest = join(to, relative(from, full));
      await mkdir(dirname(dest), { recursive: true });
      await copyFile(full, dest);
      n++;
    }
  }
  return n;
}

const [name, clone, mirror] = process.argv.slice(2);
if (!name || !clone || !mirror) throw new Error('usage: build.mts <name> <clone-dir> <osv-mirror-dir>');
const caseDir = new URL(`./${name}/`, import.meta.url).pathname;
await rm(caseDir, { recursive: true, force: true });
const repo = join(caseDir, 'repo');
await mkdir(repo, { recursive: true });
console.log(`${await copyManifests(clone, repo)} manifests copied`);

const real = new NodeCommandRunner();
const sha = (await real.run({ bin: 'git', args: ['-C', clone, 'rev-parse', 'HEAD'], timeoutMs: 30_000 })).stdout.trim();
const runner: CommandRunner = {
  async run(cmd) {
    // The manifest-only copy is not a git checkout: answer with the clone's commit.
    if (cmd.bin === 'git') return { exitCode: 0, stdout: `${sha}\n`, stderr: '' };
    const r = await real.run(cmd);
    if (cmd.bin.endsWith('cdxgen') || cmd.args.some((a) => a.endsWith('cdxgen') || a.includes('cdxgen/bin'))) {
      const out = cmd.args[cmd.args.indexOf('--output') + 1];
      if (out) await copyFile(out, join(caseDir, 'cdxgen.json'));
    }
    return r;
  },
};
// The scan keeps its dumps in <dbDir>/../osv-mirror: point it at the given mirror, so missing dumps download there.
if (!/osv-mirror\/?$/.test(mirror)) throw new Error('the mirror directory must be named osv-mirror');
const work = join(mirror, '..', `golden-db-${name}`);
const r = await scan({
  path: repo, name: `golden/${name}`, dbDir: work, internetFacing: false, environment: 'prod', checkFixes: false,
  refreshEnrichment: false, exclude: [], resolveTransitive: false, sbomOut: join(caseDir, 'sbom.cdx.json'), log: (m) => console.log(m),
  deps: { runner },
});
console.log(`${r.components} components, ${r.findings.length} findings; cdxgen.json recorded: ${JSON.parse(await readFile(join(caseDir, 'cdxgen.json'), 'utf8')).components?.length ?? 0} components`);
await writeFile(join(caseDir, 'SOURCE'), `${name} ${sha}\n`);
