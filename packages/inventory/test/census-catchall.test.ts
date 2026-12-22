/**
 * The census catch-all. A dependency file of a format cvecatcher does not read is never invisible: it is read,
 * named by a dedicated census rule, handled by a reader that names its own gap, or reported as an "unrecognised
 * dependency file". Hermetic: temporary trees and the golden excalidraw checkout, no network.
 */
import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { performance } from 'node:perf_hooks';
import { afterEach, describe, expect, it } from 'vitest';
import { ECOSYSTEM_INFO, ECOSYSTEMS, type Asset, type EcosystemInfo, type Sbom } from '@cvecatcher/contracts';
import {
  CATCHALL_RULES, CENSUS_RULES, DEPENDENCY_FILE_SAMPLES, HANDLED_ELSEWHERE_RULES, KNOWN_RULES, NOT_DEPENDENCY_FILES, censusGaps, manifestCensus,
} from '../src/census.js';

const dirs: string[] = [];
afterEach(async () => {
  await Promise.all(dirs.splice(0).map((d) => rm(d, { recursive: true, force: true })));
});
async function tree(files: Record<string, string>): Promise<string> {
  const root = await mkdtemp(join(tmpdir(), 'vc-census-catchall-'));
  dirs.push(root);
  for (const [rel, content] of Object.entries(files)) {
    await mkdir(dirname(join(root, rel)), { recursive: true });
    await writeFile(join(root, rel), content);
  }
  return root;
}
const asset = (ecosystem: Asset['ecosystem'], name: string, manifestPath: string): Asset => ({
  id: `${name}@${manifestPath}`, tenantId: 't', kind: 'package', ecosystem, name, version: '1.0.0', purl: `pkg:x/${name}@1.0.0`,
  location: { targetId: 'tg', manifestPath, direct: true },
});
const sbom = (components: Asset[] = []): Sbom => ({
  id: 's', tenantId: 't', targetId: 'tg', format: 'cyclonedx-1.6', generatedAt: '2026-11-29T00:00:00Z', generator: { name: 'cdxgen', version: '12.9.2' }, sourceRevision: 'abc', components,
});
const gapsFor = async (files: Record<string, string>, components: Asset[] = []) => censusGaps(await manifestCensus(sbom(components), { root: await tree(files) }));

/** Files our readers parse (ECOSYSTEM_INFO manifests/lockfiles). */
const readByEcosystemInfo = (p: string) => ECOSYSTEMS.some((e) => {
  const i = ECOSYSTEM_INFO[e] as EcosystemInfo;
  return !!(i.manifests?.test(p) || i.lockfiles?.test(p));
});
const rulesMatching = (p: string) => CENSUS_RULES.filter((r) => r.matches(p)).map((r) => r.key);

describe('census catch-all: guard', () => {
  it('every researched dependency file name is read, named by exactly one census rule, or both; never twice', () => {
    const problems: string[] = [];
    for (const { path, seenIn } of DEPENDENCY_FILE_SAMPLES) {
      const keys = rulesMatching(path);
      const read = readByEcosystemInfo(path);
      if (seenIn.length === 0) problems.push(`${path}: no source tool`);
      if (keys.length > 1) problems.push(`${path}: matched by ${keys.join(', ')}`);
      if (keys.length === 0 && !read) problems.push(`${path}: invisible (no rule, not read)`);
      // The catch-all never claims a file our readers parse.
      if (read && keys.some((k) => k.startsWith('unrecognised:'))) problems.push(`${path}: read by a reader but claimed by ${keys.join(', ')}`);
    }
    expect(problems).toEqual([]);
  });

  it('names deliberately left out match no rule (the list documents them; no silent overlap)', () => {
    expect(NOT_DEPENDENCY_FILES.filter((n) => rulesMatching(n.path).length > 0).map((n) => `${n.path}: ${rulesMatching(n.path).join(', ')}`)).toEqual([]);
    expect(NOT_DEPENDENCY_FILES.every((n) => n.why.length > 0 && n.seenIn.length > 0)).toBe(true);
  });

  it('every catch-all and handled-elsewhere rule is backed by a researched name; rule keys are unique', () => {
    for (const r of [...CATCHALL_RULES, ...HANDLED_ELSEWHERE_RULES]) {
      expect(DEPENDENCY_FILE_SAMPLES.some((s) => r.matches(s.path)), `rule ${r.key} has a researched sample`).toBe(true);
    }
    expect(new Set(CENSUS_RULES.map((r) => r.key)).size).toBe(CENSUS_RULES.length);
    expect(CENSUS_RULES).toEqual([...KNOWN_RULES, ...HANDLED_ELSEWHERE_RULES, ...CATCHALL_RULES]);
    expect(CATCHALL_RULES.every((r) => r.catchAll && /\(.+\) is not inventoried by cvecatcher$/.test(r.reason))).toBe(true);
  });

  it('known look-alikes are not dependency files', () => {
    for (const p of ['.~lock.report.odt#', 'x.swp', '.lock', 'build.lock', 'yarn-error.log', 'composer.phar', 'manifest.toml.bak', 'project.toml', 'readme.md']) {
      expect(rulesMatching(p), p).toEqual([]);
    }
  });
});

describe('census catch-all: gaps', () => {
  it('names unrecognised dependency files with format, tool family and entry counts', async () => {
    expect(await gapsFor({
      'Project.toml': 'name = "X"\n[deps]\nJSON = "682c06a0"\nHTTP = "cd3eb016"\n',
      'Manifest.toml': '[[deps.JSON]]\nversion = "0.21.4"\n\n[[deps.HTTP]]\nversion = "1.10.0"\n\n[[deps.Parsers]]\nversion = "2.8.1"\n',
      '.terraform.lock.hcl': 'provider "registry.terraform.io/hashicorp/aws" {\n  version = "5.0.0"\n}\nprovider "registry.terraform.io/hashicorp/random" {\n}\n',
      '.github/workflows/ci.yml': 'jobs:\n  build:\n    steps:\n      - uses: actions/checkout@v4\n      - uses: ./.github/actions/setup\n      - name: x\n        uses: "docker://alpine:3.20"\n',
      'environment.yml': 'name: ml\nchannels:\n- conda-forge\ndependencies:\n- numpy=1.26\n- pip\n- pip:\n  - torch==2.3.0\n',
      'chart/Chart.yaml': 'apiVersion: v2\nname: app\ndependencies:\n  - name: redis\n    version: 18.0.0\n',
      'erl/rebar.lock': '{"1.2.0",\n[{<<"cowboy">>,{pkg,<<"cowboy">>,<<"2.9.0">>},0},\n {<<"ranch">>,{pkg,<<"ranch">>,<<"1.8.0">>},1}]}.\n[\n{pkg_hash,[\n {<<"cowboy">>, <<"ABC">>}]}\n].\n',
      'docker-compose.yml': 'services:\n  db:\n    image: postgres:16\n  app:\n    build: .\n',
      'MODULE.bazel': 'module(name = "x")\nbazel_dep(name = "rules_go", version = "0.46.0")\n',
      'dev-requirements.txt': '# lint\n-r requirements.txt\nruff==0.6.0\nmypy>=1.10\nblack\n',
      'requirements-dev.txt': 'pytest==8.0.0\n', // read by the PyPI reader: not the census's business
    })).toEqual([
      '.github/workflows/ci.yml: GitHub Actions uses: references (GitHub Actions) is not inventoried by cvecatcher (2 entries)',
      '.terraform.lock.hcl: Terraform provider lockfile (Terraform) is not inventoried by cvecatcher (2 entries)',
      'MODULE.bazel: Bazel module (Bazel) is not inventoried by cvecatcher (1 entry)',
      'Manifest.toml: Julia manifest (Julia) is not inventoried by cvecatcher (3 entries)',
      'chart/Chart.yaml: Helm chart dependencies (Helm) is not inventoried by cvecatcher (1 entry)',
      'dev-requirements.txt: pip requirements file with a non-standard name (PyPI) is not inventoried by cvecatcher (3 entries)',
      'docker-compose.yml: Docker Compose service images (container images) is not inventoried by cvecatcher (1 entry)',
      'environment.yml: Conda environment file (Conda) is not inventoried by cvecatcher (3 entries)',
      'erl/rebar.lock: rebar3 lockfile (Hex (Erlang)) is not inventoried by cvecatcher (2 entries)',
    ]);
  });

  it('companion manifests: the lockfile carries the gap, and a component of the ecosystem in the tree covers them', async () => {
    const pyproject = '[project]\nname = "x"\ndependencies = [\n  "requests>=2", # http\n  "rich",\n]\n[project.optional-dependencies]\ndev = ["pytest", "ruff"]\n[dependency-groups]\nlint = [{include-group = "dev"}, "mypy"]\n';
    expect(await gapsFor({ 'svc/pyproject.toml': pyproject, 'svc/setup.py': 'setup(name="x", install_requires=["a", "b>=1"])\n' })).toEqual([
      'svc/pyproject.toml: pyproject.toml dependencies (PyPI) is not inventoried by cvecatcher (5 entries)',
      'svc/setup.py: setuptools setup.py (PyPI) is not inventoried by cvecatcher (2 entries)',
    ]);
    // A PyPI component read from svc/poetry.lock (or by cdxgen) covers the companion manifests of its tree.
    expect(await gapsFor({ 'svc/pyproject.toml': pyproject, 'svc/setup.py': 'install_requires=["a"]' }, [asset('pypi', 'requests', 'svc/poetry.lock')])).toEqual([]);
    // Pipfile next to Pipfile.lock, Podfile next to Podfile.lock: only the lockfile speaks.
    expect(await gapsFor({
      'Pipfile': '[packages]\nrequests = "*"\n', 'Pipfile.lock': JSON.stringify({ default: { requests: {} } }),
      'ios/Podfile': "pod 'Alamofire'\n", 'ios/Podfile.lock': 'PODS:\n  - Alamofire (5.9.0)\n',
    })).toEqual([
      'Pipfile.lock: no PyPI packages were inventoried from this lockfile (1 entry)',
      'ios/Podfile.lock: CocoaPods pods are not inventoried yet (1 entry)',
    ]);
    // go.sum is covered by the Go modules read from go.mod (golden containerd).
    expect(await gapsFor({ 'go.mod': 'module x\nrequire a.b/c v1.0.0\n', 'go.sum': 'a.b/c v1.0.0 h1:x=\na.b/c v1.0.0/go.mod h1:y=\n' }, [asset('go', 'a.b/c', 'go.mod')])).toEqual([]);
  });

  it('no noise: generic names, dependency-free files, editor lockfiles, files handled by other readers', async () => {
    expect(await gapsFor({
      'pyproject.toml': '[tool.black]\nline-length = 100\n[build-system]\nrequires = ["setuptools"]\n', // tool config only
      'package.json': '{"name":"x","scripts":{"test":"vitest"}}', // no dependencies
      'test/fixtures/a/requirements.txt': 'requests==2.0.0\n', // read by the PyPI reader, not the census's business
      '.~lock.notes.odt#': 'x', 'notes.swp': 'x', '.lock': '', 'build.lock': 'x', // editor and tool locks
      'deno.json': '{"tasks":{"dev":"deno run main.ts"}}', // no imports
      '.github/workflows/local.yml': 'jobs:\n  a:\n    steps:\n      - uses: ./.github/actions/x\n', // local actions only
      'manifest.json': '{"name":"web app"}', 'manifest.toml': '[package]\nname = "not gleam"\n', 'META.json': '{"name":"not cpan"}',
      'setup.py': 'from setuptools import setup\nsetup(name="x")\n', 'environment.yml': 'name: x\nvariables:\n  A: b\n',
      'chart/Chart.yaml': 'apiVersion: v2\nname: app\n', 'Gemfile.lock': '', 'tools/dev-requirements.txt': '# none yet\n-r base.txt\n', 'build.gradle': 'plugins { id "java" }', 'project/plugins.sbt': 'addSbtPlugin("a" % "b" % "1")',
      'go.work': 'go 1.22\nuse ./a\n', 'docker-compose.yml': 'services:\n  app:\n    build: .\n', '.gitmodules': '',
    })).toEqual([]);
  });

  it('dev trees (DEV_TREE_DIRS) are reported but labelled, on their own line', async () => {
    const pipfile = '[packages]\nrequests = "*"\nflask = "*"\n';
    expect(await gapsFor({ 'Pipfile': pipfile, 'test/fixtures/app/Pipfile': pipfile, 'docs/Pipfile': pipfile })).toEqual([
      '2 files: docs/Pipfile, test/fixtures/app/Pipfile: Pipenv Pipfile (PyPI) is not inventoried by cvecatcher (4 entries) [development tree]',
      'Pipfile: Pipenv Pipfile (PyPI) is not inventoried by cvecatcher (2 entries)',
    ]);
    // Rules that existed before WP-69 keep their lines unlabelled.
    expect(await gapsFor({ 'test/build.sbt': '' })).toEqual(['test/build.sbt: sbt builds are not inventoried yet']);
  });

  it('a file a component came from is not a gap (cdxgen read it)', async () => {
    expect(await gapsFor({ '.github/workflows/ci.yml': '    - uses: actions/checkout@v4\n' }, [asset(undefined, 'checkout', '.github/workflows/ci.yml')])).toEqual([]);
  });
});

describe('census catch-all: performance', () => {
  const best = async (root: string, runs = 3) => {
    let ms = Infinity;
    for (let i = 0; i < runs; i++) {
      const t = performance.now();
      await manifestCensus(sbom(), { root });
      ms = Math.min(ms, performance.now() - t);
    }
    return ms;
  };

  it('stays one walk and under 200 ms on the excalidraw golden checkout', async () => {
    const root = new URL('../../../apps/cli/test/golden/excalidraw/repo/', import.meta.url).pathname;
    const ms = await best(root);
    console.info(`census on golden excalidraw: ${ms.toFixed(1)} ms`);
    // Scaled like the fuzz budgets (lesson 7): 200 ms alone, more under the full parallel run on a shared CI runner.
    expect(ms).toBeLessThan(200 * Number(process.env.FUZZ_BUDGET_SCALE ?? 1));
  });

  it('scales: the catch-all adds little to the walk itself (3000 source files, relative to the pre-WP-69 rules)', async () => {
    // Relative, not absolute: `pnpm verify` runs every package at once and wall-clock bounds would be flaky.
    const files: Record<string, string> = {};
    for (let i = 0; i < 100; i++) for (let j = 0; j < 30; j++) files[`p${i}/src/f${j}.ts`] = 'export {};';
    const root = await tree(files);
    // Paired rounds: each round times the pre-WP-69 rules and the full rules back to back, so both see the same load,
    // and the best round's margin decides. Comparing the best of each separately (as before) mixed timings taken under
    // different load and failed under the full parallel run (332 vs 322 ms, three sessions in Waves 13-14).
    // A real slowdown of the catch-all stays over budget in every round.
    let best = { known: Infinity, all: Infinity, margin: Infinity };
    for (let i = 0; i < 10 && !(i >= 3 && best.margin < 0); i++) {
      let t = performance.now();
      await manifestCensus(sbom(), { root, rules: KNOWN_RULES });
      const known = performance.now() - t;
      t = performance.now();
      await manifestCensus(sbom(), { root, rules: CENSUS_RULES });
      const all = performance.now() - t;
      const margin = all - (known * 2 + 25);
      if (margin < best.margin) best = { known, all, margin };
    }
    console.info(`census on 3000 files: ${best.all.toFixed(1)} ms (pre-WP-69 rules: ${best.known.toFixed(1)} ms, same round)`);
    expect(best.all).toBeLessThan(best.known * 2 + 25);
  }, 60_000);
});
