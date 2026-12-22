/**
 * WP-42 (dogfood round 2 issue 1): a project type cdxgen cannot read never fails the whole SBOM.
 * wordpress-ios (`Package.swift`) and immich (`Podfile.lock`) produced no SBOM at all under the sandbox.
 */
import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { FakeGitHubClient, RecordingLogger, T, fixedClock, sampleTarget, tenantContext } from '@cvecatcher/contracts/fakes';
import type { CommandRunner, GitHubClient, TenantContext } from '@cvecatcher/contracts';

type CommandResult = Awaited<ReturnType<CommandRunner['run']>>;
import {
  CdxgenRepoSource, CDXGEN_EXCLUDED_TYPES, SbomGenerationError, applyDevTreeScope, cdxgenArgs, cdxgenOutputGaps, cdxgenSandboxEnv, failingCdxgenType, toolOutputTail,
} from '../src/sources.js';
import { manifestSourcesFrom } from '../src/reconcile.js';
import { COMMIT } from './helpers.js';

const clock = fixedClock('2026-11-28T10:00:00.000Z');
const dirs: string[] = [];
afterEach(async () => {
  await Promise.all(dirs.splice(0).map((d) => rm(d, { recursive: true, force: true })));
});
async function repo(files: Record<string, string>): Promise<string> {
  const root = await mkdtemp(join(tmpdir(), 'vc-partial-'));
  dirs.push(root);
  for (const [rel, content] of Object.entries(files)) {
    await mkdir(dirname(join(root, rel)), { recursive: true });
    await writeFile(join(root, rel), content);
  }
  return root;
}
class Checkout implements GitHubClient {
  private readonly base = new FakeGitHubClient();
  readFile = this.base.readFile.bind(this.base);
  listRepoTeams = this.base.listRepoTeams.bind(this.base);
  mergePullRequest = this.base.mergePullRequest.bind(this.base);
  constructor(private readonly path: string) {}
  async checkout(_c: TenantContext) { return { path: this.path, cleanup: async () => {} }; }
}

const COCOA_CRASH = `Something went wrong when trying to execute cocoapods -- Set the environment variable 'CDXGEN_DEBUG_MODE=debug' to troubleshoot cocoapods related errors
file:///opt/cdxgen/lib/helpers/utils.js:18548
TypeError: Cannot read properties of undefined (reading 'trim')
    at fullScanCocoaPod (file:///opt/cdxgen/lib/helpers/utils.js:18548:15)
    at buildObjectForCocoaPod (file:///opt/cdxgen/lib/helpers/utils.js:18444:13)
    at createCocoaBom (file:///opt/cdxgen/lib/cli/index.js:7270:34)
    at async createMultiXBom (file:///opt/cdxgen/lib/cli/index.js:10250:17)
    at async createBom (file:///opt/cdxgen/lib/cli/index.js:11314:16)`;
const PY_PARSE = (root: string) => `Error while parsing the pyproject file ${root}/machine-learning/pyproject.toml. TomlError: Inline lists must be a single type
    at TOMLParser.parse (file:///opt/cdxgen/node_modules/@iarna/toml/lib/parser.js:45:22)
    at parsePyLockData (file:///opt/cdxgen/lib/helpers/utils.js:9452:23)
    at createPythonBom (file:///opt/cdxgen/lib/cli/index.js:5189:26) {`;
const RUBY_CRASH = `TypeError: x is not iterable\n    at parseGemfileLockData (file:///opt/cdxgen/lib/helpers/utils.js:1:1)\n    at createRubyBom (file:///opt/cdxgen/lib/cli/index.js:1:1)\n    at async createMultiXBom (file:///opt/cdxgen/lib/cli/index.js:1:1)`;

/** Scripted cdxgen: answers each run from `results` in order, writing `bom` when it exits 0. */
function cdxgen(_root: string, results: Partial<CommandResult>[], bom: object): CommandRunner & { args: string[][] } {
  const args: string[][] = [];
  return {
    args,
    async run(cmd) {
      if (cmd.bin === 'git') return { exitCode: 0, stdout: COMMIT, stderr: '' };
      args.push(cmd.args);
      const r = { exitCode: 0, stdout: '', stderr: '', ...results[args.length - 1] };
      if (r.exitCode === 0) await writeFile(cmd.args[cmd.args.indexOf('--output') + 1]!, JSON.stringify(bom));
      return r;
    },
  };
}
const gem = (root: string, name: string, version: string) => ({
  type: 'library', name, version, purl: `pkg:gem/${name}@${version}`, 'bom-ref': `pkg:gem/${name}@${version}`, properties: [{ name: 'SrcFile', value: join(root, 'Gemfile.lock') }],
});
const bomWith = (components: object[]) => ({ bomFormat: 'CycloneDX', specVersion: '1.6', version: 1, metadata: { tools: { components: [{ name: 'cdxgen', version: '12.9.2' }] } }, components });

async function generate(root: string, runner: CommandRunner) {
  const tempDir = await mkdtemp(join(tmpdir(), 'vc-partial-tmp-'));
  dirs.push(tempDir);
  const ctx = tenantContext(T);
  const src = new CdxgenRepoSource({ runner, github: new Checkout(root), clock, sandbox: false, vendored: false, tempDirs: { create: async () => tempDir, remove: async () => {} } });
  return { sbom: await src.generateSbom(ctx, sampleTarget()), logs: JSON.stringify((ctx.logger as RecordingLogger).lines) };
}

describe('cdxgen arguments and sandbox', () => {
  it('excludes every toolchain type and never fails the whole run on one extractor', () => {
    expect([...CDXGEN_EXCLUDED_TYPES]).toEqual(['maven', 'gradle', 'sbt', 'go', 'swift', 'cocoa', 'clojure', 'haskell', 'r', 'dart']);
    const args = cdxgenArgs('/repo', [], '/tmp/x/bom.json').join(' ');
    for (const t of ['swift', 'cocoa', 'clojure', 'haskell', 'r', 'dart']) expect(args).toContain(`--exclude-type ${t}`);
    expect(args).toContain('--no-fail-on-error');
    expect(cdxgenArgs('/repo', [], '/tmp/x/bom.json', ['python']).join(' ')).toContain('--exclude-type python');
    expect(cdxgenSandboxEnv({ cdxgenRoot: '/c', checkout: '/r', tempDir: '/t', runningAsRoot: false }).COCOA_FULL_SCAN).toBe('false');
  });

  it('failingCdxgenType: the extractor in the crash stack, else the tool it could not run', () => {
    expect(failingCdxgenType(COCOA_CRASH)).toBe('cocoa');
    // A non-fatal Python parse error before a fatal Ruby crash: the crash (last builder) wins.
    expect(failingCdxgenType(`${PY_PARSE('/r')}\n${RUBY_CRASH}`)).toBe('ruby');
    expect(failingCdxgenType('cdxgen lacks execute permission for swift')).toBe('swift');
    expect(failingCdxgenType('| SECURE MODE: Environment audit |')).toBeUndefined();
  });

  it('cdxgenOutputGaps: tools it could not run and files it could not parse, repo-relative', () => {
    expect(cdxgenOutputGaps(`${PY_PARSE('/work/repo')}\nSomething went wrong when trying to execute cocoapods -- Set ...\n`, '/work/repo')).toEqual([
      'cdxgen could not run cocoapods (CocoaPods): tool execution is disabled; those dependencies may be incomplete',
      'machine-learning/pyproject.toml: cdxgen could not parse this file; its dependencies may be missing or lack direct/dev flags',
    ]);
    expect(cdxgenOutputGaps('Error while parsing /etc/passwd. x', '/work/repo')).toEqual([]);
  });

  it('toolOutputTail drops the secure-mode audit table and keeps the cause', () => {
    const out = ['+----+', '| SECURE MODE: Environment audit |', '| GH_TOKEN | ghp_abcdefghijklmnopqrstuvwxyz1234 |', COCOA_CRASH, ...Array.from({ length: 30 }, (_, i) => `progress ${i}`)].join('\n');
    const tail = toolOutputTail(out, '/repo');
    expect(tail).not.toContain('SECURE MODE');
    expect(tail).not.toContain('ghp_');
    expect(tail).toContain('Something went wrong when trying to execute cocoapods');
    expect(tail).toContain('at createCocoaBom');
    expect(tail.split('\n').at(-1)).toBe('progress 29');
  });
});

describe('CdxgenRepoSource partial failure', () => {
  it('retries once without the crashing type and records a gap; the other ecosystems survive', async () => {
    const root = await repo({ 'Gemfile.lock': 'GEM\n  specs:\n    rake (13.2.1)\n', 'ml/pyproject.toml': '[project]\nname="ml"\n' });
    const runner = cdxgen(root, [{ exitCode: 1, stderr: PY_PARSE(root).replace('{', 'TypeError: boom\n    at createPythonBom (x)') }, {}], bomWith([gem(root, 'rake', '13.2.1')]));
    const { sbom, logs } = await generate(root, runner);
    expect(runner.args).toHaveLength(2);
    expect(runner.args[0]!.join(' ')).not.toContain('--exclude-type python');
    expect(runner.args[1]!.join(' ')).toContain('--exclude-type python');
    expect(sbom.components.map((c) => c.name)).toEqual(['rake']);
    expect(sbom.coverageGaps).toContain('cdxgen failed on Python projects (exit code 1); they were excluded from this scan, so their dependencies come only from cvecatcher\'s own manifest readers or are missing');
    expect(logs).toContain('"failing_type":"python"');
    expect(logs).not.toContain(root);
  });

  it('fails (with the cause in the detail) when the failing type is unknown or the retry fails too', async () => {
    const root = await repo({});
    const unknown = cdxgen(root, [{ exitCode: 1, stdout: '| SECURE MODE |\nSegmentation fault' }], bomWith([]));
    const e1 = await generate(root, unknown).catch((e: unknown) => e);
    expect(e1).toBeInstanceOf(SbomGenerationError);
    expect(unknown.args).toHaveLength(1);
    expect((e1 as SbomGenerationError).detail).toContain('Segmentation fault');

    const twice = cdxgen(root, [{ exitCode: 1, stderr: RUBY_CRASH }, { exitCode: 1, stderr: RUBY_CRASH }], bomWith([]));
    await expect(generate(root, twice)).rejects.toThrow(SbomGenerationError);
    expect(twice.args).toHaveLength(2);
  });

  it('wordpress-ios shape: exit 0, gems kept, SwiftPM named as a gap instead of a crash', async () => {
    const resolved = JSON.stringify({ pins: [{ identity: 'zipfoundation', location: 'https://github.com/weichsel/ZIPFoundation', state: { version: '0.9.20' } }], version: 3 });
    const root = await repo({
      'Gemfile.lock': 'GEM\n  specs:\n    rake (13.2.1)\n    json (2.21.2)\n', 'Package.swift': '.package(path: "Modules")', 'Package.resolved': resolved,
      'Modules/Package.resolved': resolved,
    });
    const runner = cdxgen(root, [{}], bomWith([gem(root, 'rake', '13.2.1'), gem(root, 'json', '2.21.2')]));
    const { sbom } = await generate(root, runner);
    expect(runner.args).toHaveLength(1);
    expect(runner.args[0]!.join(' ')).toContain('--exclude-type swift');
    expect(sbom.components).toHaveLength(2);
    expect(sbom.coverageGaps).toEqual(['2 files: Modules/Package.resolved, Package.resolved: SwiftPM pins are not inventoried yet (2 entries)']);
  });

  it('reconcile parse failures become coverage gaps (the CLI logger is a no-op sink)', async () => {
    const root = await repo({ 'pnpm-lock.yaml': "lockfileVersion: '9.0'\n---\nlockfileVersion: '9.0'\n" });
    const source = manifestSourcesFrom({
      npm: { parseManifest: () => [], parseLockfile: () => { throw Object.assign(new Error(`cannot parse pnpm-lock.yaml: invalid YAML: Source contains multiple documents\n  at ${root}/pnpm-lock.yaml`), { name: 'ManifestParseError' }); } },
    });
    const runner = cdxgen(root, [{}], bomWith([]));
    const tempDir = await mkdtemp(join(tmpdir(), 'vc-partial-tmp-'));
    dirs.push(tempDir);
    const sbom = await new CdxgenRepoSource({ runner, github: new Checkout(root), clock, sandbox: false, vendored: false, manifestSources: source, tempDirs: { create: async () => tempDir, remove: async () => {} } })
      .generateSbom(tenantContext(T), sampleTarget());
    // Reported once (as unreadable), not a second time by the census.
    expect(sbom.coverageGaps).toEqual([
      'pnpm-lock.yaml: could not be read (ManifestParseError: cannot parse pnpm-lock.yaml: invalid YAML: Source contains multiple documents); versions, direct and dev flags from this file are missing',
    ]);
  });

  it('applyDevTreeScope: assets added after reconcile (Go, Gradle, Maven) in testdata/ or fixtures/ are development', () => {
    const a = (manifestPath: string) => ({ id: manifestPath, tenantId: T, kind: 'package' as const, ecosystem: 'go' as const, name: 'm', version: '1.0.0', purl: 'pkg:golang/m@1.0.0', location: { targetId: 'x', manifestPath, direct: true } });
    const sbom = { id: 's', tenantId: T, targetId: 'x', format: 'cyclonedx-1.6' as const, generatedAt: '', generator: { name: 'cdxgen', version: '1' }, sourceRevision: COMMIT,
      components: [a('pkg/plugins/manager/testdata/app/go.mod'), a('go.mod'), a('web/__fixtures__/package.json')] };
    expect(applyDevTreeScope(sbom).components.map((c) => c.location.scope)).toEqual(['development', undefined, 'development']);
  });
});
