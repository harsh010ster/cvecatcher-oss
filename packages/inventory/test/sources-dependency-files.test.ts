/** CdxgenRepoSource over a dependency-file checkout (GitHubClient.checkoutFiles) and fingerprint reuse. */
import { existsSync } from 'node:fs';
import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { FakeGitHubClient, RecordingLogger, T, fixedClock, sampleTarget, tenantContext } from '@cvecatcher/contracts/fakes';
import { sha256Hex, type GitHubClient, type RepoFileEntry, type Sbom, type TenantContext } from '@cvecatcher/contracts';
import { ScriptedCommandRunner } from '@cvecatcher/platform-core';
import { CdxgenRepoSource, dependencyFingerprint, INVENTORY_PIPELINE_VERSION, skippedFileGap } from '../src/sources.js';
import type { VendoredLibrarySource } from '../src/vendored/index.js';
import { CHECKOUT, COMMIT, fixtureText } from './helpers.js';

const clock = fixedClock('2026-11-29T10:00:00.000Z');
const TMP = '/tmp/vc-cdxgen-test';
const base = { clock, tempDirs: { create: async () => TMP, remove: async () => {} }, cdxgenRoot: '/opt/cdxgen' };
const BOM = fixtureText('cdxgen-node-monorepo.json');

/** A GitHub client whose checkoutFiles writes the given repo files (filtered by `match`) into a temp dir. */
class FilesGitHub implements GitHubClient {
  private readonly fake = new FakeGitHubClient();
  readFile = this.fake.readFile.bind(this.fake);
  listRepoTeams = this.fake.listRepoTeams.bind(this.fake);
  mergePullRequest = this.fake.mergePullRequest.bind(this.fake);
  readonly fullCheckouts: string[] = [];
  readonly asked: { repo: string; ref: string; offered: string[]; accepted: string[] }[] = [];
  dirs: string[] = [];
  cleanups = 0;
  constructor(private readonly repoFiles: Record<string, string>, private readonly skipped: { path: string; reason: string }[] = []) {}
  async checkout(_c: TenantContext, repo: string) {
    this.fullCheckouts.push(repo);
    return { path: CHECKOUT, cleanup: async () => {} };
  }
  async checkoutFiles(_c: TenantContext, repo: string, ref: string, match: (p: string) => boolean) {
    const dir = await mkdtemp(join(tmpdir(), 'vc-depfiles-test-'));
    this.dirs.push(dir);
    const offered = Object.keys(this.repoFiles).sort();
    const accepted = offered.filter(match);
    this.asked.push({ repo, ref, offered, accepted });
    const files: RepoFileEntry[] = [];
    for (const p of accepted) {
      await mkdir(dirname(join(dir, p)), { recursive: true });
      await writeFile(join(dir, p), this.repoFiles[p]!);
      files.push({ path: p, blobSha: sha256Hex(this.repoFiles[p]!).slice(0, 40) });
    }
    return { path: dir, commit: COMMIT, files, skipped: this.skipped, cleanup: async () => { this.cleanups++; await rm(dir, { recursive: true, force: true }); } };
  }
}

const REPO_FILES = {
  'package.json': '{"name":"app"}',
  'package-lock.json': '{"lockfileVersion":3,"packages":{}}',
  'src/index.ts': 'export const secret = 1;',
  'services/api/go.mod': 'module x\n',
  'fixtures/demo/package.json': '{}',
  'node_modules/left-pad/package.json': '{}',
};

const spyVendored = () => {
  const calls: string[] = [];
  const v: VendoredLibrarySource & { calls: string[] } = {
    calls,
    async scan(input) { calls.push(input.root); return { assets: [], libraries: [], submodules: [], coverageGaps: [] }; },
  };
  return v;
};

describe('CdxgenRepoSource with GitHubClient.checkoutFiles', () => {
  it('fetches only dependency files, never runs the vendored scan, and fingerprints the inputs', async () => {
    const github = new FilesGitHub(REPO_FILES);
    const vendored = spyVendored();
    const runner = new ScriptedCommandRunner({ 'cdxgen *': {} });
    const ctx = tenantContext(T);
    const sbom = await new CdxgenRepoSource({ ...base, runner, github, files: { readFile: async () => BOM }, vendored, exclude: ['fixtures/**'] })
      .generateSbom(ctx, sampleTarget());
    expect(github.fullCheckouts).toEqual([]);
    expect(github.asked).toHaveLength(1);
    expect(github.asked[0]!.repo).toBe('acme/payments');
    expect(github.asked[0]!.ref).toBe('main');
    // isDependencyFile, minus --exclude globs: source code, node_modules and excluded trees are never requested.
    expect(github.asked[0]!.accepted).toEqual(['package-lock.json', 'package.json', 'services/api/go.mod']);
    expect(runner.calls).toHaveLength(1); // cdxgen only: no `git rev-parse`, the commit comes from checkoutFiles
    expect(runner.calls[0]).toContain(github.dirs[0]!);
    expect(vendored.calls).toEqual([]);
    expect(github.cleanups).toBe(1);
    expect(sbom.sourceRevision).toBe(COMMIT);
    expect(sbom.components.length).toBeGreaterThan(0);
    const lines = ['package-lock.json', 'package.json', 'services/api/go.mod'].map((p) => `${p}\t${sha256Hex(REPO_FILES[p as keyof typeof REPO_FILES]).slice(0, 40)}`);
    // Inputs AND pipeline: the file lines' hash plus pipeline version and inventory configuration.
    expect(sbom.dependencyFingerprint).toBe(sha256Hex([
      `pipeline ${INVENTORY_PIPELINE_VERSION}`, 'readers ', 'exclude fixtures/**', 'resolution 0000', sha256Hex(lines.join('\n')),
    ].join('\n')));
    expect(JSON.stringify((ctx.logger as RecordingLogger).lines)).not.toContain('services/api');
  });

  it('returns the previous SBOM unchanged when the fingerprint matches (no reader or tool runs)', async () => {
    const github = new FilesGitHub(REPO_FILES);
    const first = await new CdxgenRepoSource({ ...base, runner: new ScriptedCommandRunner({ 'cdxgen *': {} }), github, files: { readFile: async () => BOM } })
      .generateSbom(tenantContext(T), sampleTarget());
    const runner = new ScriptedCommandRunner({}); // any command would throw
    const reads: string[] = [];
    const again = await new CdxgenRepoSource({ ...base, runner, github, files: { readFile: async (p) => { reads.push(p); return BOM; } }, vendored: spyVendored() })
      .generateSbom(tenantContext(T), sampleTarget(), { previous: first });
    expect(again).toBe(first);
    expect(runner.calls).toEqual([]);
    expect(reads).toEqual([]);
    expect(github.cleanups).toBe(2);
  });

  it('rebuilds when the fingerprint, the target or the generator differs', async () => {
    const github = new FilesGitHub(REPO_FILES);
    const src = new CdxgenRepoSource({ ...base, runner: new ScriptedCommandRunner({ 'cdxgen *': {} }), github, files: { readFile: async () => BOM } });
    const first = await src.generateSbom(tenantContext(T), sampleTarget());
    const changed: Sbom = { ...first, dependencyFingerprint: 'f'.repeat(64) };
    expect(await src.generateSbom(tenantContext(T), sampleTarget(), { previous: changed })).not.toBe(changed);
    expect(await src.generateSbom(tenantContext(T), sampleTarget(), { previous: { ...first, targetId: 'other' } })).not.toBe(first);
    const readers = new CdxgenRepoSource({ ...base, runner: new ScriptedCommandRunner({}), github, cdxgen: false });
    const rebuilt = await readers.generateSbom(tenantContext(T), sampleTarget(), { previous: first });
    expect(rebuilt).not.toBe(first);
    expect(rebuilt.generator.name).toBe('cvecatcher-readers');
    expect(rebuilt.dependencyFingerprint).toBe(first.dependencyFingerprint);
    expect(await src.generateSbom(tenantContext(T), sampleTarget(), { previous: null })).not.toBe(first);
  });

  it('vendoredScan: true uses a full checkout and runs the vendored scan as before (no fingerprint)', async () => {
    const github = new FilesGitHub(REPO_FILES);
    const vendored = spyVendored();
    const runner = new ScriptedCommandRunner({ 'git rev-parse HEAD': { stdout: `${COMMIT}\n` }, 'cdxgen *': {} });
    const sbom = await new CdxgenRepoSource({ ...base, runner, github, files: { readFile: async () => BOM }, vendored, vendoredScan: true })
      .generateSbom(tenantContext(T), sampleTarget());
    expect(github.asked).toEqual([]);
    expect(github.fullCheckouts).toEqual(['acme/payments']);
    expect(vendored.calls).toEqual([CHECKOUT]);
    expect(sbom.dependencyFingerprint).toBeUndefined();
  });

  it('names matched files the checkout could not write as coverage gaps', async () => {
    const skipped = [{ path: 'big/yarn.lock', reason: 'too-large' }, { path: 'link/package.json', reason: 'symlink' }];
    const github = new FilesGitHub({ 'package.json': '{}' }, skipped);
    const sbom = await new CdxgenRepoSource({ ...base, runner: new ScriptedCommandRunner({ 'cdxgen *': {} }), github, files: { readFile: async () => BOM } })
      .generateSbom(tenantContext(T), sampleTarget());
    expect(sbom.coverageGaps).toEqual(expect.arrayContaining(skipped.map(skippedFileGap)));
    expect(skippedFileGap(skipped[0]!)).toMatch(/^big\/yarn\.lock: dependency file not read because it is larger than the size cap/);
  });

  it('cleans up the dependency-file checkout when the pipeline fails', async () => {
    const github = new FilesGitHub(REPO_FILES);
    const runner = new ScriptedCommandRunner({ 'cdxgen *': { exitCode: 2, stderr: 'boom' } });
    await expect(new CdxgenRepoSource({ ...base, runner, github, files: { readFile: async () => BOM } }).generateSbom(tenantContext(T), sampleTarget())).rejects.toThrow(/cdxgen failed/);
    expect(github.cleanups).toBe(1);
    expect(existsSync(github.dirs[0]!)).toBe(false);
  });
});

describe('dependencyFingerprint', () => {
  it('is order-independent and changes with any path or blob', () => {
    const a = [{ path: 'b/go.mod', blobSha: '2' }, { path: 'a/package.json', blobSha: '1' }];
    expect(dependencyFingerprint(a)).toBe(dependencyFingerprint([...a].reverse()));
    expect(dependencyFingerprint(a)).toBe(sha256Hex('a/package.json\t1\nb/go.mod\t2'));
    expect(dependencyFingerprint(a)).not.toBe(dependencyFingerprint([{ path: 'b/go.mod', blobSha: '3' }, a[1]!]));
    expect(dependencyFingerprint([])).toBe(sha256Hex(''));
  });
});
