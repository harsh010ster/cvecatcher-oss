/**
 * A folder that is not a Git checkout (an unpacked tarball, a fresh `git init` without commits, git missing) is
 * scanned with an empty revision instead of failing with "git rev-parse failed: could not resolve HEAD".
 * Real git and real folders (git is available wherever the CLI suites run); no network.
 */
import { execFileSync } from 'node:child_process';
import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterAll, describe, expect, it } from 'vitest';
import { FakeGitHubClient, RecordingLogger, T, fixedClock, sampleTarget } from '@cvecatcher/contracts/fakes';
import type { CommandRunner, GitHubClient, TenantContext } from '@cvecatcher/contracts';
import { NodeCommandRunner, ScriptedCommandRunner } from '@cvecatcher/platform-core';
import { CdxgenRepoSource, SbomGenerationError, checkoutRevision } from '../src/sources.js';

const dirs: string[] = [];
afterAll(async () => { await Promise.all(dirs.map((d) => rm(d, { recursive: true, force: true }))); });
async function folder(init?: 'empty' | 'commit'): Promise<string> {
  const d = await mkdtemp(join(tmpdir(), 'vc-nogit-'));
  dirs.push(d);
  await writeFile(join(d, 'requirements.txt'), 'django==5.1.4\n');
  if (init) {
    const git = (...args: string[]) => execFileSync('git', args, { cwd: d, stdio: 'pipe', env: { ...process.env, GIT_CONFIG_NOSYSTEM: '1', HOME: d } });
    git('init', '-q');
    if (init === 'commit') {
      git('add', '.');
      git('-c', 'user.name=t', '-c', 'user.email=t@example.invalid', 'commit', '-q', '-m', 'init');
    }
  }
  return d;
}
const runner = new NodeCommandRunner();
const ctx = (logger = new RecordingLogger()): TenantContext => ({ tenantId: T, region: 'eu', logger });

describe('checkoutRevision', () => {
  it('a plain folder (unpacked tarball): empty revision, and a warning naming why', async () => {
    const logger = new RecordingLogger();
    // The folder must not sit inside another repository for this test: tmpdir() is outside this checkout.
    expect(await checkoutRevision(runner, await folder(), logger)).toBe('');
    expect(logger.lines.map((l) => l.msg)).toContain('not a git checkout with a commit; scanning without a revision');
  });

  it('a fresh git init without commits: empty revision', async () => {
    expect(await checkoutRevision(runner, await folder('empty'))).toBe('');
  });

  it('a checkout with a commit: its SHA', async () => {
    expect(await checkoutRevision(runner, await folder('commit'))).toMatch(/^[0-9a-f]{40}$/);
  });

  it('git not installed: empty revision', async () => {
    const missing: CommandRunner = { run: async () => { throw Object.assign(new Error('spawn git ENOENT'), { code: 'ENOENT' }); } };
    expect(await checkoutRevision(missing, await folder('commit'))).toBe('');
  });

  it('a real checkout whose HEAD cannot be read for another reason still fails', async () => {
    const broken = new ScriptedCommandRunner({ 'git rev-parse HEAD': { exitCode: 128, stderr: 'fatal: bad object HEAD (corrupt)' } });
    await expect(checkoutRevision(broken, await folder('empty'))).rejects.toThrow(SbomGenerationError);
  });
});

describe('CdxgenRepoSource over a folder that is not a Git checkout', () => {
  class Local implements GitHubClient {
    private readonly fake = new FakeGitHubClient();
    readFile = this.fake.readFile.bind(this.fake);
    listRepoTeams = this.fake.listRepoTeams.bind(this.fake);
    mergePullRequest = this.fake.mergePullRequest.bind(this.fake);
    constructor(private readonly path: string) {}
    async checkout() { return { path: this.path, cleanup: async () => {} }; }
  }

  it('builds the SBOM with an empty revision instead of failing', async () => {
    const dir = await folder();
    await mkdir(join(dir, 'sub'));
    const sbom = await new CdxgenRepoSource({ runner, github: new Local(dir), clock: fixedClock('2026-11-29T10:00:00.000Z'), cdxgen: false, vendored: false })
      .generateSbom(ctx(), sampleTarget());
    expect(sbom.sourceRevision).toBe('');
    expect(sbom.generator.name).toBe('cvecatcher-readers');
  });
});
