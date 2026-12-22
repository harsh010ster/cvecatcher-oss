import { mkdirSync, mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { FakeGitHubClient, RecordingLogger, T, fixedClock, sampleTarget, tenantContext } from '@cvecatcher/contracts/fakes';
import type { GitHubClient, TenantContext } from '@cvecatcher/contracts';
import { ScriptedCommandRunner } from '@cvecatcher/platform-core';
import { CdxgenRepoSource, cdxgenSandboxEnv, CDXGEN_EXCLUDED_TYPES, SbomGenerationError, SyftOciSource, cdxgenArgs, syftArgs, toolOutputTail } from '../src/sources.js';
// Test-fixture directories are excluded by default, so cdxgen gets their globs too.
import { TEST_FIXTURE_GLOBS } from '../src/test-fixtures.js';
import { CDXGEN_VERSION, INVENTORY_TOOL_VERSIONS, SYFT_VERSION } from '../src/versions.js';
import { CHECKOUT, COMMIT, DIGEST, fixtureText } from './helpers.js';

const clock = fixedClock('2026-11-20T10:00:00.000Z');

class CheckoutGitHub implements GitHubClient {
  private readonly base = new FakeGitHubClient();
  readonly checkouts: { repo: string; ref: string }[] = [];
  cleanups = 0;
  path = CHECKOUT;
  readFile = this.base.readFile.bind(this.base);
  listRepoTeams = this.base.listRepoTeams.bind(this.base);
  mergePullRequest = this.base.mergePullRequest.bind(this.base);
  async checkout(_c: TenantContext, repo: string, ref: string) {
    this.checkouts.push({ repo, ref });
    return { path: this.path, cleanup: async () => { this.cleanups++; } };
  }
}

const TMP = '/tmp/vc-cdxgen-test';
const tempDirs = { create: async () => TMP, remove: async () => {} };
// Sandbox env is asserted separately; tests resolve the cdxgen package root to a fixed path.
const sandboxed = { tempDirs, cdxgenRoot: '/opt/cdxgen' };
const cdxgenKey = ['cdxgen', ...cdxgenArgs(CHECKOUT, TEST_FIXTURE_GLOBS, `${TMP}/bom.json`)].join(' ');
const files = (content: string) => ({
  reads: [] as string[],
  async readFile(p: string) { this.reads.push(p); return content; },
});

describe('CdxgenRepoSource', () => {
  it('checks out the repo, runs pinned cdxgen safely and maps the BOM', async () => {
    const github = new CheckoutGitHub();
    const runner = new ScriptedCommandRunner({ 'git rev-parse HEAD': { stdout: `${COMMIT}\n` }, [cdxgenKey]: { stdout: 'progress noise' } });
    const reader = files(fixtureText('cdxgen-node-monorepo.json'));
    const src = new CdxgenRepoSource({ runner, github, clock, files: reader, ...sandboxed });
    const ctx = tenantContext(T);

    const sbom = await src.generateSbom(ctx, sampleTarget());
    expect(github.checkouts).toEqual([{ repo: 'acme/payments', ref: 'main' }]);
    expect(runner.calls).toEqual(['git rev-parse HEAD', cdxgenKey]);
    expect(cdxgenKey).toContain('--no-install-deps');
    expect(reader.reads).toEqual([`${TMP}/bom.json`]); // never written into the customer checkout
    expect(github.cleanups).toBe(1);
    expect(sbom).toMatchObject({ tenantId: T, targetId: 'tgt-payments', sourceRevision: COMMIT, generatedAt: '2026-11-20T10:00:00.000Z', generator: { name: 'cdxgen', version: '12.9.2' } });
    expect(sbom.components).toHaveLength(6);
    expect(sbom.components.every((c) => !c.location.manifestPath?.startsWith('/'))).toBe(true);
    // Logs carry ids and counts only.
    const logged = JSON.stringify((ctx.logger as RecordingLogger).lines);
    expect(logged).not.toContain(CHECKOUT);
    expect(logged).not.toContain('progress noise');
  });

  it('supports repos only', () => {
    const src = new CdxgenRepoSource({ runner: new ScriptedCommandRunner({}), github: new CheckoutGitHub(), clock });
    expect(src.key).toBe('cdxgen-repo');
    expect(src.supports(sampleTarget())).toBe(true);
    expect(src.supports(sampleTarget({ kind: 'image' }))).toBe(false);
  });

  it('fails on a non-zero exit and still cleans up the checkout', async () => {
    const github = new CheckoutGitHub();
    const runner = new ScriptedCommandRunner({ 'git rev-parse HEAD': { stdout: COMMIT }, [cdxgenKey]: { exitCode: 2, stderr: 'boom ghp_abcdefghijklmnopqrstuvwxyz' } });
    const src = new CdxgenRepoSource({ runner, github, clock, files: files(''), ...sandboxed });
    const err = await src.generateSbom(tenantContext(T), sampleTarget()).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(SbomGenerationError);
    expect(String(err)).not.toContain('ghp_');
    expect(github.cleanups).toBe(1);
  });

  it('fails when HEAD of a real checkout cannot be resolved (a folder without .git is scanned: sources-no-git.test.ts)', async () => {
    const github = new CheckoutGitHub();
    github.path = mkdtempSync(join(tmpdir(), 'vc-git-'));
    mkdirSync(join(github.path, '.git'));
    const runner = new ScriptedCommandRunner({ 'git rev-parse HEAD': { exitCode: 128, stderr: 'fatal: unable to read tree (corrupt object)' } });
    const src = new CdxgenRepoSource({ runner, github, clock, files: files(''), ...sandboxed });
    await expect(src.generateSbom(tenantContext(T), sampleTarget())).rejects.toThrow(SbomGenerationError);
    expect(github.cleanups).toBe(1);
  });

  it('falls back to the pinned version when the BOM does not name the tool', async () => {
    const runner = new ScriptedCommandRunner({ 'git rev-parse HEAD': { stdout: COMMIT }, [cdxgenKey]: {} });
    const src = new CdxgenRepoSource({ runner, github: new CheckoutGitHub(), clock, files: files('{"bomFormat":"CycloneDX","components":[]}'), ...sandboxed });
    expect((await src.generateSbom(tenantContext(T), sampleTarget())).generator).toEqual({ name: 'cdxgen', version: CDXGEN_VERSION });
  });
});

describe('SyftOciSource', () => {
  const image = sampleTarget({ id: 'tgt-img', kind: 'image', ref: 'ghcr.io/acme/payments:1.4.2' });
  const syftKey = ['syft', ...syftArgs(image.ref)].join(' ');

  it('scans the image from the registry with CycloneDX 1.6 JSON output', async () => {
    const runner = new ScriptedCommandRunner({ [syftKey]: { stdout: fixtureText('syft-alpine-node-image.json') } });
    const src = new SyftOciSource({ runner, clock });
    const sbom = await src.generateSbom(tenantContext(T), image);
    expect(runner.calls).toEqual(['syft scan registry:ghcr.io/acme/payments:1.4.2 --output cyclonedx-json@1.6 --quiet']);
    expect(sbom).toMatchObject({ targetId: 'tgt-img', sourceRevision: DIGEST, generator: { name: 'syft', version: '1.57.1' } });
    expect(sbom.components.map((c) => c.name)).toEqual(['busybox', 'musl', 'org.apache.logging.log4j:log4j-core', 'lodash']);
  });

  it('supports images only and rejects option-like refs', async () => {
    const src = new SyftOciSource({ runner: new ScriptedCommandRunner({}), clock });
    expect(src.key).toBe('syft-oci');
    expect(src.supports(image)).toBe(true);
    expect(src.supports(sampleTarget())).toBe(false);
    await expect(src.generateSbom(tenantContext(T), { ...image, ref: '--config=/etc/passwd' })).rejects.toThrow(/invalid image reference/);
    await expect(src.generateSbom(tenantContext(T), { ...image, ref: 'img; rm -rf /' })).rejects.toThrow(/invalid image reference/);
  });

  it('fails on non-zero exit or non-CycloneDX output', async () => {
    await expect(new SyftOciSource({ runner: new ScriptedCommandRunner({ [syftKey]: { exitCode: 1 } }), clock }).generateSbom(tenantContext(T), image)).rejects.toThrow(SbomGenerationError);
    await expect(new SyftOciSource({ runner: new ScriptedCommandRunner({ [syftKey]: { stdout: 'nope' } }), clock }).generateSbom(tenantContext(T), image)).rejects.toThrow(/Invalid CycloneDX/);
  });
});

describe('tool versions', () => {
  it('pins exact versions for deploy/', () => {
    expect(INVENTORY_TOOL_VERSIONS).toEqual({ cdxgen: { package: '@cyclonedx/cdxgen', version: CDXGEN_VERSION }, syft: { module: 'github.com/anchore/syft', version: SYFT_VERSION } });
    for (const v of [CDXGEN_VERSION, SYFT_VERSION]) expect(v).toMatch(/^\d+\.\d+\.\d+$/);
  });
});

describe('dogfood fixes: cdxgen robustness', () => {
  it('passes --no-validate and --exclude globs', () => {
    const args = cdxgenArgs('/repo', ['**/fixtures/**']);
    expect(args).toContain('--no-validate');
    expect(args.join(' ')).toContain('--exclude **/fixtures/**');
  });
  it('keeps a scrubbed tail of tool output in the error', () => {
    const tail = toolOutputTail('a\n[FATAL] /repo/x/pom.xml parent missing\nuser@acme.io ghp_abcdefghijklmnopqrstuvwxyz1234\n', '/repo');
    expect(tail).toContain('<checkout>/x/pom.xml');
    expect(tail).not.toContain('user@acme.io');
    expect(tail).not.toContain('ghp_abcdefghijklmnopqrstuvwxyz1234');
  });
});

describe('cdxgen sandbox (dogfood: WebGoat\'s ./mvnw ran despite --no-install-deps)', () => {
  it('never lets cdxgen spawn processes, excludes build-tool project types, and scopes file access', () => {
    const env = cdxgenSandboxEnv({ cdxgenRoot: '/opt/cdxgen', checkout: '/work/repo', tempDir: '/tmp/vc-cdxgen-1', runningAsRoot: false });
    expect(env.NODE_OPTIONS).toContain('--permission');
    expect(env.NODE_OPTIONS).not.toContain('--allow-child-process');
    expect(env.NODE_OPTIONS).not.toMatch(/--allow-fs-read=\*/);
    expect(env.NODE_OPTIONS).not.toContain('--allow-fs-write=/work/repo');
    expect(env.CDXGEN_TEMP_DIR).toBe('/tmp/vc-cdxgen-1');
    expect(env.CDXGEN_IN_CONTAINER).toBeUndefined();
    expect(cdxgenSandboxEnv({ cdxgenRoot: '/c', checkout: '/r', tempDir: '/t', runningAsRoot: true }).CDXGEN_IN_CONTAINER).toBe('true');
    const args = cdxgenArgs('/work/repo', [], '/tmp/vc-cdxgen-1/bom.json');
    for (const t of CDXGEN_EXCLUDED_TYPES) expect(args.join(' ')).toContain(`--exclude-type ${t}`);
    expect(args).toContain('/tmp/vc-cdxgen-1/bom.json');
  });

  it('passes the sandbox env to the runner', async () => {
    const seen: Record<string, string>[] = [];
    const runner = {
      async run(cmd: { bin: string; args: string[]; env?: Record<string, string> }) {
        if (cmd.bin === 'git') return { exitCode: 0, stdout: `${COMMIT}\n`, stderr: '' };
        seen.push(cmd.env ?? {});
        return { exitCode: 0, stdout: '', stderr: '' };
      },
    };
    const src = new CdxgenRepoSource({ runner, github: new CheckoutGitHub(), clock, files: files('{"bomFormat":"CycloneDX","components":[]}'), ...sandboxed });
    await src.generateSbom(tenantContext(T), sampleTarget());
    expect(seen[0]?.NODE_OPTIONS).toContain('--permission');
    expect(seen[0]?.NODE_OPTIONS).toContain('--allow-fs-read=/opt/cdxgen');
    expect(seen[0]?.CDXGEN_TEMP_DIR).toBe(TMP);
  });
});

describe('Maven without running the build (dogfood WebGoat)', () => {
  it('uses the Gradle resolver for pom.xml projects when it also resolves POMs, and never runs Maven', async () => {
    const { mkdtemp, writeFile } = await import('node:fs/promises');
    const { tmpdir } = await import('node:os');
    const { join } = await import('node:path');
    const root = await mkdtemp(join(tmpdir(), 'vc-checkout-'));
    await writeFile(join(root, 'pom.xml'), '<project><artifactId>webgoat</artifactId></project>');
    await writeFile(join(root, 'mvnw'), '#!/bin/sh\ntouch pwned\n');
    const github: GitHubClient = { ...new CheckoutGitHub(), checkout: async () => ({ path: root, cleanup: async () => {} }) } as unknown as GitHubClient;
    const bins: string[] = [];
    const runner = {
      async run(cmd: { bin: string }) {
        bins.push(cmd.bin);
        return cmd.bin === 'git' ? { exitCode: 0, stdout: `${COMMIT}\n`, stderr: '' } : { exitCode: 0, stdout: '', stderr: '' };
      },
    };
    const poms: string[] = [];
    const gradleResolver = {
      resolve: async () => ({ packages: [], gaps: [] }),
      resolvePoms: async (f: { relPath: string }[]) => {
        poms.push(...f.map((x) => x.relPath));
        return { packages: [{ name: 'org.apache.commons:commons-lang3', version: '3.14.0', direct: true, scope: 'runtime' as const, manifestPath: 'pom.xml' }], gaps: [] };
      },
    };
    const src = new CdxgenRepoSource({ runner, github, clock, files: files('{"bomFormat":"CycloneDX","components":[]}'), gradleResolver, ...sandboxed });
    const sbom = await src.generateSbom(tenantContext(T), sampleTarget());
    expect(poms).toEqual(['pom.xml']);
    expect(bins).toEqual(['git', 'cdxgen']);
    expect(sbom.components.map((a) => [a.purl, a.location.manifestPath, a.location.scope])).toEqual([['pkg:maven/org.apache.commons/commons-lang3@3.14.0', 'pom.xml', 'runtime']]);

    // Without any resolver the Maven project is a coverage gap, never a silent "0 packages".
    const off = await new CdxgenRepoSource({ runner, github, clock, files: files('{"bomFormat":"CycloneDX","components":[]}'), ...sandboxed }).generateSbom(tenantContext(T), sampleTarget());
    expect(off.coverageGaps?.some((g) => g.startsWith('Maven: 1 pom.xml project(s)'))).toBe(true);
  });
});
