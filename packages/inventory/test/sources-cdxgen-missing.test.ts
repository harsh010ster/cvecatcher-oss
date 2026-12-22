/** A missing cdxgen never crashes the default (reader-first) inventory; it becomes one named gap. */
import { describe, expect, it } from 'vitest';
import { FakeGitHubClient, T, fixedClock, sampleTarget, tenantContext } from '@cvecatcher/contracts/fakes';
import type { CommandRunner, GitHubClient, TenantContext } from '@cvecatcher/contracts';
import { READER_FIRST_ECOSYSTEMS } from '../src/reconcile.js';
import { CDXGEN_INSTALL_HINT, CDXGEN_MISSING_GAP, CdxgenNotInstalledError, CdxgenRepoSource, findOnPath, classifyGapLine } from '../src/sources.js';
import { CHECKOUT, COMMIT } from './helpers.js';

const MISSING = 'cdxgen-not-installed-wp85';
const clock = fixedClock('2026-11-29T10:00:00.000Z');
class CheckoutGitHub implements GitHubClient {
  private readonly fake = new FakeGitHubClient();
  readFile = this.fake.readFile.bind(this.fake);
  listRepoTeams = this.fake.listRepoTeams.bind(this.fake);
  mergePullRequest = this.fake.mergePullRequest.bind(this.fake);
  async checkout(_c: TenantContext, _repo: string, _ref: string) { return { path: CHECKOUT, cleanup: async () => {} }; }
}

/** git answers; cdxgen behaves as given (never reached in the sandboxed case). */
function tools(cdxgen: (args: string[]) => Promise<Awaited<ReturnType<CommandRunner['run']>>>) {
  const calls: string[] = [];
  const runner: CommandRunner = {
    async run(cmd) {
      calls.push(cmd.bin);
      if (cmd.bin === 'git') return { exitCode: 0, stdout: COMMIT, stderr: '' };
      return cdxgen(cmd.args);
    },
  };
  return { runner, calls };
}

const source = (runner: CommandRunner, extra: Partial<ConstructorParameters<typeof CdxgenRepoSource>[0]> = {}) => new CdxgenRepoSource({
  runner, github: new CheckoutGitHub(), clock, bin: MISSING, vendored: false, tempDirs: { create: async () => '/tmp/vc-wp85-none', remove: async () => {} }, ...extra,
});

describe('CdxgenRepoSource without cdxgen installed', () => {
  it('reader-first, sandboxed (the CLI default): cdxgen is never spawned, readers proceed, one named gap with the install command', async () => {
    expect(findOnPath(MISSING)).toBeNull();
    const { runner, calls } = tools(async () => { throw new Error('must not run'); });
    const sbom = await source(runner, { readerEcosystems: READER_FIRST_ECOSYSTEMS }).generateSbom(tenantContext(T), sampleTarget());
    expect(calls).toEqual(['git']);
    expect(sbom.generator.name).toBe('cvecatcher-readers');
    expect(sbom.coverageGaps).toContain(CDXGEN_MISSING_GAP);
    expect(CDXGEN_MISSING_GAP).toContain(CDXGEN_INSTALL_HINT);
    expect(sbom.gaps).toContainEqual({ kind: 'not-inventoried', count: 1, detail: CDXGEN_MISSING_GAP });
    expect(classifyGapLine(CDXGEN_MISSING_GAP).kind).toBe('not-inventoried');
  });

  it('unsandboxed: a spawn ENOENT, or an exit with no output while the binary is not on PATH, is the same gap', async () => {
    const enoent = tools(async () => { throw Object.assign(new Error('spawn ENOENT'), { code: 'ENOENT' }); });
    const a = await source(enoent.runner, { readerEcosystems: READER_FIRST_ECOSYSTEMS, sandbox: false }).generateSbom(tenantContext(T), sampleTarget());
    expect(a.coverageGaps).toContain(CDXGEN_MISSING_GAP);
    const silent = tools(async () => ({ exitCode: 1, stdout: '', stderr: '' }));
    const b = await source(silent.runner, { readerEcosystems: READER_FIRST_ECOSYSTEMS, sandbox: false }).generateSbom(tenantContext(T), sampleTarget());
    expect(silent.calls).toEqual(['git', MISSING]);
    expect(b.coverageGaps).toContain(CDXGEN_MISSING_GAP);
  });

  it('cdxgen asked for explicitly (no reader families): a clear error that says how to install it', async () => {
    const { runner } = tools(async () => { throw new Error('must not run'); });
    const err = await source(runner).generateSbom(tenantContext(T), sampleTarget()).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(CdxgenNotInstalledError);
    expect((err as Error).message).toContain(CDXGEN_INSTALL_HINT);
    // And the option overrides the default either way.
    const gap = await source(runner, { whenCdxgenMissing: 'gap' }).generateSbom(tenantContext(T), sampleTarget());
    expect(gap.coverageGaps).toContain(CDXGEN_MISSING_GAP);
  });
});

describe('cdxgen sandbox with hoisted dependencies (worker image layout, WP-86/87 finding)', () => {
  it('can read the hoisted deps of an `npm install --prefix` cdxgen', async () => {
    const { mkdtempSync, mkdirSync, writeFileSync, symlinkSync, realpathSync } = await import('node:fs');
    const { tmpdir } = await import('node:os');
    const { join } = await import('node:path');
    const { cdxgenSandboxEnv, resolveCdxgenRoot } = await import('../src/sources.js');
    const root = realpathSync(mkdtempSync(join(tmpdir(), 'cdx-')));
    const pkg = join(root, 'node_modules/@cyclonedx/cdxgen');
    mkdirSync(join(pkg, 'bin'), { recursive: true });
    writeFileSync(join(pkg, 'package.json'), '{}');
    writeFileSync(join(pkg, 'bin/cdxgen.js'), '');
    mkdirSync(join(root, 'node_modules/.bin'));
    symlinkSync('../@cyclonedx/cdxgen/bin/cdxgen.js', join(root, 'node_modules/.bin/cdxgen'));
    mkdirSync(join(root, 'node_modules/yaml'));
    const env = cdxgenSandboxEnv({ cdxgenRoot: resolveCdxgenRoot(join(root, 'node_modules/.bin/cdxgen')), checkout: '/r', tempDir: '/t', runningAsRoot: false });
    expect(env.NODE_OPTIONS).toContain(`--allow-fs-read=${join(root, 'node_modules')}`);
    expect(env.NODE_OPTIONS).toContain(`--allow-fs-read=${pkg}`);
  });
});
