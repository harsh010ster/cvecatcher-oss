/**
 * One source of truth for the SBOM tool versions. deploy/docker/TOOLS.md pins them; versions.ts (the generator
 * version and install hint used here) and the Dockerfiles must agree. Runs deploy/docker/tests/check-dockerfiles.mjs,
 * which nothing in CI ran before, and checks that it really detects drift.
 */
import { execFile } from 'node:child_process';
import { cp, mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import { afterAll, describe, expect, it } from 'vitest';
import { CDXGEN_VERSION, SYFT_VERSION } from '../src/versions.js';
import { CDXGEN_INSTALL_HINT } from '../src/sources.js';

const run = promisify(execFile);
const repoRoot = fileURLToPath(new URL('../../../', import.meta.url));
const check = (root: string) => run(process.execPath, [join(root, 'deploy/docker/tests/check-dockerfiles.mjs')])
  .then((r) => ({ code: 0, out: r.stdout + r.stderr }), (e: { code: number; stdout: string; stderr: string }) => ({ code: e.code, out: e.stdout + e.stderr }));
const dirs: string[] = [];
afterAll(async () => { await Promise.all(dirs.map((d) => rm(d, { recursive: true, force: true }))); });

describe('tool versions (TOOLS.md is the source of truth)', () => {
  it('versions.ts matches deploy/docker/TOOLS.md, and the deploy checks pass', async () => {
    const tools = await readFile(join(repoRoot, 'deploy/docker/TOOLS.md'), 'utf8');
    const row = (arg: string) => new RegExp(`^\\|[^|]+\\|\\s*([0-9][^|\\s]*)\\s*\\|\\s*\`${arg}\``, 'm').exec(tools)?.[1];
    expect(CDXGEN_VERSION).toBe(row('CDXGEN_VERSION'));
    expect(SYFT_VERSION).toBe(row('SYFT_VERSION'));
    expect(CDXGEN_INSTALL_HINT).toContain(`@cyclonedx/cdxgen@${CDXGEN_VERSION}`);
    const r = await check(repoRoot);
    expect(r.out).toContain('deploy/docker checks OK');
    expect(r.code).toBe(0);
  }, 30_000);

  it('the check fails on drift between versions.ts and TOOLS.md (tested on a known-bad copy)', async () => {
    const root = await mkdtemp(join(tmpdir(), 'vc-tools-'));
    dirs.push(root);
    await cp(join(repoRoot, 'deploy/docker'), join(root, 'deploy/docker'), { recursive: true });
    await cp(join(repoRoot, 'package.json'), join(root, 'package.json'));
    const versions = await readFile(join(repoRoot, 'packages/inventory/src/versions.ts'), 'utf8');
    await mkdir(join(root, 'packages/inventory/src'), { recursive: true });
    await writeFile(join(root, 'packages/inventory/src/versions.ts'), versions.replace(`'${CDXGEN_VERSION}'`, "'0.0.1'"));
    const r = await check(root);
    expect(r.code).toBe(1);
    expect(r.out).toContain('CDXGEN_VERSION=0.0.1 but TOOLS.md says cdxgen');
  }, 30_000);
});
