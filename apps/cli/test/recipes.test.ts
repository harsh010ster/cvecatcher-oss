/**
 * The scan's findings carry where to fix them (line, declaredIn, introducedBy, scope) and a FixRecipe built by
 * Watch's own builder. products/watch does not export `buildFixRecipe` from its barrel yet (integrator follow-up in
 * the PR), so this test reaches it by path; production code reads it from the barrel (recipes.ts watchRecipeBuilder).
 */
import { copyFile, mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { gzipSync } from 'node:zlib';
import { afterEach, describe, expect, it } from 'vitest';
import type { Asset, CommandRunner, FixCandidate, HttpClient } from '@cvecatcher/contracts';
import { T } from '@cvecatcher/contracts/fakes';
import { NodeCommandRunner } from '@cvecatcher/platform-core';
import { buildFixRecipe } from '../../../products/watch/src/remediation/recipe.js';
import { attachRecipes, knownFiles, recipeAsset, watchRecipeBuilder, type RecipeBuilder } from '../src/recipes.js';
import { scan, scanAsset } from '../src/scan.js';

const realBuilder = buildFixRecipe as unknown as RecipeBuilder;

const asset = (over: Partial<Asset['location']> & { name?: string; version?: string } = {}): Asset => {
  const { name = 'koa', version = '2.0.0', ...loc } = over;
  return {
    id: `a-${name}`, tenantId: T, kind: 'package', ecosystem: 'npm', purl: `pkg:npm/${name}@${version}`, name, version,
    location: { targetId: 't1', manifestPath: 'yarn.lock', direct: true, ...loc },
  };
};
const fix = (over: Partial<FixCandidate> = {}): FixCandidate => ({
  currentVersion: '2.0.0', targetVersion: '2.15.4', bump: 'minor', fixedVersions: ['2.15.4'], remainingAdvisories: [], withinConstraint: true, foundAt: '2026-12-01T00:00:00.000Z', ...over,
});

describe('scanAsset: where to fix, in the finding', () => {
  it('carries line, declaredIn, introducedBy and scope when known; nothing else', () => {
    expect(scanAsset(asset())).toEqual({ name: 'koa', version: '2.0.0', ecosystem: 'npm', purl: 'pkg:npm/koa@2.0.0', manifestPath: 'yarn.lock', direct: true });
    expect(scanAsset(asset({ manifestPath: 'package.json', line: 12, scope: 'development' }))).toMatchObject({ manifestPath: 'package.json', line: 12, scope: 'development' });
    expect(scanAsset(asset({ declaredIn: { path: 'apps/web/package.json', line: 3 } })).declaredIn).toEqual({ path: 'apps/web/package.json', line: 3 });
    const t = scanAsset(asset({ name: 'qs', direct: false, introducedBy: [['express@4.17.1', 'body-parser@1.19.0']] }));
    expect(t.introducedBy).toEqual([['express@4.17.1', 'body-parser@1.19.0']]);
    expect(Object.keys(scanAsset(asset({ line: 0, introducedBy: [], declaredIn: { path: '' } })))).toEqual(['name', 'version', 'ecosystem', 'purl', 'manifestPath', 'direct']);
  });
});

describe('attachRecipes', () => {
  it('recipeAsset: a direct dependency without a line of its own is shown to the builder at its declaring manifest', () => {
    const a = asset({ declaredIn: { path: 'apps/web/package.json', line: 3 } });
    expect(recipeAsset(a).location).toMatchObject({ manifestPath: 'apps/web/package.json', line: 3, direct: true });
    const transitive = asset({ direct: false, declaredIn: { path: 'package.json', line: 1 } });
    expect(recipeAsset(transitive)).toBe(transitive);
    const own = asset({ manifestPath: 'package.json', line: 4, declaredIn: { path: 'x/package.json', line: 9 } });
    expect(recipeAsset(own)).toBe(own);
  });

  it('a workspace member\'s dependency, attributed to the root yarn.lock: the member\'s package.json line, yarn, run in the member', async () => {
    const assets = [asset({ declaredIn: { path: 'apps/web/package.json', line: 3 } })];
    const fixes: (FixCandidate | null)[] = [fix()];
    const files = { 'apps/web/package.json': '{\n  "dependencies": {\n    "koa": "^2.0.0"\n  }\n}\n' } as Record<string, string>;
    const n = await attachRecipes({ assets, fixes, adapters: {}, read: async (p) => files[p] ?? null, files: new Set(['yarn.lock', 'apps/web/package.json']), build: realBuilder });
    expect(n).toBe(1);
    expect(fixes[0]!.recipe).toMatchObject({ kind: 'direct', file: 'apps/web/package.json', line: 3, workingDir: 'apps/web', withinRange: true });
    expect(fixes[0]!.recipe!.commands.join(' ')).toMatch(/^yarn /);
    expect(fixes[0]!.recipe!.changes).toContain('yarn.lock');
  });

  it('one build per asset and fix, whatever the number of advisories; a failing builder leaves the fix without a recipe', async () => {
    let calls = 0;
    const counting: RecipeBuilder = async (i) => { calls++; return { kind: 'direct', file: i.asset.location.manifestPath ?? '', commands: ['npm install koa@2.15.4'], workingDir: '', changes: [], withinRange: true }; };
    const a = asset({ manifestPath: 'package.json', line: 2 });
    const fixes: (FixCandidate | null)[] = [fix(), fix(), null];
    expect(await attachRecipes({ assets: [a, a, a], fixes, adapters: {}, read: async () => null, files: new Set(), build: counting })).toBe(2);
    expect(calls).toBe(1);
    expect(fixes[2]).toBeNull();
    const logs: string[] = [];
    const broken: (FixCandidate | null)[] = [fix()];
    expect(await attachRecipes({ assets: [a], fixes: broken, adapters: {}, read: async () => null, files: new Set(), build: async () => { throw new TypeError('x'); }, log: (m) => logs.push(m) })).toBe(0);
    expect(broken[0]!.recipe).toBeUndefined();
    expect(logs).toEqual(['  fix recipe skipped for koa@2.0.0: TypeError']);
    // A fix that already has a recipe keeps it.
    const kept = fix({ recipe: { kind: 'direct', file: 'x', commands: [], workingDir: '', changes: [], withinRange: true } });
    const same: (FixCandidate | null)[] = [kept];
    await attachRecipes({ assets: [a], fixes: same, adapters: {}, read: async () => null, files: new Set(), build: counting });
    expect(same[0]).toBe(kept);
  });

  it('knownFiles: every manifest path and declaredIn path of the SBOM', () => {
    expect([...knownFiles([asset(), asset({ manifestPath: 'b/yarn.lock', declaredIn: { path: 'b/package.json', line: 1 } })])].sort()).toEqual(['b/package.json', 'b/yarn.lock', 'yarn.lock']);
  });

  it('the production builder is read from the Watch barrel (undefined until it exports buildFixRecipe)', () => {
    expect(watchRecipeBuilder === undefined || typeof watchRecipeBuilder === 'function').toBe(true);
  });
});

// ---------------------------------------------------------------- through scan() (as the free public scan runs it)

const KEV_URL = 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json';
const EPSS_URL = 'https://epss.empiricalsecurity.com/epss_scores-current.csv.gz';
const RESPONSES: Record<string, string | Uint8Array> = {
  [KEV_URL]: JSON.stringify({ dateReleased: '2026-11-28T00:00:00.000Z', vulnerabilities: [] }),
  [EPSS_URL]: gzipSync('#model_version:v2026.06.15,score_date:2026-11-28T00:00:00Z\ncve,epss,percentile\n'),
  'https://registry.npmjs.org/lodash': JSON.stringify({ name: 'lodash', versions: { '4.17.20': {}, '4.17.21': {}, '4.17.22': {} } }),
};
const http: HttpClient = {
  async request(req) {
    const body = RESPONSES[req.url];
    if (body === undefined) return { status: 404, headers: {}, body: new Uint8Array() };
    return { status: 200, headers: {}, body: typeof body === 'string' ? new TextEncoder().encode(body) : body };
  },
};
const runner: CommandRunner = {
  async run(cmd) {
    if (cmd.bin === 'git') return { exitCode: 0, stdout: '0123456789abcdef0123456789abcdef01234567\n', stderr: '' };
    if (cmd.bin === 'unzip') return new NodeCommandRunner().run(cmd);
    throw new Error(`unexpected command ${cmd.bin}`);
  },
};
const dirs: string[] = [];
afterEach(async () => { await Promise.all(dirs.splice(0).map((d) => rm(d, { recursive: true, force: true }))); });

describe('scan(): findings with declaredIn and a recipe', () => {
  it('a direct dependency attributed to package-lock.json is declared at package.json line 5; the recipe points there', async () => {
    const root = await mkdtemp(join(tmpdir(), 'vc-cli-wp125-'));
    dirs.push(root);
    const checkout = join(root, 'repo');
    await mkdir(checkout, { recursive: true });
    await writeFile(join(checkout, 'package.json'), '{\n  "name": "demo",\n  "version": "1.0.0",\n  "dependencies": {\n    "lodash": "^4.17.0"\n  }\n}\n');
    await writeFile(join(checkout, 'package-lock.json'), JSON.stringify({
      name: 'demo', version: '1.0.0', lockfileVersion: 3, requires: true,
      packages: {
        '': { name: 'demo', version: '1.0.0', dependencies: { lodash: '^4.17.0' } },
        'node_modules/lodash': { version: '4.17.20', resolved: 'https://registry.npmjs.org/lodash/-/lodash-4.17.20.tgz', integrity: 'sha512-AAAA' },
      },
    }));
    await mkdir(join(root, 'osv-mirror', 'npm'), { recursive: true });
    await copyFile(new URL('./fixtures/osv-npm-all.zip', import.meta.url), join(root, 'osv-mirror', 'npm', 'all.zip'));
    const r = await scan({
      path: checkout, name: 'acme/demo', dbDir: join(root, 'advdb'), internetFacing: false, environment: 'prod', checkFixes: true,
      refreshEnrichment: false, exclude: [], resolveTransitive: false, log: () => {}, inventory: 'readers',
      deps: { http, runner, now: () => new Date('2026-11-29T12:00:00.000Z'), cdxgenSandbox: false, recipeBuilder: realBuilder },
    });
    expect(r.findings.length).toBeGreaterThan(0);
    for (const f of r.findings) {
      expect(f.asset).toMatchObject({ name: 'lodash', manifestPath: 'package-lock.json', direct: true, declaredIn: { path: 'package.json', line: 5 } });
      expect(f.asset.line).toBeUndefined();
      expect(f.fix?.recipe).toMatchObject({ kind: 'direct', file: 'package.json', line: 5, workingDir: '', withinRange: true });
      expect(f.fix!.recipe!.commands.join(' ')).toContain('lodash@4.17.21');
      expect(f.fix!.recipe!.changes).toContain('package-lock.json');
    }
  }, 60_000);
});
