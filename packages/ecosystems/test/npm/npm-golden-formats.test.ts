/**
 * Reader fixes found by the JS golden cases (apps/cli/test/golden/{hono,deno-fresh,woocommerce,metabase,immich-web})
 * and a yarn berry lockfile from a real repo checked against osv-scanner 2.7.1's package list.
 */
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { parseNpmLockfile, type LockfileDeclaration, type ManifestFiles } from '../../src/npm/index.js';

const fx = (f: string) => readFileSync(fileURLToPath(new URL(`./fixtures/${f}`, import.meta.url)), 'utf8');
const cmp = (a: string, b: string) => (a < b ? -1 : a > b ? 1 : 0);
const rows = (ds: LockfileDeclaration[]) =>
  ds.map((d) => `${d.manifestPath}|${d.name}@${d.resolved}|${d.direct ? 'direct' : 'transitive'}|${d.scope ?? '-'}${d.nonRegistry ? '|nonRegistry' : ''}`);
function repo(files: Record<string, string>): ManifestFiles {
  return { read: (p) => files[p], listDirs: () => [] };
}

// ---------------------------------------------------------------- deno.lock v2
/** Excerpt of hono v4.13.9 benchmarks/routers-deno/deno.lock (Deno 1.3x, lockfile v2): npm.specifiers + npm.packages. */
const DENO_V2 = JSON.stringify({
  version: '2',
  remote: { 'https://deno.land/std@0.200.0/assert/mod.ts': 'abc' },
  npm: {
    specifiers: { 'find-my-way': 'find-my-way@7.6.0', 'koa-router@12': 'koa-router@12.0.0' },
    packages: {
      'find-my-way@7.6.0': { integrity: 'sha512-x', dependencies: { 'fast-deep-equal': 'fast-deep-equal@3.1.3', 'safe-regex2': 'safe-regex2@2.0.0' } },
      'fast-deep-equal@3.1.3': { integrity: 'sha512-x', dependencies: {} },
      'safe-regex2@2.0.0': { integrity: 'sha512-x', dependencies: { ret: 'ret@0.2.2' } },
      'ret@0.2.2': { integrity: 'sha512-x', dependencies: {} },
      'koa-router@12.0.0': { integrity: 'sha512-x', dependencies: { 'path-to-regexp': 'path-to-regexp@6.2.1' } },
      'path-to-regexp@6.2.1': { integrity: 'sha512-x', dependencies: {} },
    },
  },
});

describe('deno.lock v2 (golden hono: benchmarks/routers-deno)', () => {
  it('reads npm.packages as the graph and npm.specifiers as the root imports', () => {
    expect(rows(parseNpmLockfile('benchmarks/routers-deno/deno.lock', DENO_V2))).toEqual([
      'benchmarks/routers-deno/deno.lock|fast-deep-equal@3.1.3|transitive|runtime',
      'benchmarks/routers-deno/deno.lock|find-my-way@7.6.0|direct|runtime',
      'benchmarks/routers-deno/deno.lock|koa-router@12.0.0|direct|runtime',
      'benchmarks/routers-deno/deno.lock|path-to-regexp@6.2.1|transitive|runtime',
      'benchmarks/routers-deno/deno.lock|ret@0.2.2|transitive|runtime',
      'benchmarks/routers-deno/deno.lock|safe-regex2@2.0.0|transitive|runtime',
    ]);
    const direct = parseNpmLockfile('deno.lock', DENO_V2).filter((d) => d.direct).map((d) => `${d.name} ${d.constraint}`);
    expect(direct).toEqual(['find-my-way *', 'koa-router 12']);
  });

  it('a v2 lockfile with only remote modules has no npm packages; a v1 lockfile (no version) is still refused', () => {
    expect(parseNpmLockfile('deno.lock', JSON.stringify({ version: '2', remote: { 'https://x/mod.ts': 'abc' } }))).toEqual([]);
    expect(() => parseNpmLockfile('deno.lock', JSON.stringify({ 'https://deno.land/std/mod.ts': 'abc' }))).toThrow(/not a deno lockfile/);
  });
});

// ---------------------------------------------------------------- package-lock.json: link targets, field precedence
/** immich v1.138.1 web/package-lock.json, reduced: `@immich/sdk: file:../open-api/typescript-sdk`, happy-dom in deps and devDeps. */
const IMMICH_WEB_LOCK = JSON.stringify({
  name: 'immich-web', version: '1.138.1', lockfileVersion: 3, requires: true,
  packages: {
    '': {
      name: 'immich-web', version: '1.138.1',
      dependencies: { '@immich/sdk': 'file:../open-api/typescript-sdk', 'happy-dom': '^18.0.1', 'lodash-es': '^4.17.21' },
      devDependencies: { '@types/node': '^22.14.1', 'happy-dom': '^18.0.1', typescript: '^5.8.3' },
    },
    '../open-api/typescript-sdk': {
      name: '@immich/sdk', version: '1.138.1',
      dependencies: { '@oazapfts/runtime': '^1.0.2' },
      devDependencies: { '@types/node': '^22.17.0', typescript: '^5.3.3' },
    },
    'node_modules/@immich/sdk': { resolved: '../open-api/typescript-sdk', link: true },
    'node_modules/@types/node': { version: '22.14.1', dev: true, dependencies: { 'undici-types': '~6.21.0' } },
    'node_modules/happy-dom': { version: '18.0.1', dev: true },
    'node_modules/lodash-es': { version: '4.17.21' },
    'node_modules/typescript': { version: '5.8.3', dev: true },
    'node_modules/undici-types': { version: '6.21.0', dev: true },
  },
});

describe('package-lock.json (golden immich-web)', () => {
  const files = repo({ 'web/package.json': '{}', 'open-api/typescript-sdk/package.json': '{}' });
  const decl = parseNpmLockfile('web/package-lock.json', IMMICH_WEB_LOCK, files);

  it("a file: link target outside the lockfile's directory never resolves into its node_modules", () => {
    // npm does not install a link target's dependencies (install-links=false); the SDK's own lockfile declares them.
    expect(decl.filter((d) => d.manifestPath.startsWith('open-api/'))).toEqual([]);
    expect(rows(decl)).toEqual([
      'web/package-lock.json|@types/node@22.14.1|direct|development',
      'web/package-lock.json|happy-dom@18.0.1|direct|development',
      'web/package-lock.json|lodash-es@4.17.21|direct|runtime',
      'web/package-lock.json|typescript@5.8.3|direct|development',
      'web/package-lock.json|undici-types@6.21.0|transitive|development',
    ]);
  });

  it('a package in both dependencies and devDependencies is a dev dependency, as npm (and the lock flag) has it', () => {
    expect(decl.find((d) => d.name === 'happy-dom')).toMatchObject({ direct: true, scope: 'development', constraint: '^18.0.1' });
  });

  it('a link target inside the lockfile directory (a workspace) still resolves through the hoisted node_modules', () => {
    const lock = JSON.stringify({
      lockfileVersion: 3,
      packages: {
        '': { workspaces: ['packages/*'] },
        'packages/a': { name: 'a', dependencies: { lodash: '^4.17.0' } },
        'node_modules/a': { resolved: 'packages/a', link: true },
        'node_modules/lodash': { version: '4.17.21' },
      },
    });
    expect(rows(parseNpmLockfile('package-lock.json', lock, repo({ 'packages/a/package.json': '{}' })))).toEqual([
      'packages/a/package.json|lodash@4.17.21|direct|runtime',
    ]);
  });

  it('a link target outside resolves its own nested node_modules entries, never the parent directory chain', () => {
    const lock = JSON.stringify({
      lockfileVersion: 3,
      packages: {
        '': { dependencies: { sdk: 'file:../sdk' } },
        '../sdk': { name: 'sdk', dependencies: { a: '1', b: '1' } },
        '../sdk/node_modules/a': { version: '1.0.0' },
        'node_modules/sdk': { resolved: '../sdk', link: true },
        'node_modules/b': { version: '1.0.0' },
      },
    });
    expect(rows(parseNpmLockfile('web/package-lock.json', lock))).toEqual([
      'sdk/package.json|a@1.0.0|direct|runtime',
      // Package-lock flags are authoritative: no `dev`/`optional` flag means a production install.
      'web/package-lock.json|b@1.0.0|transitive|runtime',
    ]);
  });
});

// ---------------------------------------------------------------- yarn berry, real lockfile
/**
 * prettier/prettier 3.10.1 (deda65f): yarn 4, lockfile __metadata v10, one workspace, a `patch:` resolution
 * (typescript), 1,032 entries. The expected package list is osv-scanner 2.7.1's (`scan source --all-packages`) for
 * this yarn.lock: none of the five golden repos uses yarn berry, so this fixture is its ground truth.
 */
describe('yarn berry (prettier 3.10.1, against osv-scanner 2.7.1)', () => {
  const decl = parseNpmLockfile('yarn.lock', fx('prettier-3.10.1.yarn.lock'), repo({ 'package.json': fx('prettier-3.10.1.package.json') }));
  const pkg = JSON.parse(fx('prettier-3.10.1.package.json')) as Record<string, Record<string, string>>;

  it('reads exactly the packages osv-scanner reads', () => {
    const ours = [...new Set(decl.map((d) => `${d.name}@${d.resolved}`))].sort(cmp);
    const theirs = fx('prettier-3.10.1.osv-scanner.txt').split('\n').filter(Boolean).sort(cmp);
    expect(theirs).toHaveLength(1030);
    expect(ours).toEqual(theirs);
  });

  it("direct = the root package.json's dependencies (runtime) and devDependencies (development)", () => {
    const direct = decl.filter((d) => d.direct);
    expect(direct.map((d) => d.name).sort(cmp)).toEqual([...Object.keys(pkg.dependencies!), ...Object.keys(pkg.devDependencies!)].sort(cmp));
    // flow-estree is a devDependency that the runtime dependency flow-parser also requires: on the lockfile row it
    // stands for that copy too, so it is runtime (checked by hand in the yarn.lock).
    const runtimeAnyway = new Set(['flow-estree']);
    for (const d of direct) expect(d.scope, d.name).toBe(pkg.dependencies![d.name] !== undefined || runtimeAnyway.has(d.name) ? 'runtime' : 'development');
    expect(direct.every((d) => d.manifestPath === 'yarn.lock')).toBe(true);
  });

  it('the patch: protocol resolves to the patched npm version; the workspace itself is never declared', () => {
    expect(decl.filter((d) => d.name === 'typescript').map((d) => `${d.resolved}|${d.direct}|${d.scope}|${d.nonRegistry ?? false}`)).toEqual(['6.0.3|true|runtime|false']);
    expect(decl.some((d) => d.name === 'prettier' && d.resolved === '0.0.0-use.local')).toBe(false);
    expect(decl.find((d) => d.name === 'prettier' && d.resolved === '3.10.0')).toMatchObject({ direct: true, scope: 'development' });
  });
});
