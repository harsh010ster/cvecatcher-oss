import { describe, expect, it } from 'vitest';
import { chainsFromGraph, type ChainGraph } from '../../src/where/chains.js';
import { declaringManifests, lockfileChains } from '../../src/where/index.js';
import type { ManifestFiles } from '../../src/npm/lockfiles.js';

const files = (m: Record<string, string>): ManifestFiles => ({
  read: (p) => m[p],
  listDirs: (d) => [...new Set(Object.keys(m).filter((k) => k.startsWith(d ? `${d}/` : '')).map((k) => k.slice(d ? d.length + 1 : 0).split('/')).filter((s) => s.length > 1).map((s) => s[0]!))].sort(),
});
const byLabel = (r: { name: string; version: string; chains: string[][] }[] | undefined) => Object.fromEntries((r ?? []).map((c) => [`${c.name}@${c.version}`, c.chains]));

function graph(edges: Record<string, string[]>, roots: string[]): ChainGraph {
  const nodes = new Map<string, { name: string; version: string; children: Set<string> }>();
  for (const id of new Set([...Object.keys(edges), ...Object.values(edges).flat(), ...roots])) {
    const [name, version] = id.split('@') as [string, string];
    nodes.set(id, { name, version, children: new Set(edges[id] ?? []) });
  }
  return { nodes, importers: [{ deps: roots.map((node) => ({ node })) }] };
}

describe('chainsFromGraph', () => {
  it('shortest chains first, from the direct dependency down to the parent', () => {
    const r = byLabel(chainsFromGraph(graph({ 'express@4': ['body-parser@1', 'qs@6'], 'body-parser@1': ['qs@6'], 'koa@2': ['x@1'], 'x@1': ['y@1'], 'y@1': ['qs@6'] }, ['express@4', 'koa@2'])));
    expect(r['qs@6']).toEqual([['express@4'], ['express@4', 'body-parser@1'], ['koa@2', 'x@1', 'y@1']]);
    expect(r['body-parser@1']).toEqual([['express@4']]);
    expect(r['express@4']).toBeUndefined();
  });

  it('is cycle safe and keeps at most 5 chains per package', () => {
    const edges: Record<string, string[]> = { 'a@1': ['b@1'], 'b@1': ['a@1', 'z@1'] };
    const roots = ['a@1'];
    for (let i = 0; i < 9; i++) { edges[`r${i}@1`] = ['z@1']; roots.push(`r${i}@1`); }
    const r = byLabel(chainsFromGraph(graph(edges, roots)));
    expect(r['z@1']).toHaveLength(5);
    expect(r['z@1']!.every((c) => c.length === 1)).toBe(true);
    // a > b > a is a cycle: never a chain for a (it is only direct), and the search terminates.
    expect(r['a@1']).toBeUndefined();
    expect(r['b@1']).toEqual([['a@1']]);
  });

  it('bounded work: a dense graph stops after maxWork edge visits and stays deterministic', () => {
    const edges: Record<string, string[]> = {};
    const ids = Array.from({ length: 300 }, (_, i) => `p${i}@1`);
    for (const id of ids) edges[id] = ids;
    const g = graph(edges, ids.slice(0, 10));
    const a = chainsFromGraph(g, { maxWork: 5_000 });
    expect(chainsFromGraph(g, { maxWork: 5_000 })).toEqual(a);
    expect(a.every((c) => c.chains.length <= 5)).toBe(true);
  });

  it('collapses lockfile nodes with the same name@version (nested copies, peer variants)', () => {
    const g: ChainGraph = {
      nodes: new Map([
        ['A', { name: 'a', version: '1', children: ['L1', 'L2'] }],
        ['L1', { name: 'lodash', version: '4', children: [] }],
        ['L2', { name: 'lodash', version: '4', children: [] }],
      ]),
      importers: [{ deps: [{ node: 'A' }] }],
    };
    expect(byLabel(chainsFromGraph(g))['lodash@4']).toEqual([['a@1']]);
  });
});

describe('lockfileChains per lockfile', () => {
  it('package-lock.json v3: nested node_modules resolution, workspaces, aliases', () => {
    const lock = JSON.stringify({
      lockfileVersion: 3,
      packages: {
        '': { name: 'root', workspaces: ['packages/*'], dependencies: { express: '^4.17.1', 'my-lodash': 'npm:lodash@^4' } },
        'packages/web': { name: 'web', dependencies: { koa: '^2' } },
        'node_modules/web': { resolved: 'packages/web', link: true },
        'node_modules/express': { version: '4.17.1', dependencies: { 'body-parser': '1.19.0', qs: '6.7.0' } },
        'node_modules/body-parser': { version: '1.19.0', dependencies: { qs: '6.7.0' } },
        'node_modules/qs': { version: '6.7.0' },
        'node_modules/express/node_modules/qs': { version: '6.11.0' },
        'node_modules/my-lodash': { name: 'lodash', version: '4.17.21' },
        'node_modules/koa': { version: '2.15.0', dependencies: { qs: '^6' } },
      },
    });
    const r = byLabel(lockfileChains('package-lock.json', lock, files({ 'package.json': '{}', 'packages/web/package.json': '{}' })));
    expect(r['qs@6.11.0']).toEqual([['express@4.17.1']]);
    expect(r['qs@6.7.0']).toEqual([['koa@2.15.0'], ['express@4.17.1', 'body-parser@1.19.0']]);
    expect(r['body-parser@1.19.0']).toEqual([['express@4.17.1']]);
    expect(r['lodash@4.17.21']).toBeUndefined();
  });

  it('pnpm-lock.yaml v9: snapshots with peer suffixes', () => {
    const lock = [
      "lockfileVersion: '9.0'", 'importers:', '  .:', '    dependencies:', '      vitest:', '        specifier: ^2.1.0', '        version: 2.1.9(@types/node@22.0.0)',
      'packages:', '  vitest@2.1.9:', '    resolution: {integrity: sha512-a}', '  vite@5.4.21:', '    resolution: {integrity: sha512-b}', '  esbuild@0.21.5:', '    resolution: {integrity: sha512-c}',
      '  \'@types/node@22.0.0\':', '    resolution: {integrity: sha512-d}',
      'snapshots:', '  vitest@2.1.9(@types/node@22.0.0):', '    dependencies:', '      vite: 5.4.21(@types/node@22.0.0)', '  vite@5.4.21(@types/node@22.0.0):', '    dependencies:',
      '      esbuild: 0.21.5', '      \'@types/node\': 22.0.0', '  esbuild@0.21.5: {}', '  \'@types/node@22.0.0\': {}', '',
    ].join('\n');
    const r = byLabel(lockfileChains('pnpm-lock.yaml', lock));
    expect(r['vite@5.4.21']).toEqual([['vitest@2.1.9']]);
    expect(r['esbuild@0.21.5']).toEqual([['vitest@2.1.9', 'vite@5.4.21']]);
  });

  it('yarn.lock v1 and berry', () => {
    const v1 = [
      '# yarn lockfile v1', '', 'express@^4.17.1:', '  version "4.17.1"', '  dependencies:', '    qs "6.7.0"', '', 'qs@6.7.0:', '  version "6.7.0"', '',
    ].join('\n');
    expect(byLabel(lockfileChains('yarn.lock', v1, files({ 'package.json': JSON.stringify({ dependencies: { express: '^4.17.1' } }) })))['qs@6.7.0']).toEqual([['express@4.17.1']]);
    const berry = [
      '__metadata:', '  version: 8', '', '"app@workspace:.":', '  version: 0.0.0-use.local', '  resolution: "app@workspace:."', '  dependencies:', '    express: "npm:^4.17.1"',
      '  languageName: unknown', '  linkType: soft', '', '"express@npm:^4.17.1":', '  version: 4.17.1', '  resolution: "express@npm:4.17.1"', '  dependencies:', '    qs: "npm:6.7.0"',
      '  languageName: node', '  linkType: hard', '', '"qs@npm:6.7.0":', '  version: 6.7.0', '  resolution: "qs@npm:6.7.0"', '  languageName: node', '  linkType: hard', '',
    ].join('\n');
    expect(byLabel(lockfileChains('yarn.lock', berry, files({ 'package.json': JSON.stringify({ name: 'app', dependencies: { express: '^4.17.1' } }) })))['qs@6.7.0']).toEqual([['express@4.17.1']]);
  });

  it('poetry.lock and uv.lock', () => {
    const poetry = [
      '[[package]]', 'name = "fastapi"', 'version = "0.110.0"', '[package.dependencies]', 'starlette = ">=0.36"', 'pydantic = ">=1"', '',
      '[[package]]', 'name = "starlette"', 'version = "0.36.3"', '[package.dependencies]', 'anyio = ">=3"', '',
      '[[package]]', 'name = "anyio"', 'version = "4.3.0"', '', '[[package]]', 'name = "pydantic"', 'version = "2.6.0"', '',
    ].join('\n');
    const r = byLabel(lockfileChains('poetry.lock', poetry, files({ 'pyproject.toml': '[tool.poetry.dependencies]\npython = "^3.11"\nfastapi = "^0.110"\n' })));
    expect(r['anyio@4.3.0']).toEqual([['fastapi@0.110.0', 'starlette@0.36.3']]);
    expect(r['starlette@0.36.3']).toEqual([['fastapi@0.110.0']]);
    const uv = [
      'version = 1', '[[package]]', 'name = "app"', 'version = "0.1.0"', 'source = { editable = "." }', 'dependencies = [{ name = "httpx" }]', '',
      '[[package]]', 'name = "httpx"', 'version = "0.27.0"', 'source = { registry = "https://pypi.org/simple" }', 'dependencies = [{ name = "h11" }]', '',
      '[[package]]', 'name = "h11"', 'version = "0.14.0"', 'source = { registry = "https://pypi.org/simple" }', '',
    ].join('\n');
    expect(byLabel(lockfileChains('backend/uv.lock', uv, files({ 'backend/pyproject.toml': '[project]\nname = "app"\ndependencies = ["httpx"]\n' })))['h11@0.14.0']).toEqual([['httpx@0.27.0']]);
    expect(lockfileChains('Pipfile.lock', '{}')).toBeUndefined();
  });

  it('Cargo.lock (several versions of one crate), Gemfile.lock, composer.lock', () => {
    const cargo = [
      'version = 3', '[[package]]', 'name = "app"', 'version = "0.1.0"', 'dependencies = ["rand 0.8.5", "serde"]', '',
      '[[package]]', 'name = "rand"', 'version = "0.8.5"', 'source = "registry+https://github.com/rust-lang/crates.io-index"', 'dependencies = ["libc", "rand_core 0.6.4"]', '',
      '[[package]]', 'name = "rand_core"', 'version = "0.6.4"', 'source = "registry+https://github.com/rust-lang/crates.io-index"', '',
      '[[package]]', 'name = "rand_core"', 'version = "0.5.1"', 'source = "registry+https://github.com/rust-lang/crates.io-index"', '',
      '[[package]]', 'name = "libc"', 'version = "0.2.150"', 'source = "registry+https://github.com/rust-lang/crates.io-index"', '',
      '[[package]]', 'name = "serde"', 'version = "1.0.0"', 'source = "registry+https://github.com/rust-lang/crates.io-index"', 'dependencies = ["rand_core 0.5.1"]', '',
    ].join('\n');
    const c = byLabel(lockfileChains('Cargo.lock', cargo));
    expect(c['rand_core@0.6.4']).toEqual([['rand@0.8.5']]);
    expect(c['rand_core@0.5.1']).toEqual([['serde@1.0.0']]);
    expect(c['libc@0.2.150']).toEqual([['rand@0.8.5']]);
    const gem = [
      'GEM', '  remote: https://rubygems.org/', '  specs:', '    actionpack (7.1.0)', '      rack (>= 2.2.4)', '      rack-test (>= 0.6.3)', '    rack (3.0.8)', '    rack-test (2.1.0)',
      '      rack (>= 1.3)', '    nokogiri (1.15.4-x86_64-linux)', '      racc (~> 1.4)', '    racc (1.7.1)', '', 'PLATFORMS', '  x86_64-linux', '', 'DEPENDENCIES', '  actionpack', '  nokogiri', '',
    ].join('\n');
    const g = byLabel(lockfileChains('Gemfile.lock', gem));
    expect(g['rack@3.0.8']).toEqual([['actionpack@7.1.0'], ['actionpack@7.1.0', 'rack-test@2.1.0']]);
    expect(g['racc@1.7.1']).toEqual([['nokogiri@1.15.4']]);
    const lock = JSON.stringify({
      packages: [
        { name: 'laravel/framework', version: 'v10.0.0', require: { php: '^8.1', 'symfony/console': '^6.2' } },
        { name: 'symfony/console', version: 'v6.4.0', require: { 'symfony/string': '^6' } },
        { name: 'symfony/string', version: 'v6.4.0' },
      ],
      'packages-dev': [{ name: 'phpunit/phpunit', version: '10.0.0', require: { 'symfony/string': '^6' } }],
    });
    const withJson = byLabel(lockfileChains('composer.lock', lock, files({ 'composer.json': JSON.stringify({ require: { 'laravel/framework': '^10' }, 'require-dev': { 'phpunit/phpunit': '^10' } }) })));
    expect(withJson['symfony/string@v6.4.0']).toEqual([['phpunit/phpunit@10.0.0'], ['laravel/framework@v10.0.0', 'symfony/console@v6.4.0']]);
    // Without composer.json: roots are the packages nothing requires.
    expect(byLabel(lockfileChains('composer.lock', lock))['symfony/console@v6.4.0']).toEqual([['laravel/framework@v10.0.0']]);
  });

  it('files without a graph are undefined; declaring manifests per lockfile', () => {
    for (const p of ['go.sum', 'gradle.lockfile', 'pubspec.lock', 'package.json']) expect(lockfileChains(p, '')).toBeUndefined();
    expect(declaringManifests('web/package-lock.json')).toEqual(['web/package.json']);
    expect(declaringManifests('backend/uv.lock')).toEqual(['backend/pyproject.toml']);
    expect(declaringManifests('Pipfile.lock')).toEqual(['Pipfile']);
    expect(declaringManifests('pom.xml')).toEqual(['pom.xml']);
    expect(declaringManifests('src/App/packages.lock.json')).toEqual([]);
  });
});

describe('chainsFromGraph: same name@version under one parent', () => {
  it('expands each lockfile node, so a second node with different children keeps its subtree', () => {
    const n = (name: string, children: string[]) => ({ name, version: '1', children });
    const nodes = new Map([
      ['root', n('root', ['x1', 'x2'])], ['x1', n('x', ['p'])], ['x2', n('x', ['q'])], ['p', n('p', [])], ['q', n('q', [])],
    ]);
    const r = chainsFromGraph({ nodes, importers: [{ deps: [{ node: 'root' }] }] });
    expect(r.find((c) => c.name === 'p')?.chains).toEqual([['root@1', 'x@1']]);
    expect(r.find((c) => c.name === 'q')?.chains).toEqual([['root@1', 'x@1']]);
    expect(r.find((c) => c.name === 'x')?.chains).toEqual([['root@1']]); // still collapsed
  });
});
