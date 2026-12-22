/** DeclaredIn candidates, the pubspec.yaml / Package.swift locators, and NuGet / mix.lock chains. */
import { describe, expect, it } from 'vitest';
import { declarationCandidates, declarationLines, lockfileChains, mixLockGraph, nugetLockGraph, pubspecLines, packageSwiftLines, cargoTomlLines } from '../../src/where/index.js';
import { chainsFromGraph } from '../../src/where/chains.js';
import { createEcosystemAdapters } from '../../src/stack.js';
import type { ManifestFiles } from '../../src/npm/lockfiles.js';

const files = (m: Record<string, string>): ManifestFiles => ({
  read: (p) => m[p],
  listDirs: (d) => [...new Set(Object.keys(m).filter((k) => k.startsWith(d ? `${d}/` : '')).map((k) => k.slice(d ? d.length + 1 : 0).split('/')).filter((s) => s.length > 1).map((s) => s[0]!))].sort(),
  listFiles: (d) => Object.keys(m).filter((k) => k.startsWith(d ? `${d}/` : '')).map((k) => k.slice(d ? d.length + 1 : 0)).filter((k) => !k.includes('/')).sort(),
});
const byLabel = (r: { name: string; version: string; chains: string[][] }[] | undefined) => Object.fromEntries((r ?? []).map((c) => [`${c.name}@${c.version}`, c.chains]));

describe('declarationCandidates', () => {
  it('a lockfile: its manifest first, then the npm workspace members it records (sorted), never itself', () => {
    const lock = JSON.stringify({
      lockfileVersion: 3,
      packages: {
        '': { name: 'root', workspaces: ['packages/*'], dependencies: { express: '^4.17.0' } },
        'packages/b': { name: 'b', dependencies: { koa: '^2.0.0' } },
        'packages/a': { name: 'a', dependencies: { lodash: '^4.17.0' } },
        'node_modules/a': { resolved: 'packages/a', link: true },
        'node_modules/b': { resolved: 'packages/b', link: true },
        'node_modules/express': { version: '4.17.1' },
        'node_modules/koa': { version: '2.0.0' },
        'node_modules/lodash': { version: '4.17.21' },
      },
    });
    const f = files({ 'web/package-lock.json': lock, 'web/package.json': '{}', 'web/packages/a/package.json': '{}', 'web/packages/b/package.json': '{}' });
    expect(declarationCandidates('web/package-lock.json', lock, f)).toEqual(['web/package.json', 'web/packages/a/package.json', 'web/packages/b/package.json']);
    // An unreadable lockfile still has its plain manifest.
    expect(declarationCandidates('web/package-lock.json', '{not json', f)).toEqual(['web/package.json']);
    expect(declarationCandidates('web/yarn.lock', undefined)).toEqual(['web/package.json']);
  });

  it('every lockfile family names its manifest', () => {
    expect(declarationCandidates('uv.lock', undefined)).toEqual(['pyproject.toml']);
    expect(declarationCandidates('poetry.lock', undefined)).toEqual(['pyproject.toml']);
    expect(declarationCandidates('pylock.toml', undefined)).toEqual(['pyproject.toml', 'Pipfile']);
    expect(declarationCandidates('api/Pipfile.lock', undefined)).toEqual(['api/Pipfile']);
    expect(declarationCandidates('Gemfile.lock', undefined)).toEqual(['Gemfile']);
    expect(declarationCandidates('composer.lock', undefined)).toEqual(['composer.json']);
    expect(declarationCandidates('mobile/pubspec.lock', undefined)).toEqual(['mobile/pubspec.yaml']);
    expect(declarationCandidates('Modules/Package.resolved', undefined)).toEqual(['Modules/Package.swift']);
    expect(declarationCandidates('deno.lock', undefined)).toEqual(['deno.json', 'deno.jsonc', 'package.json']);
    expect(declarationCandidates('package.json', undefined)).toEqual([]);
    expect(declarationCandidates('README.md', undefined)).toEqual([]);
  });

  it('Cargo.lock: the root Cargo.toml, then the workspace members (a trailing /* is listed)', () => {
    const f = files({
      'Cargo.toml': '[workspace]\nmembers = [\n  "app",\n  "crates/*",\n  "../escape",\n]\nresolver = "2"\n\n[workspace.dependencies]\nserde = "1"\n',
      'app/Cargo.toml': '', 'crates/x/Cargo.toml': '', 'crates/y/Cargo.toml': '',
    });
    expect(declarationCandidates('Cargo.lock', '', f)).toEqual(['Cargo.toml', 'app/Cargo.toml', 'crates/x/Cargo.toml', 'crates/y/Cargo.toml']);
    expect(declarationCandidates('Cargo.lock', '', files({ 'Cargo.toml': '[package]\nname = "solo"\n' }))).toEqual(['Cargo.toml']);
  });

  it('mix.lock: mix.exs, then the apps of an umbrella', () => {
    const f = files({ 'mix.exs': '', 'apps/web/mix.exs': '', 'apps/core/mix.exs': '' });
    expect(declarationCandidates('mix.lock', '', f)).toEqual(['mix.exs', 'apps/core/mix.exs', 'apps/web/mix.exs']);
  });

  it('packages.lock.json: the project files next to it (when the directory can be listed), then Directory.*.props above', () => {
    const f = files({ 'src/App/App.csproj': '', 'src/App/App.Tests.fsproj': '', 'src/App/packages.lock.json': '' });
    expect(declarationCandidates('src/App/packages.lock.json', '', f)).toEqual([
      'src/App/App.Tests.fsproj', 'src/App/App.csproj', // code-unit order
      'src/App/Directory.Packages.props', 'src/App/Directory.Build.props', 'src/App/Directory.Build.targets',
      'src/Directory.Packages.props', 'src/Directory.Build.props', 'src/Directory.Build.targets',
      'Directory.Packages.props', 'Directory.Build.props', 'Directory.Build.targets',
    ]);
    // Without listFiles only the props files are candidates.
    expect(declarationCandidates('packages.lock.json', '', { read: () => undefined, listDirs: () => [] })).toEqual(['Directory.Packages.props', 'Directory.Build.props', 'Directory.Build.targets']);
  });

  it('inheriting manifests: a Maven module looks at the POMs above it, an MSBuild project at Directory.*.props', () => {
    expect(declarationCandidates('a/b/pom.xml', undefined)).toEqual(['a/pom.xml', 'pom.xml']);
    expect(declarationCandidates('pom.xml', undefined)).toEqual([]);
    expect(declarationCandidates('src/Lib/Lib.csproj', undefined)).toEqual([
      'src/Lib/Directory.Packages.props', 'src/Lib/Directory.Build.props', 'src/Lib/Directory.Build.targets',
      'src/Directory.Packages.props', 'src/Directory.Build.props', 'src/Directory.Build.targets',
      'Directory.Packages.props', 'Directory.Build.props', 'Directory.Build.targets',
    ]);
  });

  it('is attached to every adapter (withWhereToFix)', () => {
    const adapters = createEcosystemAdapters({ http: {} as never, scheme: (() => ({})) as never });
    for (const a of Object.values(adapters)) expect(typeof (a as { declarationCandidates?: unknown }).declarationCandidates).toBe('function');
  });
});

describe('more declaration locators', () => {
  it('pubspec.yaml: dependencies before dev_dependencies; nested source keys are not packages', () => {
    const m = pubspecLines([
      'name: app', 'environment:', '  sdk: ">=3.0.0 <4.0.0"', 'dependencies:', '  flutter:', '    sdk: flutter', '  http: ^1.2.0',
      '  # a comment', '  collection:', '    hosted: https://pub.dev', '    version: ^1.18.0', 'dev_dependencies:', '  test: ^1.24.0', '  http: ^1.0.0',
      'dependency_overrides:', '  "path": 1.9.0',
    ].join('\n'));
    expect(Object.fromEntries(m)).toEqual({ flutter: 5, http: 7, collection: 9, test: 13, path: 16 });
    expect(declarationLines('app/pubspec.yaml', 'dependencies:\n  http: ^1.0.0\n')?.get('http')).toBe(2);
  });

  it('Package.swift: url identities (no scheme, no .git) and registry ids, on the line that names them', () => {
    const m = packageSwiftLines([
      'let package = Package(', '  dependencies: [', '    .package(path: "Modules"),', '    // .package(url: "https://github.com/old/gone", from: "1.0.0"),',
      '    .package(url: "https://github.com/apple/swift-log.git", from: "1.5.2"),', '    .package(', '      url: "git@github.com:scinfu/SwiftSoup.git",', '      exact: "2.13.6"', '    ),',
      '    .package(id: "mona.LinkedList", from: "1.0.0"),', '  ]', ')',
    ].join('\n'));
    expect(Object.fromEntries(m)).toEqual({ 'github.com/apple/swift-log': 5, 'github.com/scinfu/SwiftSoup': 7, 'mona.LinkedList': 10 });
  });

  it('Cargo.toml: target tables whose cfg has spaces and quotes', () => {
    const m = cargoTomlLines('[target.\'cfg(not(target_os = "macos"))\'.dependencies]\npng = "0.17"\n\n[target.\'cfg(target_os = "macos")\'.dependencies]\nobjc2 = "0.6.1"\n');
    expect(Object.fromEntries(m)).toEqual({ png: 2, objc2: 5 });
  });
});

describe('chains for more lockfiles', () => {
  const nugetLock = JSON.stringify({
    version: 1,
    dependencies: {
      'net8.0': {
        Serilog: { type: 'Direct', requested: '[3.0.0, )', resolved: '3.0.0', dependencies: { 'System.Text.Json': '8.0.0' } },
        'System.Text.Json': { type: 'Transitive', resolved: '8.0.0', dependencies: { 'System.Memory': '4.5.5', Cyclic: '1.0.0' } },
        'System.Memory': { type: 'Transitive', resolved: '4.5.5' },
        Cyclic: { type: 'Transitive', resolved: '1.0.0', dependencies: { 'system.text.json': '8.0.0' } },
        'Newtonsoft.Json': { type: 'Transitive', resolved: '13.0.1' },
        'Only.ViaProject': { type: 'Transitive', resolved: '2.0.0', dependencies: { 'System.Memory': '4.5.5' } },
        'My.Library': { type: 'Project', dependencies: { 'Only.ViaProject': '[2.0.0, )', 'Other.Project': '[1.0.0, )' } },
      },
      'net8.0/linux-x64': {
        Serilog: { type: 'Direct', requested: '[3.0.0, )', resolved: '3.0.0', dependencies: { 'System.Text.Json': '8.0.0' } },
        'System.Text.Json': { type: 'Transitive', resolved: '8.0.0', dependencies: { 'System.Memory': '4.5.5' } },
        'System.Memory': { type: 'Transitive', resolved: '4.5.5' },
      },
    },
  });

  it('NuGet packages.lock.json: Direct and project-declared packages are roots; frameworks collapse; cycle safe', () => {
    const r = byLabel(lockfileChains('src/App/packages.lock.json', nugetLock));
    expect(r['System.Text.Json@8.0.0']).toEqual([['Serilog@3.0.0']]);
    expect(r['System.Memory@4.5.5']).toEqual([['Only.ViaProject@2.0.0'], ['Serilog@3.0.0', 'System.Text.Json@8.0.0']]);
    expect(r['Cyclic@1.0.0']).toEqual([['Serilog@3.0.0', 'System.Text.Json@8.0.0']]);
    expect(r['Newtonsoft.Json@13.0.1']).toBeUndefined(); // nothing in the lock brings it in
    expect(r['Serilog@3.0.0']).toBeUndefined(); // direct
    expect(lockfileChains('packages.lock.json', 'not json')).toEqual([]);
    expect(nugetLockGraph('{"version":1}').importers).toEqual([]);
  });

  it('mix.lock: roots from mix.exs and umbrella apps; Hex package names; absent without a mix.exs', () => {
    const lock = [
      '%{',
      '  "phoenix": {:hex, :phoenix, "1.7.10", "abc", [:mix], [{:plug, "~> 1.14", [hex: :plug, repo: "hexpm", optional: false]}, {:hpack, "~> 0.3", [hex: :hpack_erl, repo: "hexpm", optional: false]}], "hexpm", "def"},',
      '  "plug": {:hex, :plug, "1.15.2", "abc", [:mix], [{:mime, "~> 1.0", [hex: :mime, repo: "hexpm", optional: false]}], "hexpm", "def"},',
      '  "mime": {:hex, :mime, "2.0.5", "abc", [:mix], [], "hexpm", "def"},',
      '  "hpack": {:hex, :hpack_erl, "0.3.0", "abc", [:rebar3], [], "hexpm", "def"},',
      '  "jason": {:hex, :jason, "1.4.1", "abc", [:mix], [], "hexpm", "def"},',
      '}',
    ].join('\n');
    const f = files({ 'mix.exs': 'defp deps do\n  [{:jason, "~> 1.4"}]\nend\n', 'apps/web/mix.exs': 'defp deps do\n  [{:phoenix, "~> 1.7"}]\nend\n' });
    const r = byLabel(lockfileChains('mix.lock', lock, f));
    expect(r['plug@1.15.2']).toEqual([['phoenix@1.7.10']]);
    expect(r['hpack_erl@0.3.0']).toEqual([['phoenix@1.7.10']]);
    expect(r['mime@2.0.5']).toEqual([['phoenix@1.7.10', 'plug@1.15.2']]);
    expect(r['jason@1.4.1']).toBeUndefined();
    expect(chainsFromGraph(mixLockGraph('mix.lock', lock))).toEqual([]); // no mix.exs: no roots, no chains
  });

  it('pubspec.lock records no edges: no chains (absent, never guessed)', () => {
    expect(lockfileChains('pubspec.lock', 'packages:\n  http:\n    dependency: "direct main"\n    version: "1.2.0"\n')).toBeUndefined();
  });
});
