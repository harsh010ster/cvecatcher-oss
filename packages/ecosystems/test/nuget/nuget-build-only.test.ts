/**
 * Packages.lock.json scope for packages that only build-time references bring in (nuget-flow-launcher:
 * Microsoft.SourceLink.GitHub with PrivateAssets="All" pulls Microsoft.Build.Tasks.Git, which was a production
 * transitive finding). Plus a seeded property test over random lock graphs against a reference reachability check.
 */
import { describe, expect, it } from 'vitest';
import { parseNuGetManifestWithFiles, type ManifestFiles } from '../../src/index.js';
import { buildOnlyIds } from '../../src/nuget/files.js';
import type { NuGetDirectPackage } from '../../src/nuget/project.js';
import { Rng } from '../fuzz/prng.js';

const files = (m: Record<string, string>): ManifestFiles => ({ read: (p) => m[p], listDirs: () => [] });

const plugin = `<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFramework>net9.0-windows</TargetFramework><RestorePackagesWithLockFile>true</RestorePackagesWithLockFile></PropertyGroup>
<ItemGroup>
  <PackageReference Include="Microsoft.SourceLink.GitHub" Version="10.0.300" PrivateAssets="All" />
  <PackageReference Include="JetBrains.Annotations" Version="2025.2.4" />
  <PackageReference Include="System.Drawing.Common" Version="7.0.0" />
</ItemGroup></Project>`;
const lock = JSON.stringify({
  version: 1,
  dependencies: {
    'net9.0-windows7.0': {
      'JetBrains.Annotations': { type: 'Direct', requested: '[2025.2.4, )', resolved: '2025.2.4' },
      'Microsoft.SourceLink.GitHub': {
        type: 'Direct', requested: '[10.0.300, )', resolved: '10.0.300',
        dependencies: { 'Microsoft.Build.Tasks.Git': '10.0.300', 'Microsoft.SourceLink.Common': '10.0.300', 'System.IO.Hashing': '10.0.8' },
      },
      'System.Drawing.Common': { type: 'Direct', requested: '[7.0.0, )', resolved: '7.0.0', dependencies: { 'Microsoft.Win32.SystemEvents': '7.0.0', 'System.IO.Hashing': '10.0.8' } },
      'Microsoft.Build.Tasks.Git': { type: 'Transitive', resolved: '10.0.300' },
      'Microsoft.SourceLink.Common': { type: 'Transitive', resolved: '10.0.300' },
      'Microsoft.Win32.SystemEvents': { type: 'Transitive', resolved: '7.0.0' },
      'System.IO.Hashing': { type: 'Transitive', resolved: '10.0.8' },
    },
  },
});

describe('packages.lock.json: build-only packages are development (nuget-flow-launcher)', () => {
  it('a PrivateAssets=all reference and what only it brings in are development; shared packages stay production', () => {
    const m = { 'Flow.Launcher.Plugin/Flow.Launcher.Plugin.csproj': plugin, 'Flow.Launcher.Plugin/packages.lock.json': lock };
    const r = parseNuGetManifestWithFiles('Flow.Launcher.Plugin/packages.lock.json', lock, files(m));
    expect(r.declarations.map((d) => `${d.name}|${d.direct ? 'direct' : 'transitive'}|${d.scope ?? 'prod'}`).sort()).toEqual([
      'JetBrains.Annotations|direct|prod',
      'Microsoft.Build.Tasks.Git|transitive|development',
      'Microsoft.SourceLink.Common|transitive|development',
      'Microsoft.SourceLink.GitHub|direct|development',
      'Microsoft.Win32.SystemEvents|transitive|prod',
      'System.Drawing.Common|direct|prod',
      // Also needed by System.Drawing.Common, which ships.
      'System.IO.Hashing|transitive|prod',
    ]);
  });

  it('without the owning project nothing changes (no guess)', () => {
    const r = parseNuGetManifestWithFiles('Orphan/packages.lock.json', lock, files({ 'Orphan/packages.lock.json': lock }));
    expect(r.declarations.every((d) => d.scope === undefined)).toBe(true);
  });

  it('a Direct entry the project does not declare (implicit or inherited) is a shipped root', () => {
    const dev: NuGetDirectPackage[] = [{ name: 'Microsoft.SourceLink.GitHub', constraint: '10.0.300', versionSource: 'x', declaredIn: 'x', development: true, privateAssetsAll: true }];
    const l = JSON.stringify({ version: 1, dependencies: { net8: {
      'Microsoft.SourceLink.GitHub': { type: 'Direct', dependencies: { 'Microsoft.Build.Tasks.Git': '1' } },
      'Implicit.Sdk.Ref': { type: 'Direct', dependencies: { 'Microsoft.Build.Tasks.Git': '1' } },
      'Microsoft.Build.Tasks.Git': { type: 'Transitive' },
    } } });
    expect([...buildOnlyIds(l, dev)]).toEqual(['microsoft.sourcelink.github']);
  });

  it('referenced projects (`Project` entries) ship their dependencies', () => {
    const dev: NuGetDirectPackage[] = [{ name: 'A', constraint: '1', versionSource: 'x', declaredIn: 'x', development: true, privateAssetsAll: true }];
    const l = JSON.stringify({ version: 1, dependencies: { net8: {
      A: { type: 'Direct', dependencies: { B: '1' } }, B: { type: 'Transitive' },
      'flow.launcher.plugin': { type: 'Project', dependencies: { B: '1' } },
    } } });
    expect([...buildOnlyIds(l, dev)]).toEqual(['a']);
  });

  it('malformed or unexpected lock content gives no development ids', () => {
    for (const c of ['', 'null', '{', '{"dependencies": 3}', '{"dependencies": {"net8": null}}', '{"dependencies": {"net8": {"A": null}}}']) {
      expect(buildOnlyIds(c, []).size, c).toBe(0);
    }
  });
});

describe('buildOnlyIds: seeded property test against a reference reachability check', () => {
  const CASES = Math.round(300 * Number(process.env['FUZZ_BUDGET_SCALE'] ?? '1'));
  it(`${CASES} random lock graphs`, () => {
    const rng = new Rng(0x88_0002);
    for (let i = 0; i < CASES; i++) {
      const n = 2 + rng.int(12);
      // Random-case spellings: ids compare case-insensitively.
      const ids = Array.from({ length: n }, (_, k) => (rng.bool() ? `Pkg.${k}` : `pkg.${k}`));
      const type = ids.map(() => rng.pick(['Direct', 'Direct', 'Transitive', 'Transitive', 'CentralTransitive', 'Project'] as const));
      const deps = ids.map(() => ids.filter(() => rng.bool(0.25)));
      const devDirect = new Set(ids.map((_, k) => k).filter((k) => type[k] === 'Direct' && rng.bool(0.5)));
      const tfms: Record<string, Record<string, unknown>> = {};
      for (const tfm of rng.bool(0.3) ? ['net8.0', 'net48'] : ['net8.0']) {
        tfms[tfm] = Object.fromEntries(ids.map((id, k) => [id, { type: type[k], resolved: '1.0.0', dependencies: Object.fromEntries(deps[k]!.map((d) => [d.toUpperCase(), '1.0.0'])) }]));
      }
      const pkgs: NuGetDirectPackage[] = ids.flatMap((id, k) => (type[k] === 'Direct'
        ? [{ name: id.toUpperCase(), constraint: '1.0.0', versionSource: 'p', declaredIn: 'p', development: devDirect.has(k), privateAssetsAll: devDirect.has(k) }] : []));
      const got = buildOnlyIds(JSON.stringify({ version: 1, dependencies: tfms }), pkgs);

      // Reference: k is build-only iff reachable from a dev Direct and not from any shipped root.
      const reach = (roots: number[]) => {
        const seen = new Set<number>();
        const todo = [...roots];
        while (todo.length) {
          const k = todo.pop()!;
          if (seen.has(k)) continue;
          seen.add(k);
          for (const d of deps[k]!) todo.push(ids.indexOf(d));
        }
        return seen;
      };
      const all = ids.map((_, k) => k);
      const shipped = reach(all.filter((k) => type[k] === 'Project' || (type[k] === 'Direct' && !devDirect.has(k))));
      const want = new Set([...reach([...devDirect])].filter((k) => !shipped.has(k)).map((k) => ids[k]!.toLowerCase()));
      expect([...got].sort(), JSON.stringify({ i, ids, type, deps, devDirect: [...devDirect] })).toEqual([...want].sort());
      for (const k of shipped) expect(got.has(ids[k]!.toLowerCase())).toBe(false);
    }
  });
});
