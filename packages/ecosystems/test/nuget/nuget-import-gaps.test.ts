/**
 * Import gaps of the NuGet project reader, from the nuget-openlivewriter golden case (legacy packages.config
 * projects that import `..\packages\Microsoft.Bcl.Build.1.0.21\build\Microsoft.Bcl.Build.targets` and repo build
 * settings the dependency-file checkout does not contain). Before: one gap line per project per Import (63 lines for
 * one repo, 8 of them for a restored package's own targets). After: no gap where an Import cannot add NuGet packages,
 * one line per importing file otherwise. Plus a seeded property test: whatever the project shape, a gap is emitted
 * iff the project can take PackageReference items and has an unevaluable, non-package Import.
 */
import { describe, expect, it } from 'vitest';
import { parseNuGetManifestWithFiles, type ManifestFiles } from '../../src/index.js';
import { isRestoredPackageImport } from '../../src/nuget/project.js';
import { Rng } from '../fuzz/prng.js';

const files = (m: Record<string, string>): ManifestFiles => ({ read: (p) => m[p], listDirs: () => [] });
const gapsOf = (path: string, m: Record<string, string>) => parseNuGetManifestWithFiles(path, m[path]!, files(m)).gaps;

/** A legacy (non-SDK) project, as Visual Studio wrote them: ToolsVersion, explicit Imports, assembly references. */
const legacy = (imports: string[], items = '') => `<?xml version="1.0" encoding="utf-8"?>
<Project ToolsVersion="14.0" DefaultTargets="Build" xmlns="http://schemas.microsoft.com/developer/msbuild/2003">
  ${imports.map((i) => `<Import Project="${i}" />`).join('\n  ')}
  <PropertyGroup><TargetFrameworkVersion>v4.6.1</TargetFrameworkVersion></PropertyGroup>
  <ItemGroup><Reference Include="System" />${items}</ItemGroup>
</Project>`;

const SETTINGS = '..\\..\\..\\writer.build.settings';
const TARGETS = '$(RepoRoot)\\writer.build.targets';
const BCL = '..\\packages\\Microsoft.Bcl.Build.1.0.21\\build\\Microsoft.Bcl.Build.targets';

describe('Import gaps (nuget-openlivewriter)', () => {
  it('a packages.config project: Imports cannot add NuGet packages, so none is a gap', () => {
    const m = {
      'src/managed/OpenLiveWriter/OpenLiveWriter.csproj': legacy([SETTINGS, TARGETS, BCL]),
      'src/managed/OpenLiveWriter/packages.config': '<packages><package id="Newtonsoft.Json" version="10.0.2" targetFramework="net461" /></packages>',
    };
    expect(gapsOf('src/managed/OpenLiveWriter/OpenLiveWriter.csproj', m)).toEqual([]);
  });

  it('packages.<project>.config counts as the project\'s packages.config', () => {
    const m = { 'a/App.csproj': legacy([SETTINGS]), 'a/packages.App.config': '<packages />' };
    expect(gapsOf('a/App.csproj', m)).toEqual([]);
  });

  it('a project without packages.config: the unevaluable Imports are one gap line for the importing file', () => {
    const m = { 'src/managed/LocUtil/LocUtil.csproj': legacy([SETTINGS, TARGETS, BCL]) };
    expect(gapsOf('src/managed/LocUtil/LocUtil.csproj', m)).toEqual([
      'src/managed/LocUtil/LocUtil.csproj: 2 Imports could not be evaluated statically ("..\\..\\..\\writer.build.settings", "$(RepoRoot)\\writer.build.targets"); NuGet references they add are not seen',
    ]);
  });

  it('a single unevaluable Import keeps the one-Import wording', () => {
    const m = { 'p/P.csproj': legacy([SETTINGS, BCL]) };
    expect(gapsOf('p/P.csproj', m)).toEqual(['p/P.csproj: Import "..\\..\\..\\writer.build.settings" could not be evaluated statically; NuGet references it adds are not seen']);
  });

  it('a packages.config next to a project that also has PackageReference items does not hide its Import gaps', () => {
    const m = {
      'm/M.csproj': legacy([SETTINGS], '<PackageReference Include="Serilog" Version="4.3.0" />'),
      'm/packages.config': '<packages />',
    };
    expect(gapsOf('m/M.csproj', m)).toEqual(['m/M.csproj: Import "..\\..\\..\\writer.build.settings" could not be evaluated statically; NuGet references it adds are not seen']);
  });

  it('restored-package imports are recognised; repo build files are not', () => {
    for (const p of [
      BCL, '..\\..\\packages\\Fody.6.8.0\\build\\Fody.targets', '$(SolutionDir)packages\\StyleCop.MSBuild.5.0.0\\build\\StyleCop.MSBuild.targets',
      '../packages/Microsoft.Net.Compilers.2.10.0-beta/build/Microsoft.Net.Compilers.props', 'packages\\X.Y.1.2.3.4\\buildTransitive\\X.Y.targets',
      '$(NuGetPackageRoot)microsoft.sourcelink.common/1.1.1/build/Microsoft.SourceLink.Common.props', '$(PkgMicrosoft_Build_Tasks_Git)\\build\\x.targets',
    ]) expect(isRestoredPackageImport(p), p).toBe(true);
    for (const p of [SETTINGS, TARGETS, '..\\build\\packages.props', '$(RepoRoot)\\eng\\Versions.props', '..\\packages\\README\\build\\x.targets', 'packages\\common.targets']) {
      expect(isRestoredPackageImport(p), p).toBe(false);
    }
  });
});

describe('Import gaps: seeded property test', () => {
  const CASES = Math.round(300 * Number(process.env['FUZZ_BUDGET_SCALE'] ?? '1'));
  const UNEVALUABLE = [SETTINGS, TARGETS, '$(INETROOT)\\client\\writer\\writer.build.settings', '..\\..\\outside\\Versions.props'];
  const PACKAGE_OWNED = [BCL, '..\\packages\\Fody.6.8.0\\build\\Fody.targets', '$(NuGetPackageRoot)x/1.0.0/build/x.props'];
  const SDK_OWNED = ['$(MSBuildToolsPath)\\Microsoft.CSharp.targets', '$(MSBuildExtensionsPath)\\$(MSBuildToolsVersion)\\Microsoft.Common.props'];

  it(`${CASES} random legacy projects: gap iff PackageReference-capable and an unevaluable repo Import`, () => {
    const rng = new Rng(0x88_0001);
    for (let i = 0; i < CASES; i++) {
      const imports: string[] = [];
      for (let k = rng.int(5); k > 0; k--) imports.push(rng.pick(rng.bool() ? UNEVALUABLE : rng.bool() ? PACKAGE_OWNED : SDK_OWNED));
      const hasRefs = rng.bool(0.3);
      const config = rng.pick(['none', 'packages.config', 'packages.P.config'] as const);
      const m: Record<string, string> = { 'x/P.csproj': legacy(imports, hasRefs ? '<PackageReference Include="Serilog" Version="4.3.0" />' : '') };
      if (config !== 'none') m[`x/${config}`] = '<packages />';
      const gaps = gapsOf('x/P.csproj', m);
      const unevaluable = [...new Set(imports.filter((p) => UNEVALUABLE.includes(p)))];
      const expectGap = unevaluable.length > 0 && (hasRefs || config === 'none');
      const ctx = JSON.stringify({ i, imports, hasRefs, config, gaps });
      expect(gaps.length, ctx).toBe(expectGap ? 1 : 0);
      if (expectGap) {
        for (const u of unevaluable) expect(gaps[0], ctx).toContain(`"${u}"`);
        for (const p of PACKAGE_OWNED) expect(gaps[0], ctx).not.toContain(p);
      }
    }
  });
});
