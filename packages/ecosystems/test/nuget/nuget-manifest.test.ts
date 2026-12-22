import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { ManifestParseError } from '../../src/npm/index.js';
import {
  evaluateNuGetCheckout, exactNuGetVersion, isNuGetManifest, parseNuGetManifest, resolveImport, PropertyBag, type NuGetFile,
} from '../../src/nuget/index.js';

const fx = (f: string) => readFileSync(new URL(`./fixtures/${f}`, import.meta.url), 'utf8');
const names = (ds: { name: string }[]) => ds.map((d) => d.name).sort();

/**
 * A jellyfin-shaped checkout (a test scan of jellyfin): central package management with version-less
 * references, PackageVersion entries nothing uses, analyzers inherited from src/Directory.Build.props through a
 * GetPathOfFileAbove chain, TargetFramework from tests/Directory.Build.props, a fuzz project with assembly references.
 */
const JELLYFIN_SHAPED: NuGetFile[] = [
  { relPath: 'global.json', content: '{ "sdk": { "version": "10.0.0", "rollForward": "latestMinor" } }' },
  {
    relPath: 'Directory.Packages.props',
    content: `<Project>
  <PropertyGroup><ManagePackageVersionsCentrally>true</ManagePackageVersionsCentrally></PropertyGroup>
  <!-- Run "dotnet list package (dash,dash)outdated" -->
  <ItemGroup Label="Package Dependencies">
    <PackageVersion Include="Newtonsoft.Json" Version="13.0.4" />
    <PackageVersion Include="SharpCompress" Version="0.50.4" />
    <PackageVersion Include="Microsoft.Extensions.Options" Version="10.0.14" />
    <PackageVersion Include="System.Text.Json" Version="10.0.14" />
    <PackageVersion Include="StyleCop.Analyzers" Version="1.2.0-beta.556" />
    <PackageVersion Include="Microsoft.NET.Test.Sdk" Version="18.11.0" />
    <PackageVersion Include="xunit.v3" Version="3.2.2" />
    <PackageVersion Include="Moq" Version="4.18.4" />
    <PackageVersion Include="Serilog" Version="$(SerilogVersion)" />
    <PackageVersion Include="SharpFuzz" Version="2.3.0" />
  </ItemGroup>
  <ItemGroup>
    <GlobalPackageReference Include="Nerdbank.GitVersioning" Version="3.7.115" />
  </ItemGroup>
</Project>`,
  },
  {
    relPath: 'Directory.Build.props',
    content: `<Project>
  <PropertyGroup><Nullable>enable</Nullable><SerilogVersion>4.3.0</SerilogVersion></PropertyGroup>
  <ItemGroup Condition=" '$(MSBuildProjectName)' != 'Jellyfin.CodeAnalysis' ">
    <ProjectReference Include="$(MSBuildThisFileDirectory)src/Analyzers/Analyzers.csproj" OutputItemType="Analyzer" />
  </ItemGroup>
</Project>`,
  },
  {
    relPath: 'src/Directory.Build.props',
    content: `<Project>
  <Import Project="$([MSBuild]::GetPathOfFileAbove('Directory.Build.props', '$(MSBuildThisFileDirectory)../'))" />
  <ItemGroup Condition=" '$(Configuration)' == 'Debug' ">
    <PackageReference Include="StyleCop.Analyzers" PrivateAssets="All" />
  </ItemGroup>
</Project>`,
  },
  {
    relPath: 'tests/Directory.Build.props',
    content: `<Project>
  <Import Project="$([MSBuild]::GetPathOfFileAbove('Directory.Build.props', '$(MSBuildThisFileDirectory)../'))" />
  <PropertyGroup><TargetFramework>net10.0</TargetFramework></PropertyGroup>
</Project>`,
  },
  { relPath: 'src/Analyzers/Analyzers.csproj', content: '<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFramework>netstandard2.0</TargetFramework></PropertyGroup></Project>' },
  {
    relPath: 'src/Lib/Lib.csproj',
    content: `<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup><TargetFramework>net10.0</TargetFramework></PropertyGroup>
  <ItemGroup>
    <PackageReference Include="newtonsoft.json" />
    <PackageReference Include="SharpCompress" VersionOverride="0.48.0" />
    <PackageReference Include="Serilog" />
    <FrameworkReference Include="Microsoft.AspNetCore.App" />
  </ItemGroup>
</Project>`,
  },
  {
    relPath: 'src/App/App.csproj',
    content: `<Project Sdk="Microsoft.NET.Sdk.Web">
  <PropertyGroup><TargetFramework>net10.0</TargetFramework></PropertyGroup>
  <ItemGroup>
    <PackageReference Include="Microsoft.Extensions.Options" />
    <ProjectReference Include="..\\Lib\\Lib.csproj" />
  </ItemGroup>
</Project>`,
  },
  {
    relPath: 'tests/App.Tests/App.Tests.csproj',
    content: `<Project Sdk="Microsoft.NET.Sdk">
  <ItemGroup>
    <PackageReference Include="Microsoft.NET.Test.Sdk" />
    <PackageReference Include="xunit.v3" />
    <PackageReference Include="moq" />
  </ItemGroup>
  <ItemGroup><ProjectReference Include="../../src/App/App.csproj" /></ItemGroup>
</Project>`,
  },
  {
    relPath: 'fuzz/App.Fuzz/App.Fuzz.csproj',
    content: `<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup><TargetFramework>net10.0</TargetFramework></PropertyGroup>
  <ItemGroup>
    <Reference Include="Jellyfin.Api"><HintPath>../../bin/Jellyfin.Api.dll</HintPath></Reference>
    <PackageReference Include="SharpFuzz" />
  </ItemGroup>
</Project>`,
  },
];

describe('nuget: checkout evaluation (CPM, Directory.Build.props chain, no restore)', () => {
  const r = evaluateNuGetCheckout({ files: JELLYFIN_SHAPED });
  const project = (p: string) => r.projects.find((x) => x.path === p)!;
  const versions = (p: string) => Object.fromEntries(project(p).packages.map((k) => [k.name, k.version ?? `range:${k.constraint}`]));

  it('finds every project with its target framework (inherited from tests/Directory.Build.props)', () => {
    expect(r.projects.map((p) => p.path)).toEqual([
      'fuzz/App.Fuzz/App.Fuzz.csproj', 'src/Analyzers/Analyzers.csproj', 'src/App/App.csproj', 'src/Lib/Lib.csproj', 'tests/App.Tests/App.Tests.csproj',
    ]);
    expect(project('tests/App.Tests/App.Tests.csproj').targetFrameworks).toEqual(['net10.0']);
    expect(project('src/Analyzers/Analyzers.csproj').targetFrameworks).toEqual(['netstandard2.0']);
    expect(r.gaps).toEqual([]);
  });

  it('version-less references get the central version; ids keep their spelling; VersionOverride wins', () => {
    expect(versions('src/Lib/Lib.csproj')).toEqual({
      'newtonsoft.json': '13.0.4', SharpCompress: '0.48.0', Serilog: '4.3.0', 'StyleCop.Analyzers': '1.2.0-beta.556', 'Nerdbank.GitVersioning': '3.7.115',
    });
    const lib = project('src/Lib/Lib.csproj');
    expect(lib.cpm).toBe(true);
    expect(lib.packagesProps).toBe('Directory.Packages.props');
    expect(lib.packages.find((p) => p.name === 'newtonsoft.json')?.versionSource).toBe('Directory.Packages.props');
    expect(lib.packages.find((p) => p.name === 'SharpCompress')?.versionSource).toBe('src/Lib/Lib.csproj');
    expect(lib.frameworkReferences).toEqual(['Microsoft.AspNetCore.App']);
    expect(lib.sdkVersion).toBe('10.0.0');
  });

  it('inherited analyzers (src/Directory.Build.props, Condition not evaluated) are development-only and do not flow', () => {
    const sc = project('src/App/App.csproj').packages.find((p) => p.name === 'StyleCop.Analyzers')!;
    expect(sc).toMatchObject({ version: '1.2.0-beta.556', declaredIn: 'src/Directory.Build.props', development: true, privateAssetsAll: true });
    expect(versions('tests/App.Tests/App.Tests.csproj')['StyleCop.Analyzers']).toBeUndefined();
  });

  it('test projects mark their packages as development', () => {
    const t = project('tests/App.Tests/App.Tests.csproj');
    expect(t.testProject).toBe(true);
    expect(t.packages.every((p) => p.development)).toBe(true);
    expect(versions('tests/App.Tests/App.Tests.csproj').moq).toBe('4.18.4');
  });

  it('unused PackageVersion entries are constraints only: no project gets them (dogfood 4a)', () => {
    const all = new Set(r.projects.flatMap((p) => p.packages.map((k) => k.name.toLowerCase())));
    expect(all.has('system.text.json')).toBe(false);
  });

  it('assembly references are not packages (dogfood 5.6); ProjectReferences resolve, including $(MSBuildThisFileDirectory)', () => {
    expect(versions('fuzz/App.Fuzz/App.Fuzz.csproj')).toEqual({ SharpFuzz: '2.3.0', 'Nerdbank.GitVersioning': '3.7.115' });
    expect(project('src/App/App.csproj').projectReferences).toEqual(['src/Analyzers/Analyzers.csproj', 'src/Lib/Lib.csproj']);
    expect(project('src/App/App.csproj').sdk).toBe('Microsoft.NET.Sdk.Web');
  });

  it('the nearest Directory.Packages.props wins; CPM off means explicit versions', () => {
    const files: NuGetFile[] = [
      ...JELLYFIN_SHAPED,
      { relPath: 'legacy/Directory.Packages.props', content: '<Project><PropertyGroup><ManagePackageVersionsCentrally>false</ManagePackageVersionsCentrally></PropertyGroup></Project>' },
      { relPath: 'legacy/Old/Old.csproj', content: '<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFramework>net8.0</TargetFramework></PropertyGroup><ItemGroup><PackageReference Include="Newtonsoft.Json" Version="12.0.1" /><PackageReference Include="Polly" Version="[7.0,8.0)" /><PackageReference Include="Moq" /></ItemGroup></Project>' },
    ];
    const old = evaluateNuGetCheckout({ files }).projects.find((p) => p.path === 'legacy/Old/Old.csproj')!;
    expect(old.cpm).toBe(false);
    expect(old.packagesProps).toBe('legacy/Directory.Packages.props');
    expect(Object.fromEntries(old.packages.map((p) => [p.name, p.version ?? `range:${p.constraint}`]))).toEqual({
      'Newtonsoft.Json': '12.0.1', Polly: 'range:[7.0,8.0)', Moq: 'range:',
    });
    expect(evaluateNuGetCheckout({ files }).gaps).toEqual(['legacy/Old/Old.csproj: PackageReference Moq has no version (central package management is off)']);
  });

  it('reports what it cannot evaluate statically', () => {
    const r2 = evaluateNuGetCheckout({
      files: [
        { relPath: 'a/A.csproj', content: '<Project Sdk="Microsoft.NET.Sdk"><Import Project="$(SomeUnknownDir)/versions.props" /><PropertyGroup><TargetFramework>net8.0</TargetFramework></PropertyGroup><ItemGroup><PackageReference Include="X" Version="$(XVersion)" /></ItemGroup></Project>' },
        { relPath: 'b/B.csproj', content: '<Project><ItemGroup><PackageReference Include="Y"' },
      ],
    });
    expect(r2.gaps).toEqual([
      'a/A.csproj: Import "$(SomeUnknownDir)/versions.props" could not be evaluated statically; NuGet references it adds are not seen',
      'a/A.csproj: X version "$(XVersion)" uses properties that cannot be evaluated statically',
      'b/B.csproj: not well-formed XML, its NuGet references were not read',
    ]);
  });

  it('follows explicit Imports of version props files', () => {
    const r3 = evaluateNuGetCheckout({
      files: [
        { relPath: 'eng/Versions.props', content: '<Project><PropertyGroup><PollyVersion>8.4.1</PollyVersion></PropertyGroup></Project>' },
        { relPath: 'src/A/A.csproj', content: '<Project Sdk="Microsoft.NET.Sdk"><Import Project="..\\..\\eng\\Versions.props" /><PropertyGroup><TargetFramework>net8.0</TargetFramework></PropertyGroup><ItemGroup><PackageReference Include="Polly" Version="$(PollyVersion)" /></ItemGroup></Project>' },
      ],
    });
    expect(r3.projects[0]!.packages[0]).toMatchObject({ name: 'Polly', version: '8.4.1' });
    expect(r3.gaps).toEqual([]);
  });
});

describe('nuget: resolveImport', () => {
  const exists = (p: string) => ['Directory.Build.props', 'src/Directory.Build.props', 'eng/common.props', 'build/x/Directory.Build.props'].includes(p);
  it.each([
    ["$([MSBuild]::GetPathOfFileAbove('Directory.Build.props', '$(MSBuildThisFileDirectory)../'))", 'src/Directory.Build.props', 'Directory.Build.props'],
    ['$([MSBuild]::GetPathOfFileAbove(Directory.Build.props, $(MSBuildThisFileDirectory)..))', 'src/Directory.Build.props', 'Directory.Build.props'],
    ['$([MSBuild]::GetDirectoryNameOfFileAbove($(MSBuildThisFileDirectory).., Directory.Build.props))\\Directory.Build.props', 'build/x/Directory.Build.props', 'Directory.Build.props'],
    ['$(MSBuildThisFileDirectory)../eng/common.props', 'src/Directory.Build.props', 'eng/common.props'],
    ['..\\eng\\common.props', 'src/Directory.Build.props', 'eng/common.props'],
    ['Sdk.props', 'src/Directory.Build.props', null],
    ['../../../outside.props', 'src/Directory.Build.props', null],
    ['C:\\abs\\x.props', 'src/Directory.Build.props', null],
  ])('%s from %s -> %s', (project, from, want) => expect(resolveImport(project, from, new PropertyBag(), exists)).toBe(want));
});

describe('nuget: parseManifest (single files)', () => {
  it('recognises NuGet manifests', () => {
    for (const p of ['a/App.csproj', 'B.fsproj', 'c/D.vbproj', 'Directory.Packages.props', 'x/packages.lock.json', 'packages.config', 'Directory.Build.props']) expect(isNuGetManifest(p)).toBe(true);
    for (const p of ['package.json', 'x.props.bak', 'nuget.config', 'global.json']) expect(isNuGetManifest(p)).toBe(false);
  });

  it('exact versions only for bare versions and [x]', () => {
    expect(exactNuGetVersion('13.0.1')).toBe('13.0.1');
    expect(exactNuGetVersion('[13.0.1]')).toBe('13.0.1');
    expect(exactNuGetVersion('1.4.0-pre.1')).toBe('1.4.0-pre.1');
    for (const c of ['[1.0,2.0)', '6.*', '(,1.0]', '', '$(V)']) expect(exactNuGetVersion(c)).toBeUndefined();
  });

  it('Directory.Packages.props: PackageVersion is a constraint, GlobalPackageReference a dependency', () => {
    const d = parseNuGetManifest('Directory.Packages.props', JELLYFIN_SHAPED[1]!.content);
    expect(d.filter((x) => x.role === 'constraint').length).toBe(10);
    expect(d.find((x) => x.name === 'Newtonsoft.Json')).toEqual({ name: 'Newtonsoft.Json', constraint: '13.0.4', resolved: '13.0.4', direct: true, manifestPath: 'Directory.Packages.props', role: 'constraint' });
    expect(d.find((x) => x.name === 'Nerdbank.GitVersioning')).toEqual({ name: 'Nerdbank.GitVersioning', constraint: '3.7.115', resolved: '3.7.115', direct: true, manifestPath: 'Directory.Packages.props' });
  });

  it('a version-less csproj alone yields declarations without versions; with its Directory.Packages.props they resolve', () => {
    const lib = JELLYFIN_SHAPED.find((f) => f.relPath === 'src/Lib/Lib.csproj')!;
    const alone = parseNuGetManifest(lib.relPath, lib.content);
    expect(alone.map((d) => [d.name, d.constraint, d.resolved])).toEqual([
      ['newtonsoft.json', '', undefined], ['SharpCompress', '0.48.0', '0.48.0'], ['Serilog', '', undefined],
    ]);
    const withCpm = parseNuGetManifest(lib.relPath, lib.content, { path: 'Directory.Packages.props', content: JELLYFIN_SHAPED[1]!.content });
    expect(withCpm.map((d) => [d.name, d.resolved, d.direct])).toEqual([
      ['newtonsoft.json', '13.0.4', true], ['SharpCompress', '0.48.0', true], ['Serilog', undefined, true],
    ]);
  });

  it('csproj without CPM: versions, ranges, floats, child-element metadata, Update and Remove', () => {
    const d = parseNuGetManifest('App.csproj', `<?xml version="1.0" encoding="utf-8"?>
<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup><AspNetVersion>6.0.4</AspNetVersion></PropertyGroup>
  <ItemGroup>
    <PackageReference Include="Newtonsoft.Json" Version="12.0.1" />
    <PackageReference Include="Polly" Version="[7.0,8.0)" />
    <PackageReference Include="Serilog"><Version>2.*</Version></PackageReference>
    <PackageReference Include="Microsoft.AspNetCore.Authentication.JwtBearer" Version="$(AspNetVersion)" />
    <PackageReference Include="Dropped" Version="1.0.0" />
    <PackageReference Remove="Dropped" />
    <PackageReference Update="Polly" Version="7.2.4" />
    <Reference Include="System.Web" />
    <ProjectReference Include="..\\Lib\\Lib.csproj" />
  </ItemGroup>
</Project>`);
    expect(d.map((x) => [x.name, x.constraint, x.resolved ?? null, x.role ?? 'dependency'])).toEqual([
      ['Newtonsoft.Json', '12.0.1', '12.0.1', 'dependency'],
      ['Polly', '7.2.4', '7.2.4', 'dependency'],
      ['Serilog', '2.*', null, 'dependency'],
      ['Microsoft.AspNetCore.Authentication.JwtBearer', '6.0.4', '6.0.4', 'dependency'],
    ]);
  });

  it('packages.lock.json: Direct/Transitive/CentralTransitive, Project entries skipped, case kept as NuGet resolved it', () => {
    const d = parseNuGetManifest('tests/App.Tests/packages.lock.json', fx('synthetic-tests.packages.lock.json'));
    expect(d.find((x) => x.name.toLowerCase() === 'app')).toBeUndefined();
    expect(d.find((x) => x.name === 'Moq')).toEqual({ name: 'Moq', constraint: '[4.20.0, )', resolved: '4.20.0', direct: true, manifestPath: 'tests/App.Tests/packages.lock.json' });
    expect(d.find((x) => x.name === 'Azure.Identity')).toMatchObject({ resolved: '1.7.0', direct: false });
    // Packages the referenced project declares appear as CentralTransitive in this project's lock file.
    expect(d.find((x) => x.name === 'Newtonsoft.Json')).toMatchObject({ resolved: '12.0.1', direct: false, constraint: '[12.0.1, )' });
    expect(d.length).toBe(new Set(d.map((x) => `${x.name.toLowerCase()}@${x.resolved}`)).size);
  });

  it('packages.lock.json: one declaration per (id, version) across target frameworks', () => {
    const lock = JSON.stringify({
      version: 1,
      dependencies: {
        'net6.0': { A: { type: 'Direct', requested: '[1.0.0, )', resolved: '1.0.0' }, B: { type: 'Transitive', resolved: '2.0.0' }, P: { type: 'Project' } },
        'net48': { A: { type: 'Direct', requested: '[1.0.0, )', resolved: '1.0.0' }, B: { type: 'Transitive', resolved: '1.5.0' } },
        'net6.0/linux-x64': { 'runtime.linux-x64.X': { type: 'Transitive', resolved: '4.3.0' } },
      },
    });
    expect(parseNuGetManifest('packages.lock.json', lock).map((d) => `${d.name}@${d.resolved}:${d.direct}`).sort()).toEqual([
      'A@1.0.0:true', 'B@1.5.0:false', 'B@2.0.0:false', 'runtime.linux-x64.X@4.3.0:false',
    ]);
  });

  it('a project with its packages.lock.json: resolved versions plus transitive packages', () => {
    const d = parseNuGetManifest('tests/App.Tests/App.Tests.csproj', '<Project Sdk="Microsoft.NET.Sdk"><ItemGroup><PackageReference Include="moq" Version="4.20.0" /></ItemGroup></Project>', {
      path: 'tests/App.Tests/packages.lock.json', content: fx('synthetic-tests.packages.lock.json'),
    });
    expect(d[0]).toMatchObject({ name: 'moq', resolved: '4.20.0', direct: true, manifestPath: 'tests/App.Tests/App.Tests.csproj' });
    expect(d.find((x) => x.name === 'Castle.Core')).toMatchObject({ direct: false, manifestPath: 'tests/App.Tests/App.Tests.csproj' });
  });

  it('packages.config (legacy)', () => {
    const d = parseNuGetManifest('web/packages.config', `<?xml version="1.0" encoding="utf-8"?>
<packages>
  <package id="Newtonsoft.Json" version="9.0.1" targetFramework="net461" />
  <package id="jQuery" version="3.4.1" allowedVersions="[3,4)" targetFramework="net461" />
</packages>`);
    expect(d).toEqual([
      { name: 'Newtonsoft.Json', constraint: '9.0.1', resolved: '9.0.1', direct: true, manifestPath: 'web/packages.config' },
      { name: 'jQuery', constraint: '[3,4)', resolved: '3.4.1', direct: true, manifestPath: 'web/packages.config' },
    ]);
  });

  it('throws ManifestParseError on malformed files', () => {
    expect(() => parseNuGetManifest('A.csproj', '<Project><ItemGroup>')).toThrow(ManifestParseError);
    expect(() => parseNuGetManifest('packages.lock.json', '{')).toThrow(ManifestParseError);
    expect(() => parseNuGetManifest('packages.lock.json', '{"version":1}')).toThrow(ManifestParseError);
    expect(() => parseNuGetManifest('README.md', '# hi')).toThrow(ManifestParseError);
  });

  it('is deterministic', () => {
    const a = parseNuGetManifest('x/packages.lock.json', fx('synthetic-tests.packages.lock.json'));
    const b = parseNuGetManifest('x/packages.lock.json', fx('synthetic-tests.packages.lock.json'));
    expect(JSON.stringify(a)).toBe(JSON.stringify(b));
    expect(names(a)).toEqual(names(b));
  });
});
