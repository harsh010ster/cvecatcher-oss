/**
 * NuGet manifests read with the checkout's other files (reader-first inventory, no cdxgen, no restore).
 * Shapes taken from the golden cases: jellyfin (CPM, analyzers inherited from Directory.Build.props, assembly
 * references in fuzz projects) and bitwarden/server v2023.1.0 (versions in Directory.Build.props properties,
 * committed packages.lock.json per project with `Project` entries).
 */
import { describe, expect, it } from 'vitest';
import type { ManifestDeclaration } from '@cvecatcher/contracts';
import { RecordedHttpClient } from '@cvecatcher/platform-core';
import { NuGetVersionScheme } from '../../../matching/src/schemes/nuget.js';
import { NuGetAdapter, parseNuGetManifestWithFiles, type ManifestFiles } from '../../src/index.js';

const files = (m: Record<string, string>): ManifestFiles => ({ read: (p) => m[p], listDirs: () => [] });
const rows = (ds: ManifestDeclaration[]) =>
  ds.map((d) => `${d.manifestPath}|${d.name}@${d.resolved ?? `(${d.constraint})`}|${d.direct ? 'direct' : 'transitive'}${d.scope ? `|${d.scope}` : ''}${d.role ? `|${d.role}` : ''}`).sort();
const parse = (path: string, m: Record<string, string>) => parseNuGetManifestWithFiles(path, m[path]!, files(m));

const proj = (items: string, props = '') => `<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFramework>net8.0</TargetFramework>${props}</PropertyGroup><ItemGroup>${items}</ItemGroup></Project>`;

describe('central package management (jellyfin)', () => {
  const repo = {
    'Directory.Packages.props': `<Project><PropertyGroup><ManagePackageVersionsCentrally>true</ManagePackageVersionsCentrally></PropertyGroup><ItemGroup>
      <PackageVersion Include="Newtonsoft.Json" Version="13.0.4" />
      <PackageVersion Include="StyleCop.Analyzers" Version="1.2.0-beta.556" />
      <PackageVersion Include="System.Text.Json" Version="10.0.0" />
      <PackageVersion Include="Moq" Version="4.18.4" />
      <PackageVersion Include="Serilog" Version="4.3.0" />
      <GlobalPackageReference Include="Nerdbank.GitVersioning" Version="3.6.133" />
    </ItemGroup></Project>`,
    'src/Directory.Build.props': `<Project><Import Project="$([MSBuild]::GetPathOfFileAbove('Directory.Build.props', '$(MSBuildThisFileDirectory)../'))" />
      <ItemGroup><PackageReference Include="StyleCop.Analyzers" PrivateAssets="All" /></ItemGroup></Project>`,
    'src/App/App.csproj': proj('<PackageReference Include="newtonsoft.json" /><PackageReference Include="Serilog" VersionOverride="4.2.0" /><Reference Include="Some.Assembly" />'),
    'tests/App.Tests/App.Tests.csproj': proj('<PackageReference Include="Moq" /><PackageReference Include="Microsoft.NET.Test.Sdk" />'),
  };

  it('resolves version-less references, VersionOverride, inherited analyzers and GlobalPackageReference per project', () => {
    expect(rows(parse('src/App/App.csproj', repo).declarations)).toEqual([
      'src/App/App.csproj|Nerdbank.GitVersioning@3.6.133|direct|development',
      'src/App/App.csproj|Serilog@4.2.0|direct',
      'src/App/App.csproj|StyleCop.Analyzers@1.2.0-beta.556|direct|development',
      'src/App/App.csproj|newtonsoft.json@13.0.4|direct',
    ]);
  });

  it('never declares an assembly <Reference> as a package (dogfood 5.6)', () => {
    expect(parse('src/App/App.csproj', repo).declarations.map((d) => d.name)).not.toContain('Some.Assembly');
  });

  it('names a reference with no central version as a gap, not a silent omission; test projects are development', () => {
    const r = parse('tests/App.Tests/App.Tests.csproj', repo);
    expect(rows(r.declarations)).toEqual([
      'tests/App.Tests/App.Tests.csproj|Microsoft.NET.Test.Sdk@()|direct|development',
      'tests/App.Tests/App.Tests.csproj|Moq@4.18.4|direct|development',
      'tests/App.Tests/App.Tests.csproj|Nerdbank.GitVersioning@3.6.133|direct|development',
    ]);
    expect(r.gaps).toEqual([
      'tests/App.Tests/App.Tests.csproj: 1 PackageReference version cannot be resolved without restore and no packages.lock.json is committed (Microsoft.NET.Test.Sdk (no version)); not checked',
    ]);
  });

  it('Directory.Packages.props only constrains: unused PackageVersion entries never become packages', () => {
    const r = parse('Directory.Packages.props', repo);
    expect(r.declarations.every((d) => d.role === 'constraint')).toBe(true);
    expect(r.declarations.map((d) => d.name)).toContain('System.Text.Json');
    expect(r.declarations.map((d) => d.name)).not.toContain('Nerdbank.GitVersioning'); // declared by each project instead
  });

  it('transitive pinning: a pinned PackageVersion stays a constraint without a lock file (nothing to pin without restore)', () => {
    const pinned = { ...repo, 'Directory.Packages.props': repo['Directory.Packages.props'].replace('<ManagePackageVersionsCentrally>', '<CentralPackageTransitivePinningEnabled>true</CentralPackageTransitivePinningEnabled><ManagePackageVersionsCentrally>') };
    expect(parse('Directory.Packages.props', pinned).declarations.find((d) => d.name === 'System.Text.Json')).toMatchObject({ role: 'constraint', resolved: '10.0.0' });
    expect(parse('src/App/App.csproj', pinned).declarations.map((d) => d.name)).not.toContain('System.Text.Json');
  });
});

describe('versions in Directory.Build.props properties (bitwarden/server)', () => {
  const repo = {
    'Directory.Build.props': '<Project><PropertyGroup><TargetFramework>net6.0</TargetFramework><XUnitVersion>2.4.1</XUnitVersion></PropertyGroup></Project>',
    'test/Core.Test/Core.Test.csproj': '<Project Sdk="Microsoft.NET.Sdk"><ItemGroup><PackageReference Include="xunit" Version="$(XUnitVersion)" /><PackageReference Include="Moq" Version="4.17.2" /><ProjectReference Include="..\\..\\src\\Core\\Core.csproj" /></ItemGroup></Project>',
    'src/Core/Core.csproj': '<Project Sdk="Microsoft.NET.Sdk"><ItemGroup><PackageReference Include="Azure.Storage.Blobs" Version="12.11.0" /></ItemGroup></Project>',
  };

  it('expands $(Property) versions from the Directory.Build.props above the project', () => {
    expect(rows(parse('test/Core.Test/Core.Test.csproj', repo).declarations)).toEqual([
      'test/Core.Test/Core.Test.csproj|Moq@4.17.2|direct',
      'test/Core.Test/Core.Test.csproj|xunit@2.4.1|direct',
    ]);
  });

  it('names a property that is defined nowhere in the checkout', () => {
    const r = parse('p/P.csproj', { 'p/P.csproj': proj('<PackageReference Include="Foo" Version="$(FooVersion)" />') });
    expect(r.declarations.map((d) => d.resolved)).toEqual([undefined]);
    expect(r.gaps).toEqual(['p/P.csproj: 1 PackageReference version cannot be resolved without restore and no packages.lock.json is committed (Foo (no version)); not checked']);
  });
});

describe('PackageReference with and without versions, no CPM', () => {
  it('a bare version is the restored version (lowest applicable); [x] pins it', () => {
    const m = { 'a/A.fsproj': proj('<PackageReference Include="FSharp.Core" Version="8.0.400" /><PackageReference Include="Npgsql" Version="[8.0.3]" />') };
    expect(rows(parse('a/A.fsproj', m).declarations)).toEqual(['a/A.fsproj|FSharp.Core@8.0.400|direct', 'a/A.fsproj|Npgsql@8.0.3|direct']);
    expect(parse('a/A.fsproj', m).gaps).toEqual([]);
  });

  it('floating versions, ranges and version-less references without CPM are one named gap per project', () => {
    const m = { 'b/B.vbproj': proj('<PackageReference Include="Serilog" Version="4.*" /><PackageReference Include="Dapper" Version="[2.0,3.0)" /><PackageReference Include="Polly" /><PackageReference Include="Humanizer" Version="2.14.1" />') };
    const r = parse('b/B.vbproj', m);
    expect(rows(r.declarations)).toEqual([
      'b/B.vbproj|Dapper@([2.0,3.0))|direct', 'b/B.vbproj|Humanizer@2.14.1|direct', 'b/B.vbproj|Polly@()|direct', 'b/B.vbproj|Serilog@(4.*)|direct',
    ]);
    expect(r.gaps).toEqual([
      'b/B.vbproj: 3 PackageReference versions cannot be resolved without restore and no packages.lock.json is committed (Dapper "[2.0,3.0)", Polly (no version), Serilog "4.*"); not checked',
    ]);
  });

  it('an Import outside the checkout is a gap', () => {
    const m = { 'c/C.csproj': `<Project Sdk="Microsoft.NET.Sdk"><Import Project="..\\..\\..\\outside\\Versions.props" />${proj('<PackageReference Include="X" Version="1.0.0" />').slice('<Project Sdk="Microsoft.NET.Sdk">'.length)}` };
    expect(parse('c/C.csproj', m).gaps).toEqual(['c/C.csproj: Import "..\\..\\..\\outside\\Versions.props" could not be evaluated statically; NuGet references it adds are not seen']);
  });

  it('malformed XML is a gap, not a crash', () => {
    const r = parse('d/D.csproj', { 'd/D.csproj': '<Project><ItemGroup>' });
    expect(r.declarations).toEqual([]);
    expect(r.gaps).toEqual(['d/D.csproj: not well-formed XML, its NuGet references were not read']);
  });
});

describe('packages.lock.json', () => {
  const lock = (deps: Record<string, Record<string, unknown>>) => JSON.stringify({ version: 1, dependencies: deps });
  const repo = {
    'Directory.Build.props': '<Project><PropertyGroup><XUnitVersion>2.4.1</XUnitVersion></PropertyGroup></Project>',
    'test/Core.Test/Core.Test.csproj': '<Project Sdk="Microsoft.NET.Sdk"><ItemGroup><PackageReference Include="xunit" Version="$(XUnitVersion)" /><PackageReference Include="Microsoft.NET.Test.Sdk" Version="[17.1.0,)" /></ItemGroup></Project>',
    'test/Core.Test/packages.lock.json': lock({
      'net6.0': {
        xunit: { type: 'Direct', requested: '[2.4.1, )', resolved: '2.4.1' },
        'Microsoft.NET.Test.Sdk': { type: 'Direct', requested: '[17.1.0, )', resolved: '17.1.0' },
        'Azure.Storage.Blobs': { type: 'Transitive', resolved: '12.11.0' },
        'System.Text.Json': { type: 'CentralTransitive', requested: '[8.0.5, )', resolved: '8.0.5' },
        core: { type: 'Project', dependencies: { 'Azure.Storage.Blobs': '12.11.0' } },
      },
    }),
  };

  it('lists Direct, Transitive and CentralTransitive (pinned) entries, skips Project entries, development for a test project', () => {
    expect(rows(parse('test/Core.Test/packages.lock.json', repo).declarations)).toEqual([
      'test/Core.Test/packages.lock.json|Azure.Storage.Blobs@12.11.0|transitive|development',
      'test/Core.Test/packages.lock.json|Microsoft.NET.Test.Sdk@17.1.0|direct|development',
      'test/Core.Test/packages.lock.json|System.Text.Json@8.0.5|transitive|development',
      'test/Core.Test/packages.lock.json|xunit@2.4.1|direct|development',
    ]);
  });

  it('gives the project its locked versions (a range needs no gap) and leaves transitive packages to the lock file', () => {
    const r = parse('test/Core.Test/Core.Test.csproj', repo);
    expect(rows(r.declarations)).toEqual([
      'test/Core.Test/Core.Test.csproj|Microsoft.NET.Test.Sdk@17.1.0|direct|development',
      'test/Core.Test/Core.Test.csproj|xunit@2.4.1|direct|development',
    ]);
    expect(r.gaps).toEqual([]);
  });

  it('a project-named lock file (packages.<project>.lock.json) is found too', () => {
    const m = { 'x/X.csproj': proj('<PackageReference Include="Foo" Version="1.*" />'), 'x/packages.X.lock.json': lock({ 'net8.0': { Foo: { type: 'Direct', requested: '[1.*, )', resolved: '1.4.0' } } }) };
    expect(rows(parse('x/X.csproj', m).declarations)).toEqual(['x/X.csproj|Foo@1.4.0|direct']);
  });

  it('names an id resolved to several versions across target frameworks', () => {
    const m = { 'm/packages.lock.json': lock({ 'net6.0': { 'System.Text.Json': { type: 'Direct', resolved: '6.0.0' } }, 'net8.0': { 'System.Text.Json': { type: 'Direct', resolved: '8.0.5' } } }) };
    const r = parse('m/packages.lock.json', m);
    expect(r.declarations).toHaveLength(2);
    expect(r.gaps).toEqual(['m/packages.lock.json: system.text.json resolves to 2 versions across target frameworks (6.0.0, 8.0.5); only one of them is inventoried']);
  });
});

describe('packages.config (legacy)', () => {
  it('declares every package with its exact version', () => {
    const m = { 'legacy/packages.config': '<?xml version="1.0" encoding="utf-8"?><packages><package id="log4net" version="2.0.8" targetFramework="net472" /><package id="Newtonsoft.Json" version="12.0.1" allowedVersions="[12,13)" /></packages>' };
    expect(rows(parse('legacy/packages.config', m).declarations)).toEqual(['legacy/packages.config|Newtonsoft.Json@12.0.1|direct', 'legacy/packages.config|log4net@2.0.8|direct']);
  });
});

describe('NuGetAdapter.parseManifestWithFiles + coverageGaps (inventory reconcile calls them in this order)', () => {
  const adapter = new NuGetAdapter({ http: new RecordedHttpClient({}), scheme: new NuGetVersionScheme() });
  const m = { 'b/B.csproj': proj('<PackageReference Include="Serilog" Version="4.*" />') };

  it('hands the gaps of the last parse of that manifest out once', () => {
    expect(adapter.parseManifestWithFiles('b/B.csproj', m['b/B.csproj'], files(m)).map((d) => d.name)).toEqual(['Serilog']);
    expect(adapter.coverageGaps('b/B.csproj', m['b/B.csproj'])).toHaveLength(1);
    expect(adapter.coverageGaps('b/B.csproj', m['b/B.csproj'])).toEqual([]);
  });

  it('without files it is the single-file parseManifest', () => {
    expect(adapter.parseManifestWithFiles('b/B.csproj', m['b/B.csproj'])).toEqual(adapter.parseManifest('b/B.csproj', m['b/B.csproj']));
  });

  it('is deterministic', () => {
    const a = JSON.stringify(adapter.parseManifestWithFiles('b/B.csproj', m['b/B.csproj'], files(m)));
    expect(JSON.stringify(adapter.parseManifestWithFiles('b/B.csproj', m['b/B.csproj'], files(m)))).toBe(a);
  });
});

describe('NuGetAdapter.parseLockfile (for when contracts gives NuGet a lockfiles pattern)', () => {
  it('reads packages.lock.json from text or bytes, one declaration per id and version', () => {
    const adapter = new NuGetAdapter({ http: new RecordedHttpClient({}), scheme: new NuGetVersionScheme() });
    const lock = JSON.stringify({ version: 1, dependencies: { 'net6.0': { 'System.Text.Json': { type: 'Direct', resolved: '6.0.0' } }, 'net8.0': { 'System.Text.Json': { type: 'Direct', resolved: '8.0.5' } } } });
    const want = ['packages.lock.json|System.Text.Json@6.0.0|direct', 'packages.lock.json|System.Text.Json@8.0.5|direct'];
    expect(rows(adapter.parseLockfile('packages.lock.json', lock))).toEqual(want);
    expect(rows(adapter.parseLockfile('packages.lock.json', new TextEncoder().encode(lock)))).toEqual(want);
  });
});
