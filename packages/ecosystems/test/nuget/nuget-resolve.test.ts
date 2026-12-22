import { describe, expect, it } from 'vitest';
import { RecordedHttpClient } from '@cvecatcher/platform-core';
import { NuGetVersionScheme } from '../../../matching/src/schemes/nuget.js';
import {
  evaluateNuGetCheckout, nearestGroup, NuGetGraphResolver, NuGetRegistry, NUGET_REGISTRATION, parseFramework, type NuGetFile,
} from '../../src/nuget/index.js';

type Recordings = ConstructorParameters<typeof RecordedHttpClient>[0];
interface V { v: string; listed?: boolean; groups?: Record<string, Record<string, string>> }

/** Registration index with one inlined page (the shape nuget.org serves for packages with few versions). */
function reg(id: string, versions: V[]): Recordings {
  const items = versions.map((x) => ({
    catalogEntry: {
      version: x.v, listed: x.listed ?? true, published: x.listed === false ? '1900-01-01T00:00:00+00:00' : '2024-01-01T00:00:00+00:00',
      dependencyGroups: Object.entries(x.groups ?? {}).map(([tf, deps]) => ({ targetFramework: tf, dependencies: Object.entries(deps).map(([d, range]) => ({ id: d, range })) })),
    },
  }));
  return { [`GET ${NUGET_REGISTRATION}/${id.toLowerCase()}/index.json`]: { body: { count: 1, items: [{ lower: versions[0]!.v, upper: versions.at(-1)!.v, items }] } } };
}

const scheme = new NuGetVersionScheme();
const resolver = (rec: Recordings) => {
  const http = new RecordedHttpClient(rec);
  return { http, r: new NuGetGraphResolver({ registry: new NuGetRegistry(http), scheme }) };
};
const pkg = (name: string, version: string, extra: Partial<{ development: boolean; privateAssetsAll: boolean }> = {}) => ({
  name, constraint: version, version, versionSource: 'p.csproj', declaredIn: 'p.csproj', development: false, privateAssetsAll: false, ...extra,
});
const flat = (ps: { name: string; version: string; direct: boolean }[]) => ps.map((p) => `${p.name}@${p.version}${p.direct ? ' (direct)' : ''}`);

describe('nuget: framework selection (nearest dependency group)', () => {
  const groups = [{ targetFramework: '.NETFramework4.6.2' }, { targetFramework: '.NETStandard2.0' }, { targetFramework: 'net6.0' }, { targetFramework: 'net8.0-windows7.0' }];
  it.each([
    ['net10.0', 2], ['net8.0', 2], ['net6.0', 2], ['net5.0', 1], ['netcoreapp3.1', 1], ['netstandard2.0', 1], ['netstandard1.6', -1], ['net48', 0], ['net461', 1],
    ['net8.0-windows', 3],
  ] as const)('%s -> group %i', (tfm, want) => expect(nearestGroup(tfm, groups)).toBe(want));
  it('a framework-agnostic group is the fallback', () => expect(nearestGroup('net8.0', [{ targetFramework: 'MonoAndroid10' }, { targetFramework: '' }])).toBe(1));
  it('".NETFramework5.0" (older pack tools, e.g. Dapper 2.0.123) is .NET 5', () => {
    expect(parseFramework('.NETFramework5.0').family).toBe('netcoreapp');
    expect(nearestGroup('net6.0', [{ targetFramework: '.NETFramework4.6.1' }, { targetFramework: '.NETFramework5.0' }, { targetFramework: '.NETStandard2.0' }])).toBe(1);
  });
});

describe('nuget: transitive resolution rules', () => {
  it('lowest applicable version, cousins take the highest minimum, direct dependency wins', async () => {
    const { r } = resolver({
      ...reg('A', [{ v: '1.0.0', groups: { 'net8.0': { C: '[1.0.0, )', D: '[2.0.0, )' } } }]),
      ...reg('B', [{ v: '1.0.0', groups: { '.NETStandard2.0': { C: '[1.2.0, )' } } }]),
      ...reg('C', [{ v: '1.0.0' }, { v: '1.1.0' }, { v: '1.2.0' }, { v: '1.3.0' }]),
      ...reg('D', [{ v: '1.5.0' }, { v: '2.0.0' }]),
    });
    const res = await r.resolveProject({ path: 'p.csproj' }, 'net8.0', [pkg('A', '1.0.0'), pkg('B', '1.0.0'), pkg('D', '1.5.0')], []);
    expect(flat(res.packages)).toEqual(['A@1.0.0 (direct)', 'B@1.0.0 (direct)', 'C@1.2.0', 'D@1.5.0 (direct)']);
    expect(res.packages.find((p) => p.name === 'C')!.via).toEqual(['A@1.0.0']);
  });

  it('dependencies of a superseded version are dropped (fixpoint)', async () => {
    const { r } = resolver({
      ...reg('A', [{ v: '1.0.0', groups: { '': { C: '1.0.0' } } }]),
      ...reg('B', [{ v: '1.0.0', groups: { '': { E: '1.0.0' } } }]),
      ...reg('E', [{ v: '1.0.0', groups: { '': { C: '[1.3.0, )' } } }]),
      ...reg('C', [{ v: '1.0.0', groups: { '': { Z: '1.0.0' } } }, { v: '1.3.0' }]),
      ...reg('Z', [{ v: '1.0.0' }]),
    });
    const res = await r.resolveProject({ path: 'p.csproj' }, 'net8.0', [pkg('A', '1.0.0'), pkg('B', '1.0.0')], []);
    expect(flat(res.packages)).toEqual(['A@1.0.0 (direct)', 'B@1.0.0 (direct)', 'C@1.3.0', 'E@1.0.0']);
  });

  it('unlisted versions are resolved like listed ones (restore uses the flat-container list)', async () => {
    const { r } = resolver({
      ...reg('A', [{ v: '1.0.0', groups: { '': { 'NuGet.Frameworks': '5.11.0' } } }]),
      ...reg('NuGet.Frameworks', [{ v: '5.11.0', listed: false }, { v: '5.11.3' }]),
    });
    const res = await r.resolveProject({ path: 'p.csproj' }, 'net6.0', [pkg('A', '1.0.0')], []);
    expect(flat(res.packages)).toEqual(['A@1.0.0 (direct)', 'NuGet.Frameworks@5.11.0']);
  });

  it('pre-releases only when a bound is a pre-release; conflicts are reported', async () => {
    const { r } = resolver({
      ...reg('A', [{ v: '1.0.0', groups: { '': { P: '1.0.0', Q: '[2.0.0-beta.1, )', R: '[1.0.0, 1.5.0)' } } }]),
      ...reg('B', [{ v: '1.0.0', groups: { '': { R: '[2.0.0, )' } } }]),
      ...reg('P', [{ v: '1.0.0-rc.1' }, { v: '1.0.1' }]),
      ...reg('Q', [{ v: '2.0.0-beta.1' }, { v: '2.0.0' }]),
      ...reg('R', [{ v: '1.0.0' }, { v: '2.0.0' }]),
    });
    const res = await r.resolveProject({ path: 'p.csproj' }, 'net8.0', [pkg('A', '1.0.0'), pkg('B', '1.0.0')], []);
    expect(flat(res.packages)).toEqual(['A@1.0.0 (direct)', 'B@1.0.0 (direct)', 'P@1.0.1', 'Q@2.0.0-beta.1', 'R@2.0.0']);
    expect(res.gaps).toEqual(['p.csproj (net8.0): R has conflicting version ranges ([1.0.0, 1.5.0), [2.0.0, )); picked 2.0.0']);
  });

  it('.NET 10 package pruning: framework packages drop out with their dependencies; upper-bounded ranges stay', async () => {
    const rec = {
      ...reg('A', [{ v: '1.0.0', groups: { '.NETStandard2.0': { 'System.Memory': '4.5.5', 'Microsoft.Win32.Registry': '[5.0.0]', 'Microsoft.Extensions.Logging': '10.0.3' } } }]),
      ...reg('System.Memory', [{ v: '4.5.5', groups: { '.NETStandard2.0': { 'System.Buffers': '4.5.1' } } }]),
      ...reg('System.Buffers', [{ v: '4.5.1' }]),
      ...reg('Microsoft.Win32.Registry', [{ v: '5.0.0' }]),
      ...reg('Microsoft.Extensions.Logging', [{ v: '10.0.3' }]),
    };
    const run = async (project: Parameters<NuGetGraphResolver['resolveProject']>[0], tfm: string) =>
      flat((await resolver(rec).r.resolveProject(project, tfm, [pkg('A', '1.0.0')], [])).packages);
    // Console app on .NET 10: NETCore.App prunes System.Memory (and so System.Buffers); ASP.NET Core packages stay.
    expect(await run({ path: 'p.csproj', sdk: 'Microsoft.NET.Sdk' }, 'net10.0')).toEqual(['A@1.0.0 (direct)', 'Microsoft.Extensions.Logging@10.0.3', 'Microsoft.Win32.Registry@5.0.0']);
    // Web app: the ASP.NET Core shared framework prunes Microsoft.Extensions.* of the 10.0 band as well.
    expect(await run({ path: 'p.csproj', sdk: 'Microsoft.NET.Sdk.Web' }, 'net10.0')).toEqual(['A@1.0.0 (direct)', 'Microsoft.Win32.Registry@5.0.0']);
    expect(await run({ path: 'p.csproj', frameworkReferences: ['Microsoft.AspNetCore.App'] }, 'net10.0')).toEqual(['A@1.0.0 (direct)', 'Microsoft.Win32.Registry@5.0.0']);
    // No pruning below .NET 10 or with an older SDK pinned in global.json.
    const all = ['A@1.0.0 (direct)', 'Microsoft.Extensions.Logging@10.0.3', 'Microsoft.Win32.Registry@5.0.0', 'System.Buffers@4.5.1', 'System.Memory@4.5.5'];
    expect(await run({ path: 'p.csproj' }, 'net8.0')).toEqual(all);
    expect(await run({ path: 'p.csproj', sdkVersion: '9.0.100' }, 'net10.0')).toEqual(all);
  });

  it('.NET Standard projects get the implicit NETStandard.Library', async () => {
    const { r } = resolver({ ...reg('NETStandard.Library', [{ v: '2.0.3', groups: { '.NETStandard2.0': { 'Microsoft.NETCore.Platforms': '1.1.0' } } }]), ...reg('Microsoft.NETCore.Platforms', [{ v: '1.1.0' }]) });
    const res = await r.resolveProject({ path: 'p.csproj' }, 'netstandard2.0', [], []);
    expect(flat(res.packages)).toEqual(['Microsoft.NETCore.Platforms@1.1.0', 'NETStandard.Library@2.0.3 (direct)']);
  });

  it('reports packages missing from the registry', async () => {
    const { r } = resolver({ [`GET ${NUGET_REGISTRATION}/private.pkg/index.json`]: { status: 404, body: '' } });
    const res = await r.resolveProject({ path: 'p.csproj' }, 'net8.0', [pkg('Private.Pkg', '1.0.0')], []);
    expect(flat(res.packages)).toEqual(['Private.Pkg@1.0.0 (direct)']);
    expect(res.gaps).toEqual(['NuGet package Private.Pkg was not found on the registry; its dependencies are unknown']);
  });

  it('follows registration pages that are not inlined', async () => {
    const page = `${NUGET_REGISTRATION}/a/page/1.0.0/2.0.0.json`;
    const rec: Recordings = {
      [`GET ${NUGET_REGISTRATION}/a/index.json`]: { body: { count: 1, items: [{ '@id': page, lower: '1.0.0', upper: '2.0.0' }] } },
      [`GET ${page}`]: { body: { items: [{ catalogEntry: { version: '1.0.0', listed: true, dependencyGroups: [{ targetFramework: 'net8.0', dependencies: [{ id: 'B', range: '[1.0.0, )' }] }] } }] } },
      ...reg('B', [{ v: '1.0.0' }]),
    };
    const { r, http } = resolver(rec);
    expect(flat((await r.resolveProject({ path: 'p.csproj' }, 'net8.0', [pkg('A', '1.0.0')], [])).packages)).toEqual(['A@1.0.0 (direct)', 'B@1.0.0']);
    expect(http.requests.filter((u) => u.includes('/a/')).length).toBe(2); // cached per id
  });
});

describe('nuget: checkout resolution (ProjectReference flow, lock files authoritative)', () => {
  const files: NuGetFile[] = [
    { relPath: 'Lib/Lib.csproj', content: '<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFramework>net8.0</TargetFramework></PropertyGroup><ItemGroup><PackageReference Include="E" Version="2.0.0" /><PackageReference Include="Analyzer" Version="1.0.0" PrivateAssets="all" /></ItemGroup></Project>' },
    { relPath: 'App/App.csproj', content: '<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFramework>net8.0</TargetFramework></PropertyGroup><ItemGroup><PackageReference Include="A" Version="1.0.0" /><ProjectReference Include="..\\Lib\\Lib.csproj" /></ItemGroup></Project>' },
    { relPath: 'Locked/Locked.csproj', content: '<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFramework>net8.0</TargetFramework></PropertyGroup><ItemGroup><PackageReference Include="A" Version="1.0.0" /></ItemGroup></Project>' },
    { relPath: 'Locked/packages.lock.json', content: '{"version":1,"dependencies":{"net8.0":{}}}' },
    { relPath: 'Ranged/Ranged.csproj', content: '<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFramework>net8.0</TargetFramework></PropertyGroup><ItemGroup><PackageReference Include="E" Version="2.*" /></ItemGroup></Project>' },
  ];
  const rec = {
    ...reg('A', [{ v: '1.0.0', groups: { 'net8.0': { E: '[1.0.0, )' } } }]),
    ...reg('E', [{ v: '1.0.0' }, { v: '2.0.0' }]),
    ...reg('Analyzer', [{ v: '1.0.0' }]),
  };
  it('packages of referenced projects flow in (not PrivateAssets=all ones) and raise transitive minimums', async () => {
    const { r } = resolver(rec);
    const res = await r.resolveCheckout(evaluateNuGetCheckout({ files }));
    const by = (p: string) => res.packages.filter((x) => x.manifestPath === p).map((x) => `${x.name}@${x.version}${x.direct ? ' (direct)' : ''}${x.scope === 'development' ? ' dev' : ''}`);
    expect(by('App/App.csproj')).toEqual(['A@1.0.0 (direct)', 'E@2.0.0']);
    expect(by('Lib/Lib.csproj')).toEqual(['Analyzer@1.0.0 (direct) dev', 'E@2.0.0 (direct)']);
    expect(by('Locked/Locked.csproj')).toEqual([]);
    expect(res.gaps).toEqual(['Ranged/Ranged.csproj: E "2.*" is not pinned; its version is unknown without a restore']);
  });
  it('is deterministic', async () => {
    const a = await resolver(rec).r.resolveCheckout(evaluateNuGetCheckout({ files }));
    const b = await resolver(rec).r.resolveCheckout(evaluateNuGetCheckout({ files: [...files].reverse() }));
    expect(JSON.stringify(a)).toBe(JSON.stringify(b));
  });
});
