# NuGet (.NET) ecosystem adapter

`NuGetAdapter` implements `EcosystemAdapter` for NuGet. It pairs with `NuGetVersionScheme`
(`packages/matching/src/schemes/nuget.ts`). Both follow NuGet.Versioning and NuGet's restore rules, and
**never run `dotnet restore`, MSBuild or any of the target's build** (MSBuild evaluates arbitrary tasks).

```ts
import { NuGetAdapter } from '@cvecatcher/ecosystems';
import { NuGetVersionScheme } from '@cvecatcher/matching';

const nuget = new NuGetAdapter({ http, scheme: new NuGetVersionScheme(), logger });
await nuget.listVersions('Newtonsoft.Json');               // registration index; unlisted = yanked
await nuget.minimalSafeUpgrade({ packageName: 'Moq', currentVersion: '4.20.0', advisory, otherAdvisories: [], now });
nuget.parseManifest('src/App/App.csproj', csproj, { path: 'Directory.Packages.props', content: dpp });
await nuget.resolveCheckout(files);                         // direct + transitive per project, no restore
```

## Pieces

| File | What |
|---|---|
| `adapter.ts` | `NuGetAdapter`: `listVersions`, `releaseNotes`, `minimalSafeUpgrade` (shared `selectMinimalSafeUpgrade`), `parseManifest`, `parseManifestWithFiles` + `coverageGaps`, `parseLockfile`, `resolveCheckout` |
| `files.ts` | `parseNuGetManifestWithFiles`: one manifest read with the checkout's other files (reader-first inventory, WP-57) |
| `registry.ts` | NuGet V3 client: registration index (`registration5-gz-semver2`, paged documents followed) and flat-container `.nuspec` |
| `manifest.ts` | Single-file parsing: `*.csproj/fsproj/vbproj`, `Directory.Packages.props`, `Directory.Build.*`, `packages.lock.json`, `packages.config` |
| `msbuild.ts` | Static MSBuild reading: properties, `$(...)` expansion, NuGet items, `Import` resolution (`GetPathOfFileAbove`, `GetDirectoryNameOfFileAbove`, relative paths) |
| `project.ts` | Checkout-wide direct dependencies per project: CPM, `VersionOverride`, `GlobalPackageReference`, Directory.Build.props/.targets chains, `global.json` |
| `resolve.ts` | Registry-based transitive resolution (see below) |
| `framework.ts` | TFM parsing and nearest dependency group |
| `prune-data.ts` | .NET 10 SDK package-pruning data (generated from the targeting packs' `PackageOverrides.txt`) |

## Design decisions

- **Ids are case-insensitive.** OSV and projects spell ids differently: `moq` vs `Moq`, and `newtonsoft.json` in a
  Directory.Packages.props. Every comparison goes through `normalizeNuGetId` / `sameNuGetPackage`, and URLs use
  the lower-case id. Declarations keep the file's spelling.
- **A bare version is a minimum.** `Version="13.0.1"` means `>= 13.0.1` (VersionRange semantics). Restore picks the
  lowest applicable version, so `parseManifest` reports it as `resolved` too. Intervals and floating versions
  (`[1.0,2.0)`, `6.*`) have no `resolved` and are listed but not matched.
- **Central package management.** `PackageVersion` entries are `role: 'constraint'`: they pin a version only when a
  project references the package, so unused entries never become packages (dogfood: 4 such entries in jellyfin).
  `NuGetDirectPackage.versionSource` names the file a Fix must edit (the Directory.Packages.props under CPM).
- **Assembly references are not packages.** `<Reference Include=...>` is ignored (dogfood 5.6).
- **Conditions are not evaluated.** Every item counts, which matches a default (Debug) restore for analyzers.
  Anything we cannot evaluate statically (unknown properties, imports outside the checkout, malformed XML) becomes
  a coverage gap string, never a silent omission.
- **Unlisted versions** are `yanked` in `listVersions`, so Fix never proposes them. The resolver still considers them,
  because restore resolves against the flat-container list, which includes unlisted versions (verified:
  `Microsoft.TestPlatform.ObjectModel 17.1.0` resolves the unlisted `NuGet.Frameworks 5.11.0`).

## Reader-first inventory

Inventory's reconcile calls `parseManifestWithFiles(path, content, files)` for every NuGet manifest, then
`coverageGaps(path, content)` (which hands out that parse's gap lines once). With cdxgen off this is the whole NuGet
inventory, so it reads what restore reads, statically:

| Manifest | Declarations |
|---|---|
| `*.csproj/fsproj/vbproj` | `evaluateNuGetProject`: the project with its Directory.Build.props / Directory.Packages.props / Directory.Build.targets chain (Imports, `GetPathOfFileAbove`), so CPM, `VersionOverride`, `GlobalPackageReference`, `$(Property)` versions and references inherited from a Directory.Build.props (jellyfin's analyzers) resolve. One direct declaration per package, attributed to the project; `development` for test projects and `PrivateAssets=all`. A sibling `packages.lock.json` (or `packages.<project>.lock.json`) gives the resolved version of each direct reference |
| `packages.lock.json` | Every `Direct` / `Transitive` / `CentralTransitive` entry with that file's own direct flag; `Project` entries (the solution's projects) are skipped; `development` when the owning project is a test project |
| `Directory.Packages.props` | `PackageVersion` as `role: 'constraint'` only (also with `CentralPackageTransitivePinningEnabled`: without a lock file there is no transitive graph to pin) |
| `packages.config` | Every package, exact version |

Named gaps instead of silent omissions: a reference whose version restore cannot predict without the registry and no
lock file resolves (floating `6.*`, ranges, an undefined property, no version without CPM) is one line per project; an
Import that cannot be evaluated, malformed XML, and a lock file with several versions of one id across target
frameworks (reconcile keeps one version per id and manifest for a plain manifest; `parseLockfile` keeps both once
contracts gives NuGet a `lockfiles` pattern) are named too. Assembly references (`<Reference>`) are never packages.

WP-88 (golden `nuget-flow-launcher`, `nuget-openlivewriter`):

- **Build-only packages in a lock file are development.** A direct reference with `PrivateAssets=all` (SourceLink,
  analyzers, GitVersioning) is development, and so is every lock-file package reachable only through such references
  (`buildOnlyIds`, files.ts): Microsoft.Build.Tasks.Git via Microsoft.SourceLink.GitHub was a production finding. Shipped
  roots are the project's other direct references, `Project` entries and any Direct entry the project does not explain,
  so an unexplained package stays production.
- **Import gaps only where an Import can add packages.** A packages.config project (no PackageReference items) gets no
  Import gap; Imports of a restored package's own build files (`..\packages\<Id>.<Version>\build\...`,
  `$(NuGetPackageRoot)`, `$(Pkg<Id>)`) are never gaps; the rest are one line per importing file. OpenLiveWriter: 63 -> 20.

Golden cases `apps/cli/test/golden/nuget-flow-launcher` (packages.lock.json, fixes verified) and
`apps/cli/test/golden/nuget-openlivewriter` (packages.config) agree with osv-scanner 2.7.1 on every finding.

Golden cases (`apps/cli/test/golden/jellyfin`, `apps/cli/test/golden/nuget-2` = bitwarden/server v2023.1.0): readers-only is
identical in findings and better in inventory (no version-less pseudo-packages for assembly references and lock-file
`Project` entries; per-lock-file direct flags; analyzers inherited from Directory.Build.props). See their NOTES.md.

## Transitive resolution without restore (`resolve.ts`)

Committed `packages.lock.json` files are authoritative: those projects are skipped and the lock file is parsed. For
other projects, the resolver follows NuGet's rules per project and target framework:

- **Direct dependency wins.**
- **Lowest applicable version**, including unlisted versions. Pre-releases are considered only when a range bound is
  a pre-release.
- **Cousin dependencies:** the lowest version satisfying all ranges, i.e. the highest minimum.
- **ProjectReference:** packages of referenced projects flow in, except `PrivateAssets=all` ones.
- **Dependency groups:** the nearest framework group. `.NETFramework5.0` counts as .NET 5, as in NuGet.Frameworks.
- **Implicit `NETStandard.Library`** for .NET Standard projects.
- **.NET 10 package pruning** applies when the TFM is .NET 10+ and the SDK is ≥ 10, or no older SDK is pinned in
  `global.json`. It prunes framework-provided packages in the 10.0 band:
  - Microsoft.NETCore.App packages for every project;
  - Microsoft.AspNetCore.App packages too for `Microsoft.NET.Sdk.Web` projects and projects with a
    `FrameworkReference`.

  Ranges with an upper bound are never pruned.

Measured against real restores (union of packages; per project in brackets):

| Repo | Ground truth | Result |
|---|---|---|
| jellyfin @ 51a3e2d (.NET 10, CPM, 43 projects) | `dotnet restore` (SDK 10.0.404) of generated stand-in projects with the same packages, TFMs, SDKs and project references | 216/216 packages, 0 extra (2258/2258 per-project rows, direct flags 100%) |
| bitwarden/server v2023.1.0 (.NET 6, 35 projects) | the repository's committed `packages.lock.json` files | 9655/9670 rows; all 17 differences are in one project whose committed lock file is stale |

Not modelled: NU1605 downgrades ("nearest wins" against a deeper higher minimum), conditional references, floating
versions of transitive dependencies, private feeds without credentials, and pruning data for future .NET majors
(re-generate `prune-data.ts`).

## Tests

`packages/ecosystems/test/nuget/` (hermetic):
- `RecordedHttpClient` with trimmed nuget.org registration documents for Newtonsoft.Json and Moq, plus Moq `.nuspec`
  files;
- hand-built registration graphs for each resolution rule;
- a jellyfin-shaped CPM checkout;
- a synthetic `packages.lock.json` produced by a real restore;
- `nuget-files.test.ts`: the files-aware reader (CPM, Directory.Build.props properties and inherited references, lock files,
  packages.config, version gaps).

`ecosystemAdapterConformance` runs on two packages: Newtonsoft.Json, and Moq with an id-case mismatch and unlisted
fixed versions. `versionSchemeConformance` and the scheme's table tests are in `packages/matching/test/schemes/`.
