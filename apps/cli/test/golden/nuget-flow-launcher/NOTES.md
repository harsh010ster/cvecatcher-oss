# nuget-flow-launcher: notes

Flow-Launcher/Flow.Launcher `282500d` (default branch, 2026-11). **packages.lock.json** case (4 projects lock with
`RestorePackagesWithLockFile`; 13 plugin and test projects use plain PackageReference) and the NuGet **verified-fix**
case (`case.json` `checkFixes`). No dogfood report exists for this repo.

Copied: every `*.csproj` and `packages.lock.json`, plus the root `Directory.Build.props` by hand (it only sets the
target framework; `build.mts` does not copy Directory.Build.* files, see the WP-88 PR).

## Ground truth
osv-scanner 2.7.1 `scan source -r --no-resolve` on the clone:

| | ours | osv-scanner |
|---|---|---|
| findings / groups | 35 | 35, **identical** |
| `Flow.Launcher/packages.lock.json` packages | 165 | 168 (it also counts the 3 `Project` entries, the solution's own projects) |
| `Flow.Launcher.Core` / `.Infrastructure` / `.Plugin` locks | 114 / 29 / 11 | 116 / 30 / 11 (same: `Project` entries) |
| `*.csproj` | 81 direct references across the 17 projects | 81, same count per project |

Findings: MessagePack 2.5.192 (12 advisories), SharpCompress 0.17.1 (3), System.Net.Http 4.3.0,
System.Text.RegularExpressions 4.3.0, all transitive, each reported per lock file that pins it; and
Microsoft.Build.Tasks.Git 10.0.300.

**Reader fix:** Microsoft.Build.Tasks.Git comes in only through `Microsoft.SourceLink.GitHub`, referenced with
`PrivateAssets="All"` (a build-time tool, never shipped). It was a production transitive finding; it is now `dev`, with
SourceLink.Common, because `packages.lock.json` scope follows the lock's dependency graph from the project's
build-only references (`buildOnlyIds` in `packages/ecosystems/src/nuget/files.ts`). osv-scanner has no scope.

## Fixes (`http.json.gz`)
Recorded from api.nuget.org once (11 registration documents, 70 kB gzipped): MessagePack -> 2.5.303 (patch),
SharpCompress -> 0.48.0, System.Net.Http -> 4.3.4, System.Text.RegularExpressions -> 4.3.1,
Microsoft.Build.Tasks.Git -> 10.0.303. For transitive packages the fix is the version to pin with a direct
PackageReference (NuGet's "direct dependency wins"); no parent bump is proposed.

## Readers-only shadow
Identical.

## Where it is declared

`test/golden/declared-in.test.ts`: packages.lock.json chains are new: `MessagePack@2.5.192` in `Flow.Launcher.Core/packages.lock.json` (a transitive finding) is brought in by `StreamJsonRpc@2.22.11`. Direct dependencies without a line of their own that now name their declaring manifest and line (`AssetLocation.declaredIn`): nuget 48 of 48. expected.json does not pin declaredIn or chains and is unchanged.
