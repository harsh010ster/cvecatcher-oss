# nuget-openlivewriter: notes

OpenLiveWriter/OpenLiveWriter `1f7fbca` (default branch). **packages.config** case: a .NET Framework solution of 38
legacy (non-SDK) projects, 9 of them with a `packages.config`. No dogfood report exists for this repo.

Copied: every `*.csproj` and `packages.config`. Not copied: the repo's `writer.build.settings` / `writer.build.targets`
(MSBuild build files, not dependency manifests), so Imports of them cannot be evaluated here; that is true of a
production scan too, whose checkout holds dependency files only.

## Ground truth
osv-scanner 2.7.1 `scan source -r --no-resolve` on the clone: 1 group, **identical**: Newtonsoft.Json 10.0.2
(CVE-2024-21907) in `src/managed/OpenLiveWriter.PostEditor/packages.config`. Packages per `packages.config`
(14, 12, 8, 8, 4, 4, 4, 4, 1) are the same in both tools; the legacy `*.csproj` files declare no packages in either.

## Fixes (`http.json.gz`, `case.json` `checkFixes`)
One recorded registration index from api.nuget.org: Newtonsoft.Json 10.0.2 -> 13.0.1 (major), the advisory's first
fixed version; the edit is the `packages.config` version.

## Gaps (reader fix, WP-88)
Before: 63 lines, one per project per Import ("could not be evaluated statically"). Now 20, one per project file that
could take PackageReference items:

- The 9 projects with a `packages.config` get no Import gap: a packages.config project takes its packages only from
  that file (read on its own), so an Import cannot add any.
- Imports of a restored package's own build files (`..\packages\Microsoft.Bcl.Build.1.0.21\build\Microsoft.Bcl.Build.targets`,
  `$(NuGetPackageRoot)...`) are never gaps.
- The remaining Imports of a project are one line, e.g. `src/managed/LocUtil/LocUtil.csproj: 2 Imports could not be
  evaluated statically ("..\..\..\writer.build.settings", "$(RepoRoot)\writer.build.targets"); ...`.

Still one line per project (20 near-identical lines): grouping the same Import across projects needs inventory's gap
aggregation (WP-88 PR, open question).

## Readers-only shadow
Identical.
