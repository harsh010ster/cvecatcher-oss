# Where to fix

Data for the action cards of a report: on which line a direct dependency is
declared, and which direct dependency brings a transitive one in. Consumed by inventory (`AssetLocation.line`,
`AssetLocation.introducedBy`) and Watch (`FixCandidate.recipe`), which do not depend on this package: the functions
are attached to every adapter built by `createEcosystemAdapters` (`withWhereToFix`) and found structurally.

```ts
import { createEcosystemAdapters, declarationLines, lockfileChains, declaringManifests } from '@cvecatcher/ecosystems';
declarationLines('services/payments/package.json', text);   // Map { 'lodash' => 23, ... }
lockfileChains('yarn.lock', text, files);                   // [{ name: 'qs', version: '6.7.0', chains: [['express@4.17.1']] }]
declaringManifests('backend/uv.lock');                      // ['backend/pyproject.toml']
declarationCandidates('yarn.lock', text, files);            // ['package.json', 'apps/web/package.json', ...]
```

## Lines (`lines.ts`)
Line-oriented scanners over the manifest text (the parsers keep no positions): package.json (+ npm aliases),
composer.json, deno.json, requirements*.txt / requirements/*.txt, pyproject.toml (PEP 621, PEP 735, Poetry, uv, PDM),
Pipfile, Cargo.toml (sub-tables, target tables, renames), go.mod (require, replace targets), Gemfile, mix.exs, pom.xml,
build.gradle(.kts), libs.versions.toml, *.csproj / Directory.Packages.props / packages.config, and
pubspec.yaml (dependencies, dev_dependencies, dependency_overrides) and Package.swift (`.package(url:)` as the SwiftPM
identity `host/owner/repo`, `.package(id:)`). Cargo target tables may have spaces in their `cfg(...)`.
The line is where the version is edited: Maven `${prop}` versions point at the `<properties>` entry, a version-less
dependency at its `<dependencyManagement>` entry, a catalog `version.ref` at its `[versions]` entry. The first
declaration wins (runtime sections first). Not placed = absent, never guessed. Lockfiles have no declaration lines.

## Chains (`chains.ts`, `index.ts`)
`chainsFromGraph` is one layered breadth-first search from every direct dependency of every importer: up to 5 shortest
chains per package, cycle safe, at most 5 accepted paths per node and a global edge budget (`maxWork`), sorted
traversal, duplicate name@version nodes collapsed. Graphs come from the same readers the inventory attributes from:
npm-family lockfiles (package-lock v1-v3, npm-shrinkwrap, pnpm v5-v9, yarn v1 and berry, bun.lock/.lockb, deno.lock),
uv.lock, poetry.lock, pdm.lock, pylock.toml, Cargo.lock, Gemfile.lock and composer.lock (roots from composer.json).
WP-125 adds NuGet packages.lock.json (`nugetLockGraph`: one node per package@version across target frameworks, roots
are the `Direct` entries and the packages `Project` references declare) and mix.lock (`mixLockGraph`: roots from
mix.exs and an umbrella's apps/*/mix.exs, packages named by their Hex name).
Pipfile.lock, pubspec.lock, go.sum and gradle.lockfile record no usable graph: no chains (`undefined`).
Maven chains come from the static resolver (`resolveMavenTree`: the path Maven mediation selected) and Gradle chains
from the deps.dev graph walk (`resolveMavenGraph`), as `introducedBy` on the resolved packages.

Known limit: `chainsFromGraph` collapses two nodes with the same name@version and the same chain, so when such nodes
have different children only the first one's subtree is searched (packages.lock.json avoids it by merging frameworks).

## Where it is declared (`declared.ts`, WP-125)
`declarationCandidates(path, content, files)` names the files that may declare the direct dependencies attributed to
`path`, nearest and most specific first, never `path` itself: for a lockfile its manifest, then the workspace members
it records (npm-family importers, uv/pdm/poetry members, Cargo `[workspace] members` with a trailing `/*` listed, mix
umbrella apps), the project files next to packages.lock.json (needs `files.listFiles`), pubspec.yaml, Package.swift;
for a Maven module the POMs above it; for an MSBuild project the Directory.Packages.props / Directory.Build.props /
Directory.Build.targets above it. Inventory reads them and keeps the first whose `declarationLines` name the package
(`AssetLocation.declaredIn`). `declaringManifests` is unchanged (Watch's recipe uses it).
