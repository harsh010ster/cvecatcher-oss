# Where to fix: manifest lines, declarations and dependency chains
`applyWhereToFix` runs at the end of `CdxgenRepoSource.fromDirectory` (also uploads) and sets, per asset:
- `AssetLocation.line` for a direct dependency whose `manifestPath` is a manifest (package.json, pyproject.toml,
  pom.xml, go.mod, ...). An asset attributed to a lockfile gets none: the lockfile is not where it is declared
  (Watch's FixRecipe resolves the declaring manifest and its line instead; see the WP-122 PR's contract request).
- `AssetLocation.introducedBy` for a transitive package of a lockfile that records its graph (at most 5 shortest
  chains), and from the Maven/Gradle static resolvers (`MavenResolverPort` / `GradleResolverPort` `introducedBy`).

The readers come from the adapters: `manifestSourcesFrom` attaches the optional `declarationLines` /
`dependencyChains` methods (`@cvecatcher/ecosystems` `withWhereToFix`) to every ManifestSource as `whereToFix`. Without
them nothing changes. Reads stay inside the checkout; a reader error skips that file (logged by name only).
`INVENTORY_PIPELINE_VERSION` 2026-12-01.1, so unchanged repositories are re-inventoried once to get the new fields.

## declaredIn (WP-125, contracts v0.12)
A direct dependency that got no line (attributed to a lockfile, or inherited by a manifest from a parent POM or
Directory.Build.props) gets `AssetLocation.declaredIn = { path, line }`: the first of the adapter's
`declarationCandidates` (`@cvecatcher/ecosystems`, attached as `whereToFix.candidates`) whose declaration lines name
the package. Each candidate is read and located once per scan; unreadable, escaping or unparseable candidates are
skipped (`onError`). Nothing is guessed: a package no candidate declares keeps no declaredIn, and `line` stays "in
manifestPath" as the contract says. `repoFiles` gained `listFiles` (the .csproj next to a packages.lock.json).
Coverage on the golden corpus (readers-only, 35 cases; direct dependencies without an own line):

| Ecosystem | Before | After |
|---|---|---|
| npm | 0 / 1456 | 1438 / 1456 |
| pypi | 0 / 392 | 392 / 392 |
| maven (inherited from a parent POM) | 0 / 731 | 722 / 731 |
| nuget | 0 / 314 | 314 / 314 |
| composer | 0 / 179 | 179 / 179 |
| rubygems | 0 / 131 | 131 / 131 |
| hex | 0 / 90 | 90 / 90 |
| pub | 0 / 84 | 84 / 84 |
| cargo | 0 / 42 | 42 / 42 |
| swift | 0 / 35 | 31 / 35 |
| cran, hackage | 0 / 61 | 0 / 61 (no locator for DESCRIPTION / .cabal) |
