# Watch remediation planning

`checkFixAvailability` computes the minimal safe upgrade of the vulnerable package, then `planRemediation` turns it
into a change a remediator can make. Enabled by `WatchActivityDeps.remediation` (plus `manifests` for repository
reads); without it Watch behaves as before.

```ts
createWatchActivities({
  ...,
  manifests: { targets, github, sboms },
  remediation: {
    schemes: [npmScheme, mavenScheme],                       // packages/matching
    metadata: (eco) => (eco === 'npm' ? createNpmParentMetadata(http) : eco === 'maven' ? mavenMetadata : undefined),
    bomManagedVersions: (bom, v) => ...,                      // parsePom of the BOM (optional)
    relocation: (eco, name, v) => ...,                        // parsePomRelocation of the POM (optional)
  },
});
```

## Transitive: parent bump (`FixCandidate.parent`)
1. **Who pulls it in**: the lockfile graph (`pnpm-lock.yaml` v6/v9 with workspace importers, `package-lock.json`
   v2/v3), read at the scanned revision. Every chain direct > ... > package@version is collected (bounded). Ecosystems
   without a lockfile graph (Maven) probe each direct declaration with `metadata.resolveSubtree` (resolveMavenGraph).
   Several distinct direct parents -> no parent (one bump would not remove the package; see contract-change request).
2. **Lowest parent version** (`selectParentVersion`, ascending, stable releases only, bounded): along every chain, the
   last hop's range must exclude the vulnerable versions already in the lockfile, and the highest version satisfying
   it must be safe; intermediates are followed through both the locked and the newest satisfying version; a dropped
   dependency fixes the chain. `strict` is logged when the range excludes every published vulnerable version. The
   literal "exclude every vulnerable version" rule alone finds nothing for real ecosystems (vitest 4.x accepts vite
   ^6 || ^7 || ^8 and each major has vulnerable early releases).
3. `fix.targetVersion` stays the vulnerable package's own fixed version; `withinConstraint` is the parent target vs the
   importer's specifier; release risk is classified on the parent's upgrade.

   Two rules come from the real Renovate PR (#34) and were reproduced with pnpm 10 locally:
   - **Required peers are never re-resolved.** vitest 4.1.x requires `vite` as a peer; pnpm (lockfile update, `pnpm
     update --depth Infinity vite`, `pnpm dedupe`) keeps the installed vite 5.4.21 although it is out of range. A hop
     whose required peer is the vulnerable package fails while the installed copy is vulnerable
     (`ParentMetadata.requiredPeers`). vitest 4.0.0, where vite is a plain dependency, does re-resolve it (to 7.3.8).
   - **Target or newer.** Ranges resolve to the newest release of the target's major, and Fix raises a group to its
     highest target. The answer is the lowest V such that V and every newer release of V's major pass.

Dogfood D4 (this repo, recorded data in `test/fixtures/remediation`): tinypool 1.1.1 -> vitest 4.0.0 (dropped),
@vitest/mocker 2.1.9 -> vitest 4.1.11 / 4.1.12 (pinned exactly). **vite 5.4.21: no parent** (every vitest 4.1.x keeps
it as a peer): the importer has to declare vite itself, which Renovate cannot do; the vitest PR's red CI goes to
ai-patch / human review. Fix groups the vitest findings into one PR at vitest 4.1.12.

## Version families (Maven/Gradle)
`detectFamily` reads the build files around the manifest (`gradle/libs.versions.toml` `version.ref`, `$var` /
`${var}` in Gradle scripts, `${prop}` in POMs, BOM imports). For a variable family the target becomes the lowest
version >= the single-artifact fix that every member publishes and that is not affected (`alignedTarget`). For a
BOM-managed member, the BOM itself is bumped (`fix.parent`) to the lowest version managing a safe version.

## Relocations
No fix in the same artifact + a known rename (`KNOWN_RENAMES`: `bcprov-jdk15on` -> `bcprov-jdk18on`, ...) or a POM
`<relocation>`: propose the new artifact at its lowest safe version >= the current one (newest when the advisory data
does not cover the new name). Marked by `fixedVersions: []` + `parent` (local convention, TODO(contracts)); bump is
always `major`, so it is reviewed by a human.

## Fix recipe (WP-122, `FixCandidate.recipe`)
`buildFixRecipe` (recipe.ts) runs after the fix is chosen and says how to apply it in this repository:
- `kind`: `direct` (upgrade the package), `parent` (FixCandidate.parent: upgrade that direct dependency, BOM or
  relocation target) or `override` (transitive, no parent upgrade known: pin it).
- `file` / `line`: the declaring manifest (a lockfile-attributed asset maps to its package.json, pyproject.toml,
  Cargo.toml, Gemfile, composer.json, mix.exs; adapter `declaringManifests`) and the line of the package (direct), its
  parent (parent) or the direct dependency that brings it in (override, `introducedBy[0][0]`), from
  `AssetLocation.line` or the adapter's `declarationLines` over the file read at the scanned revision.
- `commands` / `workingDir`: one exact command per manager, run in the manifest's directory: npm/pnpm/yarn/bun/deno
  (by lockfile, also a workspace root lockfile above the member), pip/poetry/uv/pdm/pipenv, Maven
  (`versions:use-dep-version`), Gradle (`--write-locks` when locked), go, cargo, bundler, composer, dotnet/nuget, mix;
  dev/optional scopes keep their section. `withinRange` (= withinConstraint) picks the lockfile-only form where one
  exists (`poetry update`, `uv lock --upgrade-package`, `cargo update --precise`, `bundle update --conservative`, ...).
- `snippet`: overrides (npm `overrides`, pnpm `pnpm.overrides`, yarn `resolutions`, Maven `<dependencyManagement>`,
  Gradle `constraints`, pip constraints file, uv `constraint-dependencies`, PDM overrides, mix `override: true`) and
  manifest edits that have no command (requirements line, pom `<dependency>`, Gradle coordinate, Gemfile, mix tuple).
- `changes`: the manifest and lockfile to commit.
Which lockfiles exist is taken from the latest SBOM's manifest paths (no probing reads: each read is a Git host API
call); the only extra read is the declaring manifest for its line, cached per call. Names and versions are
shell-quoted; a control character in any value gives no recipe. A recipe failure never fails the fix check.
