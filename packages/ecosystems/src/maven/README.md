# Maven adapter

```ts
import { MavenAdapter } from '@cvecatcher/ecosystems';
const maven = new MavenAdapter({ http: new FetchHttpClient(), scheme: mavenScheme, logger });
maven.parseManifest('pom.xml', pomText);                  // ManifestDeclaration[]
await maven.listVersions('org.apache.logging.log4j:log4j-core');
await maven.minimalSafeUpgrade({ packageName, currentVersion: '2.14.1', advisory, otherAdvisories, now });
```

- **Package names** are `groupId:artifactId`. Versions come from `<repo>/<group/path>/<artifact>/maven-metadata.xml`
  (Maven Central by default; `repositoryUrl` points at a mirror). 404 means "unknown artifact" and gives `[]`;
  other non-200 statuses throw `RegistryResponseError`. The metadata has no per-version dates, so `publishedAt` is omitted.
- **Manifests**
  - `pom.xml` / `*.pom`: `<dependencies>`, `<dependencyManagement>` and `<properties>` with `${...}` interpolation
    (also `project.*`, `project.parent.*`). A dependency without `<version>` takes it from dependencyManagement. If the
    version comes from a parent POM or BOM we can't see, the constraint is `""`. Managed-only entries are emitted with
    `direct: false` (they pin transitive versions), except BOM imports (`scope=import`). A plain version is Maven's "soft
    requirement" and is also reported as `resolved`. Ranges such as `[31,33)` are not. Profiles and plugins are ignored.
  - `gradle.lockfile`: every locked coordinate, `direct: false`.
  - `build.gradle[.kts]` (best effort): string-notation `"g:a:v"` coordinates count as direct. With a `gradle.lockfile`
    passed as `lockfile`, the locked versions fill in `resolved`.
  - XML is parsed by a small dependency-free parser (`xml.ts`). Adding a dependency would need a `pnpm-lock.yaml` change,
    which WPs cannot make.
- **releaseNotes** returns `""`: Central has no structured release notes.

## Static resolution without running a build
We never run `mvn`, `./mvnw`, `gradle` or `./gradlew` (repo-controlled code; dogfood WebGoat: cdxgen ran `./mvnw`).

```ts
import { createMavenProjectResolver, createGradleProjectResolver } from '@cvecatcher/ecosystems';
const r = createMavenProjectResolver({ http, compare: (a, b) => mavenScheme.compare(a, b), logger });
const { packages, gaps } = await r.resolvePoms([{ relPath: 'pom.xml', content }]); // every pom.xml of the checkout
// createGradleProjectResolver(...) returns the same resolvePoms, so one opt-in covers Gradle and Maven.
```

- **Effective POM** (`pom-model.ts`, `EffectivePomBuilder`): parent chain (local `relativePath` first, default `../pom.xml`,
  else the repository), inherited `<properties>`, `<dependencyManagement>` and `<dependencies>` (child wins), `${...}`
  interpolation with the **child's** effective properties (a project property overrides a version managed by its parent,
  e.g. WebGoat's `commons-lang3.version` under the Spring Boot parent), then `scope=import` BOMs in declaration order, each
  interpolated in its **own** context; entries already managed win. Profiles and plugins are not evaluated (a `<profile>`
  with dependencies is reported as a gap).
- **POM fetching** (`repositoryPomSource`): Maven Central (or `mavenRepo`) over `HttpClient`, cached per run, coordinates
  validated, 429/5xx retried with exponential backoff, 404 means "not found" (reported as a gap).
- **Transitive tree** (`resolveMavenTree` in `resolve.ts`, Maven 3 semantics, unlike Gradle's `resolveMavenGraph`):
  breadth-first from the direct dependencies; nearest wins, first declaration wins at equal depth, losing subtrees are not
  visited; the project's dependencyManagement pins every transitive version (also to a lower one); exclusions accumulate
  per path; transitive test/provided/optional dependencies are dropped; scopes are mediated (`test`/`provided` ->
  `development`). Per-artifact requirements come from deps.dev `:requirements` (`depsDevRequirements`; `${project.groupId}`
  names that deps.dev leaves empty are recovered from `resolvedName`).
- **Reactors**: sibling modules (any `pom.xml` passed in) are resolved locally, never fetched; their compile/runtime
  dependencies become transitive dependencies of the modules that use them. Reactor parents and BOMs are read from the
  checkout too (WP-79, below). Every package is attributed to its module's `pom.xml`.
- Validated on WebGoat (Spring Boot 4.1.2 parent): 244/244 Maven packages with the same versions as osv-scanner 2.7.1,
  37/37 Maven findings.

### Reactor BOMs and managed exclusions
- **B3: reactor parents and BOMs come from the checkout.** A `scope=import` BOM or a parent whose groupId:artifactId is a
  module of the same checkout is built from that pom.xml (with its own parent chain and properties), never fetched. This
  covers CI-friendly `${revision}` versions and flatten-maven-plugin builds whose modules are unpublished SNAPSHOTs
  (apache/dubbo: every module imports `dubbo-dependencies-bom` `${project.version}` = `3.3.8-SNAPSHOT`; before, all 120
  poms lost every BOM-managed version, e.g. nacos-client 2.5.2). The version must match the module's effective version
  unless either side is an unresolved `${...}`; a different concrete version (a released BOM of an older line) is still
  fetched. Parents are matched by coordinates when `relativePath` does not point at them. Self-imports are cut as cycles.
- **B4: dependencyManagement exclusions and scope apply to transitive occurrences** (maven-resolver's
  ClassicDependencyManager): a managed entry's exclusions are added to the occurrence's own (its subtree is pruned), and
  a managed scope replaces the occurrence's scope before mediation (JavaScopeDeriver: test stays test). dubbo's BOM
  manages `spring-boot-starter-logging` without logback-classic / log4j-to-slf4j, so they are not on the classpath of the
  -compatible and demo modules (osv-scanner 2.7.1 keeps them: it does not apply managed exclusions transitively).
  `MavenTreeInput.managed` takes `ManagedDependency` (`version`, `scope`, `exclusions`); `EffectivePom.managed` fits.

### Gradle per-configuration resolution (WP-79, WP-58 open question 1)
`createGradleProjectResolver().resolve` no longer merges the whole build into one highest-wins graph. Every build script
is a module; its declarations and project dependencies (`projects.core.data`, `project(":x")`, parsed by
`parseGradleBuildDetailed(...).projects`) define its classpaths, each resolved on its own:

| Unit | Contents | Scope |
|---|---|---|
| `runtimeClasspath` | implementation/api/runtimeOnly (+ flavor/release variants) + runtimeElements of used projects | runtime if the module ships |
| `compileClasspath` | the same minus runtimeOnly, + compileOnly, + apiElements of used projects | development |
| `debugRuntimeClasspath` / `testRuntimeClasspath` / `androidTestRuntimeClasspath` | runtime + debug (+ test / androidTest) | development |
| one per tooling configuration (`ksp`, `kapt`, `lintChecks`, `spotbugsPlugins`, ...) | that configuration only | development |

- `declarationKind(configuration)` maps a configuration to its unit. Lookups (POMs, deps.dev graphs, version listings)
  are shared across units through `createMavenGraphResolver`; identical declaration lists are resolved once.
- **Shipping modules:** a module ships when no other project uses it (an app, a published library) or a shipping
  module uses it through a runtime configuration. Modules used only by test/debug/tooling configurations
  (`core:testing`, `core:screenshot-testing`, `benchmarks`, `lint`) have a development runtime classpath (nowinandroid:
  the roborazzi/robolectric stack, bcprov 1.81, jsoup, protobuf-javalite 3.19.1 are dev).
- **AGP alignment:** an Android module's compile/test classpaths get its runtime classpath versions as constraints
  (AGP's classpath alignment; highest still wins). Android modules are recognised by `android { }`, an Android plugin id
  or a convention-plugin alias `...android.(application|library|test|feature)`.
- **Guava flavors:** Guava >= 32.1 publishes Gradle Module Metadata whose `android` variants carry the `-android` jar
  under the `-jre` version; in an Android module's (non-tooling) classpaths `X-jre` is reported as `X-android`
  (`androidFlavor`). nowinandroid: robolectric's `33.4.8-jre` is `33.4.8-android` on the unit-test classpath.
- **Platforms not seen:** a classpath with a versionless declaration also gets the build's other platforms (a convention
  plugin usually applies the BOM: nowinandroid's Compose BOM), the WP-58 merged behavior.
- **Baselines (WP-58 open question 3):** `files.baselines` (dependency-guard `<module>/dependencies/<conf>.txt`) replace
  the static resolution of that module's `runtimeClasspath`/`compileClasspath` (`baselineUnit`); the caller inventories
  the baseline at its own path, and the module's other classpaths align to it.
- Each package is reported once per (name, version) with `configurations` (the units it was resolved in); attribution
  (`manifestPath`) is unchanged: the catalog or build script that declares it or its direct parent.
- Not modelled: which modules apply which convention plugin (their dependencies go to every product module), variant
  matching between flavors of different modules, `testFixtures(project(...))` contents, dependency substitution and
  capabilities other than Guava's flavors.

### Gradle (WP-32 additions)
- Android variants: `*UnitTest*`, `*AndroidTest*`, `test*`, flavor+`Debug`/`Benchmark` build types, `*CompileOnly`,
  `ksp*`/`kapt*`, `lintChecks`, `classpath`, `baselineProfile` -> `development` (contracts has no `build` scope yet).
- Convention plugins (`build-logic/**/src/main/kotlin|groovy`, `buildSrc`): `add("cfg", libs.findLibrary("x").get())`,
  `"cfg"(libs.findLibrary("x").get())` and `platform(...)` forms are read through the catalog; scope comes from the
  configuration (they apply to product modules). `findBundle` and anything unknown is reported as a gap.
- Declarations the static reader does not understand are counted per file in `gaps` with their configuration names only
  (never the source line).

## Placeholders, pom.xml repositories, Android build-time configurations
- **Placeholders are never versions** (`isMavenPlaceholder`, B6): `${...}` left after interpolation and resource-filtering
  tokens such as `@project.version@` (spring-boot's integration-test fixture poms) are unresolved. `parsePom` keeps them as
  the constraint without `resolved`; static resolution names them (`... has no resolvable version (@project.version@: a
  resource-filtering placeholder, unresolvable version)`, typed `unresolved-version`) and never fetches them; a BOM or
  parent with such a version is a gap.
- **`<repositories>` of pom.xml builds** (`repositories.ts`): public repositories (`PUBLIC_REPOSITORY_HOSTS`, Google Maven
  incl. `dl.google.com/dl/android/maven2`) are read after Maven Central for parent/BOM POMs, `maven-metadata.xml` and
  artifacts deps.dev does not know (the same `declaredRepositoriesHttp` Gradle builds use since WP-58). Any other URL
  (internal Nexus, credentials, `${...}`, http) is never contacted and becomes a gap naming the pom and the host only.
- **Android Gradle plugin configurations**: AGP creates configurations at build time (Unified Test Platform, lint, D8/R8,
  AAPT2) that no script declares. Builds with Android modules get one gap saying so (nowinandroid's 79 netty triples
  came from UTP), instead of missing them silently. Their dependencies are build tooling.
- Already fixed before WP-134 (checked, not redone): reactor BOMs read from the checkout (B3, WP-79), managed exclusions
  and scope applied transitively (B4, WP-79), Maven gap lines typed as `resolution-failed` (B5, WP-70 `withTypedGaps`).

## Shared upgrade selection (`upgrade.ts`, used by Maven, Go and OCI)
`selectMinimalSafeUpgrade` uses the same semantics as `FakeEcosystemAdapter.minimalSafeUpgrade`: it ignores yanked versions
and takes the lowest version greater than the current one that the advisory does not affect. Among those it prefers a version
that satisfies the constraint and has no remaining `otherAdvisories`, then any clean version, then the lowest fix. It adds
these refinements:
1. Advisory ranges are filtered by `ecosystem` as well as `packageName`. A pluggable `samePackage` handles name spellings.
2. A `toScheme` view lets registry spellings (`v1.2.3`, `20.11-alpine`) go through the injected `VersionScheme`. Results
   keep the registry spelling.
3. Pre-releases are only proposed when the current version is a pre-release or no stable fix exists.
4. Output is deterministic: candidates are sorted by scheme order with a lexical tie-break, and `remainingAdvisories` is sorted.
5. A constraint the scheme cannot parse counts as "not satisfied" and does not throw.

It lives under `maven/` only because WP-10 owns no shared directory. Go and OCI import it from `../maven/upgrade.js`.
