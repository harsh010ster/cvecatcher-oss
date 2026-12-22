# nowinandroid: notes

Upstream: android/nowinandroid `2982e63cb691ad49cd009aab43dc206fee6699c2` (the dogfood commit), shallow read-only clone.
Stack: Android, Gradle version catalog, 37 projects + build-logic, Compose and Firebase BOMs, no lockfile. Gradle,
`gradlew` and the Android SDK were never run.

## What is in the case
- `repo/`: 40 build scripts, `settings.gradle.kts`, `gradle/libs.versions.toml`, `gradle.properties`, plus the two
  committed **dependency-guard baselines** (`app/dependencies/prodReleaseRuntimeClasspath.txt`,
  `app-nia-catalog/dependencies/releaseRuntimeClasspath.txt`), copied by hand (build.mts does not know them).
- `case.json`: `resolveTransitive` and `checkFixes`.
- `http.json`: **823 recorded requests** (deps.dev, Maven Central and Google Maven; 2 recorded 404s). Replay check: 823
  used, **0 unrecorded**.
- `osv/Maven.zip`: 85 records for the 489 artifact names.

## Reader fixes made for this case (WP-58, owned paths)
1. `gradle-project.ts`: repositories declared in `settings.gradle(.kts)` / build scripts (`google()`, public
   `maven(url)`) are used after Maven Central: BOM POMs and `maven-metadata.xml` that 404 on Central are read from
   Google Maven, and artifacts deps.dev does not know are read from their POMs (`withRepositoryFallback`). Before: the
   Compose and Firebase BOMs were 404 gaps and 17 aliases had no version. Non-public repository URLs are never
   contacted and are named as a gap.
2. `gradle-project.ts`: a deps.dev `:dependencies` answer with HTTP 200, an `error` and no edges (roborazzi 1.56.0,
   robolectric 4.16: "unexpected symbolic version: Maven:androidx...") is treated as missing, so the per-version
   requirements are walked. Before: their whole subtree was silently empty.
3. `gradle-build.ts`: catalog `[bundles]` (`libs.bundles.x`, `findBundle`). Before: 8 "not understood" gaps.
4. `inventory/gradle.ts`: dependency-guard baselines are read as exact assets of their configuration.

## Pinned result
WP-79 (per-configuration resolution): **1212 Maven assets** (399 of them the two baselines), **38 findings, 0 gaps**.
WP-58: 878 assets, 20 findings, 0 gaps. Every changed row is explained in "WP-79" below.

## Ground truth
| Source | Inventory | Findings | Agreement |
|---|---|---|---|
| D8 / old report: Gradle-resolved, all configurations of 37 projects → osv-scanner 2.7.1 | 1,030 coordinates / 652 packages | 117 (3 ship) | **19/117 matched (was 13), 1 extra (was 1)**; shipping **3/3 (was 0/3)** |
| osv-scanner 2.7.1 on the same inventory (CycloneDX export) | 628 | 20 | 20/20 (matching agrees) |
| D8 cvecatcher run | 399 | 14, 32 gap lines | now 20 findings, 0 gaps |

osv-scanner cannot read `libs.versions.toml` / `*.gradle.kts` without a lockfile, and the Gradle-resolved truth SBOM
is not committed, so the old report's per-triple table is the reference.

Matched (19): guava 31.1-android ×3 (from the app baseline, ships), bcprov-jdk18on 1.81 ×5 and jsoup 1.15.1 ×3 (roborazzi
stack, newly resolved by fix 2), wire-runtime(-jvm) 5.4.0 ×3, bcpkix-jdk18on 1.79, commons-lang3 3.16.0, jose4j 0.9.5,
jdom2 2.0.6, kotlin-gradle-plugin 2.3.0.

Extra (1): guava **33.4.8-jre** GHSA-xxph-c9ww-hj94 (D8: 33.4.0-jre). The static resolver merges every module and
configuration into one graph with highest-wins, so a guava requirement from a test/tooling artifact wins over the app's
`-android` line. The baseline now reports the version that ships next to it. Fix belongs to `gradle-project.ts`
(per-configuration resolution); not done in WP-58 (larger change, listed as an open question).

Missed (98), by cause:
| Missed | Triples | Cause / component |
|---|---|---|
| netty-* 4.1.93/4.1.110.Final | 79 | AGP Unified Test Platform configurations, created by the Android Gradle plugin at build time. Not visible statically; build-tool exposure only. |
| bcprov-jdk18on 1.79 | 5 | Same merged-graph limit: 1.79 (build tooling) and 1.81 (roborazzi) are both in the truth; one graph keeps the highest. `gradle-project.ts`. |
| protobuf-javalite 3.19.1 | 3 | The merged graph resolves 4.29.2 (Firebase/datastore); 3.19.1 is the roborazzi-stack version. Same cause. |
| httpclient 4.5.6 | 1 | We resolve 4.5.14; 4.5.6 is on a lint/buildscript classpath the static reader does not model. |
| play-services-basement 18.0.0 | 1 | We resolve the runtime 18.4.0; the old report calls this triple a false positive of the truth (compile classpath only). |
| not itemised in the old report | 9 | The old report counts 117 but itemises ~108. |

Scope notes: bcprov-jdk18on 1.81 and jsoup 1.15.1 are reported as runtime (not `devOnly`), because the merged graph
reaches them through `:core:screenshot-testing`'s `api` configuration, which only test configurations consume.

Readers-only shadow run: identical to `expected.json`.

## Per-configuration resolution (WP-58 open questions 1 and 3)
The static resolver now resolves every module's classpaths separately (runtime, compile, debug, unit test, androidTest,
and each tooling configuration such as ksp or lintChecks), with scope from the classpath. It also models these:
- modules that only tests or tooling use don't ship (`core:testing`, `core:screenshot-testing`, `benchmarks`, `lint`);
- AGP aligns compile and test classpaths with the runtime classpath;
- Guava ≥ 32.1 `-jre` resolves to its `-android` flavour on Android classpaths;
- the build's platforms supply versions when a convention plugin we can't see applies the BOM;
- the app's baseline replaces its static `runtimeClasspath`.

See `packages/ecosystems/src/maven/README.md`. Re-recorded: 307 more requests (fix lookups for the new rows; 4 are
genuine 404s of Google-Maven-only artifacts). Replay check: 0 unrecorded.

Agreement with the D8 truth (Gradle-resolved, all configurations): **29/117 matched (was 19)**, shipping **3/3**,
**0 extra guava 33.4.8-jre (was 1)**, and 6 triples that are not in the old report's itemised list (see below).

Changed rows (each `gradle/libs.versions.toml` unless noted):

| Row(s) | Before | After | Why | Truth |
|---|---|---|---|---|
| guava 33.4.8-jre CVE-2026-102554 | runtime | removed | Robolectric 4.16 requires `33.4.8-jre`. In the merged graph that version beat the app's line. Per classpath, it only appears in Android unit-test classpaths, where Gradle selects guava's `android` variant (the `-android` jar). | D8 extra resolved |
| guava 33.4.8-android CVE-2026-102554 | – | dev | The same robolectric requirement, reported as the flavour on the classpath (unit tests only). | not itemised (*) |
| guava 33.4.0-jre CVE-2026-102554 | – | dev | lint-api / AGP on the JVM `lint` module and build tooling compile classpaths. | **matched** (D8: 33.4.0-jre) |
| bcprov-jdk18on 1.79 ×5 | – | dev | The same lint/AGP tooling classpaths. Before, one merged graph kept only 1.81. | **matched** (was missed) |
| protobuf-javalite 3.19.1 ×3 | – | dev | roborazzi-accessibility-check on `core:screenshot-testing`'s classpaths. Before, Firebase/datastore's 4.29.2 won the merged graph. | **matched** (was missed) |
| httpclient 4.5.6 CVE-2020-13956 | – | dev | A lint/AGP tooling compile classpath. Before, the merged graph kept 4.5.14. | **matched** (was missed) |
| guava 31.1-android ×3 (catalog) | – | runtime | `core:analytics` / `sync:work` prod runtime classpaths (Firebase). Same triples as the baseline rows. | matched (same triples) |
| guava 31.1-jre ×3, 33.0.0-jre ×1 | – | dev | `ksp` classpaths (androidx.hilt / dagger hilt-compiler), which run on the build JVM. | not itemised (*) |
| guava 33.2.1-android ×1 | – | dev | com.google.truth on test classpaths and `core:testing`. | not itemised (*) |
| bcprov-jdk18on 1.81 ×5, jsoup 1.15.1 ×3 | runtime | dev | robolectric / roborazzi. Only `core:screenshot-testing` / `core:testing` (used by test configurations) and unit-test classpaths reach them. The WP-58 scope note is resolved. | matched (scope fixed) |
| wire-runtime(-jvm) 5.4.0 ×3 | runtime | dev | `androidx.benchmark:benchmark-macro-junit4` in `benchmarks`. Only the app's `baselineProfile` configuration uses that module. | matched (scope fixed) |

(*) The old report counts 117 triples but itemises about 108 (WP-58 table: "not itemised in the old report: 9"). These
6 triples are real Gradle configurations of the build (ksp, unit tests), so they plausibly are among the 9, but that
can't be checked: the truth SBOM isn't committed. They are all dev, and none is on a shipping classpath.

Still missed (unchanged causes): netty 4.1.93/110 ×79 (AGP Unified Test Platform configurations created at build time)
and play-services-basement 18.0.0 (a compile-only triple the old report itself calls a false positive). The remaining
gap to 117 is the non-itemised remainder.

## 2026-12-02 (WP-134, integrator wave 23)
One new coverage gap: the configurations the Android Gradle plugin creates at build time (Unified Test Platform, lint,
D8/R8, AAPT2) are named instead of missed silently. Their dependencies are build tooling, not shipped. Intended.
