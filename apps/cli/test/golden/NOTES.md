# Golden corpus: cross-case notes

Per-case ground truth stays in each case's `NOTES.md`. This file records what applies to the whole corpus.

## Silent-skip detector

`packages/inventory/test/silent-skip.golden.test.ts` builds every case's SBOM the way the CLI does (reader-first, the
recorded cdxgen BOM, recorded registry responses for `resolveTransitive` cases) and runs the silent-skip detector
(`packages/inventory/src/silent-skip.ts`). Every file `isDependencyFile` recognises must be one of:

- **read**: a component is attributed to it;
- **gap**: a gap names it;
- **empty**: it declares nothing;
- **covered**: it is read through a related file. Examples are a manifest whose lockfile was read, build
  configuration, Gradle scripts of a resolved build, pip-compile inputs, or a project a compiled requirements file
  came from.

Any other file is **silent**, and the test fails.

Result on the 35 cases (2026-12-02): **0 silent files except the one listed here.**

| Case | File | Why it is silent | Fix belongs to |
|---|---|---|---|
| `py-pdm` | `tests/fixtures/Pipfile` | The census skips a manifest when any component of the same ecosystem is attributed in its directory. Here `tests/fixtures/requirements.txt` was read, so this unlocked Pipfile (`requests = "*"`, `pywinusb = "*"`) is neither inventoried nor named. This is a real silent miss, found by the detector. | `packages/inventory/src/census.ts` (same-directory rule, line ~870). Listed in the WP-134 PR under "Out-of-scope findings". |

The list is kept in sync with `KNOWN_SILENT` in `packages/inventory/test/silent-skip.golden-helper.ts`. When the census
is fixed, delete the row and the entry.

How the earlier "silent" candidates were settled when the detector was added:

| Case | File | Status |
|---|---|---|
| `bitwarden` | `util/Server/packages.lock.json` | empty (every target framework is `{}`) |
| `r-renv` | `package-lock.json` | empty (`"packages": {}`) |
| `jellyfin` | `Directory.Packages.props` | covered by the `.csproj` files below it (central package management) |
| `immich-mobile` | `mobile/android/app/build.gradle` | covered by the gap "Gradle build mobile/android: ... resolution is off" |
| `immich-mobile` | `mobile/ios/Podfile` | covered by `Podfile.lock` (named as unread: CocoaPods) |
| `lila` | `project/plugins.sbt` | covered by the sbt build at the repository root |
| `nowinandroid` | 32 module `build.gradle.kts` files, `build-logic/convention/build.gradle.kts` | covered by the Gradle build: packages are attributed to `gradle/libs.versions.toml`; build-logic is an `includeBuild` of the root build |
| `superset` | `requirements/*.in` | covered by the compiled `requirements/*.txt` next to each one |
| `superset` | `pyproject.toml`, `setup.py` | `pyproject.toml` is covered by `requirements/base.txt` (`uv pip compile pyproject.toml`, `# via apache-superset (pyproject.toml)`); `setup.py` is covered by that `pyproject.toml` |
| `superset` | `superset-core/pyproject.toml`, `superset-extensions-cli/pyproject.toml` | covered: installed as editable projects by a read requirements file (census WP-84) |
| `py-pdm` | `tests/fixtures/requirements-include.txt` | covered: it only does `-r requirements.txt`, which was read |

B2 (differential 2026-11-29, ragflow: `tools/firecrawl/requirements.txt` gave no component and no gap) no longer
reproduces. Reader-first PyPI reads every requirements file. In the ragflow shape (`uv.lock` at the root, range-only
requirements files below), each file is read or named as unpinned. This is pinned by `packages/inventory/test/silent-skip.test.ts`.

## Gap size estimates

`packages/inventory/src/gap-estimates.ts` gives each gap an estimate of how many packages it may hide. Each estimate
says which basis it uses:

- **exact**: the gap counts the packages itself;
- **dependency-counts**: from cached per-package dependency counts;
- **ecosystem-median**: from ratios measured on this corpus.

`packages/inventory/test/gap-estimates.golden.test.ts` measures the ratios again on every run, prints them, and checks
that the constants still fall inside the measured range.

Measurement (2026-12-02): one sample per case, total components divided by direct components, over manifests that list
transitive packages. The table gives the median, and the interquartile range by nearest rank (min/max below 4 cases).

| Ecosystem | Cases | Low | Median | High |
|---|---:|---:|---:|---:|
| npm | 13 | 12.25 | 19.09 | 29.32 |
| PyPI | 7 | 2.23 | 2.49 | 2.80 |
| Maven | 5 | 3.31 | 5.19 | 6.48 |
| Go | 3 | 1.74 | 4.69 | 7.10 |
| RubyGems | 3 | 2.41 | 17.67 | 104 |
| Composer | 2 | 4.13 | 6.17 | 8.21 |
| NuGet | 2 | 6.65 | 32.54 | 58.43 |
| SwiftPM | 2 | 2.60 | 5.80 | 9.00 |
| Cargo, CRAN, Hex, Pub | 1 each | 6.83, 5.14, 1.77, 3.36 | | |

Components per statically resolved JVM module (per-case median, 6 cases): **22 / 53 / 92**.

The brief's example ("typically 5-10x") does not hold for PyPI: requirement pins bring in **2.2x to 2.8x** packages
(median 2.5x). npm is ~19x.

22 of the corpus's 84 typed gaps get an estimate. The other 62 have nothing that supports a number, so they stay
"size unknown" and are never guessed. They are:

- `<profiles>` dependencies;
- vendored C/C++ code, submodules, Flatpak modules;
- MSBuild imports;
- Go stdlib without a toolchain;
- the AGP build-time configurations.

## Snapshot rows changed

| Case | Row | Before | After | Why |
|---|---|---|---|---|
| `nowinandroid` | coverage gap | – | `Gradle build (repository root): 32 Android modules: configurations the Android Gradle plugin creates at build time (Unified Test Platform, lint, D8/R8, AAPT2) are not resolved statically; ...` | The 79 netty triples the D8 truth has (AGP Unified Test Platform) were missed silently. They are now named. Components (1212) and findings (38) are unchanged. |

No other case changed. dubbo was checked: its `<repositories>` is inside the flatten plugin's configuration, not the
project, and its logback rows are only the legitimate ones (`dubbo-qos` declares logback-classic as a test dependency).
webgoat declares only `repo.maven.apache.org`, which is Central.
