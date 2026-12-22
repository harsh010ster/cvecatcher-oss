# Property and differential tests for version schemes

Version comparison is where a matcher goes wrong without anyone noticing: one mis-ordered pre-release means a missed
or a false CVE. This directory checks the algebra of every registered `VersionScheme` on generated input, and checks
its order against each ecosystem's reference implementation.

```sh
pnpm --filter @cvecatcher/matching test                      # everything, deterministic seed
VC_PROPERTY_SEED=7 VC_PROPERTY_RUNS=5 pnpm --filter @cvecatcher/matching exec vitest run test/property
```

| File | What it checks |
|---|---|
| `scheme-laws.test.ts` | For every scheme in `createSchemeRegistry({ genericFallback: true })`: `isValid` never throws on any string; `compare` throws `InvalidVersionError` (and only that) for invalid input; `compare` is reflexive, antisymmetric and transitive; spellings the ecosystem defines as equal compare 0 and can be swapped against any third version; sorting is deterministic, stable and independent of input order; memoization does not change answers. |
| `range-laws.test.ts` | OSV ranges (SEMVER and ECOSYSTEM) built from generated intervals: `introduced`/`fixed`/`last_affected`, `introduced: "0"`, several ranges, `limit` events, explicit `versions`, events in any order. `isAffected` must equal an independent model ("in some interval, under some limit, by the scheme's order"). `evaluateAffected` (tolerant, no issues), `isAffectedOsv` (strict replay) and the memoized scheme must agree. The answer must be constant between consecutive event values, and must not depend on event order or range type. |
| `reference.test.ts` | Our order vs the reference tool's order on fixed lists of tricky versions, recorded once into `reference/*.json`. Also checks that we accept what the reference accepts, and reject what it rejects where the validity rules should match. |
| `generators.ts`, `rng.ts` | Realistic generators for each ecosystem (semver pre-release/build, PEP 440 epochs/post/dev/local, Maven qualifiers, Debian epochs/tilde, RPM `~`/`^`, Alpine suffixes/`-rN`, Go pseudo-versions, RubyGems, Composer, NuGet, Hackage, CRAN, generic/CPE). Equivalence rewrites, arbitrary strings, and near-miss mutations. A tiny seeded PRNG (mulberry32) and a `forAll` runner. |

## Design decisions

- **Vendored generator instead of fast-check.** `package.json` is outside WP-68's paths. The kit is about 100 lines:
  seeded, forkable streams per property and per case, and the failing seed and input printed on failure. There is no
  shrinking, but generated pools are small enough to read. Moving to fast-check is a contract-change request in the PR.
- **Pools mix three sources.** Realistic versions, near-miss mutations that still parse, and arbitrary strings that
  still parse. Parser edge cases are exactly what a hand-written generator never produces.
- **Maven's order is not a preorder, and we keep it that way.** `ComparableVersion` (3.9.11) itself is
  non-transitive on unconventional strings, e.g. `1.0.cr-2 < 1.0 < 1.jre4 < 1.0.cr-2` and
  `1.M.100-SNAPSHOT < 1-b2 < 1 < 1.M.100-SNAPSHOT`. Our port agrees with Maven on every recorded pair
  (`maven.json`, `maven-pairs.json`). A "fixed" order would disagree with what Maven resolves. So the order laws for
  Maven run on the conventional shape `N(.N)*[-qualifier[N]][-SNAPSHOT]`, and the other laws run on everything.
- **The literal `"0"` is not a ladder version in range tests.** As `introduced`, OSV reads `"0"` as "since the
  beginning", which is below every pre-release of 0. Using it as an ordinary bound would make the model ambiguous.

## Reference fixtures (`reference/`)

Each recorder lives in `reference/record/`. Recorders run by hand, never in CI. CI only reads the JSON files.

| Fixture | Reference | Recorder |
|---|---|---|
| `pypi.json` | `packaging.version.Version` (packaging 26.3) | `python3 -I record/pypi.py inputs/pypi*.txt` |
| `semver.json` (npm, cargo, hex, swift) | node-semver 7.8.5 `semver.compare` | `SEMVER=<path> node record/semver.cjs npm,cargo,hex,swift inputs/semver*.txt` |
| `maven.json`, `maven-pairs.json` | maven-artifact 3.9.11 `ComparableVersion` | `record/MavenOrder.java` (`--pairs inputs/maven.pairs.tsv` for the second) |
| `go.json` | `golang.org/x/mod/semver` (vendored in go1.24.7) | `record/go/main.go`, after copying `semver.go` from `$(go env GOROOT)/src/cmd/vendor/golang.org/x/mod/semver` |
| `deb.json` | `dpkg --compare-versions` / `--validate-version` (dpkg 1.22.6) | `python3 -I record/dpkg.py inputs/deb*.txt` |
| `rubygems.json` | `Gem::Version#<=>` (RubyGems 3.5.22) | `ruby record/rubygems.rb inputs/rubygems*.txt` |
| `hackage.json`, `cran.json` | The definitions (Data.Version / `numeric_version`: lexicographic integer lists). No GHC or R was available. | `python3 -I record/numeric_lists.py hackage\|cran ...` |
| `rpm.json` | rpm `tests/rpmvercmp.at` | `record/upstream_pairs.py rpm` |
| `apk.json` | apk-tools v2.14.4 `test/version.data` | `record/upstream_pairs.py apk` |
| `composer.json`, `composer-normalize.json` | composer/semver `ComparatorTest.php`, `VersionParserTest.php` | `record/upstream_pairs.py composer\|composer-normalize` |
| `nuget.json` | NuGet.Client `VersionComparerTests.cs` (`VersionComparer.Default`) | `record/upstream_pairs.py nuget` |
| `pub.json` | pub_semver `test/version_test.dart` (comparison group) | `record/upstream_pairs.py pub` |

The input lists are in `reference/inputs/`:

- `<eco>.txt`: curated tricky versions.
- `<eco>.generated.txt`: seeded output of the realistic generators.
- `<eco>.nearmiss.txt`: seeded near-miss mutations, used to test parse fidelity.

Each file was generated once and committed, so a re-recording reproduces the same fixture.

The upstream test files (rpm, apk-tools, composer, NuGet, pub) are downloaded and parsed as text. They are never
executed. The download commands are in the docstring of `record/upstream_pairs.py`.

Known, deliberate divergences are pinned in `reference.test.ts` with a reason for each:

- npm: node-semver drops precision on numeric ids above 2^53, and it rejects components that large. We order them
  exactly.
- Go: x/mod requires the `v` prefix and OSV omits it, so validity is compared only on `v`-prefixed inputs.
- NuGet: prerelease labels are case-insensitive, so node-semver is not NuGet's reference.
- rpm/apk: some upstream inputs are not valid EVRs. The rpm ones are checked on `rpmvercmp` itself.
