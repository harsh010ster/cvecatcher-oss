# @cvecatcher/matching

Pure, deterministic answers to *"is this version affected?"* and *"how urgent is it?"*.
No I/O, no clock, no randomness, and no runtime dependencies besides `@cvecatcher/contracts`. Everything here is safe
to call from activities, and from workflow code if it is ever needed there.

```ts
import { createSchemeRegistry, DefaultMatcher, DefaultScorer, priorityFactors } from '@cvecatcher/matching';

const matcher = new DefaultMatcher({ schemes: createSchemeRegistry(), logger: ctx.logger });
const candidates = matcher.match(sbom, advisories);            // sorted by (asset.id, advisoryId, affectedIndex)

const scorer = new DefaultScorer();
const priority = scorer.score(priorityFactors(advisory, candidate.asset, target));

const npm = createSchemeRegistry().get('npm');
npm.satisfies('4.17.21', '^4.17.0');                           // true
npm.bumpType('4.17.20', '4.17.21');                            // 'patch'
```

## Version schemes (`VersionScheme`)

| Scheme | Ordering | `satisfies()` syntax |
|---|---|---|
| `NpmVersionScheme` | SemVer 2.0.0 precedence; leading `v`/`=` accepted; build metadata ignored | Full node-semver ranges: `^ ~ ~> x X * - \|\|`, partials, comparator sets, `npm:alias@range`. Prereleases only match a comparator set that names a prerelease of the same `major.minor.patch` (node-semver without `includePrerelease`). |
| `PypiVersionScheme` | PEP 440 (`packaging.version`): epochs, pre (`a/b/rc` and spellings `alpha/beta/c/pre/preview`), post (incl. `-1`, `rev`, `r`), dev, local labels (numeric > alphanumeric) | PEP 440 specifiers `~= == != <= >= < > ===`, `==1.2.*`, comma = AND; PEP 508 name/extras/markers are stripped. Poetry extras: `^`, `~`, bare version = exact, `*`, `\|\|`/`\|`. Prereleases are excluded unless a specifier names one (`SpecifierSet.contains`, `prereleases=None`). `<V` excludes prereleases of V; `>V` excludes post-releases and local versions of V. |
| `MavenVersionScheme` | Port of Maven's `ComparableVersion` (3.8/3.9: qualifier order `alpha < beta < milestone < rc=cr < snapshot < "" = ga = final = release < sp < unknown`, `a1/b1/m1` shorthands, `.X` treated as `-X`, trailing-zero normalization) | Maven ranges `[1.0,2.0)`, `(,1.0],[1.2,)`, `[1.5]`. A bare version is a Maven *soft* requirement; we treat it as **exact**, because the declared version is the one that gets resolved and anything else means editing the pom. |
| `GoVersionScheme` | `golang.org/x/mod/semver`: `v` prefix optional (OSV omits it), `v1`/`v1.2` shorthands, `+incompatible` ignored for ordering; pseudo-versions are ordinary prereleases (`isGoPseudoVersion()` recognises them) | go.mod semantics: a single version is a **minimum** (MVS) within the same module path (v0/v1/`+incompatible` share one path, v2+ each have their own). Comparator lists (`>=v1.2.0, <v1.5.0`, `\|\|`) are accepted too. |
| `GenericVersionScheme` | Used for CPE versions. `release` = leading dotted numbers (zero-padded), then suffix class: pre-release keyword (`dev < snapshot < alpha < beta < pre/preview < rc/ea`) < none < any other suffix (post-release: OpenSSL `1.1.1k`, `_p1`, `-1`, `sp2`), then suffix tokens (numbers numerically, words lexically, number > word). It is a total order. | Comparator lists `>=1.2, <2.0`, `\|\|`, `*`; bare version = exact. |

All schemes share one OSV evaluator (`isAffectedOsv`):

- An explicit `versions` list matches by scheme equality, so PyPI `1.0` matches `1.0.0`.
- Events are sorted by version (`introduced: "0"` first) and replayed. `introduced` is inclusive, `fixed` exclusive, `last_affected` inclusive, and `limit` caps the range (`"*"` means unbounded).
- `GIT` ranges are ignored.
- `SEMVER` and `ECOSYSTEM` ranges both use the scheme's own ordering.

Invalid versions throw `InvalidVersionError`, from `compare` and `isAffected` alike, and that includes invalid range events. `satisfies` returns `false` for an invalid version or an unparseable constraint (dist-tags, git URLs, `${property}`).

**`bumpType`** for npm and Go follows caret compatibility. A change in the first non-zero component, or in anything before it, is `major`. So `0.2.3 → 0.3.0` and `0.0.3 → 0.0.4` are `major`, because those are breaking under `^`. This keeps auto-merge (which allows `patch`/`minor` by default) away from breaking 0.x upgrades. PyPI, Maven and generic compare the first and second release components structurally.

`createSchemeRegistry()` returns a `FactoryRegistry<Ecosystem, KeyedVersionScheme>` holding npm, pypi, maven and go. `createSchemeRegistry({ genericFallback: true })` also registers the generic scheme for cargo, nuget, rubygems and oci. That's off by default, because a wrong ordering is worse than an explicit "no scheme" log line. RubyGems, for example, treats every letter as a pre-release, while the generic scheme treats unknown letters as post-releases.

## CPE matching (`DefaultCpeMatcher`)

`matches(assetCpe, pattern)` implements CPE 2.3 formatted-string name matching (NISTIR 7696):

- Per attribute, the pattern must be a superset of or equal to the asset.
- `*` (ANY) matches anything. `-` (NA) matches only NA.
- A concrete pattern value never matches an asset's ANY or NA.
- Unquoted `*` and `?` inside a value are wildcards. `\` quotes the next character.
- Comparison is case-insensitive.
- Wildcard matching is linear-time, with no regex backtracking.
- CPE 2.2 URIs (`cpe:/a:vendor:product:1.0`) are converted first.
- Malformed input never matches.

## Matcher (`DefaultMatcher`)

For each (asset, advisory, `affected[i]`), the package identity is decided in this order:

1. **purl.** Type, namespace and name must be equal. Version, qualifiers and subpath are ignored. Names are normalized: PyPI uses PEP 503, npm is lowercased.
2. **name+ecosystem.** The asset's ecosystem (or the one derived from its purl type) must equal `affected.ecosystem`, and the normalized names must match. For Maven, a bare artifact name is expanded to `group:artifact` from the purl.
3. **cpe.** The asset's CPE must match `affected.cpe`. If the asset CPE's version is ANY, `asset.version` is substituted first, so a CMDB row with a separate version column still matches concrete-version patterns.

Then the version must be affected:

- For purl and name+ecosystem, the ecosystem's scheme decides.
- For CPE with a concrete pattern version, the CPE comparison already checked it.
- If the entry also has ranges or versions, the generic scheme must agree as well.
- An ANY-version pattern without ranges means "all versions" (NVD configuration semantics).

The following never match and are logged as a `warn` through the injected `Logger`, deduplicated per call:

- invalid asset versions
- ecosystems without a scheme
- unparseable purls or CPEs
- invalid range events (only that `affected` entry is skipped)

Log lines carry only ids, package names, versions and ecosystems. Withdrawn advisories never match.

The output is deduplicated and sorted by `(asset.id, advisoryId, affectedIndex)`, using code-unit string order rather than `localeCompare`. When ids are duplicated, ties are broken by canonical JSON, so the output is byte-identical for any input order. A test checks this with shuffled inputs.

## Scoring (`DefaultScorer`)

`score = clamp(0, 100, round(Σ terms))`, after which floors apply. `tier` comes from the score: **critical ≥ 80, high ≥ 60, medium ≥ 35**, otherwise low.

| Factor | Points |
|---|---|
| CVSS (0–10, clamped; unknown = 5) | `5 × cvss` (0–50) |
| EPSS probability (0–1, clamped; unknown = 0) | `20 × epss` (0–20) |
| KEV | +20, **and the score is at least 60 (tier ≥ high)** |
| Internet-facing target | +8 |
| Environment | prod +7, staging +3, dev 0 |
| Direct dependency | +5 |
| Malicious package (OSV `MAL-*`) | +40, **and the score is at least 80 (critical)** |

- Arithmetic is done in hundredths with integer rounding, so there is no float drift.
- Non-finite inputs are treated as unknown.
- Every term is non-decreasing in its factor, and floors use `max`. So the score is **monotonic**: a higher CVSS, a higher EPSS, KEV, internet exposure, a more production-like environment, a direct dependency or the malicious flag never lowers the score or the tier. Property tests check this over a grid of 6 048 factor combinations.

`priorityFactors(advisory, asset, target)` builds the factors:

- `cvss` is the highest CVSS base score across the advisory's entries.
- `epss` is the EPSS probability.
- `kev` is set when KEV data is present.
- `direct` comes from the asset's location.
- `internetFacing` and `environment` come from the target.

## Contract notes (TODOs)

- `VersionScheme` does not extend `Keyed<Ecosystem>`, so `FactoryRegistry<Ecosystem, VersionScheme>` does not type-check. We expose `KeyedVersionScheme = VersionScheme & Keyed<Ecosystem>`.
- `Ecosystem` has no `generic` member, so `GenericVersionScheme.ecosystem` is the ecosystem it is registered for, with a placeholder of `oci` when it is used for CPE.
- `Matcher.match` has no logger parameter, so the logger is injected through the constructor.
