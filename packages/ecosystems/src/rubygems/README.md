# RubyGems (Bundler): WP-35

Two parts: the version scheme in `packages/matching/src/schemes/rubygems.ts` and this adapter.

## Version scheme: `RubyGemsVersionScheme`
This implements `Gem::Version` and `Gem::Requirement` exactly. The table tests were generated from
real Ruby (3.3.6, RubyGems 3.5.22).

- **Segments.** A version splits into runs of digits and runs of letters: `1.0.0.rc1` becomes 1, 0, 0, `rc`, 1.
- **Pre-releases.** Any letter makes a version a pre-release, and a string segment sorts before a number.
  So `1.2.3.a < 1.2.3`, `1.0.0.rc1 < 1.0.0` and `3.0.0.pre.2 < 3.0.0`. The generic scheme gets
  `1.2.3.a` wrong because it treats it as a post-release.
- **Trailing zeros.** These are ignored in both the numeric part and the string part: `1.0 == 1.0.0` and
  `1.0.0.a == 1.a`. Any number of segments is allowed, so `8.1.4.1 > 8.1.4`.
- **Dashes.** A `-` is read as `.pre.`, so `1.0.0-rc1 == 1.0.0.pre.rc1`. Strings compare case-sensitively,
  so `RC1 < rc1`. Numbers are BigInt.
- **Validity.** Validity matches `Gem::Version.correct?`. `1.13.4-x86_64-linux` is *invalid* (the `_`), which
  is why lockfile platform suffixes must be stripped before matching.
- **`satisfies`.** This is `Gem::Requirement#satisfied_by?`: `~>`, `=`, `!=`, `>`, `<`, `>=`, `<=`, comma lists,
  and the `(...)` spelling from Gemfile.lock. `~> 1.2.3` means `>= 1.2.3, < 1.3`, comparing the candidate's
  release (so `1.3.0.rc1` does not satisfy `~> 1.2.3`). Pre-release filtering is the caller's job, as in Bundler.
- **`bumpType`.** This works over the numeric segments: the first differs for major, the second for minor,
  anything else is a patch. So `6.1.4.1 -> 6.1.4.7` is a patch.

## Adapter: `RubyGemsAdapter`
```ts
const rubygems = new RubyGemsAdapter({ http, scheme: schemes.get('rubygems'), logger });
await rubygems.listVersions('rack');            // GET https://rubygems.org/api/v1/versions/rack.json
await rubygems.minimalSafeUpgrade({ packageName: 'rack', currentVersion: '2.2.3', advisory, otherAdvisories, now });
rubygems.parseManifest('Gemfile.lock', text);   // ManifestDeclaration[]
```
- **`listVersions`.** rubygems.org returns one entry per version *and platform* (for example `nokogiri`
  ruby/java/x86_64-linux). These collapse into one entry with the earliest `created_at`. rubygems.org omits
  yanked versions; a mirror's explicit `yanked: true` is respected only when every platform build is yanked.
  Use `registryUrl` and `registryHeaders` for Gemstash, Artifactory or a private gem server. Headers are
  never logged.
- **`minimalSafeUpgrade`.** This uses the shared `selectMinimalSafeUpgrade` (`maven/upgrade.ts`). Ranges are
  filtered by ecosystem and exact gem name. Pre-releases are proposed only when the current version is one
  or no stable fix exists.
- **`releaseNotes`.** These are GitHub releases of the repo named by the gem's `source_code_uri` (then
  `changelog_uri`, `homepage_uri`, ...), via `GET /api/v1/gems/<name>.json`. This is best effort: `""` on
  any failure.
- **`parseManifest`.**
  - `Gemfile.lock` (Bundler 1-4; `CHECKSUMS`, `PLUGIN SOURCE` and unknown sections are skipped):
    - Every locked gem produces a declaration. Platform variants become one declaration per version.
    - `DEPENDENCIES` entries are `direct`, with their requirement as `constraint` (`>= 0` when none).
      Transitive gems get `= <version>`.
    - Direct gems not locked for any platform (for example `tzinfo-data`) are listed without a `resolved` version.
  - `Gemfile`, with an optional `Gemfile.lock`: the declared gems, resolved from the lock. The Gemfile is
    read line by line and never evaluated, so dynamic `gem` calls are ignored.
  - **Git and path gems** (`GIT` / `PATH` sections, `git:` / `github:` / `path:` options) get a `git:<remote>#<rev>`
    or `path:<dir>` constraint and **no `resolved`**, so reconcile never gives them a registry version.
    Registry advisories for a same-named gem must not apply to them (see "Contract-change request").
- `parseGemfileLock` and `parseGemfile` return the richer model: sources, platforms, revisions, per-spec
  requirements and Bundler groups. `isDevelopmentOnly(dep)` tells whether a gem appears only in
  `:development` / `:test` groups, for usage scope.

## Dogfood acceptance (mastodon, CLI with the integrator wiring applied locally)
| | cvecatcher | osv-scanner 2.7.1 |
|---|---|---|
| v3.5.0 `Gemfile.lock`: gems | 292 | 292 |
| v3.5.0: RubyGems advisory groups | **207** (41 packages), all with a fix candidate | 207 (41 packages) |
| Agreement per (gem, version, advisory incl. aliases) | 207/207, 0 missed, 0 extra | |
| HEAD `b883ea22`: gems / findings | 347 / **0** | 347 / 0 |

The parser agrees with `Bundler::LockfileParser` (bundler 4.0.18) on both mastodon lockfiles: 292/121 and 347/155
gems/direct dependencies, with `webpush` detected as a git gem at HEAD.

## Contract-change request
`ManifestDeclaration` has no way to say "not from the registry". Git and path gems are encoded today as
a `git:` / `path:` constraint with no `resolved` version. A `source?: 'registry' | 'git' | 'path'` field
(or `versionStatus: 'unresolved'` on the asset, set by inventory from cdxgen's `cdx:gem:remote`) would
let inventory exclude them from registry matching explicitly. Usage scope (Gemfile groups) has the same
problem: `ManifestDeclaration` has no `scope`, so `isDevelopmentOnly` is exported for inventory to use directly.

## Hostile input
Gemfiles and lockfiles come from customer repositories, so every reader here runs in linear time and fails only with a
named error (`GemfileLockParseError`, `GemfileParseError`). Bundler's `NAME_VERSION` and the Gemfile `group ... do` /
block regexes are implemented as linear scans (`nameVersion`, `blockDo`; the regexes backtracked quadratically on long
lines; a differential test in `test/rubygems/linear-scan.test.ts` keeps them identical on ordinary input), lines are
trimmed with `trimEnd()`, platforms and groups are merged through sets, and a Gemfile nested deeper than 64 blocks is
rejected. The fuzz suite (`test/fuzz`, see its README) checks all of it.
