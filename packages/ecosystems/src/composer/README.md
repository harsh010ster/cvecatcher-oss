# Composer / Packagist adapter

```ts
import { ComposerAdapter } from '@cvecatcher/ecosystems';
import { ComposerVersionScheme } from '@cvecatcher/matching';
const composer = new ComposerAdapter({ http: new FetchHttpClient(), scheme: new ComposerVersionScheme(), logger });
composer.parseManifest('composer.json', jsonText, { path: 'composer.lock', content: lockText });
composer.parseManifest('composer.lock', lockText);                    // lockfile alone (inventory reconcile)
await composer.listVersions('laravel/framework');                     // tagged releases, ascending, with publishedAt
await composer.minimalSafeUpgrade({ packageName: 'laravel/framework', currentVersion: 'v9.52.16', advisory, otherAdvisories, now });
```

## Version scheme (`packages/matching/src/schemes/composer.ts`)

`ComposerVersionScheme` follows composer/semver:

- **Normalization** is `VersionParser::normalize`: a leading `v` is dropped, 1–4 numeric parts are padded
  (`1.0 == 1.0.0 == v1.0.0.0`), stabilities are expanded (`a` → alpha, `b` → beta, `p`/`pl` → patch, `rc` → RC),
  `+build` metadata, `@stability` flags and `as` aliases are stripped, and date versions (`20240101`) are accepted.
- **Ordering** is PHP `version_compare` on the normalized strings:
  `dev < alpha < beta < RC < release < patch`, so `1.0.0-beta2 < 1.0.0-RC1 < 1.0.0 < 1.0.0-p1`.
- **Branches are never matched**: `dev-master`, `dev-feature/x`, `2.x-dev` and `1.0.x-dev` are not valid versions,
  as in Composer, where `Constraint::versionCompare` refuses to compare a branch with a version. The matcher logs
  "invalid asset version" and skips them. Neither tool can match these (monica v4.1.2 has 2). A dev build of a concrete release
  (`1.0.0-dev`) is valid and sorts before its alpha.
- **Constraints** are `VersionParser::parseConstraints`: `^` (with the 0.x rules), `~`, `1.2.*` / `1.2.x`, hyphen
  ranges (`1.0 - 2.0` is `<2.1-dev`, `1.0 - 2.0.0` is `<=2.0.0`), comparators with Composer's implicit `-dev` on
  `<` and `>=`, AND by space or comma, OR by `||` or `|`. `satisfies` is pure range arithmetic. Like Composer, it
  does not filter by stability (`minimum-stability` is a resolver setting). Branch constraints (`dev-master`) match no
  release.
- **bumpType**: a change in the first part is major, in the second part minor, anything else patch.

OSV Packagist ranges have no `v` (`fixed: "9.52.17"`), while 116 of the 264 versions in monica's lockfile do
(`v9.52.16`). Normalization makes the two spellings compare equal, so the adapter keeps the registry spelling.

## Adapter

- **Registry**: Composer v2 metadata, `GET {repoUrl}/p2/<vendor>/<name>.json`. The default `repoUrl` is
  `https://repo.packagist.org`. Private Packagist, Satis and mirrors work through `repoUrl` and `repoHeaders`; the
  headers are never logged. Documents are expanded as by `MetadataMinifier::expand`: each entry inherits the keys of
  the previous one, and `"__unset"` removes a key. Only tagged releases are listed. The `~dev` document is never fetched,
  and branch versions in the main document are skipped. Names are lower-cased. Platform packages (`php`, `ext-*`,
  `lib-*`, …) and malformed names return `[]` without a request. A 404 or 410 also returns `[]`. Other errors throw
  `RegistryError` (Temporal retries it).
- **Abandoned packages**: every version gets `deprecated: true`. `abandoned(name)` returns the replacement
  (`swiftmailer/swiftmailer` → `symfony/mailer`).
- **minimalSafeUpgrade** uses the shared `selectMinimalSafeUpgrade` (`maven/upgrade.ts`). Ranges are filtered by ecosystem
  `composer` and by package name, compared case-insensitively. Stable releases are preferred unless the current version is
  itself a pre-release. The target keeps the registry spelling (`v9.52.17`). When the only fix is on a newer major
  (laravel 9 → `v10.50.4` for GHSA-f9x3-7vq9-cph6), the result is a `major` bump with `withinConstraint: false`,
  and Fix routes it to a human.
- **releaseNotes**: GitHub releases of the target version's `source.url` (shared `fetchGitHubReleaseNotes`). Best effort:
  the result is `""` when the repository is unknown or not on GitHub, or when a request fails.

## Manifests (`parseComposerManifest`)

- `composer.json`: `require` and `require-dev` are the direct dependencies, with the constraint as written. Platform
  requirements (any name without `/`) are skipped. With a lockfile, `resolved` comes from the lock, and every other
  locked package is listed as transitive.
- `composer.lock` alone (what inventory reconcile sees): every package in `packages` and `packages-dev`, with its exact
  version. The lock does not record the root's requirements, so `direct` is true for the packages that no other locked
  package requires. This is sound but incomplete: a root requirement that is also a transitive one is not marked.
- A transitive package's constraint is the range its dependents ask for when they all agree; otherwise it is the exact
  version. Versions are kept as written (`v9.52.16`, `dev-master`). Output is sorted.
- `composerDevPackages(lock)` lists the dev-only installs (`packages-dev`). `ManifestDeclaration` has no dev flag yet:
  see the contract-change request in the WP-36 PR.

Renovate: the `composer` manager. Keep `--no-scripts`: Composer scripts and plugins run arbitrary code.

## Hostile input
The Packagist name pattern is written without nested optional quantifiers (the original backtracked exponentially on a
long name that fails at its last character; `test/composer/name-pattern.test.ts` checks both accept the same names),
and the ranges dependents place on a package are appended in place (copying the list per dependent was quadratic).
Checked by the fuzz suite in `test/fuzz`.
