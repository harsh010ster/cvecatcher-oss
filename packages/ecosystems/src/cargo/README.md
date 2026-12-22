# Cargo (crates.io) adapter

```ts
import { CargoAdapter } from '@cvecatcher/ecosystems';
import { CargoVersionScheme } from '@cvecatcher/matching';
const cargo = new CargoAdapter({ http: new FetchHttpClient(), scheme: new CargoVersionScheme(), logger });
cargo.parseManifest('Cargo.lock', lockText);                       // exact crates.io packages, direct = member deps
cargo.parseManifest('crates/x/Cargo.toml', tomlText, { path: 'Cargo.lock', content: lockText });
await cargo.listVersions('quick-xml');                             // sparse index, yanked flagged, publishedAt
await cargo.minimalSafeUpgrade({ packageName: 'bytes', currentVersion: '1.10.1', advisory, otherAdvisories, now });
```

- **Registry**: the crates.io sparse index (`https://index.crates.io/{1|2|3/a|ab/cd}/<name>`, JSON lines). Public, no
  token. The request carries a generic User-Agent and nothing else. `indexUrl` points at a mirror or at another sparse
  registry. `yanked` maps to `PackageVersion.yanked`, and `pubtime` (on entries since 2025) maps to `publishedAt`.
  A 404, 410 or 451 returns `[]`; any other non-200 throws `RegistryResponseError`. Crate names are validated, so a
  name cannot change the URL path.
- **minimalSafeUpgrade** uses the shared `selectMinimalSafeUpgrade` (maven/upgrade.ts). Ranges are filtered to
  ecosystem `cargo`, and crate names compare case-insensitively. Yanked versions are skipped. Pre-releases are proposed
  only when the current version is one, or when nothing stable fixes it. The bump uses Cargo compatibility:
  0.37 -> 0.41 is `major`. It returns `null` when nothing is fixed: RustSec `unmaintained` advisories have no fixed
  version, and their remedy is replacing the crate.
- **Cargo.lock** (lockfile versions 1 to 4): one declaration per crates.io `[[package]]`, with `constraint` set to
  `=<version>` and `resolved` set to `<version>`. Packages without `source` are workspace members or path crates.
  They are first-party, so they are not emitted. git and alternative-registry packages are not crates.io and are not
  emitted either. `direct` is true for a package listed in the `dependencies` of a first-party package. It is set per
  version (rustix 1.1.2 direct, rustix 0.38.44 transitive), and `"name version (source)"` entries are resolved.
  Normal, build and dev dependencies cannot be told apart in a lockfile.
- **Cargo.toml**: reads `[dependencies]`, `[dev-dependencies]`, `[build-dependencies]` and their
  `[target.'cfg(..)'.*]` variants, and marks every entry `direct`. A renamed dependency
  (`foo = { package = "real" }`) is reported as `real`. `path`, `git` and `registry` dependencies are skipped.
  `{ workspace = true }` is resolved from the file's own `[workspace.dependencies]`, or from
  `parseCargoToml(..., { workspaceManifest })`. If neither is available, the constraint stays `''` (unknown). With a
  lockfile, `resolved` is the highest locked version that satisfies the requirement.
- **releaseNotes** returns `""`.

The version scheme is `CargoVersionScheme` in `packages/matching/src/schemes/cargo.ts`:
- It uses SemVer 2.0 precedence and ignores build metadata. RustSec `introduced: "X.Y.Z-0"` therefore covers X.Y.Z.
- It reads Cargo `VersionReq` requirements, a port of `semver::VersionReq::matches`.
- Short GHSA bounds such as `0.65` are padded the way osv-scanner pads them.
- `rustsecInformational` / `advisoryInformational` flag `unmaintained`, `unsound` and `notice` advisories.

## Hostile input
Cargo.lock dependency entries resolve through a name / name+version index (a scan of every package per entry was
quadratic on large lockfiles), and coverage-gap lines list at most 20 crate names. TOML errors, including a stack
overflow on deep nesting, surface as `CargoManifestError`. Checked by the fuzz suite in `test/fuzz`.
