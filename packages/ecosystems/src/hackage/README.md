# Hackage (Haskell) adapter

```ts
import { HackageAdapter } from '@cvecatcher/ecosystems';
import { HackageVersionScheme } from '@cvecatcher/matching';
const hackage = new HackageAdapter({ http: new FetchHttpClient(), scheme: new HackageVersionScheme(), logger });
hackage.parseManifest('cabal.project.freeze', freezeText);              // exact pins
hackage.parseManifest('stack.yaml.lock', lockText);                     // Hackage extra-deps
hackage.parseManifest('pandoc.cabal', cabalText, { path: 'cabal.project.freeze', content: freezeText });
await hackage.listVersions('JuicyPixels');                              // /package/<name>/preferred, deprecated flagged
await hackage.minimalSafeUpgrade({ packageName: 'JuicyPixels', currentVersion: '3.3.9', advisory, otherAdvisories, now });
```

- **Registry**: `GET https://hackage.haskell.org/package/<name>/preferred` with `Accept: application/json`. It returns
  `normal-version` and `deprecated-version` (and sometimes `unpreferred-version`). Deprecated and unpreferred versions
  get `deprecated: true`. The list is sorted ascending in PVP order. A 404 or 410 returns `[]`; any other non-200 throws
  `RegistryResponseError`. Package names are validated before any request, so a name cannot change the URL path.
  The request sends a generic User-Agent and nothing else. Set `baseUrl` to use a mirror.
- **minimalSafeUpgrade** uses the shared `selectMinimalSafeUpgrade`. Deprecated versions are treated like yanked ones
  and never proposed (for example http2 5.3.11 and 5.4.10/11). Names are compared exactly, because Hackage is
  case-sensitive (`Cabal` is not `cabal`). It returns `null` when no version is fixed: for example HSEC-2023-0007 on
  `base`, where the fix is a GHC upgrade.
- **releaseNotes**: `GET /package/<name>-<to>/changelog` with `Accept: text/plain`, cut at the first heading-like line
  that names `from` (`v3.3.9 …`, `## 3.3.9`, `[3.3.9]`, `warp-3.3.9`). Capped at 64 KiB. Returns `""` on a 404 or
  an HTML answer.
- **cabal.project.freeze**, `cabal.project.<x>.freeze`, and Stackage's `cabal.config` (same format): one declaration
  for each exact `[qualifier.]name ==X` in the top-level `constraints:` fields. Flag lines, `installed` (Stackage boot
  packages, whose version comes from the GHC) and non-exact ranges are skipped. `direct` is false because a freeze has
  no graph. `setup.` and `<pkg>:setup.` pins get `scope: 'build'`.
- **stack.yaml.lock**: the Hackage `extra-deps` (`name-ver@sha256:…`, `@rev:N`), with `direct: false`. git, github
  and archive packages are skipped, as Cargo skips git crates: their version names a commit, not a Hackage release
  (dogfood pandoc, bug 6). `readStackLock` returns the git pins and the snapshot (`lts-24.66` + URL) for inventory. The
  lock does **not** list the ~200 snapshot packages. Resolving those, from the snapshot's `cabal.config` (parse it with
  this adapter) plus the GHC boot table, is inventory work (dogfood bug 4).
- **\*.cabal**: `build-depends`, `build-tool-depends` and `setup-depends` from every stanza. Each dependency gives one
  declaration, and all are `direct`.
  - Conditionals (`if`/`else`) are flattened into a union of all branches. This over-approximates, as the dogfood
    report recommends.
  - `common` stanzas count only through the sections that `import:` them.
  - Scope: library, executable and foreign-library give `runtime`. test-suite and benchmark give `development`.
    setup-depends and build tools give `build`. When a package appears with several scopes, the strongest one wins.
  - Ranges from several stanzas are intersected (`a && b`; a range containing `||` is parenthesised).
  - Skipped as first-party: the package itself, its internal libraries, and the `localPackages` option (the other
    `cabal.project` / `stack.yaml` packages).
  - With a freeze or stack.yaml.lock passed as `lockfile`, `resolved` is the locked version.
  - The legacy `{ }` layout is not supported.

## Project context: `.cabal` files without a lockfile

Most Haskell applications commit no lockfile (jgm/pandoc gitignores `cabal.project.freeze` and `stack.yaml.lock`).
`HackageAdapter.parseManifestWithFiles(path, content, files)` is the hook reconcile calls with read access to the
checkout. For a `*.cabal` it calls `resolveCabalProject(path, files)`, which reads only files:

```ts
const ctx = resolveCabalProject('pandoc-cli/pandoc-cli.cabal', files);
// { root: '', sources: ['cabal.project', 'stack.yaml'], resolver: 'lts-24.66',
//   locked: skylighting -> 0.15.0.1, ...,   gitPackages: texmath -> git:https://github.com/jgm/texmath.git#a969e8b...,
//   localDirs: ['', 'pandoc-cli', 'pandoc-lua-engine', 'pandoc-server'] }
hackage.parseManifestWithFiles('pandoc-cli/pandoc-cli.cabal', cabalText, files);
```

- **Root**: the nearest directory at or above the `.cabal` with `cabal.project.freeze`, `stack.yaml.lock`,
  `stack.yaml` or `cabal.project`. Without any of them the file is read as by `parseManifest`.
- **Pins** (`resolved`): `cabal.project.freeze` when present (what `cabal build` uses). Otherwise stack.yaml's
  versioned `extra-deps` (`readStackYaml`), which win over `stack.yaml.lock` (generated from it, possibly stale). The
  Stackage snapshot's packages and GHC boot packages are **not** resolved: that needs the snapshot's `cabal.config`
  and a GHC table, which is network work for inventory. Those dependencies keep no `resolved` and are not listed.
- **Local packages**: `packages:` / `optional-packages:` from `cabal.project` and `packages:` from `stack.yaml`
  (default `.`). One-segment globs (`libs/*`) are expanded with `files.listDirs`. A dependency is first-party when a
  `<name>.cabal` exists in one of those directories. Remote tarballs and paths with `..` are ignored; nothing outside
  the project is read.
- **Git packages**: top-level `source-repository-package` stanzas (conditional ones, such as pandoc's
  `if arch(wasm32)` block, are skipped) and stack `git:`/`github:` extra-deps. The package name is the subdir or the
  repository name (`gitPinPackageNames`, an approximation). Such a dependency is `nonRegistry` and never gets
  `resolved`, even when a freeze pins it, because its version names a commit (dogfood pandoc bug 6).
- `nonRegistry` is not on `ManifestDeclaration` yet (`HackageDeclaration`, TODO(contract-change), as in pub/swift).
- Limitation: `stack.yaml` is not a routed Hackage manifest (`ECOSYSTEM_INFO.hackage.manifests`), so extra-deps no
  `.cabal` declares (pandoc: hslua-aeson, typst-symbols, ...) are not listed. Golden case:
  `apps/cli/test/golden/pandoc` (33 rows, 0 findings; the D8 T-stack findings are all snapshot packages).

The version scheme is `HackageVersionScheme` in `packages/matching/src/schemes/hackage.ts`:
- **Ordering**: `Data.Version`, comparing component lists lexicographically. Trailing zeros are significant:
  `1.0 < 1.0.0 < 1.0.0.0`. The generic scheme calls these equal.
- **Ranges**: the full Cabal range syntax: `==`, `<`, `<=`, `>`, `>=`, `^>=`, `==1.2.*`, `{ }` sets, `&&`, `||`,
  parentheses, `-any`, `-none`, and the empty range.
- **bumpType** follows the PVP: a change in `A.B` is major, `C` is minor, and anything after is a patch. So aeson
  2.2 -> 2.3 is a breaking bump.

Dogfood acceptance (jgm/pandoc, a test scan of pandoc): **59/59** on the six dependency sets (T-cabal HEAD 2,
T-stack HEAD 8, tags 3.6 / 3.1.3 / 2.19.2 / 2.14: 14 / 11 / 12 / 12), with 0 extra findings.
