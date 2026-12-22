# ecosystems/npm

`NpmAdapter` implements `EcosystemAdapter` for npm. It answers: is there a fixed version, which is the smallest
safe one, and what changed?

```ts
import { NpmAdapter } from '@cvecatcher/ecosystems';
import { FetchHttpClient } from '@cvecatcher/platform-core';

const npm = new NpmAdapter(new FetchHttpClient(), versionScheme /* npm VersionScheme from @cvecatcher/matching */, {
  logger,                                   // optional, injected Logger
  registryUrl: 'https://registry.npmjs.org', // optional mirror
  registryHeaders: { authorization: '…' },  // optional, never logged
  github: { token: '…' },                   // optional, for release notes rate limits
});
npm.parseManifest('svc/package.json', pkgJson, { path: 'svc/package-lock.json', content: lock });
await npm.listVersions('lodash');
await npm.minimalSafeUpgrade({ packageName: 'lodash', currentVersion: '4.17.20', constraint: '^4.17.0', advisory, otherAdvisories, now });
await npm.releaseNotes('lodash', '4.17.20', '4.17.21');
```

## Design decisions
- **Metadata**: full packument `GET {registry}/{name}` (`@scope/name` is sent as `@scope%2Fname`): `versions`,
  `time` (publishedAt), `versions[v].deprecated` (deprecated), `repository`. npm has no yanking: unpublished
  versions simply disappear. 404 → `[]`; other non-2xx or bad JSON → `RegistryError` (retryable).
- **Versions** are compared only through the injected `VersionScheme`; versions the scheme rejects are kept in
  `listVersions` (sorted last) but never chosen as upgrade targets.
- **minimalSafeUpgrade** (`computeMinimalSafeUpgrade`, shared with PyPI) has exactly the semantics of
  `FakeEcosystemAdapter`; tests compare both on the same data. Advisory ranges count when `packageName` matches and
  `ecosystem` is `npm` or unset. An invalid `currentVersion` yields `null` instead of throwing.
- **parseManifest** handles `package.json` (dependencies, dev, optional, peer; the first one wins on duplicates),
  `package-lock.json`/`npm-shrinkwrap.json` v2/v3 (`packages`) and v1 (`dependencies`), with or without the
  `package.json`. Direct deps get `resolved` from `node_modules/<name>`. Every other `node_modules` install
  (nested copies included) is a transitive declaration whose `constraint` is the range its dependents request when
  they agree, else the exact version. Linked/workspace packages are skipped. Output is sorted and de-duplicated.
- **releaseNotes**: GitHub repository from the target version's `repository` (falls back to the top-level field),
  then GitHub releases (newest first, up to 5 pages, drafts skipped) with `from < version <= to`, oldest first,
  as `## tag (name)\n\nbody`, capped at 20 KB (UTF-8 bytes) with a truncation marker. Monorepo tags
  (`@scope/pkg@1.2.3`) for other packages are ignored. Any failure → `""` plus a warning (no tokens logged).
- Shared helpers (`computeMinimalSafeUpgrade`, `fetchGitHubReleaseNotes`, `parseGitHubRepo`, `RegistryError`)
  live here because WP-09 owns only `src/npm` and `src/pypi`; they could move to a shared folder later.

## Lockfile importers

`parseNpmLockfile(lockPath, content, files)` (also `NpmAdapter.parseLockfile`) returns **every** package of a
lockfile as a `LockfileDeclaration`, for inventory reconcile to use as the authority on attribution:

```ts
import { parseNpmLockfile } from '@cvecatcher/ecosystems';
parseNpmLockfile('web/yarn.lock', content, { read: (rel) => …, listDirs: (rel) => … });
// [{ name: 'react', resolved: '18.2.0', direct: true, manifestPath: 'web/packages/app/package.json', scope: 'runtime' }, …]
```

- **Formats**: `package-lock.json`/`npm-shrinkwrap.json` v1–v3, `yarn.lock` v1 and berry (`__metadata`), `bun.lock`
  (text, JSONC), `pnpm-lock.yaml` v5.x/v6/v9. Each is turned into one graph (nodes = installed name@version, edges =
  dependencies, importers = root + workspace members); one function turns graphs into declarations.
- **Direct** = declared by an importer (root `package.json`, yarn/npm `workspaces`, pnpm `importers`, bun
  `workspaces`, berry `@workspace:` entries). Never "everything hangs off the root" (dogfood excalidraw, monica) and
  never "nothing is direct" (mastodon, monica/bun). A stale lockfile whose range no longer matches `package.json`
  still resolves when exactly one version of the package is locked.
- **Attribution**: direct dependencies of the root project stay on the lockfile; a direct dependency of workspace
  member `m` is declared on `<lockdir>/m/package.json` (so ownership/CODEOWNERS path rules route it to the member's
  team), and is also kept on the lockfile when another package pulls it in.
- **Scope**: the lockfile's own flags when it has them (package-lock `dev`/`devOptional`/`optional`, pnpm v5/v6
  `dev`), otherwise reachability: reachable from a runtime root = `runtime`, else from an optional root = `optional`,
  else from dev roots = `development`. A direct dependency takes the field it is declared in.
- **First-party / provenance**: `link:`/`file:`/`workspace:`/`portal:` packages are never declared; git, GitHub and
  URL tarballs are flagged `nonRegistry` (inventory marks them `versionStatus: 'unresolved'`).
- **Sibling files** come through the injected `ManifestFiles` reader (inventory confines it to the checkout).
  Workspace globs support literals, `*` and `**`, never `..`.
- `scope`/`nonRegistry` are extra fields until `ManifestDeclaration` carries them (contract-change request, WP-31).

## Current JS lockfile formats

Dogfood round 2 (grafana, vscode, woocommerce, denoland/fresh, hono, metabase) found three formats we could not read and
one upgrade-selection crash:

- **pnpm >= 11 multi-document `pnpm-lock.yaml`.** pnpm 11+ writes pnpm's own self-install lock (the "env lockfile":
  `importers['.'].packageManagerDependencies` / `configDependencies`, packages `pnpm` and `@pnpm/exe.*`) as a first YAML
  document, then the project lockfile. `parsePnpmDocuments` splits them (`parseAllDocuments`). Importers, the graph and
  direct flags come from the project document. Env packages are listed as `development`-scoped and transitive: they are
  tooling, never direct. Both `parseNpmLockfile` and `parseNpmManifest` use it. `catalog:` / `catalog:<name>` specifiers
  resolve to the lockfile's `catalogs` range, so Watch/Fix see a real constraint.
- **`deno.lock` v3/v4/v5.**
  - The `npm` section is the graph. Keys carry Deno's peer suffix (`vite@7.3.1_@types+node@24.9.2_picomatch@4.0.3`);
    the version is cut at the first `_`, which is never legal in SemVer (`stripDenoPeerSuffix`).
  - Dependency refs may be `name` (v5, unambiguous), `name@version[_peers]`, `alias@npm:real@version`, or a v3/v4 map.
  - Direct = `workspace.dependencies`, `workspace.packageJson.dependencies`, and each `workspace.members.<dir>` entry,
    resolved through `specifiers`. Member imports are declared on `<dir>/deno.json` (or `deno.jsonc`, or `package.json`
    for package.json-only members, whose `devDependencies` give the dev scope).
  - `jsr:` packages and remote `https:` modules are **not** declared: they are not npm, and OSV has no JSR ecosystem.
    In inventory, `cycloneDxToAssets` rewrites cdxgen's `pkg:npm/%40jsr/<scope>__<name>` to `pkg:jsr/...` with no
    ecosystem, so they land in the "not checked" coverage gap instead of being counted as checked npm.
- **`bun.lockb` (binary, Bun < 1.2).** Decoded by `bunLockbGraph` from the layout in Bun's `src/install/lockfile.zig`
  (format v2: header, package table as structure of arrays, self-describing buffers). Bun is never executed.
  - Read: names, npm versions (major/minor/patch, pre, build), git/GitHub/tarball sources (`nonRegistry`), dependency
    behaviour (dev/optional/peer) and resolutions. Root and workspace packages are the importers.
  - Every size and offset is validated. Another layout or format version is a `ManifestParseError` (a named gap), never
    a guess.
  - Pass the bytes (`Uint8Array`) or a string read with the `latin1` encoding. A UTF-8-decoded string is refused, because
    its bytes are lost.
  - Verified on hono v4.6.0: `benchmarks/query-param/bun.lockb` (35 packages, in the fixtures) equals its
    `package-lock.json` row for row (name, version, direct, scope). The root `bun.lockb` equals `yarn.lock`: 891
    packages, 25 direct.
- **Upgrade selection with non-SemVer bounds.** OSV sometimes publishes npm bounds like `introduced: "13.0"` (next.js).
  `isAffected` threw, and the whole fix lookup failed. `computeMinimalSafeUpgrade` now evaluates `evaluableRanges`:
  - partial numeric bounds are coerced (`13.0` → `13.0.0`);
  - a range with an unreadable bound is dropped on its own, so the advisory's other ranges still decide.

  This applies to the main advisory and to the remaining-advisories check.
