# SwiftPM adapter

```ts
import { SwiftAdapter, parseSwiftLockfileWithFiles } from '@cvecatcher/ecosystems';
import { SwiftVersionScheme } from '@cvecatcher/matching';
const swift = new SwiftAdapter({ http: new FetchHttpClient(), scheme: new SwiftVersionScheme(), logger });
swift.parseManifest('Modules/Package.resolved', resolvedText);                   // every pin, direct: false
swift.parseManifest('Modules/Package.swift', swiftText, { path: 'Modules/Package.resolved', content: resolvedText });
swift.parseManifest('App.xcodeproj/project.pbxproj', pbxText, { path: lockPath, content: lockText });
swift.parseLockfile('Modules/Package.resolved', resolvedText, files);                   // reconcile hook: reads the sibling Package.swift
await swift.listVersions('github.com/weichsel/ZIPFoundation');                   // git tags, canonical versions
await swift.minimalSafeUpgrade({ packageName, currentVersion: '0.9.17', constraint: 'from: "0.9.17"', advisory, otherAdvisories, now });
```

## Package identity
- A SwiftPM package is named by its repository, as OSV `SwiftURL` names it: `github.com/weichsel/ZIPFoundation`.
  Declarations carry that identity with the case kept. Scheme, credentials, default port, `www.`, `.git` and trailing
  slashes are removed. A token in a `Package.resolved` location therefore never reaches a declaration, a log line or a
  request URL.
- OSV and osv-scanner compare SwiftURL names exactly. We compare `normalizeSwiftPackageName` keys instead (lower-cased
  identity), so `…/Weichsel/zipfoundation.git` still matches. The three non-URL names in the dump (`swift-crypto`,
  `swift-nio-http2` and `CocoaMQTT`) map to their repositories through `SWIFT_URL_ALIASES`.
- `@cvecatcher/ecosystems` does not depend on `@cvecatcher/matching`. That is why `identity.ts` duplicates the few
  identity and tag functions of `matching/src/schemes/swift.ts`, and a test asserts that both copies agree.
- Registry packages (SE-0292, `kind: registry`) are named by their `scope.name` identity. No public SwiftPM registry
  exists, so `listVersions` returns `[]` for them.

## Manifests: text only, never executed
`Package.swift` is Swift code, and `swift package …` executes it. No toolchain is ever run.
- **Package.resolved**, formats 1, 2 and 3:
  - Format 1 uses `object.pins[].repositoryURL`. Formats 2 and 3 use `pins[].location` and `kind` (3 adds `originHash`).
  - A version pin becomes `resolved: <version>` with the constraint `exact: "<version>"`.
  - A branch or commit pin has no version. It becomes `resolved: <revision>` with a `branch: "…"` or `revision: "…"`
    constraint, plus `nonRegistry: true`. The swift scheme rejects a git SHA, so reconcile marks the asset
    `unresolved`. It stays visible by name and is never range-matched (dogfood gap 5).
  - `localSourceControl` and `fileSystem` pins are first-party and are skipped.
  - A lockfile has no graph, so every pin is `direct: false` when the lockfile is read alone.
- **Package.swift** (and `Package@swift-X.swift`): a static scan of `.package(…)` calls.
  - Comments are skipped, including nested block comments. String, raw-string and multi-line literals are respected.
  - Requirements are canonicalised to `from: "x"`, `exact: "x"`, `.upToNextMinor(from: "x")`, `"a"..<"b"`,
    `"a"..."b"`, `branch: "x"` and `revision: "x"`. `.upToNextMajor(from:)` becomes `from:`; `.exact()`, `.range()`,
    `.branch()` and `.revision()` are read too. A `traits:` argument is ignored.
  - A requirement that is not a literal (`exact: loadSwiftLintVersion()`, a variable) becomes `''` (unknown). The
    dependency is still direct.
  - `.package(path:)` is local and skipped.
- **project.pbxproj** (Xcode-only apps): `XCRemoteSwiftPackageReference` objects, with every Xcode requirement kind
  (`upToNextMajorVersion`, `upToNextMinorVersion`, `exactVersion`, `versionRange`, `branch`, `revision`).
- **Declaring file + lock**: every pin is listed. A pin is `direct` when the declaring file names the same normalised
  identity, and a direct pin carries the declared requirement as its constraint. Declared dependencies missing from
  the lock are listed without `resolved`.
- **`SwiftAdapter.parseLockfile(relPath, content, files)`** (= `parseSwiftLockfileWithFiles`) is reconcile's
  `ManifestAdapterLike.parseLockfile` hook (authoritative lockfile mode). For a
  lockfile it reads the declaring file next to it:
  - `<dir>/Package.resolved` → `<dir>/Package.swift`
  - `X.xcodeproj/project.xcworkspace/xcshareddata/swiftpm/Package.resolved` → `X.xcodeproj/project.pbxproj`
  - `X.xcworkspace/xcshareddata/swiftpm/Package.resolved` → the `.xcodeproj` files listed in
    `contents.xcworkspacedata`. Paths that are absolute or contain `..` are ignored.

  `manifestPath` is the lockfile itself, so each lockfile's pins stay on that lockfile. In WordPress-iOS this keeps
  sentry-cocoa 9.4.0 on the shipping `Modules/Package.resolved` and 9.22.0 on the root test package.

## Registry I/O
- **listVersions**: the repository's tags, read from git smart HTTP. It fetches the ref advertisement
  `https://<identity>.git/info/refs?service=git-upload-pack` (pkt-line, protocol v0), the same source SwiftPM resolves
  from.
  - It works for any public git host and needs no API token, and GitHub's smart-HTTP endpoint is not subject to the
    REST API's 60 requests/hour rate limit. The Swift Package Index API needs a key.
  - Tags are read like SwiftPM's `Version(tag:)`: `v1.2` becomes `1.2.0`. `@swift-X` tags are dropped. When `1.0.0`
    and `v1.0.0` both exist, the plain tag wins.
  - The output is ascending and deterministic.
  - Git has no publication time or yanking, so neither is set.
  - A 401, 403, 404, 410 or 451 gives `[]`. GitHub answers 401 for a missing or private repository. A body that is not
    pkt-line (an HTML login page) also gives `[]`, with a warning. Any other non-200 throws `RegistryResponseError`.
  - Only host/path identities with safe characters are fetched. A generic User-Agent is the only identifying header.
  - `refsUrl` routes the request through a mirror.
- **releaseNotes**: GitHub releases for `github.com` packages, through the shared `fetchGitHubReleaseNotes`. It is
  best effort: `""` for other hosts or on any error.
- **minimalSafeUpgrade**: the shared `selectMinimalSafeUpgrade` over the tag versions.
  - Advisory names are compared by normalised identity.
  - Pre-releases are proposed only when the current version is one, or when nothing stable fixes the advisory.
  - A branch or commit pin returns `null`, because there is no version to upgrade from.

## Version scheme (`packages/matching/src/schemes/swift.ts`)
- **Precedence**: SemVer 2.0, ignoring build metadata. Versions and OSV bounds are read leniently, as SwiftPM reads
  tags: `v` prefix, two-part (`1.20` in the dump), `0.7.0-rc1`. A 40- or 64-hex revision is not a version.
- **Requirements**: SwiftPM `Package.swift` spellings, using SwiftPM's pre-release rule from
  `Range<Version>.contains`:
  - `from:` / `.upToNextMajor` means `..<next major`, with no special case for 0.x.
  - `"a"..."b"` means `a ..< b.nextPatch`.
  - A bare version means `from:`.
  - `>=`/`<` comparators are also accepted.
  - `branch:` and `revision:` are valid, but no version satisfies them.
- **Bumps**: a major change is `major`. In 0.x, a minor change is also `major`, because SemVer §4 makes 0.x unstable,
  even though `from:` accepts it.
