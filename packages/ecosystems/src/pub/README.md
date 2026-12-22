# Pub (Dart/Flutter) adapter

```ts
import { PubAdapter } from '@cvecatcher/ecosystems';
import { PubVersionScheme } from '@cvecatcher/matching';
const pub = new PubAdapter({ http: new FetchHttpClient(), scheme: new PubVersionScheme(), logger });
pub.parseLockfile('mobile/pubspec.lock', lockText);                 // every package, non-pub.dev ones flagged nonRegistry
pub.parseManifest('mobile/pubspec.lock', lockText);                 // same, but non-pub.dev ones have no `resolved`
pub.parseManifest('mobile/pubspec.yaml', yamlText, { path: 'mobile/pubspec.lock', content: lockText });
await pub.listVersions('http');                                     // pub.dev API v2, retracted flagged yanked
await pub.minimalSafeUpgrade({ packageName: 'http', currentVersion: '0.13.2', advisory, otherAdvisories, now });
pubSdkCoverageGap('mobile/pubspec.lock', lockText);                 // "…: SDK Dart >=3.13.0 <4.0.0, Flutter 3.47.9 (8 sdk packages) not checked: …"
```

- **Registry**: `GET <hostedUrl>/api/packages/<name>` (hosted pub repository spec v2, `Accept:
  application/vnd.pub.v2+json`). The default host is `https://pub.dev`. Public, no token; the request carries a
  generic User-Agent and nothing else. `hostedUrl` points at a mirror or a private pub server. A `retracted` version maps
  to `PackageVersion.yanked`, and `published` maps to `publishedAt`. A 404 or 410 returns `[]`; any other non-200, or
  a body that is not JSON, throws `RegistryResponseError`. Package names are validated, so a name cannot change the URL.
- **minimalSafeUpgrade** uses the shared `selectMinimalSafeUpgrade` (maven/upgrade.ts) with pub ordering, so a
  `+N` build counts as a later release (`0.3.5` < `0.3.5+1`). Retracted versions are skipped. Pre-releases are proposed
  only when the current version is one, or when nothing stable fixes it. The bump follows pub's caret: `0.12.x ->
  0.13.x` is `major`, `0.0.3 -> 0.0.4` is a `patch`.
- **pubspec.lock**: one declaration per `packages:` entry. The lockfile has no dependency graph, so:
  - `direct main` / `direct overridden` give direct `runtime`, `direct dev` direct `development`, `transitive`
    transitive with no scope;
  - hosted packages from pub.dev (also its legacy host `pub.dartlang.org` and the `pub.flutter-io.cn` mirror; override
    with `publicHosts`) have `constraint` = `resolved` = the locked version (pub's exact-version syntax);
  - `git`, `path`, `sdk` and private-hosted packages are flagged `nonRegistry` with a descriptive constraint
    (`git:<url>#<commit>[:<path>]`, `path:<path>`, `sdk:flutter`, `hosted:<url>`). Their version is not a pub.dev
    release (`flutter 0.0.0`, a fork's `3.0.0-wip`, the app's own path packages) and must never be matched.
    `parseLockfile` keeps `resolved` (reconcile's lockfile mode turns `nonRegistry` into `versionStatus:
    'unresolved'`, which the matcher skips); `parseManifest` drops it, so even a reconcile mode that ignores
    `nonRegistry` cannot add or correct such an asset.
- **pubspec.yaml**: `dependencies` (runtime), `dev_dependencies` (development) and `dependency_overrides` (runtime),
  all direct. `foo:` alone means `any`. `version:`/`hosted:` maps (all three `hosted` spellings) are read; `git`,
  `path`, `sdk` and private `hosted` dependencies are `nonRegistry` and never get `resolved`. With a lockfile,
  `resolved` is the locked version of a pub.dev package.
- **SDK pins** (`sdk` packages and `sdks:`) have no OSV ecosystem. `pubSdkPins` / `pubSdkCoverageGap` describe them for
  a coverage-gap line instead of inventing a match.
- **releaseNotes** returns `""`.

The version scheme is `PubVersionScheme` in `packages/matching/src/schemes/pub.ts`, a port of `package:pub_semver`
2.2.1 checked against its own test vectors:
- Build metadata takes part in ordering (`1.0.0` < `1.0.0+1` < `1.0.0+2`); pre-releases sort before their release;
  leading zeros are ignored; all-digit identifiers compare numerically and before alphanumeric ones.
- Constraints use pubspec syntax: `any`, exact versions, `^` (next breaking = MAJOR, or MINOR on 0.x, including 0.0.x),
  and intersected `<`/`<=`/`>`/`>=` comparators. An exclusive release maximum also excludes its pre-releases
  (`<2.0.0` rejects `2.0.0-dev`), as in pub.
- Short OSV bounds such as `1.2` are padded leniently; package versions stay strict.
