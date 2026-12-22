# ecosystems/hex

`HexAdapter` implements `EcosystemAdapter` for Hex (Elixir/Erlang). The version scheme is
`HexVersionScheme` in `@cvecatcher/matching` (`packages/matching/src/schemes/hex.ts`).

```ts
import { HexAdapter } from '@cvecatcher/ecosystems';
import { createSchemeRegistry } from '@cvecatcher/matching';

const hex = new HexAdapter({ http, scheme: createSchemeRegistry().get('hex'), logger,
  apiUrl: 'https://hex.pm/api', headers: { /* e.g. authorization for a private org; never logged */ } });
hex.parseManifest('mix.exs', mixExs, { path: 'mix.lock', content: mixLock });
hex.coverageGaps('mix.lock', mixLock); // git / private / path deps that are never matched
await hex.minimalSafeUpgrade({ packageName: 'ex_aws', currentVersion: '2.5.1', advisory, otherAdvisories, now });
```

## Design decisions
- **Versions** (scheme): Elixir `Version` is strict SemVer 2.0: `MAJOR.MINOR.PATCH` required (`1.0` is invalid),
  pre-releases sort below the release (`0.1.0-pre < 0.1.0`), build metadata ignored. OSV Hex ranges are `SEMVER`
  (EEF and GHSA records); `GIT` ranges are ignored. Requirements: `~>`, `==`, `!=`, `>`, `>=`, `<`, `<=`, `and`/`or`,
  with Hex's `allow_pre: false` (a pre-release only matches a requirement that names one). `bumpType` treats the
  minor as breaking for 0.x, like `~> 0.x.y`.
- **Registry**: `GET {api}/packages/{name}` → `releases[].version` / `inserted_at`. A **retired** release
  (`retirements`, any reason) is reported `yanked` (and `deprecated` for `deprecated`/`renamed`), so it is never an
  upgrade target. Names must match `^[a-z][a-z0-9_]*$` (anything else is not requested). 404 → `[]`; other
  errors → `RegistryError`.
- **minimalSafeUpgrade** uses the shared `selectMinimalSafeUpgrade` (ranges filtered by ecosystem `hex` and exact
  package name; pre-releases only when current is one or no stable fix exists).
- **releaseNotes**: GitHub repository from `meta.links` (GitHub, Source, Repository, ... first), then the shared
  GitHub-releases logic (20 KB cap, `""` when unknown).
- **Manifests**: a small Elixir term reader (`terms.ts`) that **never evaluates code**: non-literals
  (`Mix.env() in [...]`, function calls) become opaque `expr` nodes.
  - `mix.lock`: `{:hex, :pkg, "ver", ..., [deps], "repo", ...}` (older 6/7-element tuples too), `{:git, url, sha, opts}`,
    anything else (`:path`, ...) as "other". The lock key is the *app* name; the declaration uses the *Hex package*
    name, which is what advisories use (`hpack` → `hpack_erl`, `chatterbox` → `ts_chatterbox`).
  - `mix.exs`: the literal `deps` list (`defp deps do [...] end`, `defp deps, do: [...]`, inline `deps: [...]`;
    `++ more_deps()` is ignored). Reads `hex:` renames, `only:`, `override:`, `optional:`, `git:`/`github:`, `path:`,
    `in_umbrella:`, `organization:`/`repo:`.
  - `parseManifest('mix.exs', exs, {path:'mix.lock', content})`: every lock entry, attributed to **`mix.lock`**
    (cdxgen gives Hex components no `SrcFile`); direct = declared in mix.exs; `scope` = `development` when every
    `only:` env is a dev/test env (`dev`, `test`, `*_dev`, `*_test`), else `runtime` (custom release envs such as
    `ce` ship). Transitive constraint = the dependents' requirement when unique, else `== version`.
    `parseMixProject(lock, [mix.exs...])` takes several mix.exs files for umbrellas (runtime wins).
  - `mix.lock` alone: all entries, transitive. `mix.exs` alone: direct requirements, no versions.
  - **Never matched**: git deps and other SCMs get no `resolved` (no version); packages from a private repo
    (`hexpm:<org>` or `organization:`) get no `resolved` either, since public advisories do not describe them.
    `coverageGaps()` / `mixLockCoverageGaps()` name them so a clean result is not mistaken for "checked".
- `scope` is on `HexManifestDeclaration` (a subtype) until `ManifestDeclaration` gets a scope field (contract-change
  request in the WP-38 PR).

## Dogfood acceptance
plausible/analytics @ 06efc5e: CLI scan finds the 27 Hex findings osv-scanner 2.7.1 reports, 0 extra; 11 git deps
reported as a coverage gap; 101 direct, 9 dev/test-only.

## Hostile input
The term tokenizer remembers where an unterminated string ran off the end of the input, so a file of unterminated
quotes is read in linear time (it was rescanned per quote); mix.exs is tokenized once for all its `deps` lists (at most
64 are read); lists, tuples and maps nested deeper than 500 levels are a `TermSyntaxError` (a `ManifestParseError` from
the readers) instead of a stack overflow; coverage-gap lines list at most 20 names. Checked by `test/fuzz` and the
differential tests in `test/hex/linear-scan.test.ts`.
