# cvecatcher CLI: design notes

`cvecatcher scan <path>` runs Detect and Watch in-process: inventory, OSV bulk backfill plus KEV/EPSS, DefaultMatcher,
ownership, DefaultScorer, then minimal safe upgrades. See `scan.ts`.

## Inventory (Wave 6 C)
`--inventory` chooses where packages come from:

| Mode | What runs |
|---|---|
| `reader-first` (default) | npm (all lockfile formats), Cargo, RubyGems, Composer and Hex come only from our own lockfile readers; cdxgen runs for the other families (PyPI, NuGet, ...). JVM, Go, Swift, Dart, R and Haskell never used cdxgen. |
| `readers` | cdxgen never runs. Formats without a reader are named coverage gaps. |
| `cdxgen` | The pre-Wave-6 path: cdxgen for every family it supports, reconciled with the same readers. |

The reader-first families were switched only after the golden corpus showed identical or better results
(`test/golden/README.md`, "Shadow runs"). A manifest of these families with no lockfile in its directory or above
(`package.json`, `Gemfile`, `composer.json`, `Cargo.toml`, `mix.exs`) is a named gap: without a lockfile the installed
versions are unknown.

## Speed

Warm scan of excalidraw (2,333 components, 472 findings): **217-240 s before, ~17 s after**, with byte-identical
findings (`test/scan-cache.test.ts` checks cold vs warm; the excalidraw comparison is in the WP-41 PR).

- **OSV import:** the dump is indexed once per download, and a selection this database already holds is not
  re-written (`importOsvBulk` `useIndex` / `unchangedDigests`, see `packages/advisory-plane/src/backfill/README.md`).
  Took 75-87 s, now ~1.6 s.
- **KEV/EPSS:** reloaded only when the import changed, the catalogue was never loaded, or `--refresh` is given.
  The per-database state lives in `<db>/cvecatcher-import-state.json`; deleting it forces a full import and
  enrichment.
- **Candidate lookups:** only packages that some imported advisory affects are queried. The store matches
  (ecosystem, name) exactly and the CLI database holds nothing else. Took 3.8 s, now 0.5 s.
- **Fix lookups (`fixes.ts`):**
  - a per-run `CachingHttpClient` makes one registry request per URL;
  - `withVersionCache` parses each package's version list once (vite's packument is ~40 MB of JSON);
  - lookups are memoised per (ecosystem, package, version, advisory) and run 8 at a time;
  - `others` is grouped per package once;
  - results keep match order, and every fix of a run carries the same `foundAt`.
  Took 134-151 s, now ~6 s.
- **Startup:** the advisory DB opens while cdxgen runs.

`ScanOptions.deps` injects `http`, `runner`, `now`, `cdxgenSandbox` and `fixConcurrency` for hermetic tests.
`timingsMs` reports `sbom`, `backfill`, `enrichment`, `match-query`, `match`, `fixes` and `ownership`.

Not covered here: `DefaultMatcher` compares every asset with every candidate advisory (~3.3 s on excalidraw, mostly
semver and purl parsing). Indexing that belongs in `packages/matching`.

## Images
`cvecatcher scan --image <ref>` scans a container image's OS and language packages (pinned syft, distro OSV dumps,
per-release fix status). Usage, design and the golden image cases: `test/golden-images/README.md`.
