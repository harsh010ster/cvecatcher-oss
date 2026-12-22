# Big repositories

A repository with hundreds of lockfiles in test fixtures (this one: about 900 dependency files, 45,000 packages) must
not leave the app on "Fetching dependency files" for a long time.

## Test fixtures are skipped by default (`test-fixtures.ts`)
- A dependency file is a fixture when one of its directories is `fixtures`, `__fixtures__`, `testdata`, `test-data`,
  `test_data`, `golden`, `__snapshots__` or `snapshots` (case-insensitive). `test/`, `tests/` and `examples/` stay
  scanned: real projects keep requirements there. node_modules/vendor rules are unchanged.
- Dependency-file checkout (hosted): the `checkoutFiles` predicate refuses them, so they are never fetched. Files on
  disk (full checkout, CLI, uploads): every walker gets them as `excluded`, cdxgen gets `--exclude **/<dir>/**`.
- Never silent: one coverage note `Skipped N dependency files in test fixtures (...)`, typed `not-inventoried` with
  `count: N` (`withFixtureSkipGap`). The worker also records N on the scan's progress row (`GET /v1/repos`
  `skippedTestFixtures`).
- Off per repository: `RepoScanSettingsStore.includeTestFixtures` (API `PUT /v1/repos/:id {"includeTestFixtures": true}`),
  per source `CdxgenRepoSourceDeps.includeTestFixtures`, per scan `RepoScanOptions.includeTestFixtures`; CLI
  `--include-fixtures` (scan and upload). The fingerprint names the setting only when it is "include", so repositories
  without fixtures keep their SBOM fingerprint.

## Never hang (`scan-limits.ts`)
- Budgets per stage, scaled by size (`scanBudget`): fetch 10 min; inventory 2 min + 250 ms per dependency file (max
  30 min); match 5 min + 20 ms per package (max 45 min). `CdxgenRepoSourceDeps.budgetScale` turns them on (the worker
  sets 1; the CLI runs unbounded). Over budget: `ScanStageTimeoutError` ("Fetching the files took too long (more than
  10 minutes).").
- Package limit: `packagesPerScan` of `VC_LIMITS` (packages/limits), which the worker reads per workspace as `maxPackages`;
  without one, `MAX_PACKAGES_PER_SCAN` (50,000). Over: `ScanTooLargeError` ("This repository is too large for one scan: 45,000 packages;
  the limit is 50,000."). Both errors are in contracts `NON_RETRYABLE`.
- Heartbeats: `InventoryActivityDeps.heartbeat` is called with every progress event and every 20 s while an SBOM is
  generated; the SBOM activity has a 2-minute heartbeat timeout.

## Progress (`scan-state.ts`)
- `InventoryProgressListener`: `fetching`, `reading {done,total}` (each manifest of reconcile), `inventoried {packages}`.
- `createProgressReporter` stores phase changes at once and "reading" at most once a second (last file always) in a
  `ScanProgressStore` (`PgScanProgressStore`), heartbeats every event; store errors never fail a scan.
- Rows: queued (API on first scan) -> fetching -> reading N of M -> matching P packages -> done (detect's scan check) or
  failed with the plain reason. Counts only: no package names, paths or source code.
- Tables: `SCAN_STATE_DDL` (scan_progress, repo_scan_settings; RLS forced, vc_app grants), migrated by
  `migrations/inventory_1000_scan_state.sql` (same text, kept equal by a test).

## Measured (apps/worker/test/big-repo-bench.test.ts)
Synthetic repository of that shape (880 fixture lockfiles + 42 real files, 45,050 packages) through the worker's
composition: with fixtures 922 files fetched, 45,050 packages, 18.2 s, peak heap 335 MB, peak RSS 832 MB (worker limit:
1,536 MB heap / 2,560 MB container); default 42 files, 1,050 packages, 0.21 s.

## Scan failure causes
`scan-failure-causes.ts`: every way a scan stops has a stable code (`SCAN_FAILURE_CAUSES`: `too_many_files`,
`took_too_long`, `stopped_responding`, `github_access_lost`, `repo_not_found`, `rate_limited`, `internal`) and one plain
sentence. `scan_progress.reason` stores the sentence (no schema change); `scanFailureCause(reason)` gives the code back,
also for rows written before WP-141 and for the sentences the detect workflow records. `classifyScanError` looks at
error names and HTTP statuses only (never raw messages, which could hold paths). The SBOM activity stores a named cause
when an attempt fails; `recordScanFailure` keeps it over the workflow's catch-all sentence. `NEEDS_ACTION_CAUSES` are
the ones a retry cannot fix until the person changes something on GitHub. API: `GET /v1/scans`,
`POST /v1/scans/:targetId/retry` (apps/api routes/scans.ts). The resolver's fetch (`ResolvedInventorySource`) now
leaves test fixtures out before fetching too.
