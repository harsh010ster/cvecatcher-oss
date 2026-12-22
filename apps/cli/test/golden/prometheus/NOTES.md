# prometheus

prometheus/prometheus `ccdfcea89903f5966d3f6b73631f1b37f907dbeb`, the commit of a test scan of prometheus.

## What it covers
- Go: 5 `go.mod` joined by `go.work` (root, `compliance/`, `internal/tools/`, `documentation/examples/remote_storage/`,
  `web/ui/mantine-ui/src/promql/tools/`). `go.work` is not copied: nothing reads it, and each `go.mod` is its own pruned
  build list (Go >= 1.17), as osv-scanner also treats it.
- The **local replace of the repo itself** (`remote_storage/go.mod`: `github.com/prometheus/prometheus
  v0.0.0-00010101000000-000000000000 => ../../..`): listed `unresolved`, never matched (dogfood: 3 false positives).
- **Go stdlib rule**: every `go.mod` has only `go 1.26.10` (no `toolchain`), so `stdlib` is a `>=v1.26.10` range asset,
  not matched, named in the coverage gap.
- JS: two pnpm lockfiles (`web/ui/pnpm-lock.yaml` workspace with 3 importers, `web/ui/react-app/pnpm-lock.yaml`); a
  package in both lockfiles is one asset per lockfile.

## Pinned result
2,762 components (Go 596, npm 2,166), 6 not exact (5 stdlib ranges + the self-replace), 139 findings (Go 2, npm 137;
135 dev-only). Replays in ~10 s.

## Ground truth
| Source | Result |
|---|---|
| D8 report (a test scan of prometheus) | 596 Go, 2,166 npm, 139 rows / 126 unique: identical |
| osv-scanner 2.7.1 `scan source -r --no-call-analysis=all` on the full clone (2026-11-29 OSV data) | 139 / 139 per (manifest, package, version, advisory), aliases merged; 0 missed, 0 only us |

Go inventory per `go.mod` equals osv-scanner's package list except two classes, both intended:
- `stdlib` (5): we list the `go` directive as a range asset; osv-scanner lists no stdlib from `go.mod`.
- the self-replace (1): osv-scanner lists it under the replace path (`../../..`) and filters it ("Filtered 1
  local/unscannable package"); we list the module `unresolved`.

Not in the case (by construction): the 15 GitHub workflow files (37 `pkg:github` refs in the D8 run). Like the other
cases, `repo/` holds only manifests and lockfiles, so the Actions coverage gap is absent here.

## Files
Manifests and lockfiles only (17 files): every `go.mod`/`go.sum`, both `pnpm-lock.yaml`, the 5 `package.json`.
`osv/Go.zip` (432 records) and `osv/npm.zip` (560 records) hold the records whose affected package is in the case.
