# r-renv: ground truth and notes

Upstream `microsoft/datamations` at `5a766ae7f509f3ad6590df5f72682446b856e9d3`, the second target of
a test scan of r-renv (chosen over r-devel/cran-cookbook because it has a `DESCRIPTION`, so directness is
exercised, plus npm lockfiles as a control). Copied: `DESCRIPTION`, `renv.lock`, `setup.py` and the three npm
manifest/lockfile sets. Personal data was removed from the copies: `Authors@R` in `DESCRIPTION` and `author` in the
`package.json` files are replaced by `(redacted)`, and component `authors`/`publisher` are stripped from `cdxgen.json`
(none of these fields is read by a scan).

## Pinned result
877 components (CRAN 144, npm 733), 87 findings (CRAN 5, npm 82). Coverage 876/877: `purrr 0.3.4.9000` comes from
GitHub (`Source: GitHub`, `Remotes: tidyverse/purrr`), so it is `unresolved` and not matched.

## Agreement
| | cvecatcher | osv-scanner 2.7.1 (same files) | D8 report |
|---|---|---|---|
| CRAN packages | 144 | 143 | 0 (unsupported then) |
| CRAN findings | 5 | 5 | 0/5 then |
| npm rows | 733 (59 + 674) | 733 | |
| npm findings | 82 | 82 | 82/82 |
| **Total** | **87** | **87, 87/87 agreed, 0 extra** | |

The CRAN rows: commonmark 1.7 (RSEC-2023-6, -7, -8), gh 1.3.0 (RSEC-2025-0), jsonlite 1.7.2 (RSEC-2023-3).
The one CRAN package more than osv-scanner is purrr from GitHub, which osv-scanner skips and we list as unresolved.
The project itself (`datamations`, also `Source: GitHub`) is first-party and skipped by both.

Directness: the 25 `Imports` are direct `runtime` and the 3 `Suggests` direct `development` (28 direct). This
renv.lock has no `Requirements` graph, so the other 116 are transitive with no scope. jsonlite is direct, so it ranks
`medium`; commonmark and gh are transitive (`low`).

## Disagreements and gaps
- The coverage gap `DESCRIPTION: R package dependencies (DESCRIPTION) are not inventoried yet` is **wrong**: the CRAN
  reader reads `DESCRIPTION` (it sets the 28 direct flags above) but attributes every package to `renv.lock`, so the
  manifest census sees no component from `DESCRIPTION`. The census (`packages/inventory/src/census.ts`) should treat
  a `DESCRIPTION` next to an inventoried `renv.lock` as covered. Out of scope here; described in the PR.
- Shadow run (`GOLDEN_INVENTORY=readers`): identical to `expected.json`.
