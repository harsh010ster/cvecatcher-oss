# Golden corpus

Real open-source repositories (credits: /NOTICE), replayed hermetically by `test/golden.test.ts` on every CI run. Any change in findings,
coverage or gaps fails with a diff; an intended improvement updates the snapshot in the same PR:

```bash
GOLDEN_UPDATE=1 npx vitest run test/golden.test.ts
```

Each case `<name>/` holds only what a scan reads:

| File | What |
|---|---|
| `repo/` | The repository's manifests and lockfiles at the pinned commit (no source code); also its workflows, Dockerfiles, compose files and vendored third-party JavaScript library copies (`static/js/jquery-3.6.0.min.js`) |
| `cdxgen.json` | cdxgen's raw output, recorded once (`__GOLDEN_REPO__` = the checkout path) so CI never runs cdxgen |
| `osv/<Ecosystem>.zip` | The OSV records for exactly the case's packages, in the OSV dump layout |
| `SOURCE` | Case name and the upstream commit |
| `expected.json` | The pinned result: component counts, coverage, gaps, one row per finding |

KEV/EPSS are fixed empty catalogs, so no network is used. By default fix lookups and static JVM resolution are off and
the snapshot covers inventory, matching, coverage and scoring tiers. Optional per case:

| File | What |
|---|---|
| `case.json` | `{ "checkFixes": true, "resolveTransitive": true, "exclude": [...] }` |
| `http.json` (or `http.json.gz` when large) | Recorded registry responses (RecordedHttpClient format, `"GET <url>"` keys) for fix lookups and JVM resolution; unrecorded URLs are 404 |

With `checkFixes`, the snapshot also pins one `fixes` row per finding (target version, bump, constraint edit, parent
bump, remaining advisories, or "no fix released"). Fix lookups run one at a time so the replay is deterministic.
Record the responses once, with network: `GOLDEN_RECORD=1 GOLDEN_UPDATE=1 npx vitest run test/golden.test.ts -t <name>`
(OSV dump URLs are never recorded; they come from `osv/`). Check `http.json` for tokens before committing.

## Cases

Generated from each case's `SOURCE`, `case.json` and `expected.json`; ground truth and known gaps per case are in its
`NOTES.md` (agreement with osv-scanner). Image cases are in `../golden-images/`.

| Case | Commit | Components by ecosystem | Findings | Checked | Also pinned |
|---|---|---|---|---|---|
| `alacritty` | `791efff` | cargo 287 | 6 | 287/287 | fixes |
| `containerd` | `0e1fb1b` | go 164 | 16 | 162/164 | fixes |
| `deno-fresh` | `86d6cde` | npm 826, unknown 48 | 109 | 826/874 | — |
| `dubbo` | `7281223` | maven 7426 | 2964 | 7426/7426 | JVM resolution |
| `excalidraw` | `f4e5226` | npm 2641 | 538 | 2641/2641 | fixes |
| `hono` | `7c3b0df` | npm 1337, unknown 4 | 246 | 1337/1341 | — |
| `nowinandroid` | `2982e63` | maven 1212 | 38 | 1212/1212 | fixes, JVM resolution |
| `nuget-flow-launcher` | `282500d` | nuget 400 | 35 | 400/400 | fixes |
| `nuget-openlivewriter` | `1f7fbca` | nuget 59 | 1 | 59/59 | fixes |
| `pipenv` | `4a5a2ce` | pypi 185 | 33 | 185/185 | — |
| `prometheus` | `ccdfcea` | npm 2166, go 596 | 139 | 2756/2762 | — |
| `py-fastapi-template` | `66b9219` | pypi 81 | 81 | 81/81 | fixes |
| `py-healthchecks` | `af5a435` | unknown 12, pypi 11, npm 5, oci 2 | 79 | 16/30 (pypi direct only) | workflows, Dockerfile, vendored JS |
| `py-pdm` | `8d7a79b` | pypi 348 | 928 | 348/348 | — |
| `py-saleor` | `0bde7f7` | pypi 389 | 606 | 389/389 | — |
| `r-renv` | `5a766ae` | npm 733, cran 144 | 87 | 876/877 | — |
| `superset` | `7819e82` | pypi 578 | 79 | 578/578 | — |

## Comparing inventory modes

The snapshots pin the default inventory mode (reader-first). To compare another mode on every case:

```bash
GOLDEN_INVENTORY=readers npx vitest run test/golden.test.ts   # or GOLDEN_INVENTORY=cdxgen
```

This writes `expected.<mode>.json` next to each snapshot instead of comparing; diff them, then delete them (never
committed).

## Adding a case

Needs network, run by hand from `apps/cli`:

```bash
npx tsx test/golden/build.mts <name> <read-only clone> <osv-mirror dir with <Ecosystem>/all.zip>
python3 -I test/golden/osv_subset.py test/golden/<name> <osv-mirror dir>
GOLDEN_UPDATE=1 npx vitest run test/golden.test.ts -t <name>
```

Then delete `test/golden/<name>/sbom.cdx.json` (only needed for the subset step), replace the absolute checkout path
in `cdxgen.json` with `__GOLDEN_REPO__`, and compare `expected.json` with another scanner before committing.
The target's build tools and package managers are never run. Add the project to /NOTICE, and only
add projects with a permissive licence.
