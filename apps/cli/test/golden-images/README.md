# Golden image cases

Real public images, pinned by digest, replayed hermetically by `test/golden-images.test.ts` through `scanImage`
(`cvecatcher scan --image`). Any change in OS-package matching, fix selection, the "no fix released" lane, coverage
or agreement with grype / osv-scanner fails with a diff. An intended change updates the snapshot in the same PR:

```bash
GOLDEN_UPDATE=1 npx vitest run test/golden-images.test.ts
```

## Usage: `cvecatcher scan --image`

```bash
cvecatcher scan --image nginx:1.25.3@sha256:b41c95c4... [--platform linux/amd64] [--db <dir>] [--out <prefix>] [--no-fixes]
```

Needs `syft` on PATH at the pinned version (`SYFT_VERSION` in `@cvecatcher/inventory`, currently 1.57.1); no Docker
daemon (syft pulls `registry:<ref>`). Pin the image by digest: the report's revision is always the manifest digest.
The pipeline (`src/image.ts`) is the worker's: `SyftImageSource` -> OSV dumps for the language ecosystems and the
distro releases in the image (`osvDumpsForAssets`, filtered to binary AND source package names) ->
`collectCandidateAdvisories` -> `DefaultMatcher` -> `DefaultScorer` -> fixes. Writes the same `<out>.json` / `<out>.md`
report as `scan <path>`, and shares its advisory database (`--db`).

Design decisions:
- **OS fixes come from the distro advisory itself** (lowest `fixed` event above the installed version for the image's
  release, compared on the source version as the matcher does), so every OS finding has a `fixStatus` without network:
  `released` with a target version, or `not-released` (the "affected, no fix" lane: nginx 516 of 906). `bump` is from
  the upstream version; `remainingAdvisories` lists the package's other advisories that target does not fix.
- **Language packages inside the image** (npm in `node`, jars, Go binaries) get registry fix lookups as in `scan <path>`
  (Watch adapters), only with fixes on (`--no-fixes` turns them off).
- Ownership: an image has no CODEOWNERS, so everything routes to the default team (`security-triage`).
- `scan.ts` is unchanged (WP-64 owns it this wave); only its exported `toFinding` / `unknownPurlType` are reused.

## Cases

| Case | Image (pinned by digest in `IMAGE`) | Distro | Components | Findings (released / no fix) | vs osv-scanner 2.7.1 (image) | vs grype 0.122.1 |
|---|---|---|---|---|---|---|
| `nginx-debian` | `nginx:1.25.3` | Debian 12 (deb) | 150 | 906 (390 / 516) | 537/537 keys, +8 osv-only | 532/537, +0 grype-only |
| `nginx-alpine` | `nginx:1.25.3-alpine` | Alpine 3.18 (apk) | 64 | 74 (74 / 0) | 44/44, +0 | 44/44, +123 grype-only (NVD CPE) |
| `rocky-minimal` | `rockylinux/rockylinux:9.3-minimal` | Rocky 9 (rpm) | 118 | 185 (185 / 0) | 249/278, +28 osv-only | 276/278, +156 grype-only (RHEL data) |
| `node-slim` | `node:18.17.0-slim` | Debian 12 + npm | 355 (88 deb, 266 npm) | 450 (142 / 237, 71 npm not looked up) | 205/241, +4 | 238/241, +59 grype-only (node binary) |

A key is `<ecosystem>:<source package>|<CVE>` (see `ground-truth.ts`): agreement is about matching, not record naming.
Every disagreement is explained in [NOTES.md](NOTES.md). Replay of all four cases: about 12 s.

## Files per case

| File | What |
|---|---|
| `IMAGE` | `<ref>@sha256:<digest> syft <version>` |
| `syft.json` | syft's JSON for the image (`syft scan registry:<ref> --platform linux/amd64 -o syft-json`), recorded once and trimmed to what `syftJsonToSbom` reads: no file listings, package metadata only `epoch` / `mainModule` / pom presence, `dependency-of` relationships. Replayed through a scripted runner: syft never runs in CI |
| `osv/<dump>.zip` | The OSV records naming the image's packages (binary or source name) for the image's release (`Debian:12`, `Alpine:v3.18`, `Rocky Linux:9`; all of `npm`), records verbatim, in the dump layout |
| `ground-truth.json` | grype and osv-scanner on the same digest, reduced to comparable keys (never the raw output) |
| `expected.json` | The pinned result: inventory, coverage, gaps, one row per finding with its fix or "no fix released", agreement counts |

KEV/EPSS are fixed empty catalogs and registry fix lookups are off, so no network is used.

## Adding a case

Needs network, run by hand from `apps/cli` with the pinned tools (syft 1.57.1, grype 0.122.1, osv-scanner 2.7.1) and an
OSV mirror (`<dir>/<dump>/all.zip`, e.g. `Debian`, `Alpine`, `Rocky Linux`, `npm`):

```bash
npx tsx test/golden-images/build.mts <name> <ref>@sha256:<digest> <osv-mirror> [path/to/syft]
grype registry:<ref>@sha256:<digest> --platform linux/amd64 -o json --file grype.json
osv-scanner scan image --archive --all-vulns --format json --output-file osv.json <image.tar>   # docker-save layout
npx tsx test/golden-images/record-ground-truth.mts <name> grype.json osv.json "osv.dev <date>"
GOLDEN_UPDATE=1 GOLDEN_DISAGREEMENTS=/tmp/dis npx vitest run test/golden-images.test.ts -t <name>
```

Then explain every key in `/tmp/dis/<name>.json` in NOTES.md before committing. osv-scanner's image mode needs the image
as a docker-save archive (or a Docker daemon); for these cases the archive was assembled from the registry API for the
same digest (linux/amd64 manifest, config and layers).
