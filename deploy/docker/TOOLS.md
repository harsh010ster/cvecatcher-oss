# Worker image: pinned tools

The worker image (`deploy/docker/worker.Dockerfile`) bundles every external tool the
activities shell out to. Each one is pinned to an exact version, and every downloaded
binary is verified against a sha256 pinned in the Dockerfile. `deploy/docker/tests/check-dockerfiles.mjs`
fails if this table and the Dockerfile `ARG`s disagree.

**This table is the one source of truth for tool versions.** For cdxgen and syft the code also names the version
(`packages/inventory/src/versions.ts`: the SBOM generator version when the tool output does not say, the cdxgen install
hint, the CLI's `--help`), and the CLI image (`cli.Dockerfile`) installs them too; the check fails when either disagrees
with this table (versions.ts said cdxgen 12.9.2 / syft 1.57.1 while the images installed 12.9.3 / 1.57.2).

Versions were looked up on **2026-11-28** from the upstream release channels listed below.

| Tool | Version | Dockerfile ARG | Source / install method | Used by |
|---|---|---|---|---|
| syft | 1.57.2 | `SYFT_VERSION` | GitHub release `anchore/syft`, `syft_<v>_linux_<arch>.tar.gz`, sha256 pinned | inventory: container-image SBOMs |
| cdxgen | 12.9.3 | `CDXGEN_VERSION` | npm `@cyclonedx/cdxgen`, installed under `/opt/cdxgen` on the image's Node 22 | inventory: repo SBOMs |
| osv-scanner | 2.7.1 | `OSV_SCANNER_VERSION` | GitHub release `google/osv-scanner`, `osv-scanner_linux_<arch>`, sha256 pinned | reachability: OSV call analysis |
| govulncheck | 1.10.0 | `GOVULNCHECK_VERSION` | `go install golang.org/x/vuln/cmd/govulncheck@v<v>` (CGO off, trimpath) | reachability: Go |
| Go toolchain | 1.27.4 | `GO_VERSION` | `golang:<v>-bookworm` `/usr/local/go`; govulncheck source mode runs `go list` | reachability: Go |
| gitleaks | 8.30.1 | `GITLEAKS_VERSION` | GitHub release `gitleaks/gitleaks`, `gitleaks_<v>_linux_<x64\|arm64>.tar.gz`, sha256 pinned | governance: pre-AI secret scan |
| renovate | 45.3.2 | `RENOVATE_VERSION` | npm `renovate`, installed under `/opt/renovate` with its own Node 24 | fix: dependency update PRs |
| Node (renovate only) | 24.22.3 | `RENOVATE_NODE_VERSION` | `node:<v>-bookworm-slim` binary copied to `/opt/renovate/bin/node` | renovate runtime |

Runtime of the apps themselves:

| Component | Version | Dockerfile ARG | Notes |
|---|---|---|---|
| Node | 22.23.5 | `NODE_VERSION` | `node:<v>-bookworm-slim`; all four images |
| pnpm | 10.28.0 | `PNPM_VERSION` | build stage only; matches root `packageManager` |
| tsx | 4.23.15 | `TSX_VERSION` | runtime TS loader (packages export `src/index.ts`; there is no build step) |

## Why Renovate has its own Node

Renovate 43+ declares `engines.node: ^24` (45.x: `^24.22.3 || ^26.13.1`); the last line that
supports Node 22 is 42.x, which is no longer maintained. The repo standard is Node 22, so the
worker keeps Node 22 for the app and cdxgen, and Renovate runs on a private Node 24 binary
(`/opt/renovate/bin/node`) via the `renovate` wrapper on `PATH`. Native modules Renovate
installs are built for that Node's ABI in the `renovate` build stage. When the platform moves
to Node 24 this stage collapses into the runtime image.

## Air-gapped use of the tools

| Tool | Offline switch | Feed from `deploy/airgap` bundle |
|---|---|---|
| osv-scanner | `--offline-vulnerabilities` with `OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY` pointing at a dir laid out as `osv-scanner/<Ecosystem>/all.zip` | `osv/<Ecosystem>/all.zip` |
| govulncheck | `-db file://$VC_FEED_MIRROR_DIR/govulndb` | `govulndb/` (unpacked `vulndb.zip`) |
| syft / cdxgen | SBOM generation works offline (cdxgen: avoid options that query registries, e.g. `--deep`, and set `FETCH_LICENSE=false`) | n/a |
| gitleaks | fully offline | n/a |
| renovate | needs registries: point at internal mirrors (Artifactory/Nexus) via `hostRules`/`registryUrls`; otherwise the `fix` product is unavailable offline | n/a |

## Bumping a tool

1. Pick the release; copy the sha256 for `linux_amd64` and `linux_arm64` from the upstream
   checksums file (`syft_<v>_checksums.txt`, `osv-scanner_SHA256SUMS`, `gitleaks_<v>_checksums.txt`).
2. Update the `ARG`s in `worker.Dockerfile` (and `cli.Dockerfile` for cdxgen/syft), this table and, for cdxgen/syft,
   `packages/inventory/src/versions.ts` in the same commit. Golden data recorded with the tool (`apps/cli/test/golden/*/cdxgen.json`,
   `apps/cli/test/golden-images/*/syft.json`) keeps the version it was recorded with (the BOM names it); re-record a case only
   when its output should change.
3. Run `node deploy/docker/tests/check-dockerfiles.mjs`, then build the image (see `README.md`).
