# cvecatcher CLI

`cvecatcher scan <path>` reports the known vulnerabilities in a project's open-source dependencies (or in a
container image with `--image`), with the smallest fixing upgrade for each, as HTML, Markdown and JSON.

- **Using it** (requirements, install as one file or as a Docker image, first-run cost, network hosts, offline
  use, exit codes, what coverage and gaps mean): [INSTALL.md](INSTALL.md).
- **Developing it** (scan pipeline, inventory modes, caching, images): [src/README.md](src/README.md).

## Running from the source

```sh
git clone https://github.com/harsh010ster/cvecatcher-oss
cd cvecatcher-oss
pnpm install
pnpm --filter @cvecatcher/cli scan .              # tsx, straight from src/main.ts (the package `bin`)
pnpm --filter @cvecatcher/cli bundle              # -> dist/cvecatcher.mjs: what would be published
node apps/cli/dist/cvecatcher.mjs scan .          # plain node 22, no workspace, no tsx
docker build -f deploy/docker/cli.Dockerfile -t cvecatcher .   # bundle + pinned cdxgen and syft
```

## Packaging

- `build/bundle.mjs` bundles `build/entry.mjs` -> `src/main.ts` and all dependencies with esbuild into one ESM file
  (~7 MB, 4.5 MB gzipped). Node built-ins stay imports; nothing else is resolved at runtime.
- PGlite's `postgres.wasm`/`postgres.data` and the advisory-plane SQL migrations are found next to their modules
  (`import.meta.url`). The bundle embeds them (gzip + base64) and rewrites those `import.meta.url`s to a runtime
  directory that mirrors the original paths; `entry.mjs` unpacks them there once per bundle version, before a scan
  (`--help`/`--version` never touch the disk). The build fails if an expected rewrite is missing, if an unknown
  module uses `import.meta.url`, or if one survives in the output, so a dependency upgrade cannot silently break it.
- `test/bundle.test.ts` builds the bundle, runs `--help`/`--version`, and scans a fixture repo with both the tsx
  entry point and the bundle (readers mode, recorded advisory data, `fetch` disabled): the JSON results must match.
- Measured on 2026-11-29: bundle 6.9 MiB; `--help` cold start ~150 ms (tsx: ~490 ms); Docker image 1.15 GB
  unpacked / ~350 MB compressed (cdxgen and its dependencies are 354 MB of it, syft 92 MB).

## The Markdown report

`src/report.ts` renders the JSON result for a reader: a summary (what was scanned, coverage, findings by priority,
how many have a fix), then one row per (advisory, package@version) with all its manifests listed together (this
repository: 21 rows for one vitest CVE before, 1 after), sorted by priority, then the gaps in plain words. The JSON
report is unchanged. `groupFindings` is the grouping, deterministic regardless of input order.
