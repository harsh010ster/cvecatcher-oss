# Installing and running cvecatcher

`cvecatcher scan` lists the known vulnerabilities in the open-source dependencies of a project (or a container
image) and the smallest upgrade that fixes each one. It writes three reports into the current directory:
`cvecatcher-report.html` to read in a browser (one file, works offline), `cvecatcher-report.md` for places that show Markdown,
and `cvecatcher-report.json` for tools.

It runs entirely on your machine. Your source code is never uploaded: the only things that leave the machine are
downloads of public advisory data and, for fix suggestions, requests to public package registries that name a
package (see [Network](#network-hosts-contacted)).

Get the code first:

```sh
git clone https://github.com/harsh010ster/cvecatcher-oss
cd cvecatcher-oss
```

## Requirements

| | Single file (`cvecatcher.mjs`) | Docker image |
|---|---|---|
| Runtime | Node.js 22 or newer | Docker (or any OCI runtime) |
| `git` | optional; without it (or outside a Git checkout) the report has no revision | included |
| `unzip` | required (reads the advisory downloads) | included |
| `cdxgen` 12.9.3 | optional: used for formats without a built-in reader. Without it the report names what was not read | included |
| `syft` 1.57.2 | only for `scan --image` | included |
| Disk | ~15 MB for the program, plus the advisory cache (below) | ~350 MB download, 1.15 GB unpacked |

The built-in readers cover npm/pnpm/yarn, Cargo, RubyGems, Composer, Hex, Maven/Gradle lockfiles, Go, Swift, Dart,
R and Haskell lockfiles without any extra tool. Everything else goes through cdxgen.

## Install

### Single file

Build it in the `cvecatcher-oss` folder, once ([pnpm](https://pnpm.io/installation) 10 is needed for this step):

```sh
pnpm install
pnpm --filter @cvecatcher/cli bundle      # -> apps/cli/dist/cvecatcher.mjs (~7 MB)
```

Copy `cvecatcher.mjs` anywhere and run it with Node:

```sh
node cvecatcher.mjs scan path/to/project
# or: chmod +x cvecatcher.mjs && ./cvecatcher.mjs scan path/to/project
```

It is one file with no dependencies. On the first scan it unpacks its embedded database engine (~13 MB) into
`~/.cache/cvecatcher/runtime/<version>` (`$XDG_CACHE_HOME` is respected; `CVECATCHER_RUNTIME_DIR` overrides it;
if the home directory is not writable it uses the system temp directory).

### Docker

Build it in the `cvecatcher-oss` folder:

```sh
docker build -f deploy/docker/cli.Dockerfile -t cvecatcher .
```

Scan the current directory:

```sh
docker run --rm --user "$(id -u):$(id -g)" \
  -v "$PWD:/src" -v cvecatcher-cache:/cache \
  cvecatcher scan /src
```

- `-v "$PWD:/src"`: the project to scan. The reports are written there.
- `--user "$(id -u):$(id -g)"`: lets the container write the reports into your folder as you. Without it the
  container runs as uid 10001; then add `--out /cache/report` (or mount a writable folder) and mount the project
  read-only (`-v "$PWD:/src:ro"`).
- `-v cvecatcher-cache:/cache`: keeps the advisory data between runs, so only the first run downloads it.
  Without it every run is a first run.

## First run

The first scan downloads the advisory data for each ecosystem the project uses; later scans reuse it.

| Measured (2026-11-29) | First run | Next runs |
|---|---|---|
| Tiny npm project, single file, `--inventory readers` | 80 s; downloads 212 MB (the npm advisory dump) and builds a 13 MB index | 1.2 s |
| This repository (748 components, 10 ecosystems), Docker | 235 s; cache grows to 346 MB | 111 s, of which 90 s are fix lookups (`--no-fixes` skips them) |

Cache size per ecosystem (compressed dump): npm 212 MB, PyPI and Maven tens of MB, the others a few MB each.
Single file: the cache is `.cvecatcher/` in the current directory (`--db <dir>` moves it; keep one shared cache to
download once). Docker: the `/cache` volume.

Fix suggestions ask the package registries on every run; that is most of a warm run's time on a large project.
`--no-fixes` skips them.

## Network hosts contacted

| Host | What for | When |
|---|---|---|
| `osv-vulnerabilities.storage.googleapis.com` | OSV advisory dumps, one per ecosystem | first run per ecosystem |
| `www.cisa.gov` | CISA Known Exploited Vulnerabilities catalogue | when advisories change, or `--refresh` |
| `epss.empiricalsecurity.com` | FIRST EPSS exploit-probability scores | same as above |
| `registry.npmjs.org`, `pypi.org`, `repo1.maven.org`, `proxy.golang.org`, `index.crates.io`, `rubygems.org`, `repo.packagist.org`, `hex.pm`, `api.nuget.org`, `pub.dev`, `hackage.haskell.org`, ... | available versions of a vulnerable package, for the fix suggestion | every run, only for packages with a finding; never with `--no-fixes` |
| `api.deps.dev`, Maven Central | dependency trees of Maven/Gradle/sbt/Clojure builds that have no lockfile (public coordinates only) | when such a build exists; never with `--no-resolve-transitive` |
| the image's registry | pulling the image (syft) | `scan --image` only |

Only package names and versions are sent, as part of these URLs. Nothing is sent anywhere else, there is no
telemetry, and the source code never leaves the machine.

Behind an HTTPS proxy: Node's built-in HTTP client only uses `HTTPS_PROXY` when `NODE_USE_ENV_PROXY=1` is set
(Node 22.21 or newer). Set both. A TLS-inspecting proxy also needs `NODE_EXTRA_CA_CERTS=<its CA file>`.

## Offline use

After one online run, a scan works without network if you pass `--offline`: the advisory
dumps, the KEV/EPSS data and the database stay in the cache. For an air-gapped machine, copy the cache directory
(`.cvecatcher/`, or the `/cache` volume) from an online machine that scanned a project with the same ecosystems.

Pass `--offline` to make sure nothing is fetched. Every report states how old its advisory data is. Online, data older than 24
hours is refreshed by itself (`--max-advisory-age`, `--refresh`).

## Exit codes

| Code | Meaning |
|---|---|
| 0 | The scan completed and the reports were written, whatever they found. `--help` and `--version` also exit 0. |
| 1 | Unexpected error. The reason is on stderr. |
| 2 | Wrong usage (for example `scan` without a path). |
| 3 | A tool you asked for is not installed (`syft` for `--image`, `cdxgen` for `--inventory cdxgen`). |
| 4 | `--fail-on` matched. The reports are written. |

To fail a CI job on findings: `--fail-on critical` (or `high`, `medium`, `low`; `kev` for actively exploited only).

## Reading the report

The Markdown report starts with a summary, then lists one row per vulnerability and package version, highest
priority first, with every manifest or lockfile that installs it in the same row. It ends with what was not
checked.

**Coverage** is the share of the components found that could be checked: the package type has an advisory source
and the version is exact. "checked 710 of 748 components (94.9%)" means 38 could not be looked up, for example a
dependency declared with a version range and no lockfile, or a package type no advisory database covers yet.

**Gaps** ("What was not checked") list, in plain words, every part of the project that was not read or not
checked: a manifest format without a reader, an ecosystem without advisory data, an advisory download that failed,
components without an exact version. A gap is never reported as "no vulnerabilities": an empty finding list with
gaps means "nothing found in what could be checked", not "safe".

**Priority** (critical, high, medium, low, with a 0-100 score) combines the severity (CVSS), whether the
vulnerability is actively exploited (CISA KEV), how likely exploitation is (EPSS), and what you told the scan about
the project: `--internet-facing` raises it, `--env staging|dev` lowers it. **dev-only** marks packages only
development dependencies install.

**Fix** is the smallest upgrade that removes the vulnerability (`patch`, `minor` or `major`). "outside constraint"
means the version range in your manifest has to change as well; "via parent X" means upgrading the direct
dependency X is what moves the vulnerable transitive package.

## Common options

```
cvecatcher scan <path> [--name owner/repo] [--out <file-prefix>] [--db <dir>]
                        [--internet-facing] [--env prod|staging|dev]
                        [--no-fixes] [--no-resolve-transitive] [--refresh]
                        [--exclude <glob>]... [--inventory reader-first|readers|cdxgen] [--sbom-out <file.cdx.json>]
cvecatcher scan --image <ref> [--platform linux/amd64] ...
cvecatcher --version
```

- `--exclude 'test/**'`: leave test fixtures and examples out of the inventory.
- `--sbom-out bom.cdx.json`: also write the CycloneDX SBOM that was matched.
- `--inventory readers`: never run cdxgen (formats without a built-in reader become gaps).

Environment variables (single file and Docker): `CVECATCHER_DB_DIR` sets the default for `--db`;
`CVECATCHER_RUNTIME_DIR` sets where the program unpacks its database engine.
