# Vendored C/C++ libraries

Third-party C/C++ code copied into a repository (`deps/`, `third_party/`, `vendor/`, git submodules) has no package
manager and no lockfile, so cdxgen cannot see it. In `nodejs/node` this is the only code that ships, and it holds all 17
of the true findings (see a test scan of nodejs). This module identifies that code and turns it into CPE assets.
`packages/matching/src/cpe.ts` matches those assets against NVD and OSV GIT data.

## Usage

```ts
import { FsVendoredLibrarySource, mergeVendoredIntoSbom, osvQueriesFor, fetchOsvGitRecords, osvGitAffectedToCpe } from './vendored/index.js';

const vendored = new FsVendoredLibrarySource({ runner, logger });          // runner is optional (submodule commits)
const res = await vendored.scan({ root: checkout.path, tenantId, targetId, excluded });
sbom = mergeVendoredIntoSbom(sbom, res);                                    // assets + coverageGaps

// advisory side (OSV GIT records are dropped by the package-based OSV mapper):
const records = await fetchOsvGitRecords(osvQueriesFor(res.libraries), { http });
for (const r of records) advisory.affected.push(...osvGitAffectedToCpe(r.affected, { origin: r.id }));
```

## Design

- **Declared versions, not fingerprints.** `rules.ts` lists about 45 libraries. For each one it gives the evidence-file
  suffix (for example `include/uv/version.h`), a pure extractor, the NVD CPE and the upstream repo with its tag format.
  The library root is the evidence path minus the suffix.
  - `README.chromium` (`Version`, `Revision`, `URL`, `CPEPrefix`) adds detail to a header detection in the same
    directory, or stands on its own when there is no header.
  - The header wins when the two disagree. Chromium's zlib `README.chromium` says 1.3.2, but `zlib.h` says
    `1.3.2.1-motley`. Trusting the README would have produced the zlib false positive that osv-scanner reports.
- **Only candidate files are read.** These are the files whose basename appears in a rule, plus `README.chromium` and
  `.gitmodules`. Nothing from the repo is executed. The only command is our own `git ls-files -s`, which reads the
  submodule gitlinks.
- **Assets:**
  - `kind:'package'`, `ecosystem:'generic'`, `name` = rule id, and `version` from the header.
  - `cpe` uses the canonical form: update is NA (`-`) for plain releases.
  - `purl` is `pkg:github/<owner>/<repo>@<version>` when the upstream is on GitHub, and `pkg:generic/<name>@<version>`
    otherwise.
  - `location.manifestPath` is the evidence file.
  - `scope:'development'` is set for test-only libraries and for test, fixture, example or docs paths.
  - When only a revision is known: `versionStatus:'unresolved'`.
- **Honest coverage.** `coverageGaps` lists every case the detector could not fully handle:
  - a library with no version;
  - a library with no CPE in NVD (ngtcp2, nghttp3, ada, simdjson, simdutf, uvwasi, and V8, whose NVD data is not
    maintained per version);
  - a vendored directory with C/C++ code that no rule identified;
  - a submodule that is not checked out or not identified, with its gitlink commit.
- **OSV GIT records.** NVD lags behind. All 9 current OpenSSL 4.1.0 CVEs are "Awaiting Analysis", with no CPE
  configuration.
  - `osvGitAffectedToCpe` maps OSV's GIT-only records (built from CVE 5 records) to
    `AffectedRange{cpe:<vendor:product:*>, versions:[...]}`. It finds the repo in the rule table and converts the
    upstream tags to versions.
  - Only the enumerated `versions` are used. Commit ranges and `unresolved_ranges` are not.
  - When an entry spans several repos, only tags in the library's own canonical form are trusted: the Mbed TLS entry
    also lists tf-psa-crypto's `v1.0.0`.
  - Queries use release tags (from the header version), sent once for every repo spelling, because OSV is
    case-sensitive (`Mbed-TLS` vs `mbed-tls`). A commit query is used only when no version is known.
- **Deterministic.** Libraries, assets, gaps and queries are all sorted. The output does not depend on the order in
  which files are listed.

## Results (2026-11-28, `packages/matching/test/cpe-vendored.test.ts` replays them hermetically)

| Repo | Libraries | True findings | Found | FP | Precision / recall |
|---|---|---|---|---|---|
| nodejs/node `8b26c7d` | 36 (22 with a version header) | 17 (OpenSSL 9, Mbed TLS 7, SQLite 1) | 17 | 0 | 100% / 100% |
| php/php-src `1bf8851` | 6 (pcre2, libgd, libmagic, uriparser, lexbor, timelib) | 5 (PCRE2 10.44) | 5 | 0 | 100% / 100% |

On node, NVD alone finds 8 of 17, OSV GIT alone 16 of 17, and both together 17 of 17. NVD without the vendor aliases
finds 2 of 17.

## External pins (WP-60, `pins.ts`)

Third-party code can be pinned **outside** the tree: a prebuilt bundle named by date and hash in `CMakePresets.json`
(obs-studio: `obs-deps` 2026-10-23, Qt6, CEF 7871, Sparkle), or Flatpak modules and a runtime
(`build-aux/com.obsproject.Studio.json`). Nothing in the repository says which libraries those bundles ship, so they
cannot become assets without fetching the bundle's build scripts (a resolver layer, not done here). They are never
silent: `FsVendoredLibrarySource` reads them and adds one coverage gap per pin.

- `readCmakePresetPins`: every object under a preset's `vendor` block with a `version` and a `baseUrl`/`url`. The
  vendor block is free-form in the CMake spec, so the shape is recognised, not the vendor key.
- `readFlatpakPins`: JSON manifests (named after the reverse-DNS app id, comments allowed as json-glib does) with
  `id`/`app-id`, `runtime` and `modules`. One pin per remote source (`file`/`archive` URL, `git` URL with tag or commit),
  nested modules included; `dir`/`patch`/`script` sources are the app itself. Included module files (string entries)
  and YAML manifests are reported as "not read" (this package has no YAML parser), never skipped silently.
- Pin files under test/fixture/example/docs paths are ignored, like vendored libraries there.
- `librtmp` (rule `rtmpdump`): `RTMP_LIB_VERSION 0x020300` -> `2.3`, CPE `rtmpdump_project:rtmpdump`. obs-studio ships a
  patched fork labelled 2.3; NVD lists exactly 2.4 for CVE-2015-8270/8271/8272 (recorded in
  `test/vendored/fixtures/nvd-rtmpdump.json`), so a version match never fires although the AMF3 bugs are in the fork.
  The asset makes the fork visible; finding it needs a code signature.

Golden case: `apps/cli/test/golden/obs-studio` (see its NOTES.md for the files copied and the ground-truth comparison).

## Code without a package manager

Three detectors run over one listing of the checkout and return `IdentifiedComponent`s (asset + certainty + evidence +
commit/repo). Entry point: `scanCodeWithoutManifests` (`code-scan.ts`); merge with `mergeIdentifiedIntoSbom`.

| Detector | Folder | What it reads | Identity |
|---|---|---|---|
| Source fingerprints | `vendored/fingerprint*.ts` | git blob ids of C/C++ files (no file content on a git checkout) | best-matching upstream release, confidence 0..1, tag commit |
| Binaries | `binaries/` | jar/war/ear (pom.properties, shaded poms, nested jars, MANIFEST), wheel/egg METADATA, nupkg nuspec, Go buildinfo, Rust cargo-auditable, .NET version resources, native version strings / PE version resources | maven/pypi/nuget/go/cargo purls; generic + CPE for native libraries |
| Build scripts | `build-scripts/` | Dockerfile RUN (pip, npm/yarn -g, gem, apk, apt-get, go/cargo install, curl/wget), CMake FetchContent / ExternalProject / CPM, Meson wraps, Flatpak modules, dependency scripts (`local name=/version=/url=/hash=`, PowerShell `$Name/$Version/$Uri/$Hash`), `.gitmodules` + gitlinks; pinned bundles (CMakePresets GitHub releases) read at the pinned tag | declared version, commit for OSV GIT ranges |

```ts
const vendored = await new FsVendoredLibrarySource({ runner }).scan({ root, tenantId, targetId, excluded });
const code = await scanCodeWithoutManifests({
  root, runner, tenantId, targetId, excluded, settings: workspace.codeScan,          // { enabled: false } by default
  index: await bundledFingerprintIndex().load(), headerLibraries: vendored.libraries,
  unidentifiedDirs: unidentifiedVendorDirs(paths, vendored.libraries), externalPins: vendored.externalPins, workDir, http,
});
sbom = mergeIdentifiedIntoSbom(mergeVendoredIntoSbom(sbom, { ...vendored, coverageGaps: dropResolvedPinGaps(vendored.coverageGaps, code.resolvedPins) }), code.components, code.coverageGaps);
const commitHits = await matchByCommit(code.components, gitCommitMatcher);           // WP-130's OSV GIT range matcher
```

### Certainty labels

| Label | Examples | Matched by version? |
|---|---|---|
| exact | pom.properties, wheel METADATA, nuspec, Go buildinfo, cargo-auditable, `pip install x==1.2`, `apk add x=1.2` (distro known), gitlink commit | yes (commits: by OSV GIT ranges only) |
| resolved | a git tag or download URL that names the version (`GIT_TAG v3.11.3`, `zlib-1.3.1.tar.gz`), dependency-script `version=` | yes when it is a plain release version |
| estimated | fingerprint best match, native version strings, .NET ProductVersion, MANIFEST-derived Maven coordinates, OSV determineversion | fingerprints: only with a unique best release and confidence >= 0.9; MANIFEST coordinates and determineversion: never (listed + gap) |

Contracts have no "estimated" yet (`Asset.versionStatus` is exact/range/unresolved): see the PR's contract-change
request. Anything not matched by version is `versionStatus: 'unresolved'` plus a named gap.

### Privacy design

- **What is read.** Files are read in the worker, in memory, and reduced to (path, size, hash, extracted
  name/version). No content is stored, logged or sent anywhere. Logs carry counts and paths only (tested:
  `fingerprint.test.ts` "nothing is logged but counts").
- **Source fingerprints read no file on a git checkout.** The blob ids come from `git ls-tree -r -l` (the same ids git
  already computed). Only uploads without git are read, to hash C/C++ files; CRLF/BOM-normalised hashes are tried too.
- **Binaries and build scripts** are read whole (in memory) because their metadata is inside; only candidate files
  (by extension, executable bit + size, or file name) are opened. Limits: 256 MiB per binary, 1 GiB per scan, 2 MiB per
  script, zip entries 64 MiB (zip-bomb guard); each skip is a named gap.
- **No hash leaves our infrastructure by default.** Two workspace settings, both off:
  - `publicHashLookup`: directories the local index cannot identify are sent to OSV `determineversion` as
    (path relative to the directory, MD5) pairs. Never content; the request body is checked in a test.
  - `resolvePinnedBundles`: the public repository of a prebuilt bundle pinned in the repo (CMakePresets.json -> GitHub
    release) is fetched at the pinned tag from our worker to read its build scripts. Nothing from the customer is sent,
    but the request tells that host which bundle is in use.
- **Opt-in per workspace** (`CodeScanSettings.enabled`, default false), because it reads beyond dependency files.
  Extra fetch cost, measured 2026-12-02 (WP-73 fetches dependency files only; this adds the git trees plus the
  candidate files):

  | Repo @ commit | Full checkout | Trees only (blob ids for fingerprints) | Binaries read | Build scripts read | Pinned bundle |
  |---|---|---|---|---|---|
  | nodejs/node `8b26c7d` (57 536 files) | 738 MB | 2.0 MB | 2.2 MB (16 files) | 2.3 MB (319 files) | - |
  | obsproject/obs-studio `6b65810` (5 262 files) | 39.8 MB | 0.2 MB | 0.1 MB (2) | 0.5 MB (226) | obs-deps@2026-10-23: 0.4 MB transferred |
  | php/php-src `1bf8851` (29 024 files) | 150 MB | 0.9 MB | 0.07 MB (3) | 0.4 MB (19) | - |

  So the extra cost is about 1% of a full checkout (node: 6.5 MB of 738 MB). A repo with committed jars costs what the
  jars weigh (OpenRefine 2.8: 84 jars, 88 MB).

### Fingerprint index

- Built offline by `tools/fingerprint-index` from blobless upstream clones (git trees only; nothing downloaded per
  file). Shipped as `vendored/data/fingerprints.json.gz` (18 libraries: zlib, openssl, libpng, curl, expat, libxml2,
  freetype, libjpeg-turbo, ffmpeg, mbedtls, pcre2, lz4, zstd, brotli, c-ares, nghttp2, libuv, cJSON; 792 releases,
  ~82 000 fingerprints, 0.96 MB). `packages/testkit/fingerprints/test-index.json` holds zlib + cJSON for tests.
- Indexed: C/C++ sources outside test/docs/example trees and outside the upstream's own `third_party/`, `deps/`,
  `vendor/` copies (nghttp2 ships http-parser and llhttp: indexing them named a vendored llhttp "nghttp2" on node).
  A fingerprint shared by two libraries, and the empty file, are dropped.
- Matching (`matchFingerprints`): files are grouped by their deepest `<container>/<name>/` (deps, third_party,
  vendor, ...) or top directory; the copy's root is their common directory. The best release explains the most
  files; ties go to the release whose own files are most present; remaining ties stay ambiguous (version null).
  At least 3 agreeing files (2 for libraries with <= 5 indexed files, e.g. cJSON's cJSON.c/.h).
- A header detection at the same root wins; when a substantial copy (half of the release's files) disagrees with the
  header, that is a gap ("patched or partially updated copy").
- Sqlite is not indexed: vendored copies are the amalgamation, which is not in the git tree (the header rule covers it).

### Measured (2026-12-02, real checkouts; script output in the PR)

- **nodejs/node `8b26c7d`:** fingerprints alone (headers ignored) name all 9 header-identified libraries in the index's
  scope with the header's version (openssl 4.1.0, c-ares 1.34.9, libuv 1.52.1, nghttp2 1.71.0, brotli 1.2.1,
  zstd 1.6.0, mbedtls 4.0.0 in LIEF, zlib 1.4, V8's zlib = upstream 1.3.2 under Chromium's "1.3.2.1"); 7 of them at
  confidence >= 0.9. With headers on (production), fingerprints add 0 components and 0 false positives: the 36 header
  assets and the 17/17 findings are unchanged.
- **php/php-src `1bf8851`:** pcre2 10.44 by fingerprint = header (69/69 files).
- **obsproject/obs-studio `6b65810`:** in-tree: 3 submodule commits (first-party). With `resolvePinnedBundles`, the
  obs-deps@2026-10-23 bundle gives 47 components, among them every ground-truth library with its version and CPE:
  FFmpeg 8.1.2, curl 8.12.1, Mbed TLS 3.6.4, libpng 1.6.47, zlib 1.3.1, FreeType 2.13.3, libtheora 1.1.1 (214 of the
  216 reviewed keys are on these components; the other 2 are the librtmp fork). 3 WP-60 pin gaps are closed.
- **OpenRefine 2.8 (committed jars):** 84 jars read, 57 exact Maven components (35 own pom.properties + 22 shaded),
  11 MANIFEST-estimated (not matched), 28 jars named as gaps (no coordinates).
- **False-positive check** (honojs/hono, excalidraw, prometheus, alacritty, mastodon; default branch 2026-12-02):
  0 new components; the only output is unpinned-install gaps from Dockerfiles (excalidraw 2, mastodon 4).
