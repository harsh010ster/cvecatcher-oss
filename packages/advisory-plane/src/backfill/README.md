# backfill: OSV bulk import + enrichment backfill

`importOsvBulk` loads OSV's per-ecosystem dumps (`<base>/<ecosystem>/all.zip`, or a mirror directory) into the
advisory store. `backfillEnrichments` applies a KEV/EPSS feed to the stored advisories.

## Fast filtered imports

The CLI imports only the advisories for one repo's packages (`packageFilter`). Before WP-41, each run unzipped
and parsed every record of the dump: 233k npm records, 70-85 s per scan. Three options make a repeat import cheap.
Each run still returns the same result, in the same upsert order.

| option | effect |
|---|---|
| `useIndex` (default on, needs `packageFilter` and a dump in `mirrorDir`) | The first full pass writes `all.zip.index.json` next to the zip: sorted record file names plus `package name -> record positions` (raw `affected[].package.name`, any ecosystem, so it is a superset that the exact filter then narrows). Later runs extract only the indexed records (`unzip zip <names...>`) and parse those. The index is bound to the zip's size and mtime and rebuilt after a new download. If it is missing, stale, corrupt or unwritable (read-only mirror), the import reads the whole dump. |
| `digest` (result) | sha256 of the canonical JSON of the imported advisories, in import order. |
| `unchangedDigests` | If the current selection hashes to the digest a caller already imported (and enriched), nothing is upserted (`unchanged: true`). The CLI keeps these digests per database in `cvecatcher-import-state.json` and also skips the KEV/EPSS reload when they match. |
| `affectedPackages` (result, with `packageFilter`) | The filter keys that some selected advisory affects. The CLI uses this to skip store lookups for packages that cannot have advisories (about 1,000 of excalidraw's 1,750 lookups). |

`records`/`imported`/`skipped`/`newestModified`/cursor are identical on both paths (`skipped = records - imported`).
`read: 'full' | 'index'` reports which path ran.

## OS packages

Images carry OS packages (`deb`, `apk`, `rpm`, contracts v0.4) whose advisories are per distro release and keyed by **source** package.
`os.ts` turns an SBOM into what to import and query:

| helper | use |
|---|---|
| `osvDumpsForAssets(components)` | `{ dumps, distros, unsupported }`: the distro-wide dumps to import (`Debian`, `Ubuntu`, `Alpine`, `Red Hat`, `Rocky Linux`, `AlmaLinux`), the releases in use, and OS packages without an advisory source (for coverage gaps). |
| `assetPackageKeys(asset)` | `packageFilter` keys: binary name plus the source name from the purl `upstream=` qualifier (`libc6` → `glibc`, `libcrypto3` → `openssl`, `openssl-libs` → `openssl` from the source RPM). |
| `assetAdvisoryQueries(asset)` | `AdvisoryStore.query` inputs for the same names. |
| `importOsvBulk({ distros })` | Keeps only OS affected entries of these releases; an advisory left without entries is skipped. Language entries are never filtered. |

**Use the distro-wide dumps.** OSV still serves `Debian:12/all.zip`, `Alpine:v3.18/all.zip` and `Ubuntu:22.04:LTS/all.zip`, but they
have not been updated since October 2024 and use the old record ids (checked 2026-11-28: `Debian/all.zip` was modified the same day,
`Debian:12/all.zip` on 2024-10-04). `importOsvBulk` logs a warning when given one. Sizes on 2026-11-28: Debian 85 MB, Alpine 9 MB,
Ubuntu 847 MB, Red Hat 30 MB, Rocky Linux 6 MB, AlmaLinux 8 MB. With `packageFilter` and a mirror, the name index keeps repeat imports fast.

The result `digest` is computed incrementally (same value as `sha256Hex(canonicalJson(advisories))`): a filtered Ubuntu import exceeded
V8's maximum string length when it was built as one string.

## Debian/Ubuntu notices: two passes

A Debian or Ubuntu dump holds per-CVE records (`DEBIAN-CVE-*`, `UBUNTU-CVE-*`) and notices (`DSA-*`, `DLA-*`, `DTSA-*`, `USN-*`). A notice
is skipped only when every (CVE, package, release) it fixes is covered by a per-CVE record; otherwise it is imported for its uncovered CVEs
only (`mapOsvRecords`, see `../feeds/osv/README.md`). Each pass:

1. **Notices first.** Read the notice files (picked by file name) and collect the triples they fix as `"cve|pkg|distro:release"` strings.
2. **Every other record in file order.** Import it as before. A per-CVE record also adds its triples to the covered set, but only the triples
   some notice fixes. The Ubuntu per-CVE records alone list millions of triples; the notices name a small part of them.
3. **Notices last.** Re-read each notice (the cheap second read; only notices are read twice) and import what is not covered.

So notices are upserted after the other records, which is deterministic. The result gets `notices: { kept, redundant }` (only for dumps
that have notices) and `imported` counts records (a notice can yield one advisory per uncovered CVE).

**Indexed pass (`packageFilter` + name index).** Gives the same digest as the full pass. A per-CVE record that covers a picked notice's
(CVE, package, release) names that package, so the name index finds it. Records the filter did not pick are extracted only to compute
coverage, never imported.

**Measured on the real Debian dump** (`Debian/all.zip` of 2026-11-29, 85 MB, 76,973 records, full pass, no filter, store stubbed so only the
importer is measured, peak RSS sampled every 50 ms):

| | records imported | advisories upserted | notices kept / redundant | time | peak RSS |
|---|---|---|---|---|---|
| before WP-81 | 64,891 | 64,891 | 0 / 12,082 (all skipped) | 29-30 s | 307-317 MB |
| WP-81 | 72,478 | 99,801 | 7,587 / 4,495 | 34 s (53 s under parallel load) | 328-351 MB |

Most kept notices fix Debian 7-11, which the per-CVE records no longer list (Debian 11: 1,406 covered triples, against ~64k each for 12/13/14).
Only 5 uncovered triples are on Debian 12/13. 542 kept notices name no CVE and stay under their own id. Some of those are Debian 12 LTS DLAs
(`tzdata`, `ca-certificates`), which were lost before: the CLI golden image `nginx-debian` now agrees with osv-scanner on every key
(osv-scanner-only keys 8 -> 0). The rest of the RSS is the unzip
of the whole dump and the per-record parsing, as before. The Ubuntu dump (847 MB) was not measured: its covered set is bounded by the triples
its USNs fix, so it grows with the notices, not with the millions of per-CVE triples.

## Freshness, streaming and feed failures

Before WP-85 the CLI downloaded each OSV dump once and reused it forever, without saying how old it was; the dump was
buffered whole in memory; and one failing KEV/EPSS request aborted the scan.

**Maximum age (`maxAgeMs`, `refresh`, `offline`, `now`).** Only for dumps this importer caches (`mirrorDir` + `cacheDownloads`).
Next to each cached zip, `all.zip.meta.json` stores `{ fetchedAt, etag?, lastModified? }`. A dump older than `maxAgeMs` (or any
dump with `refresh: true`) is revalidated with a conditional GET (`If-None-Match` / `If-Modified-Since`):

| answer | effect |
|---|---|
| 304 | zip kept as is (so its name index stays valid), `fetchedAt` renewed |
| 200 | new zip written to a temp file and renamed over the old one; validators replaced; the index is rebuilt on first use |
| error / other status | old zip used; `freshness.stale = true`, `freshness.refreshError` = the error class (`describeError`: `HTTP 503`, `timeout`, `ECONNRESET`, ...) |

`offline: true` never fetches: a cached dump is used whatever its age (stale past `maxAgeMs`); a missing one is a `failed` entry.
A dump without metadata (cached before WP-85, or copied into an air-gapped mirror) ages from the zip's mtime; a mirror the importer
does not own (`cacheDownloads` off) is never fetched. Without `maxAgeMs` (the worker) nothing changes. Every result entry carries
`freshness: { fetchedAt, ageHours, stale, origin }`, and every `failed` entry an `errorClass`.

**Streaming.** When the HttpClient has `download(req, dest)` (`FetchHttpClient` in platform-core), the dump is streamed to a temp
file and renamed only after a complete 200; otherwise the buffered body is written the same way. A partial download never replaces
a good cached dump. The CLI passes its uncached client here (its CachingHttpClient would hold a whole dump in memory).

**Enrichment failures.** `tryBackfillEnrichments(feed, store)` returns `{ source, pages, applied, error?: { errorClass } }` instead
of throwing, and resets that feed's cursor so the next run tries again. The CLI turns it into a coverage gap.

**HTTP retries** live in `FetchHttpClient` (platform-core `runtime/http.ts`): 3 attempts in total for GET/PUT/DELETE on network
errors, 429 and 5xx (not 501/505), backoff 500 ms then 1 s with jitter, Retry-After honoured up to 30 s, never other 4xx, never a
timeout (`timeoutMs` is the caller's whole budget). The worker keeps its Temporal activity retries on top: 3 HTTP attempts per
activity attempt, about 1.5 s of added wait per request (60 s at most with two long Retry-After headers), never minutes.

**Measured (2026-11-29, this repo, `cvecatcher scan . --inventory readers --no-fixes --exclude 'apps/cli/test/**'`, 744 components,
553 findings, 10 OSV dumps of which npm is 223 MB; fresh `--db` for cold, same `--db` for warm; peak RSS = the scan process's
`maxRSS`, unzip excluded).** The brief asked for this table in `apps/cli/src/README.md`, which is outside WP-85's paths.

| run | sbom | backfill | enrichment | match-query | match | ownership | total | peak RSS |
|---|---|---|---|---|---|---|---|---|
| cold, before | 3.6 s | 86.9 s | 2.4 s | 0.4 s | 2.7 s | 0.8 s | 96.9 s | 1,226 MB |
| cold, after | 3.8 s | 91.2 s | 2.4 s | 0.4 s | 2.4 s | 0.8 s | 101.0 s | 1,062 MB |
| warm, before | 2.7 s | 2.0 s | 0.0 s | 0.6 s | 2.9 s | 0.9 s | 9.1 s | 503 MB |
| warm, after | 3.0 s | 1.9 s | 0.0 s | 0.4 s | 2.4 s | 0.7 s | 8.6 s | 554 MB |
| warm, after, every dump stale (`--max-advisory-age 0.001`: 10 conditional GETs answered 304, KEV/EPSS reloaded) | 2.6 s | 2.5 s | 2.3 s | 0.4 s | 2.4 s | 0.7 s | 11.0 s | 656 MB |

Findings and every other field of the result are identical before and after (only `advisoryData` is new). Cold backfill time is
download-bound and varies with the network (both runs fetch the same 307 MB). Streaming saves the buffered dump (-164 MB peak); the
rest of the cold peak is the first full pass over the 233k-record npm dump (parsing plus building the name index), unchanged here.

## NVD by CPE for the CLI

`importNvdByCpe({ store, products: nvdCpeProductsFor(sbom.components), http, cacheDir, maxAgeMs, offline, apiKey })`
asks NVD (`/cves/2.0?virtualMatchString=cpe:2.3:a:<vendor>:<product>`, paged by 2000) for each CPE-identified product
an SBOM has, maps the CVEs with `mapNvdCve` and upserts them, so the CLI can match vendored C/C++ like the worker does
(dogfood D8 nodejs: 0/17 through the CLI). WP-85 rules: per-product cache `<cacheDir>/nvd-cpe/<vendor>__<product>.json`
with `fetchedAt`, revalidated past `maxAgeMs` or with `refresh`; a failed refresh keeps the cached answer
(`freshness.stale`, `refreshError`); `offline` never fetches; a product with neither is in `failed` and in one
`advisory-source-unavailable` gap (`purlType: 'cpe'`). 6 s between requests without a key, 0.6 s with one (NVD limits).
Only public vendor/product names are sent. Wiring into the CLI scan is in the WP-130 PR ("Integrator wiring").
