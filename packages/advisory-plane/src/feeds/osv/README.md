# OSV feed (`AdvisoryFeed` key `osv`), WP-04

```ts
import { FetchHttpClient, JsonLogger } from '@cvecatcher/platform-core';
import { OsvFeed } from '@cvecatcher/advisory-plane';

const feed = new OsvFeed({ http: new FetchHttpClient(), logger, bootstrapDays: 30, pageSize: 100 });
let cursor = await store.getCursor('osv');
for (;;) {
  const page = await feed.fetchSince(cursor);
  await store.upsert(page.advisories);
  cursor = page.nextCursor;
  await store.setCursor('osv', cursor);
  if (!page.hasMore) break;
}
```

## How it works
- **Listing:** `GET https://osv-vulnerabilities.storage.googleapis.com/modified_id.csv`. Each row is
  `<RFC 3339 modified>,<ecosystem dir>/<id>`, newest first ([OSV data docs](https://google.github.io/osv.dev/data/)).
  Timestamps have between 0 and 9 fractional digits, so they are compared after normalization (`timestampKey`), never as raw text.
- **Window:** rows strictly newer than the cursor. A `null` cursor means the last `bootstrapDays` days (default 30, measured with the injected `Clock`).
  Scanning stops at the first older row, since the file is sorted.
- **Paging:** the selected rows are processed oldest-first, `pageSize` per call. A page is extended so that it never splits rows sharing a
  timestamp, because otherwise the strict "newer than cursor" rule could skip records. `nextCursor` is the newest timestamp processed, and
  `hasMore` reports whether rows remain.
- **Records:** `GET <base>/<ecosystem>/<id>.json` with concurrency 8. A record listed under several ecosystem directories is fetched once.
  A 404 (record deleted after listing) is skipped with a warning. Any other non-2xx response throws, so the Temporal activity retries.
- **Ecosystems:** npm, PyPI, Maven, Go, crates.io→`cargo`, NuGet, RubyGems (suffixes such as `Debian:12` are stripped before lookup). Rows for
  other ecosystems are never fetched, and `affected` entries in other ecosystems are dropped.

## Mapping decisions
- `id` is canonical: CVE, else GHSA, else the OSV id, with lexicographic tie-break. Every other id goes in `aliases`, sorted. Two OSV
  records for the same CVE (e.g. `GHSA-j8r2-…` and `PYSEC-2023-74`) both map to `CVE-2023-32681`. The store merges them by alias.
- `MAL-*` (in the id or aliases) → `malicious: true`.
- `severity` `CVSS_V3` vectors are scored with the CVSS v3.1 base equations (`cvss3BaseScore`), since OSV ships only vectors. v3.0 is reported as
  `'3.1'` (identical base equations). `CVSS_V4` vectors are dropped because OSV gives no score and v4 scoring needs the full lookup table (TODO).
- `vulnerableSymbols` come from `ecosystem_specific` and `database_specific`: Go `imports[].symbols`, RustSec `affects.functions`, and
  generic `symbols` / `vulnerable_functions` / `affected_functions`. They are deduped and sorted.
- Ranges of type `SEMVER`, `ECOSYSTEM` and `GIT` are kept (GIT `repo` is not part of the domain model). `versions` lists are kept as published.
- **Bound normalisation (WP-33, `normalize.ts`).** Bounds of `SEMVER` ranges, and of `ECOSYSTEM` ranges in SemVer-ordered ecosystems
  (npm, Go, crates.io, Hex), are rewritten when, and only when, the rewrite is lossless: `"13.0"` → `"13.0.0"`, `"2026.05.1"` → `"2026.5.1"`,
  `"2.10-rc2"` → `"2.10.0-rc2"`, `"2018-05-19"` → `"2018.5.19"`. Without it a strict scheme rejects the bound: the matcher used to drop
  the range (GHSA-3h52-269p-cp9r on `next`) and the npm fix lookup failed for the whole package (dogfood excalidraw). Lossy cases
  (`"1.0.25.1"`, git SHAs) are stored as published; the matcher's tolerant evaluator reads them conservatively and reports them.
  On the November 2026 dumps this rewrites 30 npm and 15 Go bounds; every other bound is stored byte-for-byte.
- `summary` falls back to the first line of `details`, then to the id. `published` falls back to `modified`.

## OS packages: Debian, Ubuntu, Alpine, Red Hat, Rocky Linux, AlmaLinux (WP-46, contracts v0.4)
- **Ecosystem + release.** `Debian:12` → `deb` + `distro {debian, 12}`; `Ubuntu:22.04:LTS` / `Ubuntu:24.10` → `deb` + `{ubuntu, 22.04}`;
  `Alpine:v3.20` → `apk` + `{alpine, 3.20}`; `Red Hat:enterprise_linux:9::appstream` → `rpm` + `{rhel, 9}`; `Rocky Linux:9` → `{rocky, 9}`;
  `AlmaLinux:8` → `{almalinux, 8}` (`osvDistro`). The release is part of every OS range: the matcher only matches an asset of the same
  release, so Debian 11/12/13 ranges for one package never mix. Entries without a keyable release are dropped, not merged: bare
  `Debian`, Ubuntu Pro/ESM/FIPS streams (fixes a plain image cannot install), Red Hat EUS/AUS/E4S and non-RHEL products.
- **Package names** are as published: Debian, Ubuntu and Alpine key by source package (`glibc`, `openssl`), the RPM errata by binary
  package. The matcher tries both the asset's binary and source name.
- **Ids.** Per-CVE distro records (`DEBIAN-CVE-*`, `UBUNTU-CVE-*`, `ALPINE-CVE-*`) and single-CVE errata name their CVE only in `upstream`;
  that CVE becomes an alias and so the canonical id (KEV/EPSS, alias merges and grype line up). Errata fixing several CVEs keep their own
  id, because aliasing would union unrelated CVEs in the store.
- **Debian DSA/DLA/DTSA and Ubuntu USN notices.** Usually the per-CVE records carry the same per-release fixes, and importing both
  reported each CVE twice. But not always: on the 2026-11-29 Debian dump the per-CVE records list Debian 12/13/14 (and a few Debian 11
  entries), while 7,587 of 12,082 notices fix a (CVE, package, release) none of them covers, nearly all Debian 7-11 LTS fixes, plus a few on
  12/13 (DSA-5990-1 libxml2). `mapOsvRecords(rec, covered)` decides per triple, given the set of `"cve|pkg|distro:release"` keys
  the dump's `DEBIAN-CVE-*` / `UBUNTU-CVE-*` records cover (`perCveCoverageKeys`, `distroCoverageKey`):
  - every triple covered: skipped (`isRedundantDistroNotice(rec, covered)`);
  - otherwise one advisory **per CVE with an uncovered triple**, id = that CVE, holding only the uncovered entries (`origin` = the notice id),
    and **no alias**. The notice id is not an alias: it would be shared by several CVEs' advisories (or by a CVE whose other releases are
    covered) and the store's alias merge would union them. So a finding is always reported under the CVE, once; its range simply comes from
    the notice for that release;
  - a notice naming no CVE: imported under its own id (`DLA-4001-1`);
  - a withdrawn notice keyed by a CVE contributes empty ranges, like a withdrawn per-CVE record.
  Without `covered` (`mapOsvRecord`, the incremental `OsvFeed`, offline mirrors) notices are still skipped, since nothing there sees the whole
  dump. `importOsvBulk` computes the coverage (see `../../backfill/README.md`).
- **Withdrawn records keyed by another id** contribute empty ranges (and no severity or details) instead of setting `withdrawn` on the
  merged advisory: distro records keyed by a CVE (Ubuntu withdrew `UBUNTU-CVE-2026-56392` while Debian's record for it is current) and
  duplicates whose canonical id is not their own (`PYSEC-2020-345` → CVE-2020-9402, while `PYSEC-2020-36` is live). Withdrawing the merged
  advisory hid the live ranges. The empty ranges replace the record's own earlier ranges (same `origin`), so a record withdrawn later is
  retracted. A withdrawn record under its own canonical id (a GHSA without CVE, a CVE record) still withdraws the advisory.
- **Unfixed states.** `introduced: 0` without a fix (Debian "no-dsa"/"postponed"/"unimportant", Ubuntu "needed"/"deferred") is affected;
  a release the tracker marks not-affected has no range; Alpine secdb's `fixed: 0` means not affected and compares below every version.
- **Incremental feed.** Distro ecosystems publish thousands of changes a day, so `OsvFeed` reads them only when listed in
  `OsvFeedOptions.ecosystems`; the all-ecosystem default keeps skipping them. Initial load: `importOsvBulk` (see `../../backfill/README.md`).

## Open points
- `modified_id.csv` covers all ecosystems and is large. Per-ecosystem files (`<eco>/modified_id.csv`) or HTTP `Range` reads would cut transfer.
  This implementation follows the brief (root file) for now.

## GIT ranges, more distro trackers, incremental notices

- **GIT ranges.** `mapRange` keeps `repo` on GIT ranges (extra field until contracts carry it). An `affected[]` entry
  without a package but with GIT ranges (OSV's GIT-ecosystem records converted from CVE 5 records, e.g. CVE-2025-66442 for
  mbedtls) is kept as a package-less entry (`mapOsvGitAffected`) instead of dropping the record. Matching uses it for
  commit-pinned components (`matching/src/git-ranges.ts`); the store indexes it by repository.
- **Distro trackers.** `EXTRA_OSV_DISTRO_ECOSYSTEMS` adds SUSE, openSUSE (rpm), Wolfi and Chainguard (apk), which were
  dropped as unsupported (contract-change request: add them to `ECOSYSTEM_INFO.osvNames`). Keys: "SUSE:Linux Enterprise
  Server 15 SP6" / "...for SAP Applications 15 SP6" / "...Module for Basesystem 15 SP7" -> `sles 15.6`; LTSS/ESPOS, Micro,
  HPC and live patching streams are not keyed (like Ubuntu Pro). "openSUSE:Leap 15.6" -> `opensuse-leap 15.6`;
  "openSUSE:Tumbleweed", "Wolfi", "Chainguard" -> release `rolling`. RHEL 10 streams carry the minor
  ("Red Hat:enterprise_linux:10.3") and were dropped; they now key `rhel 10`.
- **Notices on the incremental path.** `OsvFeedOptions.noticeCoverage` (e.g. `storeNoticeCoverage(store)` from
  `../../store`) keeps a DSA/DLA/DTSA/USN notice for each (CVE, package, release) that no DEBIAN-CVE-*/UBUNTU-CVE-* record
  covers, in the store or on the same page, exactly like the bulk import. Without it every notice is skipped, as
  before (the worker must wire it; see the WP-130 PR).

Measured on the 40 newest records of each OSV tracker (2026-12-02), records mapped before -> after WP-130 (affected
entries in brackets): SUSE 0 -> 12 (0 -> 29), openSUSE 0 -> 40 (0 -> 40), Wolfi 0 -> 40 (0 -> 80), Chainguard 0 -> 40
(0 -> 41), GIT 1 -> 40 (1 -> 55); Debian, Alpine, Rocky, AlmaLinux unchanged (all mapped). Red Hat 12/40 records both
times, but the RHEL 10 fix adds the `enterprise_linux:10.x` entries (48 in the sample). Ubuntu 0/40: 39 are USNs (kept
only with `noticeCoverage`), 1 is a livepatch notice (LSN, not keyed).
