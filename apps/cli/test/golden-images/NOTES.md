# Golden image cases: agreement with grype and osv-scanner

Recorded 2026-11-29. cvecatcher: OSV dumps downloaded 2026-11-29. grype 0.122.1 (`grype registry:<ref>@<digest>`,
DB built 2026-11-28T06:20Z). osv-scanner 2.7.1 (`scan image --archive --all-vulns`, osv.dev on 2026-11-29). Keys are
`<ecosystem>:<source package>|<CVE>` (ground-truth.ts): multi-CVE errata (RLSA) are expanded to their CVEs, so the
counts compare matching, not naming. The counts are pinned in each `expected.json` (`groundTruth`).

| Case | cvecatcher keys | both / only cvecatcher / only grype | both / only cvecatcher / only osv-scanner |
|---|---|---|---|
| nginx-debian | 537 | 532 / 5 / 0 | 537 / 0 / 8 |
| nginx-alpine | 44 | 44 / 0 / 123 | 44 / 0 / 0 |
| rocky-minimal | 278 | 276 / 2 / 156 | 249 / 29 / 28 |
| node-slim | 241 | 238 / 3 / 59 | 205 / 36 / 4 |

Every disagreement falls into one of the categories below; none of them is a cvecatcher matching error except **D3**
(an advisory-plane import rule, reported as an out-of-scope finding) and arguably **R3** (distro data, kept as reported).

## Debian (nginx-debian, node-slim)

**D1. Distro "no fix" vs grype's Debian data (5 + 3 keys only in cvecatcher).** `pam` CVE-2025-8941 and CVE-2026-137898,
`rtmpdump` CVE-2026-112060/112061, `zlib` CVE-2023-45853. The OSV Debian records (DEBIAN-CVE-*) list Debian 12 as
affected with no `fixed` event, so cvecatcher reports them in the "no fix released" lane (`fixStatus: not-released`,
not actionable) and osv-scanner reports them too. grype's DB has no `debian:12` entry for the pam/rtmpdump CVEs (`grype db search`), and
for zlib CVE-2023-45853 only a `zlib` entry without a version constraint, which grype does not match (the vulnerable
minizip code ships as the separate `minizip` source package, which has a fixed entry). Expected: distro "no fix"
handling differs between the security tracker export grype uses and OSV's conversion. All 8 are no-fix-lane rows.

**D2. Notices without a CVE (7 keys only in osv-scanner, both Debian cases).** `tzdata` DLA-4792-1/4854-1/4867-1,
`ca-certificates` DLA-4726-1/4845-1, `xz-utils` DLA-4783-1 and `libxslt` DSA-5979-2 (a regression update). These
DSA/DLA records name no CVE: they announce data updates and regression fixes. The advisory plane skips Debian/Ubuntu
notices by design (`isRedundantDistroNotice`: the per-CVE DEBIAN-CVE-* records carry the same fixes), so they are not
findings. grype does not report them either. Expected.

**D3. A notice that is NOT redundant (1 key only in osv-scanner, nginx-debian): `libxml2` CVE-2025-7425.** DSA-5990-1
fixes it for libxml2 in Debian 12 (`2.9.14+dfsg-1.3~deb12u4`), but DEBIAN-CVE-2025-7425 in the 2026-11-29 dump has no
Debian 12 entry at all, so skipping every DSA loses this finding. grype also misses it (its Debian data comes from the
same tracker as DEBIAN-CVE-*). This is a false negative in the advisory plane's notice rule, not in matching: reported in
the PR under "Out-of-scope findings" with a failing test, not fixed here (not this WP's path).

**Source-package naming** is not a disagreement: Debian files advisories under the source package (`openssl` for
`libssl3`, `glibc` for `libc6`), and cvecatcher, grype (indirect match) and osv-scanner all agree once keys use it.
**Kernel/header packages**: neither image ships `linux-libc-dev`, so no case exercises the header rule
(`isKernelHeaders`); the rule is covered by unit tests in packages/matching and test/image.test.ts.

## Alpine (nginx-alpine)

**A1. NVD CPE matches (123 keys only in grype).** All 123 are grype `cpe-match` results from the `nvd:cpe` namespace
(fix state unknown): `curl` 45, `nginx` 31, `tiff` 16, `libpng` 11, `pcre2` 5, `busybox` 3, ... Alpine's secdb (and so
OSV's Alpine records) lists only CVEs Alpine has fixed, so for unfixed CVEs grype falls back to NVD CPE ranges on the
upstream version. cvecatcher (like osv-scanner) uses the distro's data only: OS packages carry no CPE and the CLI has
no CPE lookup. A CPE range on the upstream version cannot see Alpine's own `-r*` patch releases, so this fallback is prone to
false positives; cvecatcher deliberately does not use it for OS packages. Expected.
osv-scanner agrees 44/44.

## Rocky Linux 9 (rocky-minimal)

**R1. Red Hat data vs Rocky errata (156 keys only in grype).** grype scans Rocky with Red Hat's data
(`redhat:distro:redhat:9`), which includes CVEs Red Hat has not fixed or will not fix: 124 of the 156 are `not-fixed`
(120) or `wont-fix` (4). Rocky's OSV feed only has errata (RLSA), which exist only for released fixes, so unfixed CVEs
never appear there ("no fix" handling: no record at all instead of a no-fix record). The other 32 are `fixed` in
Red Hat's data, but Rocky 9 has no RLSA naming that package for the CVE: e.g. `openssl` CVE-2024-0727/CVE-2023-3446
(fixed by RHEL's 3.0.7-27.el9 rebase), whose only Rocky 9 records are for `edk2`'s bundled OpenSSL; `krb5`
CVE-2024-37371 (only a `mysql` RLSA mentions it). Expected: a data-source difference, not matching. A rpm "no fix" lane
for Rocky would need Red Hat's CSAF/VEX data (open question in the PR).

**R2. Cross-release matches in osv-scanner (28 keys only in osv-scanner).** osv-scanner's image mode reports the
ecosystem as `Rocky Linux` without a release and then matches Rocky Linux 8 and 10 errata against this Rocky 9 image
(e.g. `curl` CVE-2025-14017 from RLSA-2026:100685, which only names Rocky Linux:10 `8.12.1-9.el10_3` packages). All 28
come only from Rocky 8/10 records. cvecatcher keys distro advisories by release (`Asset.distro`, WP-46), so these are
osv-scanner false positives.

**R3. Source-package naming in osv-scanner (29 keys only in cvecatcher).** Each comes from a Rocky 9 RLSA that names
the source package or sibling subpackages (`krb5`, `krb5-devel`, `sqlite`, `systemd-*`, ...) but not the installed binary
(`krb5-libs`, `sqlite-libs`, `systemd-libs`). cvecatcher matches through the source RPM (purl `upstream=`), as grype does
(27 of the 29 keys are also in grype); osv-scanner matches rpm by binary name only. Two of them (`krb5` CVE-2023-36054,
CVE-2023-39975 from RLSA-2023:6699) are also not in grype: Rocky's record gives `1.21.1-10.el9_8` as the fixed version,
while Red Hat's data says the installed `1.21.1-1.el9` already fixes them. cvecatcher follows the distro's own OSV
record, so they are reported (with a fix to `1.21.1-10.el9_8`); kept as a known data discrepancy.

## Language image (node-slim)

**N1. The `node` binary (59 keys only in grype).** syft reports the Node.js runtime as `pkg:generic/node@18.17.0` with
a CPE; grype matches it against NVD by CPE. cvecatcher has no advisory source for `pkg:generic` and the CLI does no CPE
lookup, so the component is a named coverage gap in the report ("1 pkg:generic components were not checked ...
node@18.17.0") instead of a silent "0 findings". Known gap (CPE matching for runtimes is not wired into the CLI).

**N2. npm packages inside the image (36 keys only in cvecatcher, vs osv-scanner).** All 36 are npm packages of npm
itself under `/usr/local/lib/node_modules/npm` (`tar`, `brace-expansion`, `minimatch`, `glob`, `ip`, `cross-spawn`,
...). osv-scanner's image mode reads lockfiles and finds no npm packages in this image (the global npm install has no
lockfile), so it reports none; grype reads the installed `package.json` files as syft does and agrees on all of them.
**D1** and **D2** above account for the Debian part of this case (3 + 4 keys).
