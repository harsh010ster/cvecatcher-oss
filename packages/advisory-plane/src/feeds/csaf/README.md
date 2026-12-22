# Vendor CSAF feed (`vendor-csaf`, WP-06)

`CsafFeed` implements `AdvisoryFeed` for CSAF 2.0 trusted providers.

```ts
import { CsafFeed, DEFAULT_CSAF_PROVIDERS } from '@cvecatcher/advisory-plane';
import { FetchHttpClient, JsonLogger } from '@cvecatcher/platform-core';

const feed = new CsafFeed({
  http: new FetchHttpClient(),
  logger: new JsonLogger({ component: 'advisory-plane' }),
  providers: DEFAULT_CSAF_PROVIDERS, // optional; this is the default
  since: '2026-01-01T00:00:00Z',     // optional bootstrap window for a null cursor
  pageSize: 50,                      // documents per fetchSince() call
});
```

## Discovery

1. `provider-metadata.json` of each configured provider (CSAF 2.0 §7.1.7). Only `metadata_version` 2.x is read.
2. Its `distributions`: ROLIE feeds whose `tlp_label` is `WHITE`/`CLEAR`, and `directory_url`s (read through
   `changes.csv`). `CsafProviderConfig.distributions` narrows them by URL prefix.
3. Each listed document (https only; directory entries must stay inside their directory).

Default providers (verified live, 2026-11):

| Provider | provider-metadata.json | Distribution read |
|---|---|---|
| Red Hat | `https://security.access.redhat.com/data/csaf/v2/provider-metadata.json` (target of `www.redhat.com/.well-known/csaf/…`) | `…/v2/vex/` only (one cumulative VEX document per CVE); the `…/v2/advisories/` errata directory is skipped by default |
| Cisco | `https://www.cisco.com/.well-known/csaf/provider-metadata.json` | directory `https://www.cisco.com/.well-known/csaf/` |
| Siemens | `https://cert-portal.siemens.com/productcert/csaf/provider-metadata.json` | ROLIE `ssa-feed-tlp-white.json` |

## Cursor and paging

The cursor is canonical JSON, opaque to callers: `{ v: 1, marks: { <distribution url>: <newest updated ISO> }, pos }`.
Entries in a distribution are processed in `(updated, url)` order. `pos` is the resume point inside the distribution
being processed; when a distribution is exhausted its mark advances and the next distribution starts. When every
distribution is done, `hasMore` is false and the cursor holds only the marks, so the next sync run reads only documents
updated after them. A `null` cursor starts from the beginning (or from `since`). Listings are cached for
`listingTtlMs` (default 10 min) because Red Hat's `changes.csv` is ~4 MB.

Errors: HTTP 429/5xx and network errors throw (Temporal retries the page; the cursor is not advanced). A provider whose
metadata is unavailable, a distribution that cannot be listed, a 4xx document, invalid JSON, a non-CSAF-2.x document or a
non-public TLP label is skipped with a `warn` log line (URL and status only, never document content).

## Mapping (`mapCsafDocument`, pure and deterministic)

- One `Advisory` per `vulnerabilities[]` entry. Canonical id: the `cve`, else a GHSA from `ids`, else
  `<tracking id>` (single unnamed vulnerability) or `<tracking id>#<n>`. The document id (e.g. `RHSA-2026:1234`) is
  **not** an alias: a document covers many CVEs and aliasing it would make the store merge them. It stays reachable as a
  reference (the document URL is always an `ADVISORY` reference).
- Products are resolved from `product_tree.branches` (with `vendor` / `product_name` / `product_version` /
  `product_version_range` context), `full_product_names` and `relationships` (the component, not the platform, is the
  vulnerable product).
- `known_affected`/`first_affected`/`last_affected` and `fixed`/`first_fixed` become `AffectedRange`s grouped by
  identity:
  - **purl** (`product_identification_helper.purl`): `purl` without version/qualifiers, plus `ecosystem` +
    `packageName` when the purl type is a contract ecosystem (maven `group:artifact`, npm `@scope/name`, pypi normalised).
    Affected versions go to `versions`; each fixed version adds `introduced 0 → fixed X`. A version-less affected purl adds
    `introduced 0` (all versions). OCI digests are never turned into ranges.
  - **CPE** (`product_identification_helper.cpe`, 2.2 URIs converted to 2.3): stored with version `*`; the version
    comes from the CPE itself, a `product_version` branch, or a `product_version_range` `vers:` string (`vers:all/*`,
    `>=`, `<`, `<=`, `=`).
  - Products without a helper are skipped (counted in `unmappedProducts`). Cisco and Siemens publish no helpers today, so
    their advisories carry CVE, CVSS and references but no ranges. `CsafProviderConfig.synthesizeCpe` (opt-in) derives
    `cpe:2.3:a:<vendor>:<product_name>:*` from the branch names instead; this is a heuristic.
- Approximations, all of which over-match rather than miss: `vers` `>x` is treated as `>=x` and `!=` is ignored; if a
  package is version-less "affected" on one platform and fixed on another (e.g. RHEL 8 vs RHEL 9), `AffectedRange` cannot
  express the platform, so the all-versions range is kept.
- CVSS v3.1 and v3.0 from `scores[].cvss_v3`, de-duplicated by vector. v3.0 is reported as `version: '3.1'` with its
  original `CVSS:3.0/` vector (contract-change request: add `'3.0'` to `CvssScore.version`).
- Not done: OpenPGP signature and hash verification of documents (ROLIE `hash`/`signature` links, `.asc` files).
