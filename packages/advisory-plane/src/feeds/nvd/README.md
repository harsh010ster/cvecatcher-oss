# NVD feed (`key: "nvd"`)

```ts
import { NvdFeed } from '@cvecatcher/advisory-plane';
import { FetchHttpClient, JsonLogger } from '@cvecatcher/platform-core';

const nvd = new NvdFeed({ http: new FetchHttpClient(), apiKey: process.env.NVD_API_KEY, logger });
const page = await nvd.fetchSince(await store.getCursor('nvd'));
```

**Source:** NVD CVE API 2.0 (`https://services.nvd.nist.gov/rest/json/cves/2.0`), queried with
`lastModStartDate` / `lastModEndDate` and paged with `startIndex` / `resultsPerPage` (max 2000).

**Cursor:**
- An ISO timestamp `T` means that all CVEs last modified before `T` have been emitted. The next call fetches the window
  `[T, min(T + windowDays, now)]`. `windowDays` defaults to 120 (the NVD maximum) and can be configured from 1 to 120.
- While a window is being paged, the cursor is `nvd1|<start>|<end>|<startIndex>`. Freezing the window end keeps paging
  deterministic. `hasMore` is true until the window that reaches `now` is done.
- `cursor = null` bootstraps from `now - bootstrapDays` (default 120). For a full historical backfill, pass an old
  ISO timestamp as the cursor, for example `1999-01-01T00:00:00.000Z`. The feed then walks forward in 120-day windows.
- Window boundaries overlap by one instant, so a CVE modified exactly at a boundary can be emitted twice. Store
  upserts are idempotent.

**Rate limits:** the optional `apiKey` is sent as the `apiKey` header and is never logged. One instance waits at least
`delayMs` between requests: 6000 ms without a key and 600 ms with one, following NVD's guidance. HTTP 403, 429 and 503
throw `NvdHttpError`, and Temporal's activity retry handles the backoff.

**Mapping** (`mapNvdCve`, pure and deterministic):
- `id` is the CVE id, `aliases` is empty, `sources` is `['nvd']`. `summary` is the first sentence of the English
  description and `details` is the full description. Timestamps are normalized to UTC ISO.
- `vulnStatus: "Rejected"` sets `withdrawn = lastModified`.
- CVSS: one v3.1 score and one v4.0 score, each taken from the `Primary` (NVD) metric if there is one and otherwise
  from the first metric. v2 and v3.0 cannot be represented in `CvssScore`, so they are dropped.
- `cisaExploitAdd` / `cisaActionDue` become `kev` (dateAdded, dueDate). The KEV feed adds `knownRansomwareUse`.
- Every `configurations[].nodes[].cpeMatch[]` with `vulnerable: true` (negated nodes are skipped) becomes
  `AffectedRange { cpe: criteria, ranges: [{ type: 'ECOSYSTEM', events }] }`:

| NVD bounds | events |
|---|---|
| `versionStartIncluding a` | `introduced: a` |
| `versionStartExcluding a` | `introduced: a` (over-approximation; see below) |
| no start bound | `introduced: "0"` |
| `versionEndExcluding b` | `fixed: b` |
| `versionEndIncluding b` | `last_affected: b` |
| no bounds, CPE version `*` | `introduced: "0"` (all versions) |
| no bounds, concrete CPE version `v` | `ranges: []`, `versions: [v]`. If the CPE also pins an `update` (for example `2.0:beta9`), only the CPE carries the version. |
| no bounds, CPE version `-` | `ranges: []` (the CPE itself is the match) |

  Ranges are deduped and sorted by canonical JSON.

**Known limitation:** OSV events cannot express an exclusive lower bound. `versionStartExcluding a` therefore also
matches `a` itself, which is a false positive rather than a missed match. This is listed as a contract-change request.
