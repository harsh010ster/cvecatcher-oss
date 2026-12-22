# GHSA feed (`AdvisoryFeed` key `ghsa`), WP-04

```ts
import { FetchHttpClient } from '@cvecatcher/platform-core';
import { GhsaFeed } from '@cvecatcher/advisory-plane';

const feed = new GhsaFeed({ http: new FetchHttpClient(), token: await secrets.get('github-advisories-token'), logger });
const page = await feed.fetchSince(await store.getCursor('ghsa'));
```

## How it works
- `GET https://api.github.com/advisories?type=reviewed&sort=updated&direction=asc&updated=>=<cursor>&per_page=<n>`
  ([REST: global security advisories](https://docs.github.com/en/rest/security-advisories/global-advisories)), with
  `Accept: application/vnd.github+json` and `X-GitHub-Api-Version: 2022-11-28`. The optional token is sent as `Authorization: Bearer` and is never logged.
- **Pagination:** the API is cursor-paginated through `Link: <…&after=…>; rel="next"`. One `fetchSince` call follows `next` links until it has
  `pageSize` advisories (default 100; `per_page` = min(`perPage`, `pageSize`), max 100). `hasMore` is true when a `next` link remains.
  Links on another origin are ignored, so the token is never sent elsewhere.
- **Cursor:** the newest `updated_at` seen. The `updated` filter is inclusive, so boundary advisories are fetched again on the next call.
  The store's upsert is idempotent, so this is harmless. If a whole page shares the cursor timestamp, the cursor becomes `<updated>|<after token>` so
  progress is still made. A `null` cursor means "from the beginning" (the whole reviewed database, oldest first).
- **Errors:** 429, or 403 with `x-ratelimit-remaining: 0`, throws `GhsaRateLimitError` (retryable, with `resetAt`). Other non-2xx responses throw.

## Mapping decisions
- Ecosystems: npm, pip→`pypi`, maven, go, rust→`cargo`, nuget, rubygems. Others (composer, erlang, actions, pub, swift, other) are dropped,
  and an advisory with no supported package is skipped.
- `vulnerable_version_range` → OSV events (`convertGhsaRange`):
  - no lower bound → `introduced: "0"`
  - `>= v` → `introduced: v`
  - `> v` → `introduced: v` (over-inclusive, which is the safe side)
  - `< v` → `fixed: v`
  - `<= v` → `last_affected: v`
  - `= v` → `versions: [v]`
  - `first_patched_version` → `fixed` only when the range has no upper bound
  Range type is `SEMVER` for npm/go/cargo and `ECOSYSTEM` otherwise, as in OSV.
- Identifiers: CVE becomes the canonical id and GHSA an alias. Without a CVE, the GHSA id is canonical.
- CVSS: `cvss_severities.cvss_v3` / `cvss_v4` (with GitHub's scores), plus legacy `cvss`, deduped by vector.
- `vulnerable_functions` → `vulnerableSymbols`. `type: malware` → `malicious`. `withdrawn_at` → `withdrawn`.
- References: `html_url` as `ADVISORY`, the rest as `WEB`. Versionless purls are built in the OSV style (`packagePurl`).
- EPSS in the response is ignored. EPSS enrichment is owned by the EPSS feed.

## Unreviewed advisories

`new GhsaFeed({ ..., includeUnreviewed: true })` also reads `type=unreviewed` (GitHub has not checked package or range;
most are NVD mirrors without a package and are skipped). The reviewed stream is read first; the unreviewed stream only
once the reviewed one has caught up. Cursor: `ghsa2|<reviewed>|<unreviewed>` (`encodeGhsaCompositeCursor`); a plain
cursor from before is the reviewed cursor, so enabling it needs no migration. Ranges of unreviewed advisories carry
`reviewed: false` (extra field until contracts carry review status); matching labels such matches `unreviewed-source`
and `capPriorityForConfidence` never ranks them critical. Withdrawal, merge and failure handling are those of the
reviewed feed (a failed page fails the activity, which Temporal retries; the CLI does not read GHSA).

## Date bound and failures
The `updated=>=` bound is sent with whole seconds (`ghsaDateBound`: `YYYY-MM-DDTHH:MM:SSZ`, rounded down, so the
inclusive bound only re-reads advisories already stored). The millisecond form the bootstrap window produced
(`.000Z`) was answered with HTTP 422 on the live server, and cursors stored from it are normalised the same way. A
non-2xx answer logs `ghsa request failed` at error level with the status, GitHub's message (`githubErrorMessage`, JSON
`message` + validation `errors`, at most 300 characters) and the query string; the token is never logged, and the
thrown error carries the same message, so Temporal's failure shows it.
