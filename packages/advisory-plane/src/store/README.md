# Advisory store

`PgAdvisoryStore` implements `AdvisoryStore` on the `advisory.*` tables (public data: no `tenant_id`, no RLS). Every
method runs in one `db.withPublic()` transaction as `vc_app`.

```ts
import { ADVISORY_PLANE_MIGRATIONS_DIR, PgAdvisoryStore } from '@cvecatcher/advisory-plane';
import { createPgDb, migrate } from '@cvecatcher/platform-core';

const db = await createPgDb(process.env.DATABASE_URL!);
await migrate(db, [ADVISORY_PLANE_MIGRATIONS_DIR /* , other packages' migrations */]);
const store = new PgAdvisoryStore(db);
```

Migration `migrations/advisory_plane_0100_advisories.sql` creates the four tables from `contracts/schema/schema.sql`,
adds two helper indexes (`aliases(advisory_id)`, `affected_index(advisory_id)`), and grants
`SELECT, INSERT, UPDATE, DELETE` to `vc_app`.

## Alias merge

- `advisory.aliases` maps **every** id of a record (canonical id included) to the canonical id.
- `upsert` looks up all existing records that share any id with the incoming advisory (there can be several: an
  advisory may link a GHSA record and an RHSA record together), folds them together, merges the incoming advisory on
  top, picks the canonical id (**CVE > GHSA > other**, then string order), re-points aliases, rewrites the
  `affected_index` rows and deletes records whose id stopped being canonical. A merged record counts as `updated`.
- Field rules follow `InMemoryAdvisoryStore`: incoming scalar fields win; `aliases` and `sources` are unions (sorted
  here); `cvss` is replaced when the incoming list is non-empty; `kev`/`epss` are kept unless replaced.
- Deliberate refinements (pure, in `merge.ts`):
  - `affected` is replaced **per range identity** (`purl`, `cpe`, `ecosystem`, `packageName`) instead of wholesale, so a
    vendor CSAF record for a CVE does not wipe the OSV/GHSA package ranges of the same CVE, and a second vendor document
    for the same CVE does not wipe the first one's products. A range is only dropped when a source re-states the same
    package.
  - `modified` is the newer of the two records, so `listModifiedSince()` always sees a merged change.
- The merge is idempotent, which is what makes activity retries safe.

## Queries

- `query({ ecosystem, packageName })` and `query({ cpeVendor, cpeProduct })` read `advisory.affected_index`
  (CPE vendor/product are normalised to lower-case CPE 2.3 components), ordered by id.
- `listModifiedSince(since, limit)` orders by `(modified, id)`; `since` is exclusive.
- `applyEnrichments` resolves aliases in bulk and patches `kev`/`epss` with one set-based `UPDATE` per 5000 enrichments
  (EPSS publishes ~250k rows a day); the last enrichment per advisory wins, as in the fake.

## Withdrawal per source, GIT repositories, notice coverage

- **Withdrawal per source record** (`mergeAdvisoryRecords`). Before, `withdrawn` was advisory-wide and sticky: a GHSA
  withdrawn under its CVE withdrew the live OSV/NVD record of that CVE (or not, depending on arrival order), and a
  re-published record stayed withdrawn. Now the merged body keeps `withdrawnBy` (the withdrawing source records: range
  origins such as `GHSA-…`, `PYSEC-…`, `NVD:CVE-…`; extra field until contracts carry it). A withdrawn source's ranges are
  emptied; the advisory is withdrawn only when no other source still asserts a range; a source re-published without
  `withdrawn` is live again; a withdrawn source never overwrites the live sources' summary, details or CVSS. The result
  is the same in any arrival order and idempotent. Records stored before WP-130 read their `withdrawn` as "withdrawn by
  all their origins".
- **GIT repositories.** Migration `advisory_plane_0200_git_repo.sql` adds `affected_index.git_repo` (canonical repository
  URL of each GIT range, `canonicalRepoKey`) and `PgAdvisoryStore.queryGitRepo(repo)` (any URL spelling). Not on the
  `AdvisoryStore` interface yet (contract-change request `query({ gitRepo })`); `collectCandidateAdvisories` duck-types it.
- **Notice coverage.** `storeNoticeCoverage(store)` answers the incremental OSV feed's coverage question with one
  `findByAlias` per CVE.
