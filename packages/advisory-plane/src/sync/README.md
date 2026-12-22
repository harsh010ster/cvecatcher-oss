# Advisory sync activities

`createAdvisoryActivities({ feeds, store, logger? })` returns the `AdvisoryActivities` from
`@cvecatcher/contracts/temporal`, for a worker on `TASK_QUEUES.advisory`.

```ts
const feeds = new FactoryRegistry<AdvisorySourceKey, AdvisoryFeed>('advisory-feeds')
  .register(new CsafFeed({ http, logger }));
const activities = createAdvisoryActivities({ feeds, store: new PgAdvisoryStore(db), logger });
```

- `fetchAdvisoryPage(source, cursor)` reads one page and writes it in a fixed order: `store.upsert` →
  `store.applyEnrichments` → `store.setCursor`. If the worker dies before `setCursor`, the retry re-reads the same page
  and the idempotent merge makes the result identical to a clean run (tested).
  - `cursor === null` resumes from the stored cursor (`store.getCursor(source)`), because workflow code cannot read the
    store itself. An explicit cursor (the previous page's `nextCursor`, kept in workflow history) always wins, so a retry
    re-reads exactly the page it was asked for. To force a full re-sync, clear the stored cursor (`setCursor(source, null)`).
- `getAdvisory(id)` returns the record by canonical id, falling back to alias lookup.
- `listAdvisoriesModifiedSince(since, limit)` returns `nextCursor = modified of the last row` when the page is full.
  Known limitation (contract-change request): `since` is exclusive, so rows sharing that exact timestamp beyond `limit`
  are skipped; a `(modified, id)` keyset would fix it.

## Corpus completeness self-check

`fetchUpstreamSample({ http, osvEcosystems, ghsaEcosystems?, nvd?, perEcosystem })` takes the newest records per OSV
ecosystem (MAL-* skipped), reviewed GHSA per ecosystem and recently modified NVD CVEs, as a JSON-serialisable
`CompletenessSample`. `checkCorpusCompleteness({ store, sample, perEcosystem? })` maps each record with our own mappers
and checks that the store holds it (by id or any alias) with the same ranges for that source record (per package
identity, as a multiset). Differences are `AdvisoryMissingItem`s in the WP-129 learning-item shape (`cause:
'advisory-missing-in-our-data'`, reason `no-record` / `range-missing` / `range-differs` / `withdrawn-differs`, with the
upstream and stored ranges as the reproduction); `groups` count sampled / present / missing / not imported per (source,
ecosystem). Records our mappers do not import are counted as `notImported`, never as missing. A record withdrawn upstream
and absent here is correct. Offline replay: `test/sync/fixtures/completeness-sample.json` (real OSV/NVD records of
2026-12-02). Scheduling it as a weekly worker job is integrator wiring (see the WP-130 PR).
