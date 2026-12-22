# FIRST EPSS feed (`key: "epss"`)

```ts
const epss = new EpssFeed({ http: new FetchHttpClient(), logger });             // daily CSV (default)
const epssApi = new EpssFeed({ http, source: 'api' });                         // FIRST EPSS API
```

- **Sources (verified 2026-11-28):**
  - CSV (default): `https://epss.empiricalsecurity.com/epss_scores-current.csv.gz`, which redirects to
    `epss_scores-YYYY-MM-DD.csv.gz`. The old host `epss.cyentia.com` now returns a 301 to this one. The first line
    `#model_version:…,score_date:…` gives the score date. One ~3 MB download per day.
  - API: `https://api.first.org/data/v1/epss?limit=&offset=[&date=]`, with at most 10 000 rows per request.
- **Output:** enrichments only, `{ alias: cve, epss: { score, percentile, date } }`, sorted by CVE in CSV mode.
- **Cursor:** the score date `YYYY-MM-DD` once a day has been fully emitted. About 400k scores change every day, so
  the feed pages with `pageSize` (default 10 000) to keep activity payloads small. While a day is being paged, the
  cursor is `YYYY-MM-DD@<offset>`. If the latest day is not newer than the cursor, the feed returns an empty page and
  the same cursor. `cursor = null` starts at the latest day; there is no history backfill.
- The last parsed CSV is cached per instance, so paging through one day downloads the file once per worker. A worker
  that restarts mid-day fetches the dated file again, which gives the same result.
