# CISA KEV feed (`key: "kev"`)

```ts
const kev = new KevFeed({ http: new FetchHttpClient(), logger });
const page = await kev.fetchSince(await store.getCursor('kev')); // page.enrichments -> store.applyEnrichments
```

- **Source:** `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json`.
- **Output:** enrichments only, `{ alias: cveID, kev: { dateAdded, dueDate, knownRansomwareUse } }`.
  `knownRansomwareUse` is true when `knownRansomwareCampaignUse` is `"Known"`. Entries are deduped by CVE and sorted.
- **Cursor:** the catalog's `dateReleased`. If the catalog has not changed, the feed returns an empty page and the same
  cursor. If it has changed, the whole catalog (about 1.8k entries) is emitted in one page. Applying KEV is
  idempotent, and a full re-emit also picks up any edits CISA makes to existing entries.
