# Shared persistent registry cache

`PersistentRegistryCache` is an `HttpClient` decorator that caches **public** registry metadata in Postgres
(`registry.http_cache`, migration `platform_core_0400_registry_cache.sql`) for all tenants and all workers.
A package's metadata is fetched once per TTL, not once per finding, tenant or worker.

```ts
import { FetchHttpClient, PersistentRegistryCache, PgRegistryCacheStore } from '@cvecatcher/platform-core';

const http = new PersistentRegistryCache(new FetchHttpClient(), { store: new PgRegistryCacheStore(db), logger });
await http.request({ method: 'GET', url: 'https://registry.npmjs.org/lodash' }); // miss -> stored
await http.request({ method: 'GET', url: 'https://registry.npmjs.org/lodash' }); // hit, no network

// package-watch: after the lookup, skip the fan-out when the registry document did not change.
if ((await http.changedSince(url, lastCheckedAt)) === false) return;
```

## What is cached
- Only `GET`s without a body to the allow-list in `hosts.ts` (npm, PyPI, Maven Central, Clojars, crates.io sparse
  index, RubyGems, Packagist, NuGet, Hex, Go proxy, pub.dev, CRAN, Hackage, Swift Package Index, GitHub tag/release
  listings, deps.dev, OSV `GET /v1/vulns`). Hosts that also serve private data (`api.github.com`, `pypi.org`) are
  restricted to public path patterns. https only, no port, no userinfo.
- **Never** requests carrying credentials (`authorization`, `cookie`, `proxy-authorization`, `x-api-key`,
  `private-token`, `x-auth-token`): private registries always go to the network. Requests with the caller's own
  conditional / range headers are passed through too.
- Statuses 200 (host TTL, default 1h) and 404/410 (negative cache, default 10 min). `Cache-Control: no-store` /
  `private` responses and bodies above `maxEntryBytes` (32 MiB) are not stored. Registry `max-age` is otherwise
  ignored: our TTLs are deliberately longer than npm's 5 minutes, revalidation is cheap.
- Key: `sha256(canonicalJson({ url, accept }))` (npm serves different documents per `Accept`).
- Stored: status, `content-type` / `etag` / `last-modified`, the gzip-compressed body, the content hash, validators,
  `fetched_at`, `changed_at`, `expires_at`, `last_used`, hits. No tenant data at all.

## Behaviour
| Situation | Result (`x-cvecatcher-cache`) |
|---|---|
| Fresh entry | `hit` / `negative-hit`, no network |
| Expired entry with validators | conditional GET (`If-None-Match`, `If-Modified-Since`); 304 -> `revalidated`, TTL refreshed only |
| Expired, 200 | `miss`; `changed_at` moves only if status or body hash changed |
| Network error, 5xx or 429 with an entry expired < `maxStaleSec` (7d) | `stale` (stale-while-error, logged by host only) |
| Concurrent identical requests | one fetch; the others get a copy (`deduplicated`) |
| Not cacheable | `bypass` |
| Store down | pass-through; counted in `stats().storeErrors`, never an error for the caller |

Eviction (`maintenance()`, also every `evictEvery` = 500 writes in the background): delete entries expired for longer
than `maxStaleSec`, then the least recently used ones until the stored size is under `maxTotalBytes` (2 GiB).
`last_used` is updated at most every `touchIntervalSec` (5 min) per entry so hits stay read-only in the common case.

`stats()` gives requests, hits, negative hits, misses, revalidations, stale serves, dedupes, network requests and
`hitRate` (served without a full fetch / cacheable requests) for dashboards and the PR measurement.

## Composition
- Put `MeteredHttpClient` **inside** the cache to meter only network traffic, or **outside** to meter every logical
  request: cache-served responses are counted as `<host class>.cached` without bytes either way.
- `InMemoryRegistryCacheStore` has the same semantics, for tests and single-process tools (CLI).
- Measurement (`test/registry-cache/golden-hit-rate.test.ts`): golden case `plausible`, 53 findings / 24 packages:
  run 1 = 24 network requests (hit rate 0.547), run 2 = 0 network requests (1.0), after the TTL = 24 conditional
  requests, all 304.
