# Cost metering

What every tenant and product costs: Temporal actions, HTTP requests by host class, AI tokens, activity wall time and
bytes fetched. Counters only, aggregated per day in `usage_daily` (migration `platform_core_0500_usage.sql`).

```ts
import { BatchingMeter, MeteredHttpClient, meteringActivityInterceptors, PgUsageRepository } from '@cvecatcher/platform-core';

const meter = new BatchingMeter({ db, logger });
meter.start();                                   // background flush every 60s; await meter.stop() on shutdown
Worker.create({ interceptors: { activity: [meteringActivityInterceptors(meter, { productOf })] }, ... });
const http = new MeteredHttpClient(new FetchHttpClient(), meter);

const usage = await new PgUsageRepository(db).tenantUsage(tenantId, lastDays(now, 30));
```

## Pieces
- **`BatchingMeter`** (`Meter`): `record()` is synchronous and never throws; aggregates by
  (UTC day, tenant, product, kind, label) in memory; `flush()` upserts one row per aggregate (`amount += ...`,
  `events += ...`) per tenant through `db.withTenant` (RLS). Flushes in the background at `flushAtKeys` (2000) and
  on `start()`'s interval. A failed flush keeps the aggregates (bounded by `maxBufferedKeys`, then dropped and
  counted in `stats()`) and logs only the error class and row count.
- **Usage scope** (`runWithUsageScope`, `currentUsageScope`): AsyncLocalStorage with `{ tenantId, product }`, so shared
  clients attribute usage without a tenant parameter. Outside any scope: `platform` / `platform`.
- **`meteringActivityInterceptors(meter, { productOf })`**: Temporal `ActivityInterceptorsFactory` (typed
  structurally; platform-core does not depend on `@temporalio/worker`). Per execution: `temporal_action` 1 and
  `cpu_ms` = wall time, labelled with the activity name; tenant from the first argument (tenant id string or
  `{ tenantId }`), else `platform`. Failures count too. Runs the activity inside the usage scope.
- **`meteringWorkflowClientInterceptor(meter, { productOf })`**: client `WorkflowClientInterceptor`; one
  `temporal_action` per successful workflow start (label = workflow type) and signal (`signal.<name>`).
- **`MeteredHttpClient`**: `http_request` + `bytes_fetched` per host class (`hostClass(url)`: `registry.npm`,
  `github.api`, `osv.api`, ..., `other`). Cache-served responses count as `<class>.cached` without bytes.
- **`MeteredAiCallLog`** (`AiCallLog` decorator) / `recordAiTokens`: `ai_tokens` = input + output tokens, label =
  model family (`anthropic.claude-sonnet`), product by purpose (reachability -> detect, release-risk / patch -> fix).
  Cache hits are free.
- **`recordCheckoutBytes(meter, { bytes, source })`**: `bytes_fetched`, label `checkout.<source class>`.
- **`PgUsageRepository`** (`UsageReader`): `tenantUsage` via `withTenant` (RLS); `platformUsage` (per-tenant totals,
  top labels per kind) via `db.admin()`.

## Governance
- Labels must match `^[A-Za-z0-9][A-Za-z0-9._:-]{0,79}$` (also a CHECK constraint): no `/`, `@`, whitespace, so no
  URLs, paths, `owner/repo` or `name@version`. Anything else is stored as `invalid` rather than repaired.
- Records never carry payloads; logs never carry rows, tenants or labels.
- `usage_daily` has RLS ENABLE + FORCE with the standard `tenant_isolation` policy; `vc_app` may SELECT / INSERT /
  UPDATE (no DELETE: retention is an admin task). Platform-wide rows use the pseudo-tenant `platform`.
