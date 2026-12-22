# platform-core: tenancy, entitlements, finding store

Postgres implementations of `TenantRepository`, `EntitlementService`, `FindingRepository` and
`NotificationRefRepository`. Migration: `migrations/platform_core_0100_tenancy.sql`.

```ts
import { createPgliteDb, migrate, PgTenantRepository, PgEntitlementService,
  PgFindingRepository, PgNotificationRefRepository } from '@cvecatcher/platform-core';

const db = await createPgliteDb();                // createPgDb(url) in production
await migrate(db, ['packages/platform-core/migrations']);
const tenants = new PgTenantRepository(db);
const entitlements = new PgEntitlementService(db);
const findings = new PgFindingRepository(db, clock); // clock optional; stamps updatedAt on transition
const refs = new PgNotificationRefRepository(db);

if (await entitlements.has(ctx.tenantId, 'watch', workflowNowIso)) { /* ... */ }
await findings.transition(ctx, findingId, 'AFFECTED', { verdict });
```

## Design decisions
- **RLS everywhere.** `entitlements`, `findings`, `notification_refs` have RLS ENABLE + FORCE with the
  standard `tenant_isolation` policy and are granted to `vc_app`. Every query runs in
  `db.withTenant(tenantId, ...)`, and also filters by `tenant_id` explicitly (belt and braces).
- **`tenants` is admin-only.** Not RLS'd and not granted to `vc_app`; `PgTenantRepository` reads/writes it
  via `db.admin()`. `Tenant.entitlements` are stored in `entitlements` and accessed via `withTenant`, so
  the repository does not depend on the admin role bypassing RLS.
- **Tenant upsert** replaces the entitlement set with `tenant.entitlements`. `createdAt` is kept from the
  first insert, and the **region pin is immutable** (`TenantRegionChangeError`). The tenant row and its
  entitlements are written in two transactions; `upsert` is idempotent, so a retry converges.
- **Entitlement expiry** is evaluated in SQL against the caller's `at` (workflow time), never the wall
  clock. Expiry is exclusive: at `at === expiresAt` the entitlement is no longer valid. `grant` needs the
  tenant row to exist (FK). `list` is sorted by product.
- **Findings** store the full `Finding` in `body` (JSONB); the indexed columns are projections written in
  the same statement, so they cannot drift.
  - `upsert` refuses to change `state` (`FindingStateChangeError`) atomically via
    `ON CONFLICT ... WHERE findings.state = EXCLUDED.state`, and keeps the stored `created_at` column.
  - `transition` runs `SELECT ... FOR UPDATE` + `assertTransition` + `UPDATE` in one transaction. The patch
    cannot change `id`, `tenantId`, `createdAt` or `state`. `updatedAt` is `patch.updatedAt` if given,
    else the injected `Clock`.
  - `listByState` uses keyset pagination ordered by `id` (byte order, `COLLATE "C"`). The cursor is the
    last id of the page; `null` means no more pages (we fetch `limit + 1` to know). `limit` defaults to
    100 and is clamped to 1..1000.
  - `countByState` always returns every state (zeros included).
- **Notification refs**: one `MessageRef` per (finding, provider); `put` overwrites.
- Logging: only `finding.transition` at debug level with the finding id and target state (no personal data).

## Watched packages (WP-77, contracts v0.7)
- `watchedPackages(ctx)`: distinct `(ecosystem, packageName)` of **AFFECTED** findings with their count, in one grouped
  query (`GROUP BY body->'asset'->>'ecosystem', body->'asset'->>'name'`), sorted like the contracts fake. Findings
  without an ecosystem are not watched. The package-watch daemon checks each row once instead of each finding.
- `findWatchingPage(ctx, { ecosystem, packageName, states? }, { limit, cursor })`: keyset-paged `findWatching`
  (ordered by id, `COLLATE "C"`), so `checkPackageFixes` fans out to thousands of findings in bounded memory.
  Not in the contract yet (contract-change request in the WP-77 PR); Watch uses it when present.
- Index: `FINDINGS_WATCH_INDEX_SQL` is the exact body of the integrator-owned migration
  `platform_core_0110_findings_watch_index.sql`:
  `CREATE INDEX IF NOT EXISTS findings_watch ON findings (tenant_id, state, (body->'asset'->>'ecosystem'), (body->'asset'->>'name'))`.
  It serves `watchedPackages`, `findWatching` and `findWatchingPage`. RLS is unchanged (every query runs in `withTenant`).

## Field encryption
- `findings.body` is written as `body_enc` (FieldCipher, AAD `findings|body|<id>`) whenever a KMS is configured on the
  Db; `body` is then NULL. Queries that read inside the body moved to columns that name no customer:
  | lookup | before | now |
  |---|---|---|
  | `findWatching`, `findWatchingPage` | `body->'asset'->>'ecosystem'/'name'` | `ecosystem` (plaintext) + `package_hmac` (blind index of ecosystem + name) |
  | `watchedPackages` | `GROUP BY body->'asset'->...` | `GROUP BY ecosystem, package_hmac`, one body decrypted per group for the name |
  | `findByRemediation` | `body->>'targetRef'`, `body->'remediation'->>'branch'/'id'` | `target_ref_hmac`, `remediation_branch_hmac`, `remediation_id_hmac` |
  Rows written before the KMS (plaintext body) are still matched through the old JSONB expressions until the backfill
  (`backfillPlatformCoreFields`) reaches them. `listByState`, `get`, `transition`, `countByState` only use plaintext
  columns that were always there (ids, state, priority, timestamps).
- `transition()` and `upsert()` rewrite a plaintext row encrypted.
- Migrations `platform_core_0910_field_encryption.sql` (columns, indexes, `git_repo_route` on `targets.ref_route`; since WP-121 `ref_route` is an HMAC under the deployment's routing key, `RepoRouteKey`, computed in the app) and
  `platform_core_0990_drop_plaintext.sql.pending` (rename to `.sql` once every workspace's backfill reports zero).
