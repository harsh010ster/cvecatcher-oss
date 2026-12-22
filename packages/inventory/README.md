# @cvecatcher/inventory

Knows what is running: CycloneDX SBOMs for every repo and image, stored per tenant and mirrored to Dependency-Track.

## Usage (apps/worker wiring)

```ts
import { FactoryRegistry, type InventorySource, type InventorySourceKey } from '@cvecatcher/contracts';
import { FetchHttpClient, NodeCommandRunner, migrate } from '@cvecatcher/platform-core';
import {
  CdxgenRepoSource, SyftOciSource, PgTargetRepository, PgSbomRepository, DependencyTrackRestClient,
  createInventoryActivities, INVENTORY_MIGRATIONS_DIR,
} from '@cvecatcher/inventory';

await migrate(db, [/* platform-core dir, */ INVENTORY_MIGRATIONS_DIR]);
const runner = new NodeCommandRunner();
const sources = new FactoryRegistry<InventorySourceKey, InventorySource>('inventory')
  .register(new CdxgenRepoSource({ runner, github, clock }))
  .register(new SyftOciSource({ runner, clock }));
const activities = createInventoryActivities({
  tenants, // TenantRepository: region + retention.sbomVersionsKept
  targets: new PgTargetRepository(db),
  sboms: new PgSbomRepository(db),
  sources,
  dependencyTrack: new DependencyTrackRestClient({ http: new FetchHttpClient(), secrets, baseUrl: process.env.DTRACK_URL! }),
  logger,
});
```

`deploy/` installs the tools at `INVENTORY_TOOL_VERSIONS` (`CDXGEN_VERSION`, `SYFT_VERSION` in `src/versions.ts`).

## Pieces

| Export | What it does |
| --- | --- |
| `CdxgenRepoSource` (`cdxgen-repo`) | `GitHubClient.checkout` → `git rev-parse HEAD` (source revision) → `cdxgen --spec-version 1.6 --recurse --no-install-deps --output <checkout>/.cvecatcher-cdxgen-bom.json <checkout>`. Always calls `cleanup()`. |
| `SyftOciSource` (`syft-oci`) | `syft scan registry:<ref> --output cyclonedx-json@1.6 --quiet` (no Docker daemon). Source revision = the image digest syft reports. |
| `cycloneDxToSbom()` | CycloneDX → `Sbom`. See mapping rules below. |
| `sbomToCycloneDx()` / `openVexToCycloneDxVex()` | Stored `Sbom` → CycloneDX 1.6 for Dependency-Track; OpenVEX → CycloneDX VEX. |
| `PgTargetRepository`, `PgSbomRepository` | `targets` / `sboms` tables (`migrations/inventory_0100_inventory.sql`), RLS FORCE, every query via `db.withTenant`. |
| `DependencyTrackRestClient` | `PUT /api/v1/bom` (autoCreate, isLatest, projectName = `target.ref`, projectVersion = `sbom.sourceRevision`) then project lookup; `PUT /api/v1/vex`. API key from the tenant's `SecretStore` under `dependency-track-api-key`. |
| `createInventoryActivities(deps)` | `InventoryActivities` from `contracts/temporal`. |

## Design decisions

- **Mapping rules** (`cycloneDxToSbom`): components with neither a valid purl nor a cpe are skipped (files, the OS component, project nodes).
  Ecosystem comes from the purl type (`golang`→`go`, `gem`→`rubygems`, `docker`/`oci`→`oci`; OS packages have none).
  Names use the advisory spelling: npm `@scope/name`, maven `group:artifact`, go `module/path`, OS packages without the distro namespace.
  `manifestPath` comes from cdxgen's `SrcFile` property, syft's `syft:location:N:path` (lowest N), or `evidence.occurrences`; it is made relative to the checkout and never starts with `/`.
  Asset ids use contracts `assetId()`. Duplicates (same id) are merged, `direct` OR-ed.
- **Direct vs transitive:** children of "project nodes" (the root `metadata.component`, its nested sub-projects from `cdxgen -r`, and graph nodes that are not packages) are direct. If the project nodes have no edges, packages without an incoming edge are direct. Without any graph, everything is direct.
- **Determinism:** components are sorted by purl/cpe, manifest path, id with code-point comparison (no `localeCompare`); `generatedAt` comes from the injected `Clock`, never from the tool output. The SBOM id is a hash of tenant, target, revision, time and component set.
- **`changed`:** `generateAndStoreSbom` compares `componentSetHash()` (order-independent, over id/purl/cpe/name/version/ecosystem/kind/manifestPath/direct) with the latest stored SBOM. When unchanged it does **not** store a new version and returns the existing id, so retention, Dependency-Track and detect see no churn. After storing, it prunes to the tenant's `retention.sbomVersionsKept` (at least 1).
- **`assetPresent`** throws `InventoryNotFoundError` when the target has no SBOM: reporting "absent" without evidence would close findings as FIXED.
- **Dependency-Track** gets a BOM rebuilt from the stored components (bom-ref = purl, de-duplicated across manifests; manifest paths as `cvecatcher:manifestPath` properties). Using purls as bom-refs lets OpenVEX product ids line up with Dependency-Track components. Dependency-Track only ingests CycloneDX VEX, so `pushVex` translates OpenVEX and targets the project version flagged `isLatest` (else the most recent BOM import).
- **Security:** CLIs run through `CommandRunner` without a shell; cdxgen never installs dependencies (`--no-install-deps`: install scripts would run customer code); image refs that look like options are rejected. Tool stdout/stderr, checkout paths and the API key are never logged or put in error messages. `sboms` has a composite FK to `targets (tenant_id, id)`, so an SBOM cannot point at another tenant's target.
- `PgSbomRepository` also implements `get(ctx, sbomId)` (`SbomLookup`), which `uploadSbomToDependencyTrack` needs; with a plain `SbomRepository` the activities fall back to scanning each target's latest SBOM.

## SBOM history storage

`PgSbomRepository` stores a target's history as **latest + reverse deltas**. Callers see the same `SbomRepository` behaviour; only the storage changed.

- **Layout** (`migrations/inventory_0400_sbom_history_deltas.sql`): the newest SBOM of a target is always stored in full (`components`, `package_keys`), so `latest()` and `targetsUsing()` read a single row as before. When a newer version is put, the previous latest is rewritten as a reverse delta in the same transaction: `base_sbom_id` (the next newer version), `components_delta` (an edit script) and `delta_seq` (delta rows on the longest chain ending here). Its `package_keys` become `{}`, because `targetsUsing()` only reads the latest version.
- **Edit script** (`encodeReverseDelta` / `applyReverseDelta`): a list of `{ c: [start, length] }` (copy a run of the base) and `{ a: [...] }` (literal components). Components are compared by `canonicalJson`, so the script is exact: every field and the component order are kept, and `get(id)` returns exactly what was put. The script is verified before the full copy is dropped. If it is not smaller than the full copy, the version stays full.
- **Bounded chains:** `new PgSbomRepository(db, { snapshotEvery: K })` (default `DEFAULT_SBOM_SNAPSHOT_EVERY` = 10). A version that would close a chain of K delta rows stays a full snapshot, so `get()` of any version applies at most K − 1 deltas. It reads them with one recursive query along `base_sbom_id`. `K = 1` keeps every version in full (the old layout).
- **Writers:** `put()` takes `FOR NO KEY UPDATE` on the target row, so concurrent puts on one target are serialised; different targets do not wait on each other. An older version arriving late (not the new latest) is stored in full and leaves the chains alone. `put()` stays idempotent on (tenant, id).
- **Pruning** still keeps the newest N per target. A base is always newer than its deltas, so dropping the oldest versions never breaks a kept chain. If a kept version does depend on a dropped one, it is rebuilt and stored in full before the delete. The self-FK `sboms_base_fk` makes a delete that would orphan a delta fail instead of losing data.
- **Backward compatible:** rows written before the migration (full components, NULL delta columns) are read as before. The migration rewrites nothing; constraints are added `NOT VALID`. Deltas start with the next put on each target. RLS (FORCE) and the `vc_app` grants are unchanged.
- **Compression** (`inventory_0401_toast_lz4.sql`): `ALTER TABLE … SET COMPRESSION lz4` on `sboms.components`, `sboms.components_delta`, `sboms.package_keys` and `inventory_deltas.added/removed/changed`, when the server offers lz4 (`pg_settings.enumvals` of `default_toast_compression`). Elsewhere (PGlite, builds without lz4, PostgreSQL < 14) it is a logged no-op. Only values written afterwards use lz4; existing values stay pglz until rewritten. Verify with:
  ```sql
  SELECT attname, attcompression FROM pg_attribute WHERE attrelid = 'sboms'::regclass AND attname IN ('components', 'components_delta');  -- 'l' = lz4
  SELECT pg_column_compression(coalesce(components, components_delta)) AS method, count(*) FROM sboms GROUP BY 1;     -- lz4 / pglz / NULL (inline)
  ```

### Measurements

Synthetic tenant: 200 targets × 2000 components × 10 versions (per version, 5 version bumps plus 1 added and 1 removed component). Loaded one round per version over all targets, with `VACUUM` between rounds like autovacuum. PostgreSQL 16.15 (built with lz4), local socket. Latencies are medians of 15 calls on random targets. "total" is after `VACUUM FULL` (live data); "as loaded" is the on-disk size before it. In the delta layout that includes space freed by replaced full copies, which later rounds reuse.

| layout | heap MB | TOAST MB | index MB | total MB | as loaded MB | full / delta rows | load s | latest() ms | get(latest) ms | get(oldest) ms | targetsUsing() ms |
| --- | ---: | ---: | ---: | ---: | ---: | --- | ---: | ---: | ---: | ---: | ---: |
| before: every version full, pglz | 0.5 | 408.4 | 9.4 | 418.3 | 423.2 | 2000 / 0 | 109.9 | 13.4 | 9.6 | 9.7 | 155.1 |
| every version full, lz4 | 0.5 | 430.4 | 9.4 | 440.4 | 443.5 | 2000 / 0 | 92.8 | 8.3 | 9.0 | 8.7 | 148.6 |
| after: latest + reverse deltas (K=10), lz4 | 2.9 | 43.1 | 2.3 | 48.2 | 96.6 | 200 / 1800 | 180.6 | 7.8 | 7.7 | 9.5 | 22.4 |

- Storage: **−88 %** (418 → 48 MB live). TOAST holds one full copy per target plus deltas of a few KB.
- `latest()` / `get(latest)`: unchanged or faster (lz4 decompresses faster than pglz). `get(oldest)` applies 9 deltas and costs about the same as reading a full copy. `targetsUsing()` gets **~7× faster**, because only the latest rows carry index keys (smaller GIN index, fewer candidate rows for the NOT EXISTS check).
- lz4 alone makes the full JSON ~5 % *larger* than pglz but decodes faster; the gain comes from the deltas.
- `put()` costs more (load 110 → 181 s for 2000 versions, ~90 ms per 2000-component version): it reads the previous full copy, encodes and verifies the delta, and rewrites one row.

Reproduce: `test/store-bench.ts` (CI runs a small PGlite case in `test/store-bench.test.ts`). Full scale, against a scratch server where the bench may create databases:
`STORE_BENCH_PG_URL='postgres://postgres@localhost/postgres?host=/tmp&port=55432' STORE_BENCH_SCALE=full pnpm --filter @cvecatcher/inventory exec vitest run test/store-bench.test.ts`.

## Repository routing hash
`targets.ref_route` is HMAC-SHA256 of the lower-cased repository name under the deployment's routing key
(`RepoRouteKey` in platform-core, wrapped by the KMS master key). `PgTargetRepository` computes it on write (`routeKey`
option, default `RepoRouteKey.for(db)`); `rehashRepoRoutes` re-keys older rows and `repoRoutesRemaining` counts what is
left. The worker runs the rehash at start-up.
