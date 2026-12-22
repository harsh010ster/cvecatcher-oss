# CI upload ingestion

SBOMs and dependency files pushed by the customer's CI (`InventorySourceKey 'upload'`), for customers who give no
repository access.

## Usage

```ts
import { UploadInventorySource, UploadIngestService, TemporalUploadPipeline, createReadersOnlyDirectoryInventory,
  manifestSourcesFrom } from '@cvecatcher/inventory'; // once the barrel exports ./upload/index.js

const source = new UploadInventorySource({
  clock, sboms,
  directory: createReadersOnlyDirectoryInventory({ clock, manifestSources: manifestSourcesFrom(adapters, { readersOnly: true }) }),
});
const uploads = new UploadIngestService({ source, sboms, pipeline: new TemporalUploadPipeline(temporalClient), dependencyTrack });
await uploads.ingest(ctx, target, { kind: 'files', files: [{ path: 'package-lock.json', content }], sourceRevision: sha });
```

## Design decisions

- **Nothing uploaded is executed.** SBOMs are parsed (`parseUploadedSbom`). Dependency files go through
  `CdxgenRepoSource.fromDirectory` with cdxgen off, the vendored scan off, and a `CommandRunner` / `GitHubClient` that
  refuse every call (`createReadersOnlyDirectoryInventory`): our lockfile readers and static resolvers only.
- **Formats:** CycloneDX JSON 1.4-1.6 (through `cycloneDxToSbom`) and SPDX 2.3 JSON (`spdxToCycloneDx` first: described
  packages are the project; `DEPENDS_ON` / `*_DEPENDENCY_OF` are the graph, `CONTAINS` is not; dev/test-only packages are
  development scope). XML and tag-value are rejected. The generator is `upload/<tool>` (from the document's tools).
- **Path safety:** only paths `isDependencyFile` accepts; no `..`, `.`, empty segments, absolute / drive / `~` paths,
  backslashes or control characters; case-insensitive duplicates rejected; 20 MB per file, 200 MB and 10,000 files per
  upload, 50 MB / 200,000 components per SBOM. Files are written with `O_EXCL` into a fresh `mkdtemp` directory (no
  symlink can be followed) and the directory is always removed. Manifest paths inside uploaded SBOMs are made
  repo-relative (`basePath`, or known CI workspace roots) or dropped, so runner paths never reach asset ids.
- **Idempotency:** the SBOM id is `sbom_upl_` + hash of (tenant, target, sourceRevision, content hash). A stored id is a
  duplicate (nothing is re-read; detect is re-signalled while it is still the latest SBOM, which also recovers a failed
  hand-off). An upload with the same component set as the latest SBOM is `unchanged`, like a push with no change.
- **sourceRevision** is the validated commit SHA (40 or 64 hex) the CI provides, else `upload-<content hash 16>`.
- **Detect hand-off:** the stored SBOM continues exactly where a changed push does after `generateAndStoreSbom`:
  Dependency-Track upload (best effort) and signal-with-start of the tenant's detect daemon with the target
  (`detectRequestForUpload`, `TemporalUploadPipeline`).
- **Scheduled runs** of upload-only targets (`ref` starting with `upload:`, or `isUploadTarget`) return the last upload
  unchanged; before the first upload, an empty SBOM with a `not-inventoried` gap.
- Logs carry ids and counts only; never paths' contents, file content or tokens.

## Existing SBOMs as secondary evidence

`discovery.ts` finds SBOMs that already exist for a repository, with no customer action and no customer CI minutes,
and compares them with our inventory:

```ts
import { discoverExistingSboms, RepoFileSbomFinder, ReleaseAssetSbomFinder, DependencyGraphSbomFinder,
  compareWithExisting, learningItemsOf, externalEvidenceOf } from '@cvecatcher/inventory';
import { GitHubDependencyGraphClient } from '@cvecatcher/platform-core'; // once the github barrel exports it

const gh = new GitHubDependencyGraphClient({ http, auth: githubAppClient });
const found = await discoverExistingSboms(ctx, target, [
  new RepoFileSbomFinder({ github: githubAppClient }), // *.cdx.json, *.spdx.json, bom.json/xml, sbom/** (not tests)
  new ReleaseAssetSbomFinder(gh),                       // SBOM assets of the newest release that has any
  new DependencyGraphSbomFinder(gh),                    // GET /repos/{o}/{r}/dependency-graph/sbom (GitHub's compute)
], { generatedAt });
const cmp = compareWithExisting(ourLatestSbom, found.documents);
learningItemsOf(cmp);   // WP-129 cause classes: package-missing, version-differs
externalEvidenceOf(cmp); // -> CRA SBOM evidence "only in an existing SBOM"
```

- Documents go through `parseUploadedSbom` / `uploadedSbomToSbom` exactly like CI uploads (size caps, formats, path
  rewriting). XML and tag-value become `unsupported-format` notes, never silent drops.
- **Never a replacement:** the comparison reads both sides and returns differences; our stored SBOM is not touched.
- Repo files are fetched with `checkoutFiles` and the SBOM-path matcher only (no source); files under test / fixture /
  example / vendor directories are skipped (they describe other projects). At most 20 files per repository.
- Release assets: only the newest release that has SBOM assets (older releases describe older code), at most 5.
- A 403/404 from the dependency graph (feature disabled, no access) and a failing finder are `notes`, the others run.
- Identity across tools: ecosystem + normalised name (PEP 503 etc.), else purl type/namespace/name, else CPE
  vendor:product. Versions are only compared when both sides are exact.
