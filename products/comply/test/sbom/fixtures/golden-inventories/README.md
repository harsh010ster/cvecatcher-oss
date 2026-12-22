# Golden-corpus inventories (WP-133 test fixtures)

One file per case of `apps/cli/test/golden`: the inventory `vc scan` builds for the case (dependency-file readers,
static resolution from the case's recorded `http.json`, and its recorded `cdxgen.json`), replayed hermetically exactly
like `apps/cli/test/golden.test.ts` and written with `--sbom-out` (the scan's CycloneDX output) on 2026-12-02.

Reduced to what an inventory is (package identities, versions, version status, `SrcFile` manifest paths, the graph
of direct dependencies), canonical JSON, gzip level 9, mtime 0. No file content and no absolute paths: the checkout
path never appears (the scan writes repo-relative manifest paths).

Regenerate after an intended inventory change in the golden corpus: run the golden replay with `sbomOut` per case,
then re-reduce (the WP-133 PR describes the two steps).
