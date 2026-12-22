-- WP-75 package -> targets index (contracts v0.6 SbomRepository.targetsUsing).
-- package_keys: the sorted, distinct index keys of an SBOM's components (packageKeyString "<ecosystem>:<name>",
-- including an OS package's source package, and cpePackageKey "cpe:<vendor>:<product>"), written by
-- PgSbomRepository.put(). NULL = not indexed yet: rows written before this migration are backfilled LAZILY by
-- PgSbomRepository (backfillPackageKeys(), run at the start of every targetsUsing()), because the keys need the
-- ecosystem name normalisation of @cvecatcher/contracts (PEP 503, lower-casing, purl parsing), which SQL cannot repeat.
ALTER TABLE sboms ADD COLUMN package_keys TEXT[];

-- "Which SBOMs use any of these packages": array overlap (&&) over the GIN index.
CREATE INDEX sboms_package_keys_idx ON sboms USING GIN (package_keys);
-- Lazy backfill finds the rows still to index without a scan.
CREATE INDEX sboms_package_keys_missing_idx ON sboms (tenant_id, id) WHERE package_keys IS NULL;

-- sboms keeps RLS (FORCE) and its vc_app grants from inventory_0100; restated so this migration is self-describing.
ALTER TABLE sboms ENABLE ROW LEVEL SECURITY;
ALTER TABLE sboms FORCE ROW LEVEL SECURITY;
GRANT SELECT, INSERT, UPDATE, DELETE ON sboms TO vc_app;
