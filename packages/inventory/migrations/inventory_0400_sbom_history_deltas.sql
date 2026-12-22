-- WP-82 SBOM history as latest + reverse deltas. The newest SBOM of a target stays in full (components); when a newer
-- version arrives, the previous latest is rewritten as a reverse delta against it:
--   base_sbom_id      the next newer SBOM of the same target (the copy source);
--   components_delta  exact, order-preserving edit script turning the base components into this version
--                     (see PgSbomRepository / encodeReverseDelta);
--   delta_seq         delta rows on the longest chain ending in this row (at most K - 1: a full snapshot at least
--                     every K versions, so rebuilding a version applies at most K - 1 deltas).
-- Rows written before this migration (full components, NULL delta columns) keep working as they are: nothing is
-- rewritten here. package_keys of a delta row is the empty array: targetsUsing() only reads the LATEST SBOM, which is
-- always full and indexed.
ALTER TABLE sboms ALTER COLUMN components DROP NOT NULL;
ALTER TABLE sboms ADD COLUMN base_sbom_id TEXT;
ALTER TABLE sboms ADD COLUMN components_delta JSONB;
ALTER TABLE sboms ADD COLUMN delta_seq INTEGER;

-- Either full or a delta, never both or neither. NOT VALID: existing rows are full by construction, so no scan of the
-- table under lock; new and updated rows are checked.
ALTER TABLE sboms ADD CONSTRAINT sboms_storage_shape CHECK (
  (components IS NOT NULL AND base_sbom_id IS NULL AND components_delta IS NULL AND delta_seq IS NULL)
  OR (components IS NULL AND base_sbom_id IS NOT NULL AND components_delta IS NOT NULL AND delta_seq >= 1)
) NOT VALID;

-- A delta can never lose its base: deleting a base row that a remaining delta still needs fails (checked at the end
-- of the statement, so deleting a whole target or a whole chain at once is fine).
ALTER TABLE sboms ADD CONSTRAINT sboms_base_fk FOREIGN KEY (tenant_id, base_sbom_id) REFERENCES sboms (tenant_id, id) NOT VALID;
CREATE INDEX sboms_base_idx ON sboms (tenant_id, base_sbom_id) WHERE base_sbom_id IS NOT NULL;

-- sboms keeps RLS (FORCE) and its vc_app grants from inventory_0100; restated so this migration is self-describing.
ALTER TABLE sboms ENABLE ROW LEVEL SECURITY;
ALTER TABLE sboms FORCE ROW LEVEL SECURITY;
GRANT SELECT, INSERT, UPDATE, DELETE ON sboms TO vc_app;
