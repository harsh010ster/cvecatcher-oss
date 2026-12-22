-- WP-119: customer-confidential inventory columns encrypted with the workspace's own data key (platform-core
-- kms/field-cipher.ts). Ciphertext columns sit next to the plaintext ones during the rollout; the stores read both,
-- backfillInventoryFields encrypts old rows, inventory_0990_drop_plaintext drops the plaintext columns afterwards.
--
-- targets.ref -> ref_enc, plus
--   ref_hmac   blind index (HMAC-SHA256, per-workspace key) for equality lookups inside the workspace;
--   ref_route  sha256(lower(ref)) of repo targets, for git_repo_route (webhook routing across workspaces).
ALTER TABLE targets ALTER COLUMN ref DROP NOT NULL;
ALTER TABLE targets ADD COLUMN IF NOT EXISTS ref_enc BYTEA;
ALTER TABLE targets ADD COLUMN IF NOT EXISTS ref_hmac BYTEA;
ALTER TABLE targets ADD COLUMN IF NOT EXISTS ref_route BYTEA;
ALTER TABLE targets ADD COLUMN IF NOT EXISTS enc_key_version INTEGER;
ALTER TABLE targets ADD CONSTRAINT targets_ref_one_form CHECK ((ref IS NULL) <> (ref_enc IS NULL)) NOT VALID;
CREATE INDEX IF NOT EXISTS targets_ref_hmac_idx ON targets (tenant_id, ref_hmac) WHERE ref_hmac IS NOT NULL;
CREATE INDEX IF NOT EXISTS targets_repo_route_hash_idx ON targets (ref_route) WHERE kind = 'repo' AND active AND ref_route IS NOT NULL;
CREATE INDEX IF NOT EXISTS targets_plaintext ON targets (tenant_id, id) WHERE ref IS NOT NULL;
DO $$ BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'vc_git_router') THEN
    GRANT SELECT (ref_route) ON public.targets TO vc_git_router;
  END IF;
END $$;

-- sboms.components and sboms.components_delta (reverse deltas carry literal components too) -> *_enc.
-- package_keys of an encrypted row holds blind-index values ("h:" + hex HMAC) instead of package names.
ALTER TABLE sboms ADD COLUMN IF NOT EXISTS components_enc BYTEA;
ALTER TABLE sboms ADD COLUMN IF NOT EXISTS components_delta_enc BYTEA;
ALTER TABLE sboms ADD COLUMN IF NOT EXISTS enc_key_version INTEGER;
ALTER TABLE sboms DROP CONSTRAINT IF EXISTS sboms_storage_shape;
ALTER TABLE sboms ADD CONSTRAINT sboms_storage_shape CHECK (
  ((components IS NOT NULL) <> (components_enc IS NOT NULL)
    AND base_sbom_id IS NULL AND components_delta IS NULL AND components_delta_enc IS NULL AND delta_seq IS NULL)
  OR (components IS NULL AND components_enc IS NULL AND base_sbom_id IS NOT NULL
    AND (components_delta IS NOT NULL) <> (components_delta_enc IS NOT NULL) AND delta_seq >= 1)
) NOT VALID;
CREATE INDEX IF NOT EXISTS sboms_plaintext ON sboms (tenant_id, id) WHERE components IS NOT NULL OR components_delta IS NOT NULL;

-- inventory_deltas.added / removed / changed -> payload_enc ({added, removed, changed} in one ciphertext).
ALTER TABLE inventory_deltas ALTER COLUMN added DROP NOT NULL;
ALTER TABLE inventory_deltas ALTER COLUMN removed DROP NOT NULL;
ALTER TABLE inventory_deltas ALTER COLUMN changed DROP NOT NULL;
ALTER TABLE inventory_deltas ADD COLUMN IF NOT EXISTS payload_enc BYTEA;
ALTER TABLE inventory_deltas ADD COLUMN IF NOT EXISTS enc_key_version INTEGER;
ALTER TABLE inventory_deltas ADD CONSTRAINT inventory_deltas_one_form CHECK (
  (added IS NOT NULL AND removed IS NOT NULL AND changed IS NOT NULL AND payload_enc IS NULL)
  OR (added IS NULL AND removed IS NULL AND changed IS NULL AND payload_enc IS NOT NULL)
) NOT VALID;
CREATE INDEX IF NOT EXISTS inventory_deltas_plaintext ON inventory_deltas (tenant_id, id) WHERE payload_enc IS NULL;
